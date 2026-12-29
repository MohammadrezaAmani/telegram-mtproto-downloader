/**
 * TelegramSessionManager — the one Durable Object per bot that owns ALL
 * Telegram state:
 *
 *   - per-DC MTProto connections (`cloudflare:sockets`, abridged transport)
 *   - the bot login (auth.importBotAuthorization, USER_MIGRATE handling)
 *   - export/import authorization for file DCs (FILE_MIGRATE handling)
 *   - chunked downloads with bounded concurrency, backpressure, retries
 *   - file-size probing with a permanent per-file cache
 *   - session state persisted AES-256-GCM-encrypted (auth keys are the
 *     long-lived credential; they never touch storage or logs in plaintext)
 *
 * Concurrency model: incoming fetch() handlers return streaming Responses,
 * which resolves the input gate quickly; many downloads then interleave on
 * the DO's event loop. RPC correlation is by msg_id, so interleaving is safe.
 * A write queue in the transport serializes frame emission.
 *
 * Internal API (only the Worker calls it; an internal token is required):
 *   POST /bootstrap  {botToken, apiId, apiHash}   → {homeDc}
 *   POST /probe      {fileId}                    → {size, mimeHint}
 *   POST /download   {fileId, offset, length}    → application/octet-stream stream
 *   GET  /healthcheck                              → anonymous handshake probe
 *   GET  /stats                                    → diagnostics counters
 */
import { performHandshake, type HandshakeResult } from '../mtproto/handshake';
import { MtprotoConnection, type SessionParams } from '../mtproto/connection';
import { MigrateError, FloodWaitError, FileReferenceError, RpcError, isTransientRpcError } from '../mtproto/errors';
import { TransportClosedError } from '../mtproto/transport';
import { ENTRY_DC } from '../mtproto/dcs';
import { decodeFileId, FileIdError } from '../fileid/decode';
import {
  buildInputFileLocation,
  getFileChunk,
  probeFileSize,
  CdnRedirectError,
  CHUNK_SIZE,
} from '../telegram/files';
import { importBotAuthorization, exportAuthorization, importAuthorization } from '../telegram/auth';
import { WORKER_IDENTITY, type InitConnectionIdentity } from '../telegram/wire';
import { SecureStore } from './secure-store';
import type { Env } from '../env';

interface StoredSession {
  authKeyB64: string;
  authKeyId: string; // decimal string (BigInt-safe JSON)
  serverSalt: string;
  sessionId: string;
  timeOffset: number;
  contentCount: number;
  lastMsgId: string;
  authorized: boolean;
}

const SESSION_KEY = (dc: number) => `session:${dc}`;
const HOME_DC_KEY = 'meta:homeDc';
const SIZE_KEY = (uniqueKey: string) => `size:${uniqueKey}`;
const MIME_KEY = (uniqueKey: string) => `mime:${uniqueKey}`;
const COUNTERS_KEY = 'meta:counters';
const MAX_CHUNK_RETRIES = 3;

interface Counters {
  bootstrapCount: number;
  downloads: number;
  bytesStreamed: number;
  rpcErrors: number;
  floodWaits: number;
  migrations: number;
  handshakes: number;
  cdnRedirects: number;
}

function emptyCounters(): Counters {
  return {
    bootstrapCount: 0,
    downloads: 0,
    bytesStreamed: 0,
    rpcErrors: 0,
    floodWaits: 0,
    migrations: 0,
    handshakes: 0,
    cdnRedirects: 0,
  };
}

export class TelegramSessionManager {
  private store: SecureStore;
  private identity: InitConnectionIdentity = { ...WORKER_IDENTITY };
  private creds: { apiId: number; apiHash: string; botToken: string } | null = null;

  /** Live connections per DC (in-memory only; sessions persist). */
  private connections = new Map<number, MtprotoConnection>();
  /** Bootstrapped flag (in-memory fast path). */
  private bootstrapped = false;
  private bootstrapPromise: Promise<void> | null = null;

  private counters: Counters = emptyCounters();
  private activeDownloads = 0;
  private dirtySessions = new Set<number>();

  constructor(
    private state: DurableObjectState,
    private env: Env,
  ) {
    this.store = new SecureStore(state.storage, env.SESSION_ENCRYPTION_KEY);
    if (env.TELEGRAM_BOT_TOKEN && env.TELEGRAM_API_ID && env.TELEGRAM_API_HASH) {
      const apiId = Number(env.TELEGRAM_API_ID);
      this.creds = { apiId, apiHash: env.TELEGRAM_API_HASH, botToken: env.TELEGRAM_BOT_TOKEN };
      this.identity = { ...WORKER_IDENTITY, apiId };
    }
    this.state.blockConcurrencyWhile(async () => {
      const c = await state.storage.get<Counters>(COUNTERS_KEY);
      if (c) this.counters = { ...emptyCounters(), ...c };
    });
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    try {
      switch (url.pathname) {
        case '/bootstrap':
          return this.json(await this.handleBootstrap(request));
        case '/probe':
          return this.json(await this.handleProbe(request));
        case '/download':
          return await this.handleDownload(request);
        case '/healthcheck':
          return this.json(await this.handleHealthcheck());
        case '/stats':
          return this.json(this.stats());
        default:
          return this.json({ error: 'unknown route' }, 404);
      }
    } catch (e) {
      return this.errorResponse(e);
    }
  }

  // ---------------------------------------------------------------------------
  // Bootstrap (bot login)
  // ---------------------------------------------------------------------------

  private async handleBootstrap(request: Request): Promise<{ homeDc: number }> {
    const body = (await request.json()) as {
      botToken?: string;
      apiId?: number;
      apiHash?: string;
      maxConcurrent?: number;
    };
    if (!body.botToken || !body.apiId || !body.apiHash) {
      throw new RpcError(400, 'bootstrap payload incomplete');
    }
    this.creds = { apiId: body.apiId, apiHash: body.apiHash, botToken: body.botToken };
    this.identity = { ...WORKER_IDENTITY, apiId: body.apiId };

    await this.ensureBootstrapped();
    const homeDc = (await this.store.get<number>(HOME_DC_KEY)) ?? ENTRY_DC;
    this.counters.bootstrapCount++;
    void this.flushCounters();
    return { homeDc };
  }

  private ensureBootstrapped(): Promise<void> {
    if (this.bootstrapped) return Promise.resolve();
    if (!this.bootstrapPromise) {
      this.bootstrapPromise = this.doBootstrap().finally(() => {
        this.bootstrapPromise = null;
      });
    }
    return this.bootstrapPromise;
  }

  private async doBootstrap(): Promise<void> {
    const homeDc = (await this.store.get<number>(HOME_DC_KEY)) ?? ENTRY_DC;
    const existing = await this.loadSession(homeDc);
    if (existing?.authorized) {
      this.bootstrapped = true;
      return;
    }

    // Fresh login (or first deploy): import on the entry DC and follow
    // USER_MIGRATE_X to the bot's home DC.
    let dc = ENTRY_DC;
    for (let hop = 0; hop < 3; hop++) {
      const conn = await this.openSession(dc);
      try {
        await importBotAuthorization(conn, this.identity, this.creds!);
        conn.markAuthorized();
        await this.persistSession(dc, conn.sessionParams);
        await this.store.put(HOME_DC_KEY, dc);
        this.bootstrapped = true;
        return;
      } catch (e) {
        if (e instanceof MigrateError) {
          this.counters.migrations++;
          // Abandon the wrong-DC session; handshake at the target and retry.
          const old = this.connections.get(dc);
          old?.close();
          this.connections.delete(dc);
          await this.store.delete(SESSION_KEY(dc));
          dc = e.targetDc;
          continue;
        }
        throw e;
      }
    }
    throw new RpcError(500, 'bootstrap did not converge on the home DC');
  }

  // ---------------------------------------------------------------------------
  // Session plumbing (handshake, restore, export/import auth, reconnects)
  // ---------------------------------------------------------------------------

  private async loadSession(dc: number): Promise<StoredSession | null> {
    return this.store.get<StoredSession>(SESSION_KEY(dc));
  }

  private async persistSession(dc: number, params: SessionParams): Promise<void> {
    const stored: StoredSession = {
      authKeyB64: btoa(String.fromCharCode(...params.authKey)),
      authKeyId: params.authKeyId.toString(),
      serverSalt: params.serverSalt.toString(),
      sessionId: params.sessionId.toString(),
      timeOffset: params.timeOffset,
      contentCount: params.contentCount,
      lastMsgId: params.lastMsgId.toString(),
      authorized: params.authorized ?? false,
    };
    await this.store.put(SESSION_KEY(dc), stored);
    this.dirtySessions.delete(dc);
  }

  private sessionFromStored(stored: StoredSession): SessionParams {
    const raw = atob(stored.authKeyB64);
    const authKey = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) authKey[i] = raw.charCodeAt(i);
    return {
      authKey,
      authKeyId: BigInt(stored.authKeyId),
      serverSalt: BigInt(stored.serverSalt),
      sessionId: BigInt(stored.sessionId),
      timeOffset: stored.timeOffset,
      contentCount: stored.contentCount,
      lastMsgId: BigInt(stored.lastMsgId),
      authorized: stored.authorized,
    };
  }

  /**
   * Open (or return the live) connection for `dc`, restoring the persisted
   * authorization key or performing a fresh handshake. Each TCP connection
   * gets a new MTProto session and its own sequence numbers.
   */
  private async openSession(dc: number): Promise<MtprotoConnection> {
    const live = this.connections.get(dc);
    if (live && live.isOpen) return live;

    let stored = await this.loadSession(dc);
    if (!stored) {
      const hs: HandshakeResult = await performHandshake(dc);
      this.counters.handshakes++;
      void this.flushCounters();
      stored = {
        authKeyB64: btoa(String.fromCharCode(...hs.authKey)),
        authKeyId: hs.authKeyId.toString(),
        serverSalt: hs.serverSalt.toString(),
        sessionId: '0',
        timeOffset: hs.timeOffset,
        contentCount: 0,
        lastMsgId: 0n.toString(),
        authorized: false,
      };
      await this.persistSession(dc, this.sessionFromStored(stored));
    }

    const params = this.sessionFromStored(stored);
    params.sessionId = new DataView(crypto.getRandomValues(new Uint8Array(8)).buffer).getBigUint64(0, true);
    params.contentCount = 0;
    params.lastMsgId = 0n;
    const conn = await MtprotoConnection.open(dc, params, {
      rpcTimeoutMs: 25_000,
      onClose: () => {
        if (this.connections.get(dc) === conn) this.connections.delete(dc);
      },
    });
    this.connections.set(dc, conn);
    return conn;
  }

  /**
   * Get a session that is authorized to download files on `dc`.
   * Home DC sessions are authorized by the bootstrap; other DCs need
   * export/import authorization.
   */
  private async authorizedSession(dc: number): Promise<{ conn: MtprotoConnection; identity: InitConnectionIdentity }> {
    await this.ensureBootstrapped();
    const homeDc = (await this.store.get<number>(HOME_DC_KEY)) ?? ENTRY_DC;
    const stored = await this.loadSession(dc);

    if (!stored?.authorized) {
      if (dc === homeDc) {
        // Session exists but not marked authorized — re-import on it.
        const conn = await this.openSession(dc);
        await importBotAuthorization(conn, this.identity, this.creds!);
        conn.markAuthorized();
        await this.persistSession(dc, conn.sessionParams);
        return { conn, identity: this.identity };
      }
      // File DC: handshake + import the exported authorization.
      const conn = await this.openSession(dc);
      const homeConn = await this.openSession(homeDc);
      const exported = await exportAuthorization(homeConn, this.identity, dc);
      await importAuthorization(conn, this.identity, exported);
      conn.markAuthorized();
      await this.persistSession(dc, conn.sessionParams);
      this.counters.migrations++;
      void this.flushCounters();
      return { conn, identity: this.identity };
    }
    const conn = await this.openSession(dc);
    return { conn, identity: this.identity };
  }

  // ---------------------------------------------------------------------------
  // Probe (file size)
  // ---------------------------------------------------------------------------

  private async handleProbe(request: Request): Promise<{ size: number; mimeHint: string | null }> {
    const body = (await request.json()) as { fileId?: string };
    if (!body.fileId) throw new RpcError(400, 'probe payload incomplete');
    const decoded = decodeFileId(body.fileId);
    const cachedSize = await this.state.storage.get<number>(SIZE_KEY(decoded.uniqueKey));
    const cachedMime = await this.state.storage.get<string>(MIME_KEY(decoded.uniqueKey));
    if (typeof cachedSize === 'number') {
      return { size: cachedSize, mimeHint: cachedMime || null };
    }

    const inputLocation = buildInputFileLocation(decoded);
    let resolvedDc = decoded.dcId;
    const size = await probeFileSize((offset, limit) => this.fetchChunkWithRetry(
      () => resolvedDc,
      (dc) => { resolvedDc = dc; },
      inputLocation,
      offset,
      limit,
    ));
    // File sizes are immutable per file identity — cache permanently.
    await this.state.storage.put(SIZE_KEY(decoded.uniqueKey), size);
    return { size, mimeHint: cachedMime || null };
  }

  // ---------------------------------------------------------------------------
  // Download (streaming)
  // ---------------------------------------------------------------------------

  private async handleDownload(request: Request): Promise<Response> {
    const body = (await request.json()) as {
      fileId?: string;
      offset?: string; // decimal strings (BigInt-safe JSON)
      length?: string;
    };
    if (!body.fileId || body.offset === undefined || body.length === undefined) {
      throw new RpcError(400, 'download payload incomplete');
    }
    const decoded = decodeFileId(body.fileId);
    const start = BigInt(body.offset);
    const length = BigInt(body.length);
    if (start < 0n || length <= 0n || start + length > 4000n * 1024n * 1024n) {
      throw new RpcError(400, 'download range invalid');
    }

    const maxConcurrent = Number(this.env.MAX_CONCURRENT_DOWNLOADS || '8');
    if (this.activeDownloads >= maxConcurrent) {
      return this.json({ error: 'too_many_concurrent_downloads', retry_after: 2 }, 429, {
        'Retry-After': '2',
      });
    }
    this.activeDownloads++;
    this.counters.downloads++;
    void this.flushCounters();

    const inputLocation = buildInputFileLocation(decoded);
    // The file's true DC may differ from the one embedded in the file_id
    // (FILE_MIGRATE); resolvedDC is updated by the retry loop and cached.
    let resolvedDc = decoded.dcId;

    let pos = (start / BigInt(CHUNK_SIZE)) * BigInt(CHUNK_SIZE); // aligned read position
    let delivered = 0n;
    let chunkCounter = 0;
    let finished = false;

    const finish = (): void => {
      if (finished) return;
      finished = true;
      this.activeDownloads--;
      this.persistDirtySessions().catch(() => {});
      void this.flushCounters();
    };

    const fetchChunk = (offset: bigint) => this.fetchChunkWithRetry(
      () => resolvedDc,
      (dc) => { resolvedDc = dc; },
      inputLocation,
      offset,
    );
    let initialChunk: Awaited<ReturnType<typeof fetchChunk>> | undefined;
    try {
      initialChunk = await fetchChunk(pos);
      const skip = Number(start - pos);
      if (initialChunk.bytes.length <= skip) throw new RpcError(502, 'file ended before the requested offset');
      if (initialChunk.mimeHint) {
        await this.state.storage.put(MIME_KEY(decoded.uniqueKey), initialChunk.mimeHint);
      }
      if (initialChunk.bytes.length - skip >= length) {
        const bytes = initialChunk.bytes.slice(skip, skip + Number(length));
        this.counters.bytesStreamed += bytes.length;
        finish();
        return new Response(bytes);
      }
    } catch (error) {
      finish();
      throw error;
    }

    const stream = new ReadableStream<Uint8Array>(
      {
        pull: async (controller): Promise<void> => {
          if (delivered >= length) {
            finish();
            controller.close();
            return;
          }
          try {
            const chunk = initialChunk ?? await fetchChunk(pos);
            initialChunk = undefined;
            if (chunk.bytes.length === 0) {
              throw new RpcError(502, 'file ended before the download was complete');
            }
            // Trim leading bytes before `start` (first chunk) and trailing
            // bytes beyond `end` (last chunk).
            const headTrim = Number(start - pos > 0n ? start - pos : 0n);
            const available = BigInt(Math.max(0, chunk.bytes.length - headTrim));
            const take = available + delivered > length ? length - delivered : available;
            const out = chunk.bytes.subarray(headTrim, headTrim + Number(take));
            if (out.length > 0) {
              controller.enqueue(out);
              delivered += BigInt(out.length);
              this.counters.bytesStreamed += out.length;
            }
            pos += BigInt(chunk.bytes.length);
            chunkCounter++;
            if (chunkCounter % 8 === 0) {
              void this.flushCounters();
            }
            if (delivered >= length) {
              finish();
              controller.close();
            }
          } catch (e) {
            finish();
            controller.error(e instanceof Error ? e : new Error(String(e)));
          }
        },
        cancel: (): void => {
          finish();
        },
      },
      // One chunk in flight: bounded memory (~1 MiB per active download).
      { highWaterMark: 1 },
    );

    return new Response(stream, {
      status: 200,
      headers: { 'content-type': 'application/octet-stream', 'x-file-dc': String(resolvedDc) },
    });
  }

  /**
   * Fetch one chunk with FILE_MIGRATE handling and reconnect-on-transport-
   * failure retries. Flood/file-reference/CDN errors propagate immediately
   * (they are not transient at this layer).
   */
  private async fetchChunkWithRetry(
    getDc: () => number,
    setDc: (dc: number) => void,
    inputLocation: Uint8Array,
    offset: bigint,
    limit = CHUNK_SIZE,
  ): Promise<{ bytes: Uint8Array; mimeHint: string | null }> {
    let lastError: Error | null = null;
    for (let attempt = 0; attempt < MAX_CHUNK_RETRIES + 2; attempt++) {
      const dc = getDc();
      try {
        const { conn, identity } = await this.authorizedSession(dc);
        const chunk = await getFileChunk(conn, identity, inputLocation, offset, limit);
        this.markSessionDirty(dc);
        return chunk;
      } catch (e) {
        lastError = e instanceof Error ? e : new Error(String(e));
        if (e instanceof MigrateError) {
          // FILE_MIGRATE_X: forget this DC's connection; authorizedSession
          // will handshake+authorize the target on the next attempt.
          const dead = this.connections.get(dc);
          dead?.close();
          this.connections.delete(dc);
          setDc(e.targetDc);
          this.counters.migrations++;
          continue;
        }
        if (e instanceof FloodWaitError || e instanceof FileReferenceError || e instanceof CdnRedirectError) {
          if (e instanceof FloodWaitError) this.counters.floodWaits++;
          if (e instanceof CdnRedirectError) this.counters.cdnRedirects++;
          throw e;
        }
        const upstreamTimeout = isTransientRpcError(e);
        const reconnect = e instanceof TransportClosedError || (
          e instanceof RpcError && (e.code === 504 || e.telegramMessage === 'bad_msg_notification 32')
        );
        if (!reconnect && !upstreamTimeout) throw e;
        if (reconnect && !upstreamTimeout) {
          const dead = this.connections.get(dc);
          dead?.close();
          this.connections.delete(dc);
        }
        await new Promise((r) => setTimeout(r, 200 * (attempt + 1)));
      }
    }
    throw new RpcError(502, `chunk fetch failed after retries: ${lastError?.message ?? 'unknown'}`);
  }

  private markSessionDirty(dc: number): void {
    this.dirtySessions.add(dc);
  }

  // ---------------------------------------------------------------------------
  // Diagnostics & misc
  // ---------------------------------------------------------------------------

  private async handleHealthcheck(): Promise<{ handshake: 'ok' | 'error'; ms: number; detail?: string }> {
    const t0 = Date.now();
    try {
      const hs = await performHandshake(ENTRY_DC);
      this.counters.handshakes++;
      void this.flushCounters();
      void hs;
      return { handshake: 'ok', ms: Date.now() - t0 };
    } catch (e) {
      return { handshake: 'error', ms: Date.now() - t0, detail: (e as Error).message };
    }
  }

  private stats() {
    // No credentials, no session material, no DC addresses.
    return {
      counters: this.counters,
      activeDownloads: this.activeDownloads,
      liveConnections: this.connections.size,
    };
  }

  private async flushCounters(): Promise<void> {
    await this.state.storage.put(COUNTERS_KEY, this.counters);
  }

  private async persistDirtySessions(): Promise<void> {
    for (const dc of this.dirtySessions) {
      const conn = this.connections.get(dc);
      if (conn) await this.persistSession(dc, conn.sessionParams);
    }
    this.dirtySessions.clear();
  }

  private json(obj: unknown, status = 200, headers?: Record<string, string>): Response {
    return new Response(JSON.stringify(obj), {
      status,
      headers: { 'content-type': 'application/json', ...(headers ?? {}) },
    });
  }

  private errorResponse(e: unknown): Response {
    const err = e instanceof Error ? e : new Error(String(e));
    let status = 500;
    let code = 'internal_error';
    if (err instanceof FileIdError) {
      status = err.code === 'file_id_invalid' ? 400 : 415;
      code = err.code;
    } else if (err instanceof FileReferenceError) {
      status = 410;
      code = 'file_reference_expired';
    } else if (err instanceof FloodWaitError) {
      status = 429;
      code = 'flood_wait';
    } else if (err instanceof CdnRedirectError) {
      status = 502;
      code = 'cdn_redirect_unsupported';
    } else if (err instanceof MigrateError) {
      status = 503;
      code = 'dc_migration_failed';
    } else if (err instanceof RpcError) {
      status = 502;
      code = 'telegram_error';
    }
    this.counters.rpcErrors++;
    void this.flushCounters();
    // Never include credentials or wire data in errors.
    return this.json(
      {
        error: code,
        message: err instanceof RpcError ? err.telegramMessage : err.name,
      },
      status,
      status === 429 ? { 'Retry-After': String(err instanceof FloodWaitError ? Math.max(1, Math.ceil(err.waitSeconds)) : 5) } : undefined,
    );
  }

}
