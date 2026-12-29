/**
 * Encrypted MTProto session: message framing, msg_key/KDF (MTProto 2.0),
 * seq/salt/time management, RPC correlation, acks, bad_server_salt resends,
 * ping keepalives. One instance owns one TCP connection; session parameters
 * persist (`SessionParams`) and survive reconnects.
 */
import { AbridgedFramer, openTcpTransport, TransportClosedError, type DuplexTransport } from './transport';
import { TlWriter, TlReader } from './tl';
import { C, decodeBadMsg, decodeNewSessionCreated, decodePong, decodeRpcError } from './schema';
import { createIge } from './aes-ige';
import { sha256 } from './sha';
import { concat, randomBytes, timingSafeEqual } from '../util/bytes';
import { gunzip } from './gzip';
import { parseRpcError, RpcError } from './errors';
import { dcAddress } from './dcs';

export interface SessionParams {
  authKey: Uint8Array; // 256 bytes
  authKeyId: bigint; // LE-interpreted lower 64 bits of SHA1(auth_key)
  serverSalt: bigint;
  sessionId: bigint;
  timeOffset: number; // server unix time − client unix time
  contentCount: number; // content-related messages sent so far
  lastMsgId: bigint;
  authorized?: boolean; // the bot has authorized this key
}

export interface ConnectionOptions {
  rpcTimeoutMs?: number;
  onClose?: (reason: Error | null) => void;
  logger?: (line: string) => void;
  /** Debug-only hook: called with every decrypted inbound plaintext. */
  debugPlaintext?: (bytes: Uint8Array) => void;
}

interface PendingRpc {
  resolve: (payload: Uint8Array) => void;
  reject: (e: Error) => void;
  timer: ReturnType<typeof setTimeout>;
  /** Raw plaintext body, kept for bad_server_salt resends. */
  body: Uint8Array;
  /** Number of attempts (resets forbidden: bad_server_salt resend is same-id). */
  seq: number;
}

interface PendingPing {
  resolve: () => void;
  reject: (e: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

export class MtprotoConnection {
  private transport: DuplexTransport;
  private framer = new AbridgedFramer();
  private params: SessionParams;
  private rpcs = new Map<bigint, PendingRpc>();
  private pings = new Map<bigint, PendingPing>();
  private recentServerMsgIds: bigint[] = [];
  private ackQueue: bigint[] = [];
  private closed = false;
  private closeReason: Error | null = null;
  private readonly opts: {
    rpcTimeoutMs: number;
    onClose?: (r: Error | null) => void;
    logger?: (l: string) => void;
    debugPlaintext?: (bytes: Uint8Array) => void;
  };
  /** auth_key slices for msg_key (handshake-side of the key). */
  private key88: Uint8Array;
  private key96: Uint8Array;

  private constructor(transport: DuplexTransport, params: SessionParams, opts: ConnectionOptions) {
    this.transport = transport;
    this.params = params;
    this.opts = {
      rpcTimeoutMs: opts.rpcTimeoutMs ?? 20_000,
      onClose: opts.onClose,
      logger: opts.logger,
      debugPlaintext: opts.debugPlaintext,
    };
    this.key88 = params.authKey.subarray(88, 120); // client→server slice
    this.key96 = params.authKey.subarray(96, 128); // server→client slice
  }

  /** Open a TCP connection to a DC and start the session with existing credentials. */
  static async open(dcId: number, params: SessionParams, opts: ConnectionOptions = {}): Promise<MtprotoConnection> {
    const { hostname, port } = dcAddress(dcId);
    const transport = await openTcpTransport(hostname, port);
    const conn = new MtprotoConnection(transport, params, opts);
    conn.startReadLoop();
    return conn;
  }

  get isOpen(): boolean {
    return !this.closed;
  }

  get sessionParams(): SessionParams {
    return { ...this.params };
  }

  markAuthorized(): void {
    this.params.authorized = true;
  }

  get serverTimeOffset(): number {
    return this.params.timeOffset;
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.failAllPending(new TransportClosedError('connection closed'));
    this.transport.close();
    this.opts.onClose?.(this.closeReason);
  }

  /**
   * Send an RPC query (content-related). Resolves with the rpc_result payload
   * (gzip unwrapped, rpc_error rejected as typed errors).
   */
  sendRpc(body: Uint8Array, timeoutMs?: number): Promise<Uint8Array> {
    return new Promise<Uint8Array>((resolve, reject) => {
      if (this.closed) {
        reject(new TransportClosedError());
        return;
      }
      const msgId = this.allocateMsgId();
      const seq = this.params.contentCount * 2 + 1;
      this.params.contentCount += 1;
      const timeout = timeoutMs ?? this.opts.rpcTimeoutMs;
      const timer = setTimeout(() => {
        const p = this.rpcs.get(msgId);
        if (p) {
          this.rpcs.delete(msgId);
          reject(new RpcError(504, `rpc timeout after ${timeout}ms`));
        }
      }, timeout);
      this.rpcs.set(msgId, { resolve, reject, timer, body, seq });
      this.writeEncrypted(msgId, seq, body).catch((e) => {
        const p = this.rpcs.get(msgId);
        if (p) {
          clearTimeout(p.timer);
          this.rpcs.delete(msgId);
          reject(e instanceof Error ? e : new Error(String(e)));
        }
      });
    });
  }

  /** ping_delay_disconnect keepalive; resolves on the matching Pong. */
  ping(timeoutMs = 15_000): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      if (this.closed) {
        reject(new TransportClosedError());
        return;
      }
      const msgId = this.allocateMsgId();
      const seq = this.params.contentCount * 2; // NOT content-related
      const pingId = randomBytes(8);
      const w = new TlWriter();
      w.id(C.ping_delay_disconnect);
      w.raw(pingId);
      w.int32(60);
      const timer = setTimeout(() => {
        const p = this.pings.get(msgId);
        if (p) {
          this.pings.delete(msgId);
          reject(new RpcError(504, 'ping timeout'));
        }
      }, timeoutMs);
      this.pings.set(msgId, { resolve, reject, timer });
      this.writeEncrypted(msgId, seq, w.finish()).catch(reject);
    });
  }

  // ---------------------------------------------------------------------------
  // Outbound
  // ---------------------------------------------------------------------------

  /** Client msg_id: (server-time) * 2^32, monotonic, %4==0, low word non-zero. */
  private allocateMsgId(): bigint {
    const now = Date.now() / 1000 + this.params.timeOffset;
    let id = BigInt(Math.floor(now * 4294967296));
    id -= id % 4n;
    if (id <= this.params.lastMsgId) id = this.params.lastMsgId + 4n;
    if (id % 4294967296n === 0n) id += 4n;
    this.params.lastMsgId = id;
    return id;
  }

  /** Encrypt (MTProto 2.0) and write one message. */
  private async writeEncrypted(msgId: bigint, seq: number, body: Uint8Array, salt?: bigint): Promise<void> {
    const saltValue = salt ?? this.params.serverSalt;
    const dataLen = body.length;
    // Padding: 12..(12+255) random bytes; total payload length % 16 == 0.
    const randPad = crypto.getRandomValues(new Uint32Array(1))[0]! & 0xff;
    const paddedLen = (32 + dataLen + randPad + 12 + 15) & ~15;
    const plaintext = new Uint8Array(paddedLen);
    const dv = new DataView(plaintext.buffer);
    dv.setBigUint64(0, BigInt.asUintN(64, saltValue), true);
    dv.setBigUint64(8, BigInt.asUintN(64, this.params.sessionId), true);
    dv.setBigUint64(16, BigInt.asUintN(64, msgId), true);
    dv.setInt32(24, seq, true);
    dv.setInt32(28, dataLen, true);
    plaintext.set(body, 32);
    crypto.getRandomValues(plaintext.subarray(32 + dataLen));

    // msg_key = substr(SHA256(auth_key[88..120) + plaintext), 8, 16)
    const msgKeyLarge = await sha256(concat([this.key88, plaintext]));
    const msgKey = msgKeyLarge.subarray(8, 24);

    const { aesKey, aesIv } = await kdf2(this.params.authKey, msgKey, false);
    const ciphertext = createIge(aesKey, aesIv).encrypt(plaintext);

    const out = new Uint8Array(24 + ciphertext.length);
    const outDv = new DataView(out.buffer);
    outDv.setBigUint64(0, BigInt.asUintN(64, this.params.authKeyId), true);
    out.set(msgKey, 8);
    out.set(ciphertext, 24);
    await this.transport.write(this.framer.encodeFrame(out));
  }

  // ---------------------------------------------------------------------------
  // Inbound
  // ---------------------------------------------------------------------------

  private startReadLoop(): void {
    void this.readLoop().catch((e) => {
      this.closeReason = e instanceof Error ? e : new Error(String(e));
      if (!this.closed) {
        this.closed = true;
        this.failAllPending(this.closeReason);
        this.transport.close();
        this.opts.onClose?.(this.closeReason);
      }
    });
  }

  private async readLoop(): Promise<void> {
    for (;;) {
      const frame = this.framer.next();
      if (frame === null) {
        const chunk = await this.transport.read();
        if (chunk === null) {
          throw new TransportClosedError('eof');
        }
        this.framer.push(chunk);
        continue;
      }
      await this.handleFrame(frame);
      if (this.closed) return;
      await this.flushAcks();
    }
  }

  private async handleFrame(frame: Uint8Array): Promise<void> {
    if (frame.length < 8) throw new Error('frame too short');
    const r = new TlReader(frame);
    const keyId = r.uint64();
    if (keyId === 0n) return; // stray plain message — ignore
    if (keyId !== this.params.authKeyId) {
      throw new Error('auth_key_id mismatch on incoming message');
    }
    const msgKey = r.int128Bytes();
    const ciphertext = r.rest();
    const usable = ciphertext.length - (ciphertext.length & 15);
    if (usable < 48) throw new Error('encrypted payload too short');

    const { aesKey, aesIv } = await kdf2(this.params.authKey, msgKey, true);
    const plaintext = createIge(aesKey, aesIv).decrypt(ciphertext.subarray(0, usable));

    // Verify: msg_key == substr(SHA256(auth_key[96..128) + plaintext), 8, 16)
    const expectedLarge = await sha256(concat([this.key96, plaintext]));
    if (!timingSafeEqual(msgKey, expectedLarge.subarray(8, 24))) {
      throw new Error('msg_key verification failed');
    }
    this.opts.debugPlaintext?.(plaintext);

    const dv = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength);
    dv.getBigUint64(0, true); // salt (accepted even if it differs; old salts valid 1800 s)
    const sessionId = dv.getBigUint64(8, true);
    const msgId = dv.getBigUint64(16, true);
    const seq = dv.getInt32(24, true);
    const len = dv.getInt32(28, true);
    if (sessionId !== this.params.sessionId) {
      throw new Error('session_id mismatch on incoming message');
    }
    if (msgId % 4n !== 1n && msgId % 4n !== 3n) {
      throw new Error(`server msg_id parity violation: ${msgId}`);
    }
    if (len < 0 || 32 + len > plaintext.length) {
      throw new Error(`bad inbound message length ${len}`);
    }
    this.syncTimeFromServerMsgId(msgId);

    if (this.recentServerMsgIds.some((m) => m >= msgId)) {
      return; // duplicate / replayed server message
    }
    this.recentServerMsgIds.push(msgId);
    if (this.recentServerMsgIds.length > 200) {
      this.recentServerMsgIds = this.recentServerMsgIds.slice(-150);
    }

    const body = plaintext.subarray(32, 32 + len);
    const contentRelated = (seq & 1) === 1;
    await this.handleServerMessage(msgId, body, contentRelated);
  }

  private syncTimeFromServerMsgId(msgId: bigint): void {
    const serverUnix = Number(msgId / 4294967296n);
    const offset = serverUnix - Math.floor(Date.now() / 1000);
    if (Math.abs(offset - this.params.timeOffset) < 300) {
      this.params.timeOffset = Math.round((this.params.timeOffset + offset) / 2);
    }
  }

  private async handleServerMessage(msgId: bigint, body: Uint8Array, contentRelated: boolean): Promise<void> {
    const r = new TlReader(body);
    const ctor = r.uint32();

    if (ctor === C.msg_container) {
      // msg_container#73f1f8dc messages:Vector<%Message> — inner messages are
      // raw {msg_id:long, seqno:int, bytes:int, body}.
      const count = r.vectorLength();
      if (count > 1024) throw new Error('invalid container message count');
      for (let i = 0; i < count; i++) {
        const innerId = r.int64();
        const innerSeq = r.int32();
        const innerLen = r.int32();
        if (innerLen < 4 || innerLen > 2 * 1024 * 1024) throw new Error('implausible container inner length');
        const innerBody = r.takeBytes(innerLen);
        if (innerId % 4n !== 1n && innerId % 4n !== 3n) {
          throw new Error(`container inner msg_id parity violation: ${innerId}`);
        }
        await this.handleServerMessage(innerId, innerBody, (innerSeq & 1) === 1);
      }
      return;
    }

    if (contentRelated) this.ackQueue.push(msgId);
    switch (ctor) {
      case C.rpc_result: {
        // rpc_result#f35c6d01 req_msg_id:long result:string — the result field
        // is serialized BARE on the wire (no TL string length prefix; verified
        // against GramJS's RPCResult.fromReader and live traffic).
        const reqMsgId = r.int64();
        const pending = this.rpcs.get(reqMsgId);
        if (!pending) return; // duplicate or already settled
        let payload: Uint8Array = body.subarray(12).slice(); // ctor(4) + req_msg_id(8)

        const probe = new TlReader(payload);
        const innerCtor = probe.uint32();
        if (innerCtor === C.gzip_packed) {
          payload = await gunzip(probe.bytes());
        } else if (innerCtor === C.rpc_error) {
          const err = decodeRpcError(new TlReader(payload.subarray(4)));
          this.rpcs.delete(reqMsgId);
          clearTimeout(pending.timer);
          pending.reject(parseRpcError(err.code, err.message));
          return;
        } else if (innerCtor === C.rpc_answer_unknown) {
          this.rpcs.delete(reqMsgId);
          clearTimeout(pending.timer);
          pending.reject(new RpcError(500, 'rpc_answer_unknown'));
          return;
        }
        this.rpcs.delete(reqMsgId);
        clearTimeout(pending.timer);
        pending.resolve(payload);
        return;
      }
      case C.pong: {
        // pong{msg_id (of our ping), ping_id}
        const pong = decodePong(new TlReader(body.subarray(4)));
        const pending = this.pings.get(pong.msgId);
        if (pending) {
          this.pings.delete(pong.msgId);
          clearTimeout(pending.timer);
          pending.resolve();
        }
        return;
      }
      case C.new_session_created: {
        const created = decodeNewSessionCreated(new TlReader(body.subarray(4)));
        this.params.serverSalt = created.serverSalt;
        return;
      }
      case C.bad_server_salt: {
        const nr = new TlReader(body.subarray(4));
        const bad = decodeBadMsg(nr);
        const newSalt = nr.uint64();
        this.params.serverSalt = newSalt;
        const pending = this.rpcs.get(bad.badMsgId);
        if (pending) {
          // Resend the very same message id with the fresh salt.
          this.writeEncrypted(bad.badMsgId, bad.badSeqNo, pending.body, newSalt).catch(() => {
            /* connection is dying anyway */
          });
        }
        return;
      }
      case C.bad_msg_notification: {
        const bad = decodeBadMsg(new TlReader(body.subarray(4)));
        const pending = this.rpcs.get(bad.badMsgId);
        if (pending) {
          this.rpcs.delete(bad.badMsgId);
          clearTimeout(pending.timer);
          pending.reject(new RpcError(400, `bad_msg_notification ${bad.errorCode}`));
        }
        return;
      }
      case C.msgs_ack: {
        return;
      }
      default: {
        this.opts.logger?.(`ignoring server message 0x${(ctor >>> 0).toString(16)}`);
        return;
      }
    }
  }

  private async flushAcks(): Promise<void> {
    if (this.ackQueue.length === 0 || this.closed) return;
    const ids = this.ackQueue.splice(0, this.ackQueue.length);
    const w = new TlWriter();
    w.id(C.msgs_ack);
    w.vectorHeader(ids.length);
    for (const id of ids) w.int64(id);
    const msgId = this.allocateMsgId();
    const seq = this.params.contentCount * 2; // NOT content-related
    await this.writeEncrypted(msgId, seq, w.finish());
  }

  private failAllPending(reason: Error): void {
    for (const [, p] of this.rpcs) {
      clearTimeout(p.timer);
      p.reject(reason);
    }
    this.rpcs.clear();
    for (const [, p] of this.pings) {
      clearTimeout(p.timer);
      p.reject(reason);
    }
    this.pings.clear();
  }
}

/**
 * MTProto 2.0 KDF (core.telegram.org/mtproto §Defining AES Key and IV; matches
 * td/mtproto/KDF.cpp::KDF2):
 *   x = 0 client→server, 8 server→client
 *   sha256_a = SHA256(msg_key + auth_key[x .. x+36))
 *   sha256_b = SHA256(auth_key[40+x .. 40+x+36) + msg_key)
 *   aes_key = sha256_a[0..8) + sha256_b[8..24) + sha256_a[24..32)
 *   aes_iv  = sha256_b[0..8) + sha256_a[8..24) + sha256_b[24..32)
 */
export async function kdf2(
  authKey: Uint8Array,
  msgKey: Uint8Array,
  serverToClient: boolean,
): Promise<{ aesKey: Uint8Array; aesIv: Uint8Array }> {
  const x = serverToClient ? 8 : 0;
  const sha256A = await sha256(concat([msgKey, authKey.subarray(x, x + 36)]));
  const sha256B = await sha256(concat([authKey.subarray(40 + x, 40 + x + 36), msgKey]));
  const aesKey = concat([sha256A.subarray(0, 8), sha256B.subarray(8, 24), sha256A.subarray(24, 32)]);
  const aesIv = concat([sha256B.subarray(0, 8), sha256A.subarray(8, 24), sha256B.subarray(24, 32)]);
  return { aesKey, aesIv };
}
