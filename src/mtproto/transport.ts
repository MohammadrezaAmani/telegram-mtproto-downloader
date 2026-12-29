/**
 * MTProto transport: raw TCP over `cloudflare:sockets` + "Abridged" framing
 * (first byte 0xef; envelope: 1 byte len/4 for <508 bytes, else 0x7f + 3-byte
 * little-endian len/4). See RESEARCH.md §2.1 and core.telegram.org/mtproto/mtproto-transports.
 */
import { connect } from 'cloudflare:sockets';

export interface DuplexTransport {
  write(chunk: Uint8Array): Promise<void>;
  /** Next chunk, or null on EOF. */
  read(): Promise<Uint8Array | null>;
  close(): void;
  /** Resolves when the transport is fully closed; rejects on hard failure. */
  closed: Promise<void>;
}

export class TransportClosedError extends Error {
  constructor(message = 'transport closed') {
    super(message);
    this.name = 'TransportClosedError';
  }
}

/** Open a raw TCP connection (Workers `connect()`; must run inside a request context). */
export async function openTcpTransport(hostname: string, port: number): Promise<DuplexTransport> {
  const socket = connect({ hostname, port }, { secureTransport: 'off', allowHalfOpen: false });
  await socket.opened;
  const reader = socket.readable.getReader();
  const writer = socket.writable.getWriter();
  let writeChain: Promise<void> = Promise.resolve();
  let closed = false;

  return {
    write(chunk) {
      if (closed) return Promise.reject(new TransportClosedError());
      // Serialize writes; a rejection poisons the chain, which is fine: the
      // connection is dead anyway and will be re-established.
      writeChain = writeChain.then(() => writer.write(chunk));
      return writeChain;
    },
    async read() {
      try {
        const { done, value } = await reader.read();
        if (done) return null;
        return value as Uint8Array;
      } catch (e) {
        if (closed) return null;
        throw e;
      }
    },
    close() {
      if (closed) return;
      closed = true;
      try {
        reader.cancel().catch(() => {});
        writer.close().catch(() => {});
        socket.close();
      } catch {
        // best effort
      }
    },
    get closed() {
      return (async () => {
        try {
          await socket.closed;
        } catch {
          // closed with error — still closed
        }
      })();
    },
  };
}

/**
 * Incremental Abridged-frame parser. Feed TCP chunks with `push()`, take
 * complete frames with `next()`.
 */
export class AbridgedFramer {
  private buffer = new Uint8Array(0);
  private sentMagic = false;

  /** Encode a payload with the abridged envelope (leading 0xef on the first frame only). */
  encodeFrame(payload: Uint8Array): Uint8Array {
    const quads = payload.length >> 2;
    let head: Uint8Array;
    if (!this.sentMagic) {
      // First frame: the magic byte is its own "header" byte on the wire.
      if (quads < 0x7f) {
        head = new Uint8Array([0xef, quads]);
      } else {
        head = new Uint8Array([0xef, 0x7f, quads & 0xff, (quads >> 8) & 0xff, (quads >> 16) & 0xff]);
      }
      this.sentMagic = true;
    } else if (quads < 0x7f) {
      head = new Uint8Array([quads]);
    } else {
      head = new Uint8Array([0x7f, quads & 0xff, (quads >> 8) & 0xff, (quads >> 16) & 0xff]);
    }
    const out = new Uint8Array(head.length + payload.length);
    out.set(head);
    out.set(payload, head.length);
    return out;
  }

  push(chunk: Uint8Array): void {
    const merged = new Uint8Array(this.buffer.length + chunk.length);
    merged.set(this.buffer);
    merged.set(chunk, this.buffer.length);
    this.buffer = merged;
  }

  /** Next complete frame payload, or null if more data is needed. */
  next(): Uint8Array | null {
    const buf = this.buffer;
    if (buf.length === 0) return null;
    let headerLen: number;
    let quads: number;
    const b0 = buf[0]!;
    if (b0 === 0x7f) {
      if (buf.length < 4) return null;
      headerLen = 4;
      quads = buf[1]! | (buf[2]! << 8) | (buf[3]! << 16);
    } else {
      headerLen = 1;
      quads = b0;
    }
    const payloadLen = quads * 4;
    if (buf.length < headerLen + payloadLen) return null;
    const payload = buf.slice(headerLen, headerLen + payloadLen);
    this.buffer = buf.subarray(headerLen + payloadLen);
    return payload;
  }
}

/** Async byte-stream helper: decode a stream of chunks into frames. */
export class FrameDecoder {
  private framer = new AbridgedFramer();

  push(chunk: Uint8Array): Uint8Array[] {
    this.framer.push(chunk);
    const frames: Uint8Array[] = [];
    for (;;) {
      const f = this.framer.next();
      if (f === null) break;
      frames.push(f);
    }
    return frames;
  }
}
