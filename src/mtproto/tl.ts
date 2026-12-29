/**
 * TL (Type Language) binary serialization — writer/reader pair implementing
 * exactly the subset of the wire format used by MTProto:
 *
 *   int32/int64/float64 little-endian; int128/int256 as raw byte arrays
 *   (little-endian on the wire; big numbers used by the DH handshake are
 *   hashed/serialized in their natural wire order — see handshake.ts);
 *   string/bytes: 1-byte length (<254) or 0xFE + 3-byte LE length, padded so
 *   the total consumed size is a multiple of 4; Vector<T> = 0x1cb5c415 + N + items;
 *   flags: conditional fields encoded by bit position.
 *
 * The reader is bounds-checked; every access returns errors as thrown
 * `TlError`s rather than reading out of bounds.
 */

export class TlError extends Error {}

export class TlWriter {
  private buf: Uint8Array;
  private view: DataView;
  private pos = 0;

  constructor(initialCapacity = 128) {
    this.buf = new Uint8Array(initialCapacity);
    this.view = new DataView(this.buf.buffer);
  }

  private ensure(extra: number): void {
    if (this.pos + extra <= this.buf.length) return;
    let cap = this.buf.length * 2;
    while (cap < this.pos + extra) cap *= 2;
    const nb = new Uint8Array(cap);
    nb.set(this.buf.subarray(0, this.pos));
    this.buf = nb;
    this.view = new DataView(nb.buffer);
  }

  int32(value: number | bigint): this {
    this.ensure(4);
    this.view.setInt32(this.pos, Number(value), true);
    this.pos += 4;
    return this;
  }

  /** Signed 64-bit value; accepts BigInt or Number. */
  int64(value: bigint | number): this {
    this.ensure(8);
    const v = typeof value === 'bigint' ? BigInt.asIntN(64, value) : BigInt(Math.trunc(value));
    this.view.setBigInt64(this.pos, v, true);
    this.pos += 8;
    return this;
  }

  uint64(value: bigint | number): this {
    this.ensure(8);
    const v = typeof value === 'bigint' ? BigInt.asUintN(64, value) : BigInt(Math.trunc(value));
    this.view.setBigUint64(this.pos, v, true);
    this.pos += 8;
    return this;
  }

  /** Raw 4 bytes already in wire order. */
  int32Bytes(bytes: Uint8Array): this {
    if (bytes.length !== 4) throw new TlError('int32Bytes: expected 4 bytes');
    this.ensure(4);
    this.buf.set(bytes, this.pos);
    this.pos += 4;
    return this;
  }

  /** int128 as 16 raw wire-order bytes. */
  int128Bytes(bytes: Uint8Array): this {
    if (bytes.length !== 16) throw new TlError('int128Bytes: expected 16 bytes');
    this.ensure(16);
    this.buf.set(bytes, this.pos);
    this.pos += 16;
    return this;
  }

  /** int256 as 32 raw wire-order bytes. */
  int256Bytes(bytes: Uint8Array): this {
    if (bytes.length !== 32) throw new TlError('int256Bytes: expected 32 bytes');
    this.ensure(32);
    this.buf.set(bytes, this.pos);
    this.pos += 32;
    return this;
  }

  double(value: number): this {
    this.ensure(8);
    this.view.setFloat64(this.pos, value, true);
    this.pos += 8;
    return this;
  }

  /** string/bytes with TL length prefix + 4-byte alignment padding. */
  bytes(value: Uint8Array): this {
    const len = value.length;
    if (len < 254) {
      this.ensure(1 + len);
      this.buf[this.pos] = len;
      this.buf.set(value, this.pos + 1);
      this.pos += 1 + len;
      const rem = (1 + len) % 4;
      const pad = rem === 0 ? 0 : 4 - rem;
      this.ensure(pad);
      for (let i = 0; i < pad; i++) {
        // The MTProto spec allows zero padding; clients also send random
        // padding. Zero is what TDLib emits (TlStorerUnsafe zeroes).
        this.buf[this.pos + i] = 0;
      }
      this.pos += pad;
    } else {
      this.ensure(4 + len + 3);
      this.buf[this.pos] = 0xfe;
      this.buf[this.pos + 1] = len & 0xff;
      this.buf[this.pos + 2] = (len >> 8) & 0xff;
      this.buf[this.pos + 3] = (len >> 16) & 0xff;
      this.buf.set(value, this.pos + 4);
      this.pos += 4 + len;
      const rem = (4 + len) % 4;
      const pad = rem === 0 ? 0 : 4 - rem;
      for (let i = 0; i < pad; i++) this.buf[this.pos + i] = 0;
      this.pos += pad;
    }
    return this;
  }

  string(value: string): this {
    return this.bytes(new TextEncoder().encode(value));
  }

  /** Vector header (bare vector: 0x1cb5c415 then int32 count). */
  vectorHeader(count: number): this {
    return this.int32(0x1cb5c415).int32(count);
  }

  raw(bytes: Uint8Array): this {
    this.ensure(bytes.length);
    this.buf.set(bytes, this.pos);
    this.pos += bytes.length;
    return this;
  }

  /** Constructor id (int32 LE). */
  id(constructorId: number | bigint): this {
    return this.int32(constructorId);
  }

  finish(): Uint8Array {
    return this.buf.slice(0, this.pos);
  }

  get length(): number {
    return this.pos;
  }
}

export class TlReader {
  private view: DataView;
  private pos = 0;

  constructor(private buf: Uint8Array) {
    this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  get remaining(): number {
    return this.buf.length - this.pos;
  }

  /** Bytes consumed so far (used to locate message boundaries for hashing). */
  get position(): number {
    return this.pos;
  }

  private take(n: number): Uint8Array {
    if (this.pos + n > this.buf.length) throw new TlError('TlReader: out of bounds');
    const out = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  int32(): number {
    if (this.remaining < 4) throw new TlError('TlReader: out of bounds (int32)');
    const v = this.view.getInt32(this.pos, true);
    this.pos += 4;
    return v;
  }

  /** Read constructor id as unsigned int32. */
  uint32(): number {
    if (this.remaining < 4) throw new TlError('TlReader: out of bounds (uint32)');
    const v = this.view.getUint32(this.pos, true);
    this.pos += 4;
    return v;
  }

  int64(): bigint {
    if (this.remaining < 8) throw new TlError('TlReader: out of bounds (int64)');
    const v = this.view.getBigInt64(this.pos, true);
    this.pos += 8;
    return v;
  }

  uint64(): bigint {
    if (this.remaining < 8) throw new TlError('TlReader: out of bounds (uint64)');
    const v = this.view.getBigUint64(this.pos, true);
    this.pos += 8;
    return v;
  }

  double(): number {
    if (this.remaining < 8) throw new TlError('TlReader: out of bounds (double)');
    const v = this.view.getFloat64(this.pos, true);
    this.pos += 8;
    return v;
  }

  int128Bytes(): Uint8Array {
    return this.take(16);
  }

  int256Bytes(): Uint8Array {
    return this.take(32);
  }

  /** string/bytes: length-prefixed, 4-byte aligned. */
  bytes(): Uint8Array {
    if (this.remaining < 1) throw new TlError('TlReader: out of bounds (bytes len)');
    const first = this.buf[this.pos];
    let len: number;
    let headerLen: number;
    if (first === 254) {
      if (this.remaining < 4) throw new TlError('TlReader: out of bounds (bytes long header)');
      len = this.buf[this.pos + 1]! | (this.buf[this.pos + 2]! << 8) | (this.buf[this.pos + 3]! << 16);
      headerLen = 4;
    } else {
      len = first!;
      headerLen = 1;
    }
    const consumed = headerLen + len;
    const padded = consumed + ((4 - (consumed % 4)) % 4);
    if (this.pos + padded > this.buf.length) throw new TlError('TlReader: out of bounds (bytes body)');
    const out = this.buf.subarray(this.pos + headerLen, this.pos + headerLen + len);
    this.pos += padded;
    return out;
  }

  string(): string {
    return new TextDecoder().decode(this.bytes());
  }

  /** Read a Vector<T> body item count (after consuming the header yourself). */
  vectorLength(): number {
    const len = this.int32();
    if (len < 0 || len > 1_000_000) throw new TlError('TlReader: implausible vector length');
    return len;
  }

  /** Copy out `len` bytes from the current position and advance. */
  takeBytes(len: number): Uint8Array {
    if (len < 0 || this.pos + len > this.buf.length) throw new TlError('TlReader: out of bounds (takeBytes)');
    const out = this.buf.slice(this.pos, this.pos + len);
    this.pos += len;
    return out;
  }

  /** All remaining bytes (for "the rest is payload" cases). */
  rest(): Uint8Array {
    return this.take(this.remaining);
  }
}
