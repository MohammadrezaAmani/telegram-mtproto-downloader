/**
 * Anonymous MTProto authorization-key generation (Diffie-Hellman handshake),
 * per core.telegram.org/mtproto/auth_key and td/mtproto/{Handshake,KDF,DhHandshake}.cpp.
 * Runs over plain (unencrypted) MTProto messages on a fresh TCP connection.
 */
import { AbridgedFramer, openTcpTransport, type DuplexTransport } from './transport';
import { TlWriter, TlReader } from './tl';
import { C, decodeResPQ, decodeServerDHInnerData } from './schema';
import { factorizePQ } from './factor-rho';
import { rsaPad, matchKeyByFingerprint } from './rsa-pad';
import { createIge } from './aes-ige';
import { sha1 } from './sha';
import { bytesToBigIntBE, bigIntToBytesBE, concat, randomBytes, timingSafeEqual } from '../util/bytes';
import { modPow, randomBigIntInclusive } from './bigint';
import { dcAddress } from './dcs';
import { SERVER_RSA_KEYS } from './server-keys.gen';

/**
 * The pinned Telegram dh_prime (docs: mtproto/auth_key, "current value of
 * dh_prime"). If the server ever presents a different prime we reject the
 * handshake rather than paying for a multi-second Miller-Rabin on Workers —
 * this is the embedding approach the documentation itself recommends.
 */
const KNOWN_DH_PRIME = bytesToBigIntBE(
  new Uint8Array([
    0xc7, 0x1c, 0xae, 0xb9, 0xc6, 0xb1, 0xc9, 0x04, 0x8e, 0x6c, 0x52, 0x2f, 0x70, 0xf1, 0x3f, 0x73,
    0x98, 0x0d, 0x40, 0x23, 0x8e, 0x3e, 0x21, 0xc1, 0x49, 0x34, 0xd0, 0x37, 0x56, 0x3d, 0x93, 0x0f,
    0x48, 0x19, 0x8a, 0x0a, 0xa7, 0xc1, 0x40, 0x58, 0x22, 0x94, 0x93, 0xd2, 0x25, 0x30, 0xf4, 0xdb,
    0xfa, 0x33, 0x6f, 0x6e, 0x0a, 0xc9, 0x25, 0x13, 0x95, 0x43, 0xae, 0xd4, 0x4c, 0xce, 0x7c, 0x37,
    0x20, 0xfd, 0x51, 0xf6, 0x94, 0x58, 0x70, 0x5a, 0xc6, 0x8c, 0xd4, 0xfe, 0x6b, 0x6b, 0x13, 0xab,
    0xdc, 0x97, 0x46, 0x51, 0x29, 0x69, 0x32, 0x84, 0x54, 0xf1, 0x8f, 0xaf, 0x8c, 0x59, 0x5f, 0x64,
    0x24, 0x77, 0xfe, 0x96, 0xbb, 0x2a, 0x94, 0x1d, 0x5b, 0xcd, 0x1d, 0x4a, 0xc8, 0xcc, 0x49, 0x88,
    0x07, 0x08, 0xfa, 0x9b, 0x37, 0x8e, 0x3c, 0x4f, 0x3a, 0x90, 0x60, 0xbe, 0xe6, 0x7c, 0xf9, 0xa4,
    0xa4, 0xa6, 0x95, 0x81, 0x10, 0x51, 0x90, 0x7e, 0x16, 0x27, 0x53, 0xb5, 0x6b, 0x0f, 0x6b, 0x41,
    0x0d, 0xba, 0x74, 0xd8, 0xa8, 0x4b, 0x2a, 0x14, 0xb3, 0x14, 0x4e, 0x0e, 0xf1, 0x28, 0x47, 0x54,
    0xfd, 0x17, 0xed, 0x95, 0x0d, 0x59, 0x65, 0xb4, 0xb9, 0xdd, 0x46, 0x58, 0x2d, 0xb1, 0x17, 0x8d,
    0x16, 0x9c, 0x6b, 0xc4, 0x65, 0xb0, 0xd6, 0xff, 0x9c, 0xa3, 0x92, 0x8f, 0xef, 0x5b, 0x9a, 0xe4,
    0xe4, 0x18, 0xfc, 0x15, 0xe8, 0x3e, 0xbe, 0xa0, 0xf8, 0x7f, 0xa9, 0xff, 0x5e, 0xed, 0x70, 0x05,
    0x0d, 0xed, 0x28, 0x49, 0xf4, 0x7b, 0xf9, 0x59, 0xd9, 0x56, 0x85, 0x0c, 0xe9, 0x29, 0x85, 0x1f,
    0x0d, 0x81, 0x15, 0xf6, 0x35, 0xb1, 0x05, 0xee, 0x2e, 0x4e, 0x15, 0xd0, 0x4b, 0x24, 0x54, 0xbf,
    0x6f, 0x4f, 0xad, 0xf0, 0x34, 0xb1, 0x04, 0x03, 0x11, 0x9c, 0xd8, 0xe3, 0xb9, 0x2f, 0xcc, 0x5b,
  ]),
);

/** 2^(2048-64): the docs' recommended lower bound for g_a / g_b. */
const EXP_LOWER_BOUND = 1n << 1984n;

export interface HandshakeResult {
  /** 256-byte shared authorization key. */
  authKey: Uint8Array;
  /** Lower 64 bits of SHA1(auth_key), little-endian — the wire auth_key_id. */
  authKeyId: bigint;
  /** Server unix time minus client unix time at handshake. */
  timeOffset: number;
  /** Initial server salt: new_nonce[0..8] XOR server_nonce[0..8]. */
  serverSalt: bigint;
}

/** Perform the full handshake against a Telegram production DC. */
export async function performHandshake(dcId: number): Promise<HandshakeResult> {
  const { hostname, port } = dcAddress(dcId);
  const transport = await openTcpTransport(hostname, port);
  try {
    return await runHandshake(transport, dcId);
  } catch (e) {
    transport.close();
    throw e;
  }
}

/** Handshake over an existing transport (also used by tests). */
export async function runHandshake(transport: DuplexTransport, dcId: number): Promise<HandshakeResult> {
  const framer = new AbridgedFramer();
  let lastPlainMsgId = 0n;

  async function sendPlain(body: Uint8Array): Promise<void> {
    // TDLib NoCryptoImpl: pad = ((-len) & 15) + 16 * (rand % 16); the length
    // field counts body + pad.
    const pad = randomBytes(((-body.length) & 15) + 16 * (crypto.getRandomValues(new Uint32Array(1))[0]! % 16));
    const padded = concat([body, pad]);
    const msgId = nextPlainMsgId(
      () => lastPlainMsgId,
      (v) => (lastPlainMsgId = v),
    );
    const w = new TlWriter();
    w.int64(0n); // auth_key_id = 0
    w.int64(msgId);
    w.int32(padded.length);
    w.raw(padded);
    await transport.write(framer.encodeFrame(w.finish()));
  }

  async function readFrame(): Promise<Uint8Array> {
    for (;;) {
      const frame = framer.next();
      if (frame !== null) return frame;
      const chunk = await transport.read();
      if (chunk === null) throw new Error('connection closed during handshake');
      framer.push(chunk);
    }
  }

  /** Read one plain (unencrypted) server message; returns its TL body. */
  async function readPlainBody(): Promise<Uint8Array> {
    const frame = await readFrame();
    if (frame.length < 20) throw new Error(`plain message too short (${frame.length} bytes)`);
    const r = new TlReader(frame);
    if (r.uint64() !== 0n) throw new Error('plain response with nonzero auth_key_id');
    r.int64(); // msg_id (parity checks apply to encrypted sessions only)
    const len = r.int32();
    if (len < 4 || len > 1_000_000) throw new Error(`implausible plain message length ${len}`);
    // 8 (auth_key_id) + 8 (msg_id) + 4 (length) = 20 bytes of header.
    const body = frame.subarray(20, 20 + len);
    if (body.length < 4) throw new Error('plain message body too short');
    // Plain error responses are shaped [int64 req_msg_id-or-0][int32 negative code];
    // ordinary handshake constructors may legitimately have their high bit set
    // (e.g. server_DH_params_ok#d0e8075c), so only the 8-zero-prefix form is an
    // error.
    if (body.length >= 12) {
      const v = new DataView(body.buffer, body.byteOffset);
      const first64 = v.getBigUint64(0, true);
      const maybeCode = v.getInt32(8, true);
      if (first64 === 0n && maybeCode < 0) {
        throw new Error(`handshake rejected by server, code ${maybeCode}`);
      }
    }
    return body;
  }

  // --- 1. req_pq_multi ------------------------------------------------------
  const nonce = randomBytes(16);
  {
    const w = new TlWriter();
    w.id(C.req_pq_multi);
    w.int128Bytes(nonce);
    await sendPlain(w.finish());
  }

  // --- 2. resPQ --------------------------------------------------------------
  const resPQBody = await readPlainBody();
  {
    const r = new TlReader(resPQBody);
    const ctor = r.uint32();
    if (ctor !== (C.resPQ >>> 0)) {
      let hex = '';
      for (const b of resPQBody) hex += b.toString(16).padStart(2, '0');
      throw new Error(
        `expected resPQ, got 0x${(ctor >>> 0).toString(16)} (body ${resPQBody.length} bytes: ${hex.slice(0, 120)})`,
      );
    }
    const resPQ = decodeResPQ(r);
    if (!timingSafeEqual(resPQ.nonce, nonce)) throw new Error('nonce mismatch');

    const key = matchKeyByFingerprint(resPQ.serverKeyFingerprints, SERVER_RSA_KEYS);
    if (!key) {
      throw new Error(
        'server presented no known RSA fingerprint — pinned keys are stale (see server-keys.gen.ts)',
      );
    }

    const serverNonce = resPQ.serverNonce;
    const { p, q } = factorizePQ(resPQ.pq);
    const newNonce = randomBytes(32);

    // --- 3/4. p_q_inner_data_dc + RSA pad → req_DH_params ------------------
    const inner = new TlWriter();
    inner.id(C.p_q_inner_data_dc);
    inner.bytes(resPQ.pq);
    inner.bytes(p);
    inner.bytes(q);
    inner.int128Bytes(nonce);
    inner.int128Bytes(serverNonce);
    inner.int256Bytes(newNonce);
    inner.int32(dcId);
    if (inner.length > 144) throw new Error('p_q_inner_data_dc too big');

    const encryptedData = await rsaPad(inner.finish(), key);

    const w = new TlWriter();
    w.id(C.req_DH_params);
    w.int128Bytes(nonce);
    w.int128Bytes(serverNonce);
    w.bytes(p);
    w.bytes(q);
    w.int64(key.fingerprint);
    w.bytes(encryptedData);
    await sendPlain(w.finish());

    // --- 5/6. server_DH_params_ok ------------------------------------------
    const dhBody = await readPlainBody();
    const dr = new TlReader(dhBody);
    const dhCtor = dr.uint32();
    if (dhCtor === (C.server_DH_params_fail >>> 0)) throw new Error('server_DH_params_fail');
    if (dhCtor !== (C.server_DH_params_ok >>> 0)) {
      throw new Error(`unexpected server_DH_params constructor 0x${dhCtor.toString(16)}`);
    }
    const dhNonce = dr.int128Bytes();
    const dhServerNonce = dr.int128Bytes();
    const dhEncrypted = dr.bytes();
    if (!timingSafeEqual(dhNonce, nonce) || !timingSafeEqual(dhServerNonce, serverNonce)) {
      throw new Error('nonce mismatch in server_DH_params');
    }
    if (dhEncrypted.length % 16 !== 0) {
      throw new Error(
        `server_DH_params answer not 16-aligned (len=${dhEncrypted.length}, bodyLen=${dhBody.length})`,
      );
    }

    // tmp_KDF (verified against td/mtproto/KDF.cpp::tmp_KDF)
    const sn_nn = await sha1(concat([serverNonce, newNonce]));
    const nn_sn = await sha1(concat([newNonce, serverNonce]));
    const nn_nn = await sha1(concat([newNonce, newNonce]));
    const tmpAesKey = concat([nn_sn, sn_nn.subarray(0, 12)]); // 32 bytes
    const tmpAesIv = concat([sn_nn.subarray(12, 20), nn_nn, newNonce.subarray(0, 4)]); // 32 bytes

    const decrypted = createIge(tmpAesKey, tmpAesIv).decrypt(dhEncrypted);
    // answer_with_hash = SHA1(inner) + inner + pad(0..15)
    const answerSha = decrypted.subarray(0, 20);
    const innerR = new TlReader(decrypted.subarray(20));
    if (innerR.uint32() !== C.server_DH_inner_data) throw new Error('expected server_DH_inner_data');
    const dhInner = decodeServerDHInnerData(innerR);
    const innerEnd = 20 + innerR.position;
    const realSha = await sha1(decrypted.subarray(20, innerEnd));
    if (!timingSafeEqual(answerSha, realSha)) throw new Error('server_DH_inner_data SHA1 mismatch');
    if (!timingSafeEqual(dhInner.nonce, nonce) || !timingSafeEqual(dhInner.serverNonce, serverNonce)) {
      throw new Error('nonce mismatch in server_DH_inner_data');
    }

    // --- DH parameter validation (docs §6 + td/mtproto/DhHandshake.cpp) ----
    const prime = bytesToBigIntBE(dhInner.dhPrime);
    if (prime !== KNOWN_DH_PRIME) {
      throw new Error('server presented an unknown dh_prime — refusing handshake');
    }
    const g = dhInner.g;
    if (g < 2 || g > 7) throw new Error('g out of range');
    if (!modOkForG(prime, g)) throw new Error('dh_prime mod 4g check failed');
    const gA = bytesToBigIntBE(dhInner.gA);
    const upper = prime - EXP_LOWER_BOUND;
    if (gA < EXP_LOWER_BOUND || gA > upper) throw new Error('g_a out of safe range');

    const timeOffset = dhInner.serverTime - Math.floor(Date.now() / 1000);

    // --- 7. set_client_DH_params -------------------------------------------
    // b: 2048-bit random. (Random in [1, p-2]; the wire value is g^b anyway.)
    const b = randomBigIntInclusive(1n, prime - 2n, 2048);
    const gB = modPow(BigInt(g), b, prime);
    const gBBytes = bigIntToBytesBE(gB, 256);

    const clientInner = new TlWriter();
    clientInner.id(C.client_DH_inner_data);
    clientInner.int128Bytes(nonce);
    clientInner.int128Bytes(serverNonce);
    clientInner.int64(0n); // retry_id
    clientInner.bytes(gBBytes);
    const clientBody = clientInner.finish();

    // data_with_hash = SHA1(data) + data + pad, aligned so the TOTAL length is
    // a multiple of 16 (TDLib: encrypted_data_size_with_pad = (20 + len + 15) & -16).
    const clientPaddedTotal = (20 + clientBody.length + 15) & ~15;
    const clientPad = randomBytes(clientPaddedTotal - 20 - clientBody.length);
    const clientWithHash = concat([await sha1(clientBody), clientBody, clientPad]);
    const clientEncrypted = createIge(tmpAesKey, tmpAesIv).encrypt(clientWithHash);

    const setW = new TlWriter();
    setW.id(C.set_client_DH_params);
    setW.int128Bytes(nonce);
    setW.int128Bytes(serverNonce);
    setW.bytes(clientEncrypted);
    await sendPlain(setW.finish());

    // --- 8/9. dh_gen_ok -------------------------------------------------------
    const authKey = modPow(gA, b, prime);
    const authKeyBytes = bigIntToBytesBE(authKey, 256);
    const authKeySha = await sha1(authKeyBytes);
    const auxHash = authKeySha.subarray(0, 8); // "higher-order" 64 bits of SHA1

    const genBody = await readPlainBody();
    const gr = new TlReader(genBody);
    const genCtor = gr.uint32();
    if (genCtor !== (C.dh_gen_ok >>> 0)) {
      throw new Error(`set_client_DH_params answered 0x${genCtor.toString(16)} (expected dh_gen_ok)`);
    }
    const genNonce = gr.int128Bytes();
    const genServerNonce = gr.int128Bytes();
    const newNonceHash1 = gr.int128Bytes();
    if (!timingSafeEqual(genNonce, nonce) || !timingSafeEqual(genServerNonce, serverNonce)) {
      throw new Error('nonce mismatch in dh_gen response');
    }
    const expectedHash = (await sha1(concat([newNonce, new Uint8Array([1]), auxHash]))).subarray(4, 20);
    if (!timingSafeEqual(newNonceHash1, expectedHash)) {
      throw new Error('new_nonce_hash1 mismatch');
    }

    // server_salt bytes = new_nonce[0..8) XOR server_nonce[0..8); the int64
    // value is that byte string read in little-endian order (same for
    // auth_key_id: "as<uint64>(sha1+12)" is a little-endian load in TDLib).
    let serverSalt = 0n;
    for (let i = 0n; i < 8n; i++) {
      serverSalt |= BigInt(newNonce[Number(i)]! ^ serverNonce[Number(i)]!) << (8n * i);
    }
    let authKeyId = 0n;
    for (let i = 12; i < 20; i++) {
      authKeyId |= BigInt(authKeySha[i]!) << BigInt(8 * (i - 12));
    }

    return { authKey: authKeyBytes, authKeyId, timeOffset, serverSalt };
  }
}

function modOkForG(prime: bigint, g: number): boolean {
  switch (g) {
    case 2:
      return prime % 8n === 7n;
    case 3:
      return prime % 3n === 2n;
    case 4:
      return true;
    case 5: {
      const r = prime % 5n;
      return r === 1n || r === 4n;
    }
    case 6: {
      const r = prime % 24n;
      return r === 19n || r === 23n;
    }
    case 7: {
      const r = prime % 7n;
      return r === 3n || r === 5n || r === 6n;
    }
    default:
      return false;
  }
}

/**
 * msg_id generation for both plain and encrypted client messages:
 * unixtime*2^32, strictly monotonic, divisible by 4, low 32 bits non-empty.
 */
export function nextPlainMsgId(getLast: () => bigint, setLast: (v: bigint) => void): bigint {
  const now = Date.now() / 1000;
  let id = BigInt(Math.floor(now * 4294967296));
  id -= id % 4n;
  const last = getLast();
  if (id <= last) id = last + 4n;
  if (id % 4294967296n === 0n) id += 4n;
  setLast(id);
  return id;
}
