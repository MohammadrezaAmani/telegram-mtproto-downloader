/**
 * Pinned TL schema subset. Every constructor id below was extracted from
 * `td/generate/scheme/mtproto_api.tl` and `td/generate/scheme/telegram_api.tl`
 * (TDLib master, MTPROTO_LAYER = 238) and cross-checked against GramJS's
 * layer-193 schema — identical for everything used here. See RESEARCH.md §2–§6.
 *
 * Protocol layer declared by this client:
 */
export const MTPROTO_LAYER = 238;

/** MTProto service constructors (mtproto_api.tl). */
export const C = {
  resPQ: 0x05162463,
  p_q_inner_data_dc: 0xa9f55f95,
  p_q_inner_data_temp_dc: 0x56fddf88,
  server_DH_params_ok: 0xd0e8075c,
  server_DH_params_fail: 0x79cb035d,
  server_DH_inner_data: 0xb5890dba,
  client_DH_inner_data: 0x6643b654,
  dh_gen_ok: 0x3bcbf734,
  dh_gen_retry: 0x46dc1fb9,
  dh_gen_fail: 0xa69dae02,
  req_pq_multi: 0xbe7e8ef1,
  req_DH_params: 0xd712e4be,
  set_client_DH_params: 0xf5045f1f,
  rpc_result: 0xf35c6d01,
  rpc_error: 0x2144ca19,
  rpc_answer_unknown: 0x5e2ad36e,
  pong: 0x347773c5,
  bad_msg_notification: 0xa7eff811,
  bad_server_salt: 0xedab447b,
  new_session_created: 0x9ec20908,
  msgs_ack: 0x62d6b459,
  msg_container: 0x73f1f8dc,
  gzip_packed: 0x3072cfa1,
  vector: 0x1cb5c415,
  ping: 0x7abe77ec,
  ping_delay_disconnect: 0xf3427b8c,
  updatesTooLong: 0xe317af7e,
  true: 0x3fedd339,
  boolTrue: 0x997275b5,
  boolFalse: 0xbc799737,
  destroy_auth_key_ok: 0xf660e1d4,
  destroy_auth_key_none: 0x0a9f2259,
  destroy_auth_key_fail: 0xea109b13,
} as const;

/** API constructors (telegram_api.tl). */
export const A = {
  invokeWithLayer: 0xda9b0d0d,
  initConnection: 0xc1cd5ea9,
  auth_importBotAuthorization: 0x67a3ff2c,
  auth_authorization: 0x2ea2c0d4,
  auth_authorizationSignUpRequired: 0x44747e9a,
  auth_exportAuthorization: 0xe5bfffcd,
  auth_exportedAuthorization: 0xb434e2b8,
  auth_importAuthorization: 0xa57a7dad,
  help_getNearestDc: 0x1fb33026,
  nearestDc: 0x8e1a1775,
  upload_getFile: 0xbe5335be,
  upload_file: 0x96a18d5,
  upload_fileCdnRedirect: 0xf18cda44,
  inputDocumentFileLocation: 0xbad07584,
  inputPhotoFileLocation: 0x40181ffe,
  inputFileLocation: 0xdfdaabe1,
  inputPeerPhotoFileLocation: 0x222ba348,
  inputPeerUser: 0xdde8a54c,
  inputPeerChat: 0x35a95cb9,
  inputPeerChannel: 0x27bcbbfc,
  inputPeerEmpty: 0x7f3b18ea,
} as const;

/** storage.FileType constructors (used to reach upload.file.bytes). */
export const STORAGE_FILE_TYPES: Record<number, string> = {
  0xaa963b05: 'application/octet-stream', // storage.fileUnknown
  0x40bc6f52: 'application/octet-stream', // storage.filePartial
  0x007efe0e: 'image/jpeg', // storage.fileJpeg
  0xcae1aadf: 'image/gif', // storage.fileGif
  0x00a4f63c: 'image/png', // storage.filePng
  0xae1e508d: 'application/pdf', // storage.filePdf
  0x528a0677: 'audio/mpeg', // storage.fileMp3
  0x4b09ebbc: 'video/quicktime', // storage.fileMov
  0xb3cea0e4: 'video/mp4', // storage.fileMp4
  0x1081464c: 'image/webp', // storage.fileWebp
};

/** Error codes in bad_msg_notification (see mtproto service messages doc). */
export const BAD_MSG_ERRORS: Record<number, string> = {
  16: 'msg_id too low',
  17: 'msg_id too high',
  18: 'msg_seqno too low',
  19: 'msg_seqno too high',
  20: 'container msg_id invalid',
  32: 'msg_seqno parity mismatch',
  33: 'msg_id parity mismatch (timestamp)',
  34: 'container/ack marked content-related',
  35: 'rpc query not marked content-related',
  64: 'invalid container',
  65: 'invalid payload (too big)',
};

// ---------------------------------------------------------------------------
// Typed decoders for handshake + service messages.
// ---------------------------------------------------------------------------

import type { TlReader } from './tl';

export interface ResPQ {
  nonce: Uint8Array;
  serverNonce: Uint8Array;
  pq: Uint8Array;
  serverKeyFingerprints: bigint[];
}

export function decodeResPQ(r: TlReader): ResPQ {
  const nonce = r.int128Bytes();
  const serverNonce = r.int128Bytes();
  const pq = r.bytes();
  if (pq.length > 8 || (pq.length === 8 && (pq[0]! & 0x80) !== 0)) {
    throw new Error('resPQ: pq too large');
  }
  if (r.int32() !== C.vector) throw new Error('resPQ: expected vector');
  const count = r.vectorLength();
  const serverKeyFingerprints: bigint[] = [];
  for (let i = 0; i < count; i++) serverKeyFingerprints.push(r.int64());
  return { nonce, serverNonce, pq, serverKeyFingerprints };
}

export interface ServerDHInnerData {
  nonce: Uint8Array;
  serverNonce: Uint8Array;
  g: number;
  dhPrime: Uint8Array; // big-endian byte string
  gA: Uint8Array; // big-endian byte string
  serverTime: number;
}

export function decodeServerDHInnerData(r: TlReader): ServerDHInnerData {
  const nonce = r.int128Bytes();
  const serverNonce = r.int128Bytes();
  const g = r.int32();
  const dhPrime = r.bytes();
  const gA = r.bytes();
  const serverTime = r.int32();
  return { nonce, serverNonce, g, dhPrime, gA, serverTime };
}

export interface RpcError {
  code: number;
  message: string;
}

export function decodeRpcError(r: TlReader): RpcError {
  const code = r.int32();
  const message = r.string();
  return { code, message };
}

export interface NewSessionCreated {
  firstMsgId: bigint;
  uniqueId: bigint;
  serverSalt: bigint;
}

export function decodeNewSessionCreated(r: TlReader): NewSessionCreated {
  const firstMsgId = r.int64();
  const uniqueId = r.uint64();
  const serverSalt = r.uint64();
  return { firstMsgId, uniqueId, serverSalt };
}

export interface BadMsgNotification {
  badMsgId: bigint;
  badSeqNo: number;
  errorCode: number;
  newServerSalt?: bigint;
}

export function decodeBadMsg(r: TlReader): BadMsgNotification {
  const badMsgId = r.int64();
  const badSeqNo = r.int32();
  const errorCode = r.int32();
  return { badMsgId, badSeqNo, errorCode };
}

export interface Pong {
  msgId: bigint;
  pingId: bigint;
}

export function decodePong(r: TlReader): Pong {
  const msgId = r.int64();
  const pingId = r.int64();
  return { msgId, pingId };
}

/** upload.file#96a18d5 { type:storage.FileType, mtime:int, bytes } */
export interface UploadFile {
  mimeHint: string | null; // from storage.FileType when recognized
  mtime: number;
  bytes: Uint8Array;
}

export function decodeUploadFile(r: TlReader): UploadFile {
  const typeCtor = r.uint32();
  const mimeHint = STORAGE_FILE_TYPES[typeCtor] ?? null;
  const mtime = r.int32();
  const bytes = r.bytes();
  return { mimeHint, mtime, bytes };
}

/** upload.fileCdnRedirect#f18cda44 — fields are read but downloads are rejected upstream. */
export interface UploadFileCdnRedirect {
  dcId: number;
  fileToken: Uint8Array;
  encryptionKey: Uint8Array;
  encryptionIv: Uint8Array;
}

export function decodeUploadFileCdnRedirect(r: TlReader): UploadFileCdnRedirect {
  const dcId = r.int32();
  const fileToken = r.bytes();
  const encryptionKey = r.bytes();
  const encryptionIv = r.bytes();
  // file_hashes: Vector<FileHash> — parsed and discarded.
  if (r.int32() !== C.vector) throw new Error('cdn redirect: expected vector');
  r.vectorLength(); // count; entries not needed since CDN is unsupported
  return { dcId, fileToken, encryptionKey, encryptionIv };
}
