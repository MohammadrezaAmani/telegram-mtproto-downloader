/**
 * File operations: InputFileLocation construction from a decoded Bot API
 * file_id (mirrors td/telegram/files/FileLocation.h::as_input_file_location),
 * upload.getFile chunking and the file-size probe.
 */
import { TlWriter, TlReader } from '../mtproto/tl';
import { A, C, decodeUploadFile, decodeUploadFileCdnRedirect } from '../mtproto/schema';
import type { MtprotoConnection } from '../mtproto/connection';
import { RpcError } from '../mtproto/errors';
import type { DecodedFileId, DecodedLocation } from '../fileid/decode';
import { withInitLayer, type InitConnectionIdentity } from './wire';

/** 1 MiB, the maximum upload.getFile limit (and our fixed part size). */
export const CHUNK_SIZE = 1 << 20;
export const MAX_CD = 5;

export class CdnRedirectError extends RpcError {
  public readonly cdnDcId: number;
  constructor(cdnDcId: number) {
    super(400, 'upload.fileCdnRedirect');
    this.name = 'CdnRedirectError';
    this.cdnDcId = cdnDcId;
  }
}

/** Build the MTProto InputFileLocation for a decoded file_id. */
export function buildInputFileLocation(decoded: DecodedFileId): Uint8Array {
  const loc: DecodedLocation = decoded.location;
  const w = new TlWriter();
  switch (loc.kind) {
    case 'document':
      // inputDocumentFileLocation#bad07584 {id, access_hash, file_reference, thumb_size}
      w.id(A.inputDocumentFileLocation);
      w.int64(loc.id);
      w.int64(loc.accessHash);
      w.bytes(loc.fileReference);
      w.string(loc.thumbSize);
      return w.finish();
    case 'photo':
      // inputPhotoFileLocation#40181ffe {id, access_hash, file_reference, thumb_size}
      w.id(A.inputPhotoFileLocation);
      w.int64(loc.id);
      w.int64(loc.accessHash);
      w.bytes(loc.fileReference);
      w.string(loc.thumbSize);
      return w.finish();
    case 'photoLegacy':
      // inputPhotoLegacyFileLocation#d83466f3 {id, access_hash, file_reference, volume_id, local_id, secret}
      w.id(0xd83466f3);
      w.int64(loc.id);
      w.int64(loc.accessHash);
      w.bytes(loc.fileReference);
      w.int64(loc.volumeId);
      w.int32(loc.localId);
      w.int64(loc.secret);
      return w.finish();
    case 'peerPhoto': {
      // inputPeerPhotoFileLocation#37257e99 {flags:big, peer, photo_id}
      w.id(0x37257e99);
      w.int32(loc.big ? 1 : 0); // flags
      if (loc.peerType === 'user') {
        // inputPeerUser#dde8a54c {user_id, access_hash}
        w.id(A.inputPeerUser);
        w.int64(loc.peerId);
        w.int64(loc.peerAccessHash);
      } else if (loc.peerType === 'channel') {
        // inputPeerChannel#27bcbbfc {channel_id, access_hash}
        w.id(A.inputPeerChannel);
        w.int64(loc.peerId);
        w.int64(loc.peerAccessHash);
      } else {
        // inputPeerChat#35a95cb9 {chat_id} — no access hash
        w.id(A.inputPeerChat);
        w.int64(loc.peerId);
      }
      w.int64(loc.photoId);
      return w.finish();
    }
  }
}

export interface FileChunk {
  bytes: Uint8Array;
  /** storage.FileType-derived MIME hint when Telegram reported one. */
  mimeHint: string | null;
}

/**
 * Fetch one 1 MiB-aligned chunk. `offset` must be a multiple of 1 MiB.
 * Throws CdnRedirectError when Telegram insists on a CDN download (we do not
 * implement CDN — documented limitation), and typed RPC errors otherwise.
 */
export async function getFileChunk(
  conn: MtprotoConnection,
  identity: InitConnectionIdentity,
  inputLocation: Uint8Array,
  offset: bigint,
  limit = CHUNK_SIZE,
): Promise<FileChunk> {
  if (offset % BigInt(CHUNK_SIZE) !== 0n) {
    throw new Error('internal: offset must be chunk-aligned');
  }
  const w = new TlWriter();
  w.id(A.upload_getFile);
  w.int32(0); // flags: no precise, no cdn_supported (we cannot handle CDN)
  w.raw(inputLocation);
  w.int64(offset);
  w.int32(limit);
  const result = await conn.sendRpc(withInitLayer(identity, w.finish()));

  const r = new TlReader(result);
  const ctor = r.uint32();
  if (ctor === (A.upload_file >>> 0)) {
    const file = decodeUploadFile(r);
    return { bytes: file.bytes, mimeHint: file.mimeHint };
  }
  if (ctor === (A.upload_fileCdnRedirect >>> 0)) {
    const redirect = decodeUploadFileCdnRedirect(r);
    throw new CdnRedirectError(redirect.dcId);
  }
  throw new RpcError(500, `unexpected upload.getFile response 0x${ctor.toString(16)}`);
}

/**
 * Determine the exact file size using small samples at 1 MiB boundaries,
 * then read the last chunk if a sample did not identify EOF exactly.
 * Results are cached by the caller (sizes never change for a given file).
 */
export async function probeFileSize(
  readChunk: (offset: bigint, limit: number) => Promise<FileChunk>,
): Promise<number> {
  const sampleSize = 4096;
  const first = await readChunk(0n, sampleSize);
  if (first.bytes.length < sampleSize) return first.bytes.length;

  // Telegram can answer with empty bytes or OFFSET_INVALID past the end.
  // Only interpret that error on nonzero, aligned offsets during the probe.
  const sample = async (part: number): Promise<number> => {
    try {
      const chunk = await readChunk(BigInt(part) * BigInt(CHUNK_SIZE), sampleSize);
      return chunk.bytes.length;
    } catch (error) {
      if (error instanceof RpcError && error.code === 400 && error.telegramMessage === 'OFFSET_INVALID') {
        return 0;
      }
      throw error;
    }
  };

  let low = 0;
  let high = 1;
  for (;;) {
    const length = await sample(high);
    if (length === 0) break;
    if (length < sampleSize) return high * CHUNK_SIZE + length;
    low = high;
    if (high > 8 * 1024 * 1024) {
      throw new RpcError(413, 'file exceeds the maximum supported size');
    }
    high *= 2;
  }

  // Invariant: low is non-empty, high is empty. Binary search between.
  while (high - low > 1) {
    const mid = Math.floor((low + high) / 2);
    const length = await sample(mid);
    if (length > 0) {
      if (length < sampleSize) return mid * CHUNK_SIZE + length;
      low = mid;
    } else {
      high = mid;
    }
  }

  // Exact size: read the last non-empty chunk fully.
  const last = await readChunk(BigInt(low) * BigInt(CHUNK_SIZE), CHUNK_SIZE);
  return low * CHUNK_SIZE + last.bytes.length;
}

export { C };
