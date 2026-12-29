/**
 * Bot API `file_id` decoder — implements TDLib's persistent-id encoding
 * (td/telegram/files/FileManager.cpp + FileLocation.hpp + PhotoSizeSource.hpp
 * + tdutils tl_parsers/tl_storers/misc), which is exactly what the Bot API
 * server emits. See RESEARCH.md §5 for the full byte-level derivation.
 *
 * Envelope:
 *   base64url(file_id) = zero_encode(serialize(location)) [sub_version] [4]
 * v2 ends with byte 2 (no sub-version); v3/v4 end with 4 preceded by the
 * serialization version that gates field layout.
 */
import { base64UrlDecode } from '../util/base64url';

/** PERSISTENT_ID_VERSION constants (FileManager.h). */
const PERSISTENT_ID_VERSION_OLD = 2;
const PERSISTENT_ID_VERSION_GENERATED = 3;
const PERSISTENT_ID_VERSION = 4;
// TDLib Version::SupportEphemeralMessages leaves the file-location layout unchanged.
const MAX_SERIALIZATION_VERSION = 61;

/** 1<<24 / 1<<25 flags inside the raw_type int32. */
const WEB_LOCATION_FLAG = 1 << 24;
const FILE_REFERENCE_FLAG = 1 << 25;

/** TDLib FileType enum values (td/telegram/files/FileType.h). */
export const FileType = {
  Thumbnail: 0,
  ProfilePhoto: 1,
  Photo: 2,
  VoiceNote: 3,
  Video: 4,
  Document: 5,
  Encrypted: 6,
  Temp: 7,
  Sticker: 8,
  Audio: 9,
  Animation: 10,
  EncryptedThumbnail: 11,
  Wallpaper: 12,
  VideoNote: 13,
  SecureDecrypted: 14,
  SecureEncrypted: 15,
  Background: 16,
  DocumentAsFile: 17,
  Ringtone: 18,
  CallLog: 19,
  PhotoStory: 20,
  VideoStory: 21,
  SelfDestructingPhoto: 22,
  SelfDestructingVideo: 23,
  SelfDestructingVideoNote: 24,
  SelfDestructingVoiceNote: 25,
  LivePhoto: 26,
  SelfDestructingLivePhoto: 27,
  SpeechRecognitionAudio: 28,
  Size: 29,
} as const;
export type FileTypeId = (typeof FileType)[keyof typeof FileType] & number;

const PHOTO_CLASS = new Set<number>([
  FileType.Photo,
  FileType.ProfilePhoto,
  FileType.Thumbnail,
  FileType.EncryptedThumbnail,
  FileType.Wallpaper,
  FileType.PhotoStory,
  FileType.SelfDestructingPhoto,
]);

const DOWNLOADABLE_DOCUMENT_CLASS = new Set<number>([
  FileType.VoiceNote,
  FileType.Video,
  FileType.Document,
  FileType.Sticker,
  FileType.Audio,
  FileType.Animation,
  FileType.VideoNote,
  FileType.Background,
  FileType.DocumentAsFile,
  FileType.Ringtone,
  FileType.CallLog,
  FileType.VideoStory,
  FileType.SelfDestructingVideo,
  FileType.SelfDestructingVideoNote,
  FileType.SelfDestructingVoiceNote,
  FileType.LivePhoto,
  FileType.SelfDestructingLivePhoto,
  FileType.SpeechRecognitionAudio,
]);

const UNUSABLE_TYPES = new Set<number>([
  FileType.Encrypted,
  FileType.Temp,
  FileType.SecureDecrypted,
  FileType.SecureEncrypted,
]);

export class FileIdError extends Error {
  constructor(
    public readonly code:
      | 'file_id_invalid'
      | 'file_id_unsupported'
      | 'file_id_unique'
      | 'file_id_version',
    message: string,
  ) {
    super(message);
    this.name = 'FileIdError';
  }
}

/** Decoded file locations, mirroring the input constructors we can build. */
export type DecodedLocation =
  | {
      kind: 'document';
      id: bigint;
      accessHash: bigint;
      fileReference: Uint8Array;
      thumbSize: string;
    }
  | {
      kind: 'photo';
      id: bigint;
      accessHash: bigint;
      fileReference: Uint8Array;
      thumbSize: string;
    }
  | {
      kind: 'photoLegacy';
      id: bigint;
      accessHash: bigint;
      fileReference: Uint8Array;
      volumeId: bigint;
      localId: number;
      secret: bigint;
    }
  | {
      kind: 'peerPhoto';
      big: boolean;
      peerType: 'user' | 'chat' | 'channel';
      peerId: bigint;
      peerAccessHash: bigint;
      photoId: bigint;
    };

export interface DecodedFileId {
  fileType: number;
  fileTypeClass: 'photo' | 'document';
  dcId: number;
  location: DecodedLocation;
  /** The immutable file identity used for cache keys (mirrors TDLib as_unique). */
  uniqueKey: string;
}

// ---------------------------------------------------------------------------
// Low-level zero_encode / zero_decode (tdutils misc.cpp)
// ---------------------------------------------------------------------------

function zeroDecode(data: Uint8Array): Uint8Array {
  const out: number[] = [];
  const n = data.length;
  for (let i = 0; i < n; i++) {
    const b = data[i]!;
    if (b === 0 && i + 1 < n) {
      const count = data[i + 1]!;
      for (let j = 0; j < count; j++) out.push(0);
      i++;
    } else {
      out.push(b);
    }
  }
  return Uint8Array.from(out);
}

// ---------------------------------------------------------------------------
// Little-endian log_event-style reader over the decoded body (lengths here
// are raw, strings use the TL wire form with 4-byte alignment).
// ---------------------------------------------------------------------------

class BodyReader {
  pos = 0;
  constructor(public buf: Uint8Array) {}
  get left(): number {
    return this.buf.length - this.pos;
  }
  take(n: number): Uint8Array {
    if (n < 0 || this.pos + n > this.buf.length) {
      throw new FileIdError('file_id_invalid', 'truncated file_id body');
    }
    const out = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }
  int32(): number {
    return new DataView(this.take(4).slice().buffer).getInt32(0, true);
  }
  int64(): bigint {
    return new DataView(this.take(8).slice().buffer).getBigInt64(0, true);
  }
  /** TL string: 1-byte length (<254) or 0xFE + 3-byte length; padded to 4. */
  bytes(): Uint8Array {
    const fieldStart = this.pos;
    const first = this.take(1)[0]!;
    let len: number;
    let headerLen: number;
    if (first === 254) {
      const h = this.take(3);
      len = h[0]! | (h[1]! << 8) | (h[2]! << 16);
      headerLen = 4;
    } else {
      len = first;
      headerLen = 1;
    }
    const consumed = headerLen + len;
    const padded = consumed + ((4 - (consumed % 4)) % 4);
    if (fieldStart + padded > this.buf.length) {
      throw new FileIdError('file_id_invalid', 'truncated string in file_id');
    }
    const out = this.buf.subarray(fieldStart + headerLen, fieldStart + headerLen + len);
    this.pos = fieldStart + padded;
    return out;
  }
}

/** Validate the file_id charset before doing any work. */
const FILE_ID_RE = /^[A-Za-z0-9_-]{8,512}$/;

/**
 * Decode a Bot API file_id. Throws FileIdError with a stable code for every
 * documented failure mode.
 */
export function decodeFileId(fileId: string): DecodedFileId {
  if (!FILE_ID_RE.test(fileId)) {
    throw new FileIdError('file_id_invalid', 'file_id has invalid characters or length');
  }

  let raw: Uint8Array;
  try {
    raw = base64UrlDecode(fileId);
  } catch {
    throw new FileIdError('file_id_invalid', 'file_id is not valid base64url');
  }
  if (raw.length < 2) {
    throw new FileIdError('file_id_invalid', 'file_id too short');
  }

  const last = raw[raw.length - 1]!;
  let version = 0;
  let body: Uint8Array;
  if (last === PERSISTENT_ID_VERSION_OLD) {
    version = 0;
    body = zeroDecode(raw.subarray(0, raw.length - 1));
  } else if (last === PERSISTENT_ID_VERSION) {
    const versionByte = raw[raw.length - 2]!;
    version = versionByte;
    if (version > MAX_SERIALIZATION_VERSION) {
      throw new FileIdError('file_id_version', `file_id serialization version ${version} is newer than supported`);
    }
    body = zeroDecode(raw.subarray(0, raw.length - 2));
  } else {
    if (last === PERSISTENT_ID_VERSION_GENERATED) {
      throw new FileIdError('file_id_unsupported', 'generated (remote-by-URL) file ids are not downloadable via MTProto');
    }
    throw new FileIdError('file_id_version', 'file_id has an unknown version marker');
  }
  if (body.length === 0) {
    throw new FileIdError('file_id_invalid', 'file_id body is empty');
  }

  const r = new BodyReader(body);

  // --- FullRemoteFileLocation::parse ---------------------------------------
  const rawType = r.int32();
  const isWeb = (rawType & WEB_LOCATION_FLAG) !== 0;
  const hasRef = (rawType & FILE_REFERENCE_FLAG) !== 0;
  const fileType = rawType & ~(WEB_LOCATION_FLAG | FILE_REFERENCE_FLAG);
  if (fileType < 0 || fileType >= FileType.Size) {
    throw new FileIdError('file_id_invalid', `invalid file type ${fileType}`);
  }

  const dcId = r.int32();
  if (dcId < 1 || dcId > 5) {
    throw new FileIdError('file_id_invalid', `unknown telegram DC ${dcId} in file_id`);
  }

  if (UNUSABLE_TYPES.has(fileType)) {
    throw new FileIdError('file_id_unsupported', 'encrypted/secure/temp files cannot be downloaded');
  }

  let fileReference = new Uint8Array(0);
  if (hasRef) {
    fileReference = r.bytes().slice();
    if (fileReference.length === 1 && fileReference[0] === 0x23) {
      // '#' marks an invalid reference (FileReferenceView::invalid_file_reference)
      fileReference = new Uint8Array(0);
    }
  }

  if (isWeb) {
    // url + access hash — not downloadable through upload.getFile.
    throw new FileIdError('file_id_unsupported', 'web (URL) file locations are not downloadable via MTProto');
  }

  const isPhotoClass = PHOTO_CLASS.has(fileType);
  if (!isPhotoClass && !DOWNLOADABLE_DOCUMENT_CLASS.has(fileType)) {
    throw new FileIdError('file_id_unsupported', `file type ${fileType} is not downloadable`);
  }

  let location: DecodedLocation;

  if (isPhotoClass) {
    const id = r.int64();
    const accessHash = r.int64();
    if (version >= 32) {
      // PhotoSizeSource variant (>= Version::RemovePhotoVolumeAndLocalId == 31)
      const srcOffset = r.int32();
      location = parsePhotoSource(r, srcOffset, { id, accessHash, fileReference, fileType });
    } else {
      const volumeId = r.int64();
      let secret = 0n;
      let localId = 0;
      let srcOffset = 0; // Legacy
      if (version >= 22) {
        // Version::AddPhotoSizeSource == 21: source + local_id
        srcOffset = r.int32();
        if (srcOffset !== 0 && srcOffset !== 5) {
          throw new FileIdError('file_id_invalid', `legacy photo has unexpected source ${srcOffset}`);
        }
        if (srcOffset === 5) {
          const vId2 = r.int64();
          if (vId2 !== volumeId) {
            throw new FileIdError('file_id_invalid', 'photo volume id mismatch');
          }
        }
        if (srcOffset === 5) {
          // FullLegacy{volume_id, secret, local_id}
          secret = r.int64();
          localId = r.int32();
        } else {
          // Legacy{secret}
          secret = r.int64();
          localId = r.int32();
        }
      } else {
        secret = r.int64();
        localId = r.int32();
      }
      location = { kind: 'photoLegacy', id, accessHash, fileReference, volumeId, localId, secret };
      void srcOffset;
    }
  } else {
    const id = r.int64();
    const accessHash = r.int64();
    location = { kind: 'document', id, accessHash, fileReference, thumbSize: '' };
  }

  if (r.left !== 0) {
    throw new FileIdError('file_id_invalid', `${r.left} trailing bytes in file_id body`);
  }

  return {
    fileType,
    fileTypeClass: isPhotoClass ? 'photo' : 'document',
    dcId,
    location,
    uniqueKey: uniqueKeyFor(location),
  };
}

/**
 * PhotoSizeSource variants (td/telegram/PhotoSizeSource.h, order-sensitive):
 *   0 Legacy{secret}              (rejected at v>=31 like TDLib)
 *   1 Thumbnail{file_type:int32, thumbnail_type:int32}
 *   2 DialogPhotoSmall{dialog_id, dialog_access_hash}
 *   3 DialogPhotoBig{...}
 *   4 StickerSetThumbnail{...}    (rejected at v>=31)
 *   5 FullLegacy{volume_id, secret, local_id}
 *   6 DialogPhotoSmallLegacy{dialog_id, dialog_access_hash, volume_id, local_id}
 *   7 DialogPhotoBigLegacy{...}
 *   8 StickerSetThumbnailLegacy{...}
 *   9 StickerSetThumbnailVersion{...}
 */
function parsePhotoSource(
  r: BodyReader,
  offset: number,
  base: { id: bigint; accessHash: bigint; fileReference: Uint8Array; fileType: number },
): DecodedLocation {
  switch (offset) {
    case 0: {
      const secret = r.int64();
      void secret;
      // Type::Legacy with only a secret cannot form a modern location.
      throw new FileIdError('file_id_unsupported', 'legacy photo size source is not downloadable');
    }
    case 1: {
      const thumbTypeInt = r.int32();
      const thumbnailType = r.int32();
      if (thumbnailType < 0 || thumbnailType > 127) {
        throw new FileIdError('file_id_invalid', 'invalid thumbnail type');
      }
      const thumbSize = String.fromCharCode(thumbnailType);
      if (
        base.fileType === FileType.Photo ||
        base.fileType === FileType.PhotoStory ||
        base.fileType === FileType.SelfDestructingPhoto
      ) {
        if (thumbTypeInt !== base.fileType) {
          throw new FileIdError('file_id_invalid', 'thumbnail source file_type mismatch');
        }
        return { kind: 'photo', id: base.id, accessHash: base.accessHash, fileReference: base.fileReference, thumbSize };
      }
      if (base.fileType === FileType.Thumbnail || base.fileType === FileType.EncryptedThumbnail) {
        return { kind: 'document', id: base.id, accessHash: base.accessHash, fileReference: base.fileReference, thumbSize };
      }
      throw new FileIdError('file_id_invalid', 'thumbnail source with non-photo location type');
    }
    case 2:
    case 3: {
      const dialogId = r.int64();
      const dialogAccessHash = r.int64();
      if (base.fileType !== FileType.ProfilePhoto) {
        throw new FileIdError('file_id_invalid', 'dialog photo source with non-profile location type');
      }
      return {
        kind: 'peerPhoto',
        big: offset === 3,
        peerType: dialogPeerType(dialogId),
        peerId: dialogPeerId(dialogId),
        peerAccessHash: dialogAccessHash,
        photoId: base.id,
      };
    }
    case 4: {
      const setId = r.int64();
      const setAccessHash = r.int64();
      void setId;
      void setAccessHash;
      throw new FileIdError('file_id_unsupported', 'sticker set thumbnails are not downloadable via file_id');
    }
    case 5: {
      // FullLegacy{volume_id, secret, local_id}
      const volumeId = r.int64();
      const secret = r.int64();
      const localId = r.int32();
      return { kind: 'photoLegacy', id: base.id, accessHash: base.accessHash, fileReference: base.fileReference, volumeId, localId, secret };
    }
    case 6:
    case 7: {
      const dialogId = r.int64();
      const dialogAccessHash = r.int64();
      const volumeId = r.int64();
      const localId = r.int32();
      void volumeId;
      void localId;
      if (base.fileType !== FileType.ProfilePhoto) {
        throw new FileIdError('file_id_invalid', 'dialog photo legacy source with non-profile location type');
      }
      return {
        kind: 'peerPhoto',
        big: offset === 7,
        peerType: dialogPeerType(dialogId),
        peerId: dialogPeerId(dialogId),
        peerAccessHash: dialogAccessHash,
        photoId: base.id,
      };
    }
    case 8:
    case 9: {
      throw new FileIdError('file_id_unsupported', 'sticker set thumbnails are not downloadable via file_id');
    }
    default:
      throw new FileIdError('file_id_invalid', `unknown photo size source ${offset}`);
  }
}

const ZERO_CHANNEL_ID = -1_000_000_000_000n;
const MAX_USER_ID = (1n << 40n) - 1n;
const MAX_CHAT_ID = (1n << 40n) - 1n;

function dialogPeerType(dialogId: bigint): 'user' | 'chat' | 'channel' {
  if (dialogId > 0n && dialogId <= MAX_USER_ID) return 'user';
  if (dialogId < 0n && dialogId >= -MAX_CHAT_ID) return 'chat';
  if (dialogId < ZERO_CHANNEL_ID) return 'channel';
  throw new FileIdError('file_id_invalid', `unrecognized dialog id ${dialogId}`);
}

function dialogPeerId(dialogId: bigint): bigint {
  const t = dialogPeerType(dialogId);
  if (t === 'user') return dialogId;
  if (t === 'chat') return -dialogId;
  return ZERO_CHANNEL_ID - dialogId;
}

/** Stable identity for a location, mirroring TDLib's unique-id semantics. */
function uniqueKeyFor(loc: DecodedLocation): string {
  switch (loc.kind) {
    case 'document':
    case 'photo':
      return loc.thumbSize
        ? `${loc.kind}:${loc.id.toString(36)}:${loc.thumbSize.charCodeAt(0)}`
        : `${loc.kind}:${loc.id.toString(36)}`;
    case 'photoLegacy':
      return `photoLegacy:${loc.id.toString(36)}:${loc.volumeId.toString(36)}:${loc.localId}`;
    case 'peerPhoto':
      return `peerPhoto:${loc.peerType}:${loc.peerId.toString(36)}:${loc.photoId.toString(36)}:${loc.big ? 'b' : 's'}`;
  }
}
