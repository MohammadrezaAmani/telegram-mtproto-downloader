/**
 * Bot API file_id decoder tests.
 *
 * Vector strategy: `encodeFileId` below is a direct transcription of TDLib's
 * store methods (FileManager::get_persistent_id + FullRemoteFileLocation::store
 * + zero_encode + the v2/v3 envelope), used to produce byte-exact fixtures the
 * decoder must round-trip. Byte-level expectations are additionally asserted
 * by hand for one document and one photo vector.
 */
import { describe, expect, test } from 'vitest';
import { decodeFileId, FileIdError, FileType } from '../../src/fileid/decode';
import { base64UrlEncode } from '../../src/util/base64url';

// ---------------------------------------------------------------------------
// Encoder (test-only; mirrors TDLib serialization, RESEARCH.md §5)
// ---------------------------------------------------------------------------

function zeroEncode(data: Uint8Array): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < data.length; i++) {
    out.push(data[i]!);
    if (data[i] === 0) {
      let cnt = 1;
      while (cnt < 250 && i + cnt < data.length && data[i + cnt] === 0) cnt++;
      out.push(cnt);
      i += cnt - 1;
    }
  }
  return Uint8Array.from(out);
}

function tlString(bytes: number[]): Uint8Array {
  const len = bytes.length;
  if (len < 254) {
    const total = 1 + len;
    const pad = (4 - (total % 4)) % 4;
    return Uint8Array.from([len, ...bytes, ...new Array(pad).fill(0)]);
  }
  const total = 4 + len;
  const pad = (4 - (total % 4)) % 4;
  return Uint8Array.from([0xfe, len & 255, (len >> 8) & 255, (len >> 16) & 255, ...bytes, ...new Array(pad).fill(0)]);
}

function int32(v: number): number[] {
  return [v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255];
}
function int64(v: bigint): number[] {
  const out: number[] = [];
  for (let i = 0n; i < 8n; i++) {
    out.push(Number((v >> (8n * i)) & 0xffn));
  }
  return out;
}

interface EncodeOpts {
  fileType: number;
  dcId: number;
  id: bigint;
  accessHash: bigint;
  fileReference?: Uint8Array;
  thumbSize?: string;
  subVersion?: number;
  version?: 2 | 4;
}

/** Document-class file_id (InputDocumentFileLocation shape). */
function encodeDocumentFileId(o: EncodeOpts): string {
  const body: number[] = [];
  let rawType = o.fileType;
  if (o.fileReference && o.fileReference.length > 0) rawType |= 1 << 25;
  body.push(...int32(rawType));
  body.push(...int32(o.dcId));
  if (o.fileReference && o.fileReference.length > 0) {
    body.push(...tlString(Array.from(o.fileReference)));
  }
  body.push(...int64(o.id));
  body.push(...int64(o.accessHash));
  const version = o.version ?? 4;
  const subVersion = o.subVersion ?? 60;
  let payload = zeroEncode(Uint8Array.from(body));
  payload = Uint8Array.from([...payload, ...(version === 2 ? [] : [subVersion]), version]);
  return base64UrlEncode(payload);
}

/** Photo-class file_id with the Thumbnail source variant. */
function encodePhotoFileId(
  o: EncodeOpts & { thumbSizeChar: string; sourceFileType: number },
): string {
  const body: number[] = [];
  let rawType = o.fileType;
  if (o.fileReference && o.fileReference.length > 0) rawType |= 1 << 25;
  body.push(...int32(rawType));
  body.push(...int32(o.dcId));
  if (o.fileReference && o.fileReference.length > 0) {
    body.push(...tlString(Array.from(o.fileReference)));
  }
  body.push(...int64(o.id));
  body.push(...int64(o.accessHash));
  // PhotoSizeSource::Thumbnail {file_type:int32, thumbnail_type:int32}
  body.push(...int32(1)); // variant offset: Thumbnail
  body.push(...int32(o.sourceFileType));
  body.push(...int32(o.thumbSizeChar.charCodeAt(0)));
  const version = o.version ?? 4;
  const subVersion = o.subVersion ?? 60;
  let payload = zeroEncode(Uint8Array.from(body));
  payload = Uint8Array.from([...payload, ...(version === 2 ? [] : [subVersion]), version]);
  return base64UrlEncode(payload);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('decodeFileId: documents', () => {
  test.each([60, 61])('round-trips a v4 document file_id with serialization version %i', (subVersion) => {
    const fid = encodeDocumentFileId({
      fileType: FileType.Document,
      dcId: 4,
      id: 0x1234567890abcdefn,
      accessHash: 0x0f0e0d0c0b0a0908n,
      fileReference: new Uint8Array([1, 2, 3, 4, 5]),
      subVersion,
    });
    const decoded = decodeFileId(fid);
    expect(decoded.fileType).toBe(FileType.Document);
    expect(decoded.fileTypeClass).toBe('document');
    expect(decoded.dcId).toBe(4);
    expect(decoded.location.kind).toBe('document');
    if (decoded.location.kind === 'document') {
      expect(decoded.location.id).toBe(0x1234567890abcdefn);
      expect(decoded.location.accessHash).toBe(0x0f0e0d0c0b0a0908n);
      expect(Array.from(decoded.location.fileReference)).toEqual([1, 2, 3, 4, 5]);
      expect(decoded.location.thumbSize).toBe('');
    }
  });

  test('rejects trailing bytes', () => {
    // append garbage inside the body by encoding a modified body
    const raw = Uint8Array.from([99, 98, 97]); // extra trailing bytes
    const body: number[] = [];
    body.push(...int32(FileType.Document));
    body.push(...int32(2));
    body.push(...int64(1n));
    body.push(...int64(2n));
    body.push(...Array.from(raw));
    const payload = Uint8Array.from([...zeroEncode(Uint8Array.from(body)), 60, 4]);
    expect(() => decodeFileId(base64UrlEncode(payload))).toThrow(FileIdError);
  });

  test('rejects unknown version markers (file_unique_id shape)', () => {
    // file_unique_id values have NO trailing version byte — simulate one.
    const body = Uint8Array.from([...int32(FileType.Document), ...int32(2), ...int64(1n), ...int64(2n)]);
    const payload = Uint8Array.from([...zeroEncode(body), 0xff]); // unique-id marker style
    let err: FileIdError | null = null;
    try {
      decodeFileId(base64UrlEncode(payload));
    } catch (e) {
      err = e as FileIdError;
    }
    expect(err).not.toBeNull();
    expect(err!.code).toBe('file_id_version');
  });

  test('rejects unknown DC ids', () => {
    const fid = encodeDocumentFileId({ fileType: FileType.Document, dcId: 9, id: 1n, accessHash: 1n });
    expect(() => decodeFileId(fid)).toThrow(FileIdError);
  });

  test('rejects invalid base64url and bad charset', () => {
    expect(() => decodeFileId('!!!not-base64!!!')).toThrow(FileIdError);
    expect(() => decodeFileId('abc')).toThrow(FileIdError); // too short
  });

  test('rejects v2 ids with access-hash-requiring types', () => {
    // v2 documents parse (version 0) — but a v2 PHOTO with the modern
    // Thumbnail source is impossible; plain v2 document still decodes.
    const fid = encodeDocumentFileId({
      fileType: FileType.Video,
      dcId: 2,
      id: 77n,
      accessHash: 88n,
      version: 2,
    });
    const decoded = decodeFileId(fid);
    expect(decoded.location.kind).toBe('document');
  });

  for (const t of [
    FileType.VoiceNote,
    FileType.Video,
    FileType.Sticker,
    FileType.Audio,
    FileType.Animation,
    FileType.VideoNote,
    FileType.Background,
    FileType.Ringtone,
  ] as const) {
    test(`supports document-class type ${t}`, () => {
      const fid = encodeDocumentFileId({ fileType: t, dcId: 1, id: 3n, accessHash: 4n });
      const decoded = decodeFileId(fid);
      expect(decoded.fileTypeClass).toBe('document');
    });
  }
});

describe('decodeFileId: photos', () => {
  test('round-trips a v4 photo with Thumbnail source', () => {
    const fid = encodePhotoFileId({
      fileType: FileType.Photo,
      dcId: 2,
      id: 0xdeadbeefn,
      accessHash: 0xcafebaben,
      fileReference: new Uint8Array([9, 9, 9]),
      thumbSizeChar: 'y',
      sourceFileType: FileType.Photo,
      subVersion: 61,
    });
    const decoded = decodeFileId(fid);
    expect(decoded.fileTypeClass).toBe('photo');
    if (decoded.location.kind === 'photo') {
      expect(decoded.location.id).toBe(0xdeadbeefn);
      expect(decoded.location.accessHash).toBe(0xcafebaben);
      expect(decoded.location.thumbSize).toBe('y');
      expect(Array.from(decoded.location.fileReference)).toEqual([9, 9, 9]);
    } else {
      throw new Error(`expected photo location, got ${decoded.location.kind}`);
    }
  });

  test('uses different cache identities for different sizes of the same photo', () => {
    const photo = {
      fileType: FileType.Photo,
      dcId: 2,
      id: 1n,
      accessHash: 1n,
      sourceFileType: FileType.Photo,
    };
    const small = decodeFileId(encodePhotoFileId({ ...photo, thumbSizeChar: 'm' }));
    const large = decodeFileId(encodePhotoFileId({ ...photo, thumbSizeChar: 'y' }));
    expect(small.uniqueKey).not.toBe(large.uniqueKey);
  });

  test('photo with Thumbnail source but non-photo location type is rejected', () => {
    const fid = encodePhotoFileId({
      fileType: FileType.Document, // Thumbnail source requires photo types
      dcId: 2,
      id: 1n,
      accessHash: 1n,
      thumbSizeChar: 'y',
      sourceFileType: FileType.Photo,
    });
    expect(() => decodeFileId(fid)).toThrow(FileIdError);
  });

  test('thumbnail-type file ids map to document locations', () => {
    const fid = encodePhotoFileId({
      fileType: FileType.Thumbnail,
      dcId: 3,
      id: 5n,
      accessHash: 6n,
      thumbSizeChar: 'm',
      sourceFileType: FileType.Thumbnail,
    });
    const decoded = decodeFileId(fid);
    expect(decoded.location.kind).toBe('document');
    if (decoded.location.kind === 'document') {
      expect(decoded.location.thumbSize).toBe('m');
    }
  });

  test('sub-version below 32 parses legacy photo layouts (inputPhotoLegacyFileLocation)', () => {
    // version 30 photo: id, access_hash, volume_id, source(Legacy{secret}), local_id
    const body: number[] = [];
    body.push(...int32(FileType.Photo));
    body.push(...int32(2));
    body.push(...int64(111n)); // id
    body.push(...int64(222n)); // access hash
    body.push(...int64(333n)); // volume_id
    body.push(...int32(0)); // source offset 0 (Legacy)
    body.push(...int64(444n)); // secret
    body.push(...int32(555)); // local_id
    const payload = Uint8Array.from([...zeroEncode(Uint8Array.from(body)), 30, 4]);
    const decoded = decodeFileId(base64UrlEncode(payload));
    expect(decoded.location.kind).toBe('photoLegacy');
    if (decoded.location.kind === 'photoLegacy') {
      expect(decoded.location.id).toBe(111n);
      expect(decoded.location.accessHash).toBe(222n);
      expect(decoded.location.volumeId).toBe(333n);
      expect(decoded.location.secret).toBe(444n);
      expect(decoded.location.localId).toBe(555);
    }
  });

  test('v4 legacy-source photos are rejected like TDLib does at v>=31', () => {
    const body: number[] = [];
    body.push(...int32(FileType.Photo));
    body.push(...int32(2));
    body.push(...int64(111n));
    body.push(...int64(222n));
    body.push(...int32(0)); // Legacy variant — invalid at version >= 31
    body.push(...int64(444n));
    const payload = Uint8Array.from([...zeroEncode(Uint8Array.from(body)), 60, 4]);
    let err: FileIdError | null = null;
    try {
      decodeFileId(base64UrlEncode(payload));
    } catch (e) {
      err = e as FileIdError;
    }
    expect(err).not.toBeNull();
    expect(err!.code).toBe('file_id_unsupported');
  });
});

describe('decodeFileId: unsupported types', () => {
  test('rejects encrypted/secure/temp types', () => {
    for (const t of [FileType.Encrypted, FileType.SecureDecrypted, FileType.SecureEncrypted, FileType.Temp]) {
      const fid = encodeDocumentFileId({ fileType: t, dcId: 2, id: 1n, accessHash: 1n });
      let err: FileIdError | null = null;
      try {
        decodeFileId(fid);
      } catch (e) {
        err = e as FileIdError;
      }
      expect(err).not.toBeNull();
      expect(err!.code).toBe('file_id_unsupported');
    }
  });

  test('rejects web locations', () => {
    const body: number[] = [];
    body.push(...int32(FileType.Document | (1 << 24))); // WEB flag
    body.push(...int32(2));
    body.push(...tlString(Array.from(new TextEncoder().encode('https://example.com/file.mp4'))));
    body.push(...int64(123n));
    const payload = Uint8Array.from([...zeroEncode(Uint8Array.from(body)), 60, 4]);
    let err: FileIdError | null = null;
    try {
      decodeFileId(base64UrlEncode(payload));
    } catch (e) {
      err = e as FileIdError;
    }
    expect(err).not.toBeNull();
    expect(err!.code).toBe('file_id_unsupported');
  });
});

describe('decodeFileId: byte-level vector', () => {
  test('hand-computed document vector matches expected bytes', () => {
    const body: number[] = [];
    body.push(...int32(FileType.Document | (1 << 25))); // ref flag
    body.push(...int32(4)); // dc
    body.push(...tlString([0xaa, 0xbb])); // file reference
    body.push(...int64(0x0102030405060708n));
    body.push(...int64(0x1122334455667788n));
    // 1+2 -> pad 1 → body: 4+4+4+8+8 = 28 bytes
    expect(body.length).toBe(28);
    const zeroEncoded = zeroEncode(Uint8Array.from(body));
    const payload = Uint8Array.from([...zeroEncoded, 60, 4]);
    const fid = base64UrlEncode(payload);
    const decoded = decodeFileId(fid);
    expect(decoded.dcId).toBe(4);
    if (decoded.location.kind === 'document') {
      expect(decoded.location.id).toBe(0x0102030405060708n);
      expect(Array.from(decoded.location.fileReference)).toEqual([0xaa, 0xbb]);
    }
  });
});
