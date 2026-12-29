/**
 * Response header hygiene: Content-Disposition (RFC 6266/5987-safe
 * filenames), Content-Type by media class, ETag, Cache-Control.
 *
 * Note: the original filename is NOT part of a Bot API file_id (see
 * RESEARCH.md §9) — we synthesize a type-based name and accept an optional,
 * sanitized `?filename=` override.
 */
import { FileType } from '../fileid/decode';

/** Strip path separators, control characters, and oversized names. */
export function sanitizeFilename(raw: string | null, fallback: string): string {
  if (!raw) return fallback;
  // URL-decode percent-escapes and reject null bytes.
  let name = raw;
  try {
    name = decodeURIComponent(raw);
  } catch {
    name = raw;
  }
  name = name.replace(/[/\\]/g, '_');
  // eslint-disable-next-line no-control-regex -- control chars are exactly what we strip
  name = name.replace(/[\u0000-\u001f\u007f]/g, '');
  name = name.replace(/\.\./g, '_');
  name = name.trim().replace(/^\.+/, '_');
  if (name.length === 0) return fallback;
  if (name.length > 150) name = name.slice(0, 150);
  // Windows-reserved device names.
  if (/^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i.test(name.split('.')[0] ?? '')) {
    name = `_${name}`;
  }
  return name;
}

/** Build Content-Disposition with RFC 5987 encoding for non-ASCII names. */
export function contentDispositionHeader(filename: string, download: boolean): string {
  const asciiSafe = filename.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_');
  const encoded = encodeURIComponent(filename).replace(/'/g, '%27');
  const type = download ? 'attachment' : 'inline';
  return `${type}; filename="${asciiSafe}"; filename*=UTF-8''${encoded}`;
}

const PHOTO_TYPES = new Set<number>([FileType.Photo, FileType.ProfilePhoto, FileType.PhotoStory, FileType.SelfDestructingPhoto, FileType.Thumbnail, FileType.EncryptedThumbnail]);

/** Default Content-Type by decoded file type; Telegram's storage.FileType hint (when known) wins. */
export function contentTypeFor(fileType: number, mimeHint: string | null, filename: string): string {
  if (mimeHint && mimeHint !== 'application/octet-stream') return mimeHint;
  const lower = filename.toLowerCase();
  const dot = lower.lastIndexOf('.');
  const ext = dot >= 0 ? lower.slice(dot + 1) : '';
  const byExt: Record<string, string> = {
    jpg: 'image/jpeg',
    jpeg: 'image/jpeg',
    png: 'image/png',
    webp: 'image/webp',
    gif: 'image/gif',
    mp4: 'video/mp4',
    mov: 'video/quicktime',
    webm: 'video/webm',
    mp3: 'audio/mpeg',
    ogg: 'audio/ogg',
    opus: 'audio/ogg',
    m4a: 'audio/mp4',
    pdf: 'application/pdf',
    txt: 'text/plain',
    zip: 'application/zip',
  };
  if (byExt[ext]) return byExt[ext];
  if (PHOTO_TYPES.has(fileType)) return 'image/jpeg';
  switch (fileType) {
    case FileType.VoiceNote:
      return 'audio/ogg';
    case FileType.VideoNote:
    case FileType.Video:
    case FileType.Animation:
    case FileType.VideoStory:
    case FileType.LivePhoto:
    case FileType.SelfDestructingLivePhoto:
    case FileType.SelfDestructingVideo:
    case FileType.SelfDestructingVideoNote:
      return 'video/mp4';
    case FileType.Audio:
      return 'audio/mpeg';
    case FileType.Ringtone:
      return 'audio/mpeg';
    case FileType.SelfDestructingVoiceNote:
      return 'audio/ogg';
    case FileType.SpeechRecognitionAudio:
      return 'audio/mpeg';
    case FileType.Wallpaper:
      return 'image/jpeg';
    default:
      return 'application/octet-stream';
  }
}

/** Type-based fallback filename (original names are not in the file_id). */
export function fallbackFilenameFor(fileType: number): string {
  const extByType: Record<number, string> = {
    [FileType.Photo]: 'jpg',
    [FileType.ProfilePhoto]: 'jpg',
    [FileType.PhotoStory]: 'jpg',
    [FileType.SelfDestructingPhoto]: 'jpg',
    [FileType.Wallpaper]: 'jpg',
    [FileType.Thumbnail]: 'jpg',
    [FileType.Video]: 'mp4',
    [FileType.VideoNote]: 'mp4',
    [FileType.Animation]: 'mp4',
    [FileType.VideoStory]: 'mp4',
    [FileType.SelfDestructingVideo]: 'mp4',
    [FileType.SelfDestructingVideoNote]: 'mp4',
    [FileType.LivePhoto]: 'mp4',
    [FileType.SelfDestructingLivePhoto]: 'mp4',
    [FileType.VoiceNote]: 'ogg',
    [FileType.SelfDestructingVoiceNote]: 'ogg',
    [FileType.Audio]: 'mp3',
    [FileType.Ringtone]: 'mp3',
    [FileType.SpeechRecognitionAudio]: 'mp3',
    [FileType.Document]: 'bin',
    [FileType.DocumentAsFile]: 'bin',
    [FileType.Background]: 'bin',
    [FileType.Sticker]: 'webp',
    [FileType.CallLog]: 'bin',
  };
  const ext = extByType[fileType] ?? 'bin';
  const nameByType: Record<number, string> = {
    [FileType.Photo]: 'photo',
    [FileType.ProfilePhoto]: 'photo',
    [FileType.Video]: 'video',
    [FileType.Animation]: 'animation',
    [FileType.VoiceNote]: 'voice',
    [FileType.Audio]: 'audio',
    [FileType.Sticker]: 'sticker',
    [FileType.VideoNote]: 'video-note',
  };
  const name = nameByType[fileType] ?? 'file';
  return `${name}.${ext}`;
}
