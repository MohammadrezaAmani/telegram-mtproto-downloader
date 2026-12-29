/**
 * Uploader-bot reply logic — pure functions from Bot API webhook updates to
 * download-link replies. Fully unit-tested; the HTTP / Bot API side is in
 * webhook.ts.
 *
 * Why the uploader bot and the downloader share one bot token: Bot API
 * file_ids are bound to the bot that received the file (the embedded access
 * hash is issued per-bot context). The MTProto downloader logs in as the same
 * bot (auth.importBotAuthorization with the same TELEGRAM_BOT_TOKEN), so the
 * file_locations inside the file_ids this bot hands out are exactly the ones
 * Telegram will serve. A file_id obtained through a *different* bot will not
 * download from this deployment.
 */

export type FileKind =
  | 'document'
  | 'photo'
  | 'video'
  | 'audio'
  | 'voice'
  | 'video_note'
  | 'animation'
  | 'sticker';

export interface ExtractedFile {
  fileId: string;
  kind: FileKind;
  /** Bot-provided name (documents/videos/audio) or a synthesized one for photos. */
  fileName: string | null;
  fileSizeBytes: number | null;
}

/** Everything the reply builder needs from one Telegram update. */
export interface ParsedUpdate {
  chatId: number;
  /** Non-null when the message carries a downloadable file. */
  file: ExtractedFile | null;
  /** message.text when present (commands / plain text messages). */
  text: string | null;
}

type Json = Record<string, unknown>;

function isJson(v: unknown): v is Json {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function finiteNumber(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

function str(v: unknown): string | null {
  return typeof v === 'string' ? v : null;
}

/** Bot API file_ids are base64url-ish; anything else is not trusted input. */
function validFileId(v: unknown): string | null {
  const s = str(v);
  if (s === null || !/^[A-Za-z0-9_-]{9,512}$/.test(s)) return null;
  return s;
}

/**
 * Parse a webhook update. Returns null for updates the bot does not act on
 * (edited messages, callback queries, channel posts, malformed payloads) —
 * callers acknowledge those with 200 so Telegram does not redeliver them.
 */
export function parseUpdate(update: unknown): ParsedUpdate | null {
  if (!isJson(update)) return null;
  const message = update.message;
  if (!isJson(message)) return null;
  const chat = message.chat;
  if (!isJson(chat)) return null;
  const chatId = finiteNumber(chat.id);
  if (chatId === null) return null;

  const text = str(message.text);
  const file = extractFile(message);
  if (file === null && text === null) return null; // e.g. a location pin
  return { chatId, file, text };
}

function extractFile(message: Json): ExtractedFile | null {
  // documents / videos / audio / animations all share the shape
  // {file_id, file_unique_id, file_name?, file_size?}.
  for (const kind of ['document', 'video', 'animation', 'audio'] as const) {
    const obj = message[kind];
    if (isJson(obj)) {
      const fileId = validFileId(obj.file_id);
      if (fileId === null) continue;
      return {
        fileId,
        kind,
        fileName: str(obj.file_name),
        fileSizeBytes: finiteNumber(obj.file_size),
      };
    }
  }
  for (const kind of ['voice', 'video_note', 'sticker'] as const) {
    const obj = message[kind];
    if (isJson(obj)) {
      const fileId = validFileId(obj.file_id);
      if (fileId === null) continue;
      // Sticker extension is unknowable from the update (webp/tgs/webm);
      // voice/video_note fall back to the downloader's default name.
      return { fileId, kind, fileName: null, fileSizeBytes: finiteNumber(obj.file_size) };
    }
  }
  const photo = message.photo;
  if (Array.isArray(photo) && photo.length > 0) {
    let best: { fileId: string; width: number; height: number } | null = null;
    for (const size of photo) {
      if (!isJson(size)) continue;
      const fileId = validFileId(size.file_id);
      const width = finiteNumber(size.width);
      const height = finiteNumber(size.height);
      if (fileId === null || width === null || height === null) continue;
      if (best === null || width * height > best.width * best.height) {
        best = { fileId, width, height };
      }
    }
    if (best !== null) {
      return {
        fileId: best.fileId,
        kind: 'photo',
        fileName: `photo_${best.width}x${best.height}.jpg`,
        fileSizeBytes: null,
      };
    }
  }
  return null;
}

const KIND_LABEL: Record<FileKind, string> = {
  document: 'document',
  photo: 'photo',
  video: 'video',
  audio: 'audio',
  voice: 'voice message',
  video_note: 'video note',
  animation: 'animation',
  sticker: 'sticker',
};

/** Compose the download URL on this deployment for an extracted file. */
export function buildLink(origin: string, file: ExtractedFile): string {
  // Defensive: parseUpdate already validated the charset; refuse to build a
  // URL from anything path-shaped.
  if (!/^[A-Za-z0-9_-]{9,512}$/.test(file.fileId)) {
    throw new Error('refusing to build a link from a suspicious file_id');
  }
  const name = file.fileName !== null ? `?filename=${encodeURIComponent(file.fileName)}` : '';
  return `${origin}/${file.fileId}${name}`;
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const kb = n / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(1)} MB`;
  return `${(mb / 1024).toFixed(1)} GB`;
}

const HELP_TEXT = [
  'Send me any file — a document, photo, video, audio track, voice message,',
  'video note or sticker — and I\u2019ll reply with a direct download link served',
  'by this deployment.',
  '',
  'Anyone with a link can download that file. If a link starts returning',
  'HTTP 410, Telegram has expired the file reference — send me the file',
  'again for a fresh link.',
].join('\n');

const HINT_TEXT =
  'I turn files into download links. Send me a document, photo, video, audio track, voice message or sticker.';

function isCommand(text: string | null, name: string): boolean {
  return text !== null && (text === `/${name}` || text.startsWith(`/${name}@`));
}

/** Build the reply text for a parsed update. */
export function buildReplyText(origin: string, parsed: ParsedUpdate): string {
  const file = parsed.file;
  if (file !== null) {
    const label =
      file.fileName !== null
        ? file.fileSizeBytes !== null
          ? `${file.fileName} (${formatBytes(file.fileSizeBytes)})`
          : file.fileName
        : file.fileSizeBytes !== null
          ? `${KIND_LABEL[file.kind]} (${formatBytes(file.fileSizeBytes)})`
          : KIND_LABEL[file.kind];
    return [
      label,
      '',
      buildLink(origin, file),
      '',
      'Anyone with this link can download the file. If it starts returning',
      'HTTP 410, Telegram has expired the file reference — send me the file',
      'again for a fresh link.',
    ].join('\n');
  }
  if (isCommand(parsed.text, 'start') || isCommand(parsed.text, 'help')) {
    return HELP_TEXT;
  }
  return HINT_TEXT;
}
