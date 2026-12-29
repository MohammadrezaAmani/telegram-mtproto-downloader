/**
 * Unit tests for the uploader-bot reply logic (src/bot/reply.ts) — pure
 * functions, no network, no credentials. Update shapes below mirror the
 * Telegram Bot API webhook payload documentation.
 */
import { describe, expect, test } from 'vitest';
import {
  parseUpdate,
  buildReplyText,
  buildLink,
  formatBytes,
  type ExtractedFile,
} from '../../src/bot/reply';

const ORIGIN = 'https://dl.example.com';

function documentUpdate(overrides: Record<string, unknown> = {}): unknown {
  return {
    update_id: 100,
    message: {
      message_id: 1,
      chat: { id: 42, type: 'private' },
      document: {
        file_id: 'BQACAgIAAx0AAgAD-random-file-id-xyz123',
        file_unique_id: 'AgADrandom',
        file_name: 'report.pdf',
        file_size: 2516582,
        mime_type: 'application/pdf',
        ...overrides,
      },
    },
  };
}

function photoUpdate(sizes: Array<{ file_id: string; w: number; h: number }>): unknown {
  return {
    update_id: 101,
    message: {
      message_id: 2,
      chat: { id: 42, type: 'private' },
      photo: sizes.map((s) => ({
        file_id: s.file_id,
        file_unique_id: 'AgAD' + s.file_id.slice(-4),
        width: s.w,
        height: s.h,
        file_size: s.w * s.h,
      })),
    },
  };
}

describe('parseUpdate', () => {
  test('document updates yield file + chat', () => {
    const parsed = parseUpdate(documentUpdate());
    expect(parsed).not.toBeNull();
    expect(parsed!.chatId).toBe(42);
    expect(parsed!.file).toMatchObject({
      kind: 'document',
      fileName: 'report.pdf',
      fileSizeBytes: 2516582,
    });
    expect(parsed!.text).toBeNull();
  });

  test('document without file_name is still a file', () => {
    const parsed = parseUpdate(documentUpdate({ file_name: undefined }));
    expect(parsed!.file!.fileName).toBeNull();
    expect(parsed!.file!.fileSizeBytes).toBe(2516582);
  });

  test('photo updates pick the largest size', () => {
    const parsed = parseUpdate(
      photoUpdate([
        { file_id: 'small-file-id-aaaa', w: 160, h: 90 },
        { file_id: 'large-file-id-bbbb', w: 1280, h: 720 },
        { file_id: 'medium-file-id-ccc', w: 320, h: 180 },
      ]),
    );
    expect(parsed!.file!.fileId).toBe('large-file-id-bbbb');
    expect(parsed!.file!.kind).toBe('photo');
    expect(parsed!.file!.fileName).toBe('photo_1280x720.jpg');
  });

  test.each(['video', 'animation', 'audio'] as const)('%s updates extract with name', (kind) => {
    const parsed = parseUpdate({
      update_id: 1,
      message: {
        message_id: 3,
        chat: { id: 7, type: 'private' },
        [kind]: { file_id: `${kind}-file-id-00011`, file_name: 'clip.mp4', file_size: 999 },
      },
    });
    expect(parsed!.file).toMatchObject({ kind, fileName: 'clip.mp4', fileSizeBytes: 999 });
  });

  test.each(['voice', 'video_note', 'sticker'] as const)('%s updates extract without name', (kind) => {
    const parsed = parseUpdate({
      update_id: 1,
      message: {
        message_id: 4,
        chat: { id: 7, type: 'private' },
        [kind]: { file_id: `${kind}-file-id-00011`, file_size: 2048 },
      },
    });
    expect(parsed!.file).toMatchObject({ kind, fileName: null, fileSizeBytes: 2048 });
  });

  test('suspicious file_id characters are not extracted', () => {
    // The message also carries text, so the update still parses — the
    // un-trustworthy file_id must simply not become a file.
    const parsed = parseUpdate({
      update_id: 1,
      message: {
        message_id: 1,
        chat: { id: 42 },
        text: 'hi',
        document: { file_id: '../../etc/passwd', file_name: 'passwd', file_size: 1 },
      },
    });
    expect(parsed).not.toBeNull();
    expect(parsed!.file).toBeNull();
  });

  test('updates whose only payload is an invalid file_id are ignored', () => {
    // No text and no usable file → nothing to act on → acknowledge 200.
    expect(parseUpdate(documentUpdate({ file_id: '../../etc/passwd' }))).toBeNull();
  });

  test('command text is parsed without a file', () => {
    const parsed = parseUpdate({
      update_id: 1,
      message: { message_id: 5, chat: { id: 9 }, text: '/start' },
    });
    expect(parsed!.file).toBeNull();
    expect(parsed!.text).toBe('/start');
  });

  test('updates without message (callback queries) are ignored', () => {
    expect(parseUpdate({ update_id: 1, callback_query: { id: 'x' } })).toBeNull();
  });

  test('edited_message is ignored', () => {
    expect(
      parseUpdate({ update_id: 1, edited_message: { message_id: 1, chat: { id: 1 }, text: 'hi' } }),
    ).toBeNull();
  });

  test('non-object and media-less updates are ignored', () => {
    expect(parseUpdate(null)).toBeNull();
    expect(parseUpdate('x')).toBeNull();
    expect(parseUpdate({ update_id: 1, message: { message_id: 1, chat: { id: 1 } } })).toBeNull();
  });

  test('media-less text with unknown shape is still parsed', () => {
    const parsed = parseUpdate({ message: { chat: { id: 3 }, text: 'hello' } });
    expect(parsed).toMatchObject({ chatId: 3, file: null, text: 'hello' });
  });
});

describe('buildLink / buildReplyText', () => {
  const file: ExtractedFile = {
    fileId: 'BQACAgIAAx0AAgAD-random-file-id-xyz123',
    kind: 'document',
    fileName: 'report.pdf',
    fileSizeBytes: 2516582,
  };

  test('link carries filename when known', () => {
    expect(buildLink(ORIGIN, file)).toBe(
      `${ORIGIN}/BQACAgIAAx0AAgAD-random-file-id-xyz123?filename=report.pdf`,
    );
  });

  test('link omits filename when unknown', () => {
    expect(buildLink(ORIGIN, { ...file, fileName: null })).toBe(
      `${ORIGIN}/BQACAgIAAx0AAgAD-random-file-id-xyz123`,
    );
  });

  test('filenames with spaces and non-ASCII are URL-encoded', () => {
    const link = buildLink(ORIGIN, { ...file, fileName: 'my report (final).pdf' });
    expect(link).toContain('?filename=my%20report%20(final).pdf');
  });

  test('refuses to build links from path-shaped file ids', () => {
    expect(() => buildLink(ORIGIN, { ...file, fileId: 'a/b' })).toThrow();
    expect(() => buildLink(ORIGIN, { ...file, fileId: '' })).toThrow();
  });

  test('file reply contains label, size, link and the 410 note', () => {
    const parsed = parseUpdate(documentUpdate())!;
    const text = buildReplyText(ORIGIN, parsed);
    expect(text).toContain('report.pdf (2.4 MB)');
    expect(text).toContain(`${ORIGIN}/BQACAgIAAx0AAgAD-random-file-id-xyz123?filename=report.pdf`);
    expect(text).toContain('HTTP 410');
    expect(text).toContain('Anyone with this link can download the file.');
  });

  test('kind label stands in when no filename is known', () => {
    const parsed = parseUpdate({ message: { chat: { id: 1 }, voice: { file_id: 'voice-file-id-00011', file_size: 512 } } })!;
    const text = buildReplyText(ORIGIN, parsed);
    expect(text).toContain('voice message (512 B)');
    expect(text).not.toContain('?filename=');
  });

  test('/start and /help (incl. @bot suffix) get the help text', () => {
    for (const cmd of ['/start', '/help', '/start@MyDownloaderBot']) {
      const parsed = parseUpdate({ message: { chat: { id: 1 }, text: cmd } })!;
      const text = buildReplyText(ORIGIN, parsed);
      expect(text).toContain('Send me any file');
      expect(text).toContain('HTTP 410');
      expect(text).not.toContain(ORIGIN);
    }
  });

  test('plain text gets the hint, not the help', () => {
    const parsed = parseUpdate({ message: { chat: { id: 1 }, text: 'hello there' } })!;
    const text = buildReplyText(ORIGIN, parsed);
    expect(text).toContain('I turn files into download links.');
    expect(text).not.toContain('Send me any file');
  });
});

describe('formatBytes', () => {
  test('scales through the units', () => {
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(2048)).toBe('2.0 KB');
    expect(formatBytes(2516582)).toBe('2.4 MB');
    expect(formatBytes(3 * 1024 * 1024 * 1024)).toBe('3.0 GB');
  });
});
