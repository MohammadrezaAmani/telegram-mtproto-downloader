/** HTTP surface unit tests: Range parsing, headers, error responses. */
import { describe, expect, test } from 'vitest';
import { parseRangeHeader, RangeParseError, contentRangeHeader } from '../../src/http/range';
import { contentDispositionHeader, contentTypeFor, fallbackFilenameFor, sanitizeFilename } from '../../src/http/headers';
import { errors } from '../../src/http/errors';

describe('Range header parsing', () => {
  const SIZE = 1000;

  test('bytes=0-', () => {
    expect(parseRangeHeader('bytes=0-', SIZE)).toEqual({ start: 0, end: 999 });
  });
  test('bytes=100-', () => {
    expect(parseRangeHeader('bytes=100-', SIZE)).toEqual({ start: 100, end: 999 });
  });
  test('bytes=100-499', () => {
    expect(parseRangeHeader('bytes=100-499', SIZE)).toEqual({ start: 100, end: 499 });
  });
  test('bytes=-100 (suffix)', () => {
    expect(parseRangeHeader('bytes=-100', SIZE)).toEqual({ start: 900, end: 999 });
  });
  test('suffix larger than file clamps to whole file', () => {
    expect(parseRangeHeader('bytes=-999999', SIZE)).toEqual({ start: 0, end: 999 });
  });
  test('end beyond file clamps', () => {
    expect(parseRangeHeader('bytes=500-99999', SIZE)).toEqual({ start: 500, end: 999 });
  });
  test('start at/after EOF is unsatisfiable', () => {
    expect(() => parseRangeHeader('bytes=1000-', SIZE)).toThrow(RangeParseError);
    try {
      parseRangeHeader('bytes=1000-', SIZE);
    } catch (e) {
      expect((e as RangeParseError).kind).toBe('unsatisfiable');
    }
  });
  test('multi-range rejected explicitly', () => {
    try {
      parseRangeHeader('bytes=0-1,5-9', SIZE);
      throw new Error('should have thrown');
    } catch (e) {
      expect((e as RangeParseError).kind).toBe('multi');
    }
  });
  test('unsupported unit rejected', () => {
    expect(() => parseRangeHeader('items=0-1', SIZE)).toThrow(RangeParseError);
  });
  test('malformed specs rejected', () => {
    expect(() => parseRangeHeader('bytes=a-b', SIZE)).toThrow(RangeParseError);
    expect(() => parseRangeHeader('bytes=-', SIZE)).toThrow(RangeParseError);
    expect(() => parseRangeHeader('bytes=5-1', SIZE)).toThrow(RangeParseError);
    expect(() => parseRangeHeader(null, SIZE)).toThrow(RangeParseError);
  });
  test('content-range header format', () => {
    expect(contentRangeHeader(0, 99, 1000)).toBe('bytes 0-99/1000');
  });
});

describe('filename sanitization', () => {
  test('strips path separators and traversal', () => {
    expect(sanitizeFilename('../../etc/passwd', 'fallback.bin')).toBe('____etc_passwd');
    expect(sanitizeFilename('a/b\\c', 'f')).toBe('a_b_c');
  });
  test('strips control characters', () => {
    expect(sanitizeFilename('bad\x00name\x1f', 'f')).toBe('badname');
  });
  test('falls back when empty', () => {
    expect(sanitizeFilename(null, 'file.jpg')).toBe('file.jpg');
    expect(sanitizeFilename('', 'file.jpg')).toBe('file.jpg');
    expect(sanitizeFilename('   ', 'file.jpg')).toBe('file.jpg');
  });
  test('truncates long names', () => {
    expect(sanitizeFilename('x'.repeat(500), 'f').length).toBeLessThanOrEqual(150);
  });
  test('rescinds Windows device names', () => {
    expect(sanitizeFilename('con.jpg', 'f')).toBe('_con.jpg');
  });
  test('content-disposition encodes both ascii and utf8', () => {
    const h = contentDispositionHeader('файл.bin', true);
    expect(h).toContain('attachment');
    expect(h).toContain("filename*=UTF-8''");
    expect(h).not.toContain('ф');
  });
});

describe('content types', () => {
  test('type map', () => {
    expect(contentTypeFor(2 /* Photo */, null, 'photo')).toBe('image/jpeg');
    expect(contentTypeFor(3 /* VoiceNote */, null, 'voice')).toBe('audio/ogg');
    expect(contentTypeFor(4 /* Video */, null, 'video')).toBe('video/mp4');
    expect(contentTypeFor(5 /* Document */, null, 'doc')).toBe('application/octet-stream');
    // filename extension hint
    expect(contentTypeFor(5, null, 'song.mp3')).toBe('audio/mpeg');
    // telegram's storage.FileType hint wins
    expect(contentTypeFor(5, 'video/mp4', 'song.mp3')).toBe('video/mp4');
  });
  test('fallback filenames', () => {
    expect(fallbackFilenameFor(2)).toBe('photo.jpg');
    expect(fallbackFilenameFor(4)).toBe('video.mp4');
    expect(fallbackFilenameFor(8)).toBe('sticker.webp');
    expect(fallbackFilenameFor(5)).toBe('file.bin');
  });
});

describe('error responses', () => {
  test('problem json shape and no leaks', async () => {
    const r = errors.fileReferenceExpired();
    expect(r.status).toBe(410);
    const body = JSON.parse(await r.text());
    expect(body.error).toBe('file_reference_expired');
    expect(Object.keys(body).sort()).toEqual(['error', 'message']);
    expect(r.headers.get('cache-control')).toBe('no-store');
  });
  test('flood wait carries retry-after', () => {
    const r = errors.floodWait(17);
    expect(r.status).toBe(429);
    expect(r.headers.get('retry-after')).toBe('17');
  });
  test('416 carries content-range', () => {
    const r = errors.rangeNotSatisfiable(500);
    expect(r.status).toBe(416);
    expect(r.headers.get('content-range')).toBe('bytes */500');
  });
  test('multi range message', async () => {
    const r = errors.multiRange();
    expect(r.status).toBe(400);
    expect(JSON.parse(await r.text()).error).toBe('multi_range_unsupported');
  });
});
