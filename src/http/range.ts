/**
 * HTTP Range header parsing — single range only, per the project spec.
 * Returns a normalized {start, end} inclusive range.
 */
export interface ParsedRange {
  start: number;
  end: number; // inclusive
}

export class RangeParseError extends Error {
  constructor(
    public readonly kind: 'malformed' | 'multi' | 'unsatisfiable',
    message: string,
  ) {
    super(message);
    this.name = 'RangeParseError';
  }
}

/**
 * Parse a Range header against a known total size.
 * Supported: bytes=N-, bytes=N-M, bytes=-S (suffix). Anything else (multi-range,
 * other units, malformed) is rejected explicitly — never silently ignored.
 */
export function parseRangeHeader(header: string | null, totalSize: number): ParsedRange {
  if (!header) {
    throw new RangeParseError('malformed', 'missing Range header');
  }
  const parts = header.split('=');
  if (parts.length !== 2 || parts[0].trim().toLowerCase() !== 'bytes') {
    throw new RangeParseError('malformed', `unsupported Range unit: ${header.slice(0, 32)}`);
  }
  const specs = parts[1].split(',').map((s) => s.trim()).filter((s) => s.length > 0);
  if (specs.length === 0) {
    throw new RangeParseError('malformed', 'empty range');
  }
  if (specs.length > 1) {
    throw new RangeParseError('multi', 'multiple ranges are not supported');
  }
  const spec = specs[0]!;
  const m = spec.match(/^(\d*)-(\d*)$/);
  if (!m) {
    throw new RangeParseError('malformed', `malformed range: ${spec}`);
  }
  const [, rawStart, rawEnd] = m;
  if (rawStart === '' && rawEnd === '') {
    throw new RangeParseError('malformed', 'empty byte range');
  }
  if (rawStart === '') {
    // suffix: last N bytes
    const suffix = Number(rawEnd);
    if (!Number.isSafeInteger(suffix) || suffix <= 0) {
      throw new RangeParseError('malformed', `invalid suffix length`);
    }
    if (suffix >= totalSize) {
      return { start: 0, end: totalSize - 1 };
    }
    return { start: totalSize - suffix, end: totalSize - 1 };
  }
  const start = Number(rawStart);
  if (!Number.isSafeInteger(start) || start < 0) {
    throw new RangeParseError('malformed', `invalid range start`);
  }
  if (start >= totalSize) {
    throw new RangeParseError('unsatisfiable', `start ${start} beyond file size ${totalSize}`);
  }
  let end: number;
  if (rawEnd === '') {
    end = totalSize - 1;
  } else {
    const parsedEnd = Number(rawEnd);
    if (!Number.isSafeInteger(parsedEnd) || parsedEnd < start) {
      throw new RangeParseError('malformed', `invalid range end`);
    }
    end = Math.min(parsedEnd, totalSize - 1);
  }
  return { start, end };
}

/** Content-Range value for a 206 response (inclusive end). */
export function contentRangeHeader(start: number, end: number, totalSize: number): string {
  return `bytes ${start}-${end}/${totalSize}`;
}
