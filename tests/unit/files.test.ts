import { describe, expect, test } from 'vitest';
import { isTransientRpcError, parseRpcError, RpcError } from '../../src/mtproto/errors';
import { CHUNK_SIZE, probeFileSize } from '../../src/telegram/files';

describe('Telegram file size probe', () => {
  test.each([173, CHUNK_SIZE, CHUNK_SIZE + 100, 323 * CHUNK_SIZE + 7000])(
    'finds a %i byte file when Telegram rejects offsets at or past EOF',
    async (size) => {
      const readChunk = async (offset: bigint, limit: number) => {
        const remaining = size - Number(offset);
        if (remaining <= 0) throw new RpcError(400, 'OFFSET_INVALID');
        return { bytes: new Uint8Array(Math.min(limit, remaining)), mimeHint: null };
      };
      await expect(probeFileSize(readChunk)).resolves.toBe(size);
    },
  );

  test('propagates OFFSET_INVALID at the start of the file', async () => {
    const error = new RpcError(400, 'OFFSET_INVALID');
    await expect(probeFileSize(async () => { throw error; })).rejects.toBe(error);
  });
});

describe('Telegram file RPC retries', () => {
  test('retries upstream timeouts across RPC status codes', () => {
    expect(isTransientRpcError(parseRpcError(500, 'TIMEOUT'))).toBe(true);
    expect(isTransientRpcError(parseRpcError(503, 'Timeout'))).toBe(true);
    expect(isTransientRpcError(parseRpcError(400, 'FILE_REFERENCE_EXPIRED'))).toBe(false);
  });
});
