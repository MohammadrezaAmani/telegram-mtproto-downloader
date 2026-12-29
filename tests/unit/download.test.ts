import { expect, test, vi } from 'vitest';
import { streamDownload } from '../../src/http/download';

test('streams consecutive download parts from a nonzero starting offset', async () => {
  const file = 'abcdefghijklmnopqrstuvwxyz';
  const part = (offset: number, length: number) => new Response(file.slice(offset, offset + length));
  const download = vi.fn(async (offset: number, length: number) => part(offset, length));
  const result = streamDownload(part(4, 5).body!, 4, 12, 5, download);

  await expect(new Response(result).text()).resolves.toBe(file.slice(4, 16));
  expect(download.mock.calls).toEqual([[9, 5], [14, 2]]);
});

test('fails the stream if a later download part fails', async () => {
  const first = new Response('123').body!;
  const result = streamDownload(first, 0, 6, 3, async () => new Response('unavailable', { status: 502 }));
  await expect(new Response(result).arrayBuffer()).rejects.toThrow('download part failed');
});
