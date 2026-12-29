/** gzip_packed#3072cfa1 payload decompression via the platform's DecompressionStream. */
export async function gunzip(data: Uint8Array): Promise<Uint8Array> {
  const source = new Response(data.buffer as ArrayBuffer);
  const stream = source.body!.pipeThrough(new DecompressionStream('gzip'));
  const buf = await new Response(stream).arrayBuffer();
  return new Uint8Array(buf);
}
