export function streamDownload(
  firstPart: ReadableStream<Uint8Array>,
  start: number,
  length: number,
  partSize: number,
  download: (offset: number, length: number) => Promise<Response>,
): ReadableStream<Uint8Array> {
  const { readable, writable } = new FixedLengthStream(length);

  async function writeParts(): Promise<void> {
    await firstPart.pipeTo(writable, { preventClose: true });
    const end = start + length;
    for (let offset = start + partSize; offset < end; offset += partSize) {
      const part = await download(offset, Math.min(partSize, end - offset));
      if (!part.ok || !part.body) {
        await part.body?.cancel();
        throw new Error(`download part failed with HTTP ${part.status}`);
      }
      await part.body.pipeTo(writable, { preventClose: true });
    }
    await writable.close();
  }

  void writeParts().catch((error: unknown) => writable.abort(error).catch(() => undefined));
  return readable;
}
