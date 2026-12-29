// Optional overview of short PCM recordings. Only read the existing playback
// blob, never fetch a preview or decode an unbounded compressed stream.
export async function readWaveformPeaks(blob: Blob): Promise<Float32Array | null> {
  if (blob.size < 44 || blob.size > 8 * 1024 * 1024) return null;
  const view = new DataView(await blob.arrayBuffer());
  const tag = (i: number) => String.fromCharCode(
    view.getUint8(i), view.getUint8(i + 1), view.getUint8(i + 2), view.getUint8(i + 3),
  );
  if (tag(0) !== "RIFF" || tag(8) !== "WAVE") return null;
  const limit = view.getUint32(4, true) + 8;
  if (limit > view.byteLength) return null;

  let frameSize = 0;
  for (let offset = 12; offset + 8 <= limit;) {
    const kind = tag(offset);
    const size = view.getUint32(offset + 4, true);
    const start = offset + 8;
    const end = start + size;
    if (end > limit) return null;
    if (kind === "fmt ") {
      if (size < 16 || view.getUint16(start, true) !== 1 || view.getUint16(start + 14, true) !== 16) {
        return null;
      }
      const sampleRate = view.getUint32(start + 4, true);
      const byteRate = view.getUint32(start + 8, true);
      frameSize = view.getUint16(start + 2, true) * 2;
      if (
        !frameSize ||
        !sampleRate ||
        frameSize !== view.getUint16(start + 12, true) ||
        byteRate !== sampleRate * frameSize
      ) {
        return null;
      }
    } else if (kind === "data") {
      if (!frameSize || !size || size % frameSize) return null;
      const frames = size / frameSize;
      const peaks = new Float32Array(Math.min(400, frames));
      let pos = start;
      for (let i = 0; i < peaks.length; i++) {
        const next = start + Math.floor((i + 1) * frames / peaks.length) * frameSize;
        let peak = 0;
        // Maximum absolute sample across all channels in this time bin.
        for (; pos < next; pos += 2) peak = Math.max(peak, Math.abs(view.getInt16(pos, true)));
        peaks[i] = peak / 32768;
      }
      return peaks;
    }
    offset = end + (size % 2);
  }
  return null;
}
