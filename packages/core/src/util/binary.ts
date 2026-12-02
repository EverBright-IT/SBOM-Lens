import type { ByteSource } from './bytesource';

/**
 * Container sniffing and decompression for delivery archives. Detection is
 * magic-byte based — file names prove nothing here either.
 */

export type ContainerKind = 'gzip' | 'tar' | 'zip' | 'binary' | 'text';

const NUL_SCAN_LIMIT = 8192;

export function sniffContainer(bytes: Uint8Array): ContainerKind {
  if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) return 'gzip';
  if (bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04) {
    return 'zip';
  }
  if (looksLikeTar(bytes)) return 'tar';
  const limit = Math.min(bytes.length, NUL_SCAN_LIMIT);
  for (let i = 0; i < limit; i++) {
    if (bytes[i] === 0) return 'binary';
  }
  return 'text';
}

function looksLikeTar(bytes: Uint8Array): boolean {
  if (bytes.length < 263) return false;
  // POSIX ustar magic at offset 257: "ustar\0" or GNU "ustar  ".
  const magic = String.fromCharCode(...bytes.subarray(257, 262));
  return magic === 'ustar';
}

/**
 * Decompression bomb guard: a tiny gzip stream can expand without bound, and
 * it does so HERE — the tar reader downstream only creates zero-copy views.
 * The ceiling is sized to what a browser can hold as one buffer anyway; a
 * delivery larger than this must ship as plain .tar (which streams).
 */
export const GUNZIP_MAX_BYTES = 2 * 1024 * 1024 * 1024;

/**
 * What a compressed delivery of `compressedSize` bytes may unpack to. The
 * fixed ceiling alone lets two megabytes of gzip claim two gigabytes, and
 * the worker dies before the ceiling is reached. Real deliveries carry
 * blobs that are compressed already and barely shrink again, so the budget
 * follows the input: 200 times its size, never under 256 MiB (a small
 * archive of text unpacks many times over) and never over the ceiling.
 */
const GUNZIP_RATIO_MAX = 200;
const GUNZIP_FLOOR_BYTES = 256 * 1024 * 1024;

export function gunzipBudget(compressedSize: number): number {
  return Math.min(GUNZIP_MAX_BYTES, Math.max(GUNZIP_FLOOR_BYTES, GUNZIP_RATIO_MAX * compressedSize));
}

export class GunzipLimitError extends Error {
  constructor(limit: number) {
    super(`Decompressed size exceeds ${formatLimit(limit)}.`);
    this.name = 'GunzipLimitError';
  }
}

function formatLimit(bytes: number): string {
  const gib = bytes / (1024 * 1024 * 1024);
  return gib >= 1 ? `${Number(gib.toFixed(1))} GiB` : `${Math.round(bytes / (1024 * 1024))} MB`;
}

/** Single-member gzip (what tgz tooling writes). Node ≥18 and all browsers. */
export async function gunzip(bytes: Uint8Array, maxBytes = GUNZIP_MAX_BYTES): Promise<Uint8Array> {
  // Fresh ArrayBuffer-backed copy: subarray views and SharedArrayBuffer-typed
  // inputs are not valid BlobParts under the DOM lib.
  const copy = new Uint8Array(bytes);
  const stream = new Blob([copy]).stream().pipeThrough(new DecompressionStream('gzip'));
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new GunzipLimitError(maxBytes);
    }
    chunks.push(value);
  }
  // Near the cap the single output buffer can exceed what this engine will
  // allocate; the user's remedy is the same as for the cap itself, so it
  // reports as the same honest error instead of "not a valid gzip stream".
  let out: Uint8Array;
  try {
    out = new Uint8Array(total);
  } catch {
    throw new GunzipLimitError(maxBytes);
  }
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

const READ_CHUNK = 4 * 1024 * 1024;
const FOLD_BYTES = 16 * 1024 * 1024;

/**
 * A gzip stream unpacked into a Blob, read from and written to in pieces:
 * neither the compressed input nor the output ever exists as one buffer
 * here, and nothing is copied together at the end. Throws GunzipLimitError
 * once the output passes `maxBytes`; the pieces read so far are dropped.
 */
export async function gunzipToBlob(source: ByteSource, maxBytes: number): Promise<Blob> {
  let offset = 0;
  const input = new ReadableStream<Uint8Array<ArrayBuffer>>({
    async pull(controller) {
      const chunk = offset < source.size ? await source.read(offset, Math.min(READ_CHUNK, source.size - offset)) : null;
      if (!chunk || chunk.byteLength === 0) {
        controller.close();
        return;
      }
      offset += chunk.byteLength;
      controller.enqueue(new Uint8Array(chunk)); // a copy the stream may keep
    },
  });
  const reader = input.pipeThrough(new DecompressionStream('gzip')).getReader();
  let blob = new Blob([]);
  let pending: Uint8Array<ArrayBuffer>[] = [];
  let pendingBytes = 0;
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new GunzipLimitError(maxBytes);
    }
    pending.push(value as Uint8Array<ArrayBuffer>);
    pendingBytes += value.byteLength;
    if (pendingBytes >= FOLD_BYTES) {
      blob = new Blob([blob, ...pending]);
      pending = [];
      pendingBytes = 0;
    }
  }
  return new Blob([blob, ...pending]);
}

