/**
 * Incremental (streaming) FIPS 180-4 SHA-256 implementation.
 *
 * Why a streaming implementation?
 *   1. Digital forensic evidence files can be very large. Instead of loading an
 *      entire file into RAM, we read it sequentially via File.slice() chunks
 *      and feed each chunk into update().
 *   2. It matches Python's hashlib.sha256() byte-for-byte, handles 0-byte empty
 *      files accurately, and works consistently across secure and iframe contexts.
 */

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export class IncrementalSha256 {
  private h0 = 0x6a09e667;
  private h1 = 0xbb67ae85;
  private h2 = 0x3c6ef372;
  private h3 = 0xa54ff53a;
  private h4 = 0x510e527f;
  private h5 = 0x9b05688c;
  private h6 = 0x1f83d9ab;
  private h7 = 0x5be0cd19;

  private readonly block = new Uint8Array(64);
  private readonly w = new Uint32Array(64);
  private blockOffset = 0;
  private totalBytes = 0;
  private finalized = false;

  update(chunk: Uint8Array): this {
    if (this.finalized) {
      throw new Error('Cannot update a finalized SHA-256 hasher.');
    }

    let offset = 0;
    const len = chunk.length;
    this.totalBytes += len;

    while (offset < len) {
      const space = 64 - this.blockOffset;
      const take = Math.min(space, len - offset);
      this.block.set(chunk.subarray(offset, offset + take), this.blockOffset);
      this.blockOffset += take;
      offset += take;

      if (this.blockOffset === 64) {
        this.compress(this.block);
        this.blockOffset = 0;
      }
    }

    return this;
  }

  digestHex(): string {
    if (this.finalized) {
      throw new Error('SHA-256 hasher already finalized.');
    }
    this.finalized = true;

    const totalBits = this.totalBytes * 8;
    const highBits = Math.floor(totalBits / 0x100000000);
    const lowBits = totalBits >>> 0;

    // Append 0x80 padding byte
    this.block[this.blockOffset++] = 0x80;

    // If insufficient space for 8-byte length field, compress and zero a fresh block
    if (this.blockOffset > 56) {
      this.block.fill(0, this.blockOffset, 64);
      this.compress(this.block);
      this.blockOffset = 0;
    }

    this.block.fill(0, this.blockOffset, 56);

    const view = new DataView(this.block.buffer);
    view.setUint32(56, highBits >>> 0, false);
    view.setUint32(60, lowBits >>> 0, false);
    this.compress(this.block);

    return [
      this.h0,
      this.h1,
      this.h2,
      this.h3,
      this.h4,
      this.h5,
      this.h6,
      this.h7,
    ]
      .map((val) => (val >>> 0).toString(16).padStart(8, '0'))
      .join('');
  }

  private compress(block: Uint8Array): void {
    const view = new DataView(block.buffer, block.byteOffset, 64);
    const w = this.w;

    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(i * 4, false);
    }

    for (let i = 16; i < 64; i++) {
      const s0 =
        ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^
        ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^
        (w[i - 15] >>> 3);
      const s1 =
        ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^
        ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^
        (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = this.h0;
    let b = this.h1;
    let c = this.h2;
    let d = this.h3;
    let e = this.h4;
    let f = this.h5;
    let g = this.h6;
    let h = this.h7;

    for (let i = 0; i < 64; i++) {
      const S1 =
        ((e >>> 6) | (e << 26)) ^
        ((e >>> 11) | (e << 21)) ^
        ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 =
        ((a >>> 2) | (a << 30)) ^
        ((a >>> 13) | (a << 19)) ^
        ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    this.h0 = (this.h0 + a) >>> 0;
    this.h1 = (this.h1 + b) >>> 0;
    this.h2 = (this.h2 + c) >>> 0;
    this.h3 = (this.h3 + d) >>> 0;
    this.h4 = (this.h4 + e) >>> 0;
    this.h5 = (this.h5 + f) >>> 0;
    this.h6 = (this.h6 + g) >>> 0;
    this.h7 = (this.h7 + h) >>> 0;
  }
}

export interface ChunkHashResult {
  sha256: string;
  chunksProcessed: number;
  durationMs: number;
}

/**
 * Reads a File/Blob sequentially in fixed-size chunks (read-only) and computes
 * its SHA-256 digest without buffering the entire file in memory.
 */
export async function computeFileSha256Chunked(
  file: Blob,
  chunkSizeBytes = 1024 * 1024,
  onProgress?: (bytesRead: number, totalBytes: number) => void
): Promise<ChunkHashResult> {
  const start = performance.now();
  const hasher = new IncrementalSha256();
  const totalBytes = file.size;

  if (totalBytes === 0) {
    onProgress?.(0, 0);
    return {
      sha256: hasher.digestHex(),
      chunksProcessed: 0,
      durationMs: Math.max(0.1, performance.now() - start),
    };
  }

  let offset = 0;
  let chunksProcessed = 0;

  while (offset < totalBytes) {
    const end = Math.min(offset + chunkSizeBytes, totalBytes);
    const slice = file.slice(offset, end);
    const buffer = await slice.arrayBuffer();
    hasher.update(new Uint8Array(buffer));
    offset = end;
    chunksProcessed += 1;
    onProgress?.(offset, totalBytes);
  }

  return {
    sha256: hasher.digestHex(),
    chunksProcessed,
    durationMs: Math.max(0.1, performance.now() - start),
  };
}

/** Synchronous helper for short UTF-8 strings (used by verification tests). */
export function computeTextSha256(text: string): string {
  const encoder = new TextEncoder();
  const hasher = new IncrementalSha256();
  hasher.update(encoder.encode(text));
  return hasher.digestHex();
}

export const EMPTY_FILE_SHA256 =
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
