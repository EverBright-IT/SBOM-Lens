import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
// @ts-expect-error - plain-JS test/fixture helper without type declarations
import { writeTar } from '../../../scripts/tar-writer.mjs';
import { gunzipBudget, GUNZIP_MAX_BYTES } from '../../util/binary';
import { bufferSource } from '../../util/bytesource';
import { walkOcmDelivery } from './archive';
import { inspectBlob } from './blob';
import { extractDeliveryBlob } from './extract';
import { cd as descriptorText, ctfOf } from './test-ctf';

/**
 * Unpacking with a budget for the output. A few kilobytes of gzip unpack to
 * gigabytes; the walker runs in a worker that dies with them, and the user
 * sees nothing. So a compressed delivery unpacks only up to a budget set by
 * its own size, each compressed blob up to a fixed size, and all blobs of a
 * delivery together up to a total. Small numbers stand in for the real ones.
 */

const MIB = 1024 * 1024;

async function gzipOf(bytes: Uint8Array): Promise<Uint8Array> {
  const stream = new Blob([new Uint8Array(bytes)]).stream().pipeThrough(new CompressionStream('gzip'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

const sha256 = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');

describe('a compressed delivery', () => {
  it('that unpacks past its budget is refused once, without an exception', async () => {
    const bomb = await gzipOf(new Uint8Array(8 * MIB));
    expect(bomb.byteLength).toBeLessThan(64 * 1024);
    const walk = await walkOcmDelivery('bomb.tgz', bufferSource(bomb), { gunzipMaxBytes: MIB });
    expect(walk.diagnostics.filter((d) => d.code === 'GZIP_TOO_LARGE')).toHaveLength(1);
    expect(walk.diagnostics.filter((d) => d.code === 'GZIP_TOO_LARGE')[0]!.message).toContain('1 MB');
    expect(walk.diagnostics.filter((d) => d.severity === 'error')).toHaveLength(1);
    expect(walk.cds).toEqual([]);
  });

  it('within its budget reads as before', async () => {
    const tgz = await gzipOf(ctfOf([descriptorText('acme.org/a', '1.0.0', []), descriptorText('acme.org/b', '2.0.0', [])]));
    const walk = await walkOcmDelivery('delivery.tgz', bufferSource(tgz));
    expect(walk.compressed).toBe(true);
    expect(walk.layout).toBe('ctf');
    expect(walk.cds).toHaveLength(2);
    expect(walk.diagnostics.filter((d) => d.severity !== 'info')).toEqual([]);
  });

  it('gets a budget from its own size, with a floor and the old ceiling', () => {
    expect(gunzipBudget(1024)).toBe(256 * MIB); // floor: small archives of text unpack many times over
    expect(gunzipBudget(4 * MIB)).toBe(800 * MIB); // 200 times the compressed size
    expect(gunzipBudget(GUNZIP_MAX_BYTES)).toBe(GUNZIP_MAX_BYTES); // never past what one buffer holds
  });

  it('is refused the same way when a blob is pulled back out of it', async () => {
    const bomb = await gzipOf(new Uint8Array(8 * MIB));
    const result = await extractDeliveryBlob(bufferSource(bomb), 'sha256:abc', undefined, { gunzipMaxBytes: MIB });
    expect(result).toEqual({ ok: false, reason: 'too-large' });
  });
});

describe('a compressed blob', () => {
  it('past the per-blob limit stays packed: a preview of the stored bytes, nothing unpacked kept', async () => {
    const stored = await gzipOf(new Uint8Array(4 * MIB));
    const inspection = await inspectBlob(stored, 'application/gzip', { gunzipMaxBytes: MIB });
    expect(inspection.info.compressed).toBe(true);
    expect(inspection.info.kind).toBe('binary');
    expect(inspection.info.previews?.[0]?.name).toMatch(/^first \d+ bytes$/);
    expect(inspection.subjects.uncompressed).toBeUndefined();
    expect(inspection.unpackLimited).toBe(true);

    const within = await inspectBlob(stored, 'application/gzip', { gunzipMaxBytes: 8 * MIB });
    expect(within.subjects.uncompressed?.byteLength).toBe(4 * MIB);
    expect(within.unpackLimited).toBeUndefined();
  });

  /** A component archive whose resources are gzip blobs of `size` bytes each. */
  async function archiveOfPackedBlobs(count: number, size: number, sbomAt?: number) {
    const blobs: { name: string; bytes: Uint8Array }[] = [];
    const resources: string[] = [];
    for (let i = 0; i < count; i++) {
      // Text that still unpacks to `size` bytes, different per blob.
      const stored = await gzipOf(new TextEncoder().encode(`blob ${i}\n`.padEnd(size, '.')));
      const hex = sha256(stored);
      blobs.push({ name: `blobs/sha256.${hex}`, bytes: stored });
      resources.push(
        `    - name: packed-${i}`,
        '      version: 1.0.0',
        `      type: ${i === sbomAt ? 'sbom' : 'blob'}`,
        '      relation: local',
        '      access:',
        '        type: localBlob',
        `        localReference: sha256.${hex}`,
        `        mediaType: ${i === sbomAt ? 'application/spdx+json' : 'application/gzip'}`,
        '      digest:',
        '        hashAlgorithm: SHA-256',
        '        normalisationAlgorithm: genericBlobDigest/v1',
        `        value: "${hex}"`,
      );
    }
    const cd = [
      'meta:',
      '  schemaVersion: v2',
      'component:',
      '  name: acme.org/packed',
      '  version: 1.0.0',
      '  provider: ACME',
      '  componentReferences: []',
      '  sources: []',
      '  resources:',
      ...resources,
    ].join('\n');
    return new Uint8Array(writeTar([{ name: 'component-descriptor.yaml', bytes: cd }, ...blobs]));
  }

  it('is unpacked only while the delivery has budget left, and the walk says how many stayed packed', async () => {
    const archive = await archiveOfPackedBlobs(3, MIB);
    const walk = await walkOcmDelivery('packed.tar', bufferSource(archive), { blobGunzipBudget: 2.5 * MIB });
    expect(walk.cds).toHaveLength(1);
    const infos = [...walk.cds[0]!.blobInfos.values()];
    expect(infos.map((info) => info.kind)).toEqual(['text', 'text', 'binary']);
    // Stored bytes decide the digest, packed or not: every verdict is real.
    expect(infos.map((info) => info.digestCheck)).toEqual(['match', 'match', 'match']);
    const left = walk.diagnostics.filter((d) => d.code === 'OCM_BLOBS_NOT_UNPACKED');
    expect(left).toHaveLength(1);
    expect(left[0]!.message).toContain('1 compressed blob');

    const roomy = await walkOcmDelivery('packed.tar', bufferSource(archive));
    expect([...roomy.cds[0]!.blobInfos.values()].map((info) => info.kind)).toEqual(['text', 'text', 'text']);
    expect(roomy.diagnostics.filter((d) => d.code === 'OCM_BLOBS_NOT_UNPACKED')).toEqual([]);
  });

  it('that is an SBOM past its unpack limit is reported, not loaded', async () => {
    const archive = await archiveOfPackedBlobs(1, 2 * MIB, 0);
    const walk = await walkOcmDelivery('packed.tar', bufferSource(archive), { blobGunzipBudget: MIB, sbomGunzipMaxBytes: MIB });
    expect(walk.extracted).toEqual([]);
    const reported = walk.diagnostics.filter((d) => d.code === 'OCM_SBOM_UNREADABLE');
    expect(reported).toHaveLength(1);
    expect(reported[0]!.message).toContain('1 MB');
  });
});
