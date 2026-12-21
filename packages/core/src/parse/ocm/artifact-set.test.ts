import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
// @ts-expect-error — plain-JS test/fixture helper without type declarations
import { writeTar } from '../../../scripts/tar-writer.mjs';
import { acceptanceReport, digestSummary } from '../../ocm/report';
import { bufferSource } from '../../util/bytesource';
import { artifactSetDigest, readSourceSet } from './artifact-set';
import { checkDeclaredDigest, inspectBlob } from './blob';
import { readOcmBundle } from './bundle';
import { digestDeliveryBlob, extractDeliveryBlob } from './extract';

/**
 * Images stored as one artifact set, as the legacy ocm CLI writes them: an
 * OCI index file naming the main artifact, blobs by digest. The main
 * artifact of a multi-platform image is an index, and a matching index
 * vouches for nothing below it.
 */

const enc = (text: string) => new TextEncoder().encode(text);
const sha = (bytes: Uint8Array | string, algorithm = 'sha256') => createHash(algorithm).update(bytes).digest('hex');

async function gzipped(bytes: Uint8Array): Promise<Uint8Array> {
  const stream = new Blob([new Uint8Array(bytes)]).stream().pipeThrough(new CompressionStream('gzip'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

function platformImage(arch: string) {
  const layer = enc(`root filesystem for ${arch}\n`);
  const config = enc(JSON.stringify({ architecture: arch, os: 'linux' }));
  const manifest = enc(
    JSON.stringify({
      schemaVersion: 2,
      mediaType: 'application/vnd.oci.image.manifest.v1+json',
      config: { mediaType: 'application/vnd.oci.image.config.v1+json', digest: `sha256:${sha(config)}`, size: config.length },
      layers: [{ mediaType: 'application/vnd.oci.image.layer.v1.tar+gzip', digest: `sha256:${sha(layer)}`, size: layer.length }],
    }),
  );
  return { layer, config, manifest };
}

interface SetOptions {
  /** blobs/sha256.<hex> as the legacy CLI writes, or blobs/sha256/<hex> as an OCI image layout. */
  layout?: 'dot' | 'slash';
  annotation?: 'ocm' | 'gardener' | 'none';
  /** The arm64 layer: altered under its digest, or left out. */
  arm?: 'intact' | 'altered' | 'missing';
  /** A second top-level artifact in the set's index. */
  secondTopLevel?: boolean;
  /** Incompressible bytes in an extra file, to push the stored set past a load cap. */
  padding?: number;
}

/** Deterministic bytes that do not compress. */
function noise(size: number): Uint8Array {
  const out = new Uint8Array(size);
  for (let offset = 0, i = 0; offset < size; i++, offset += 32) {
    out.set(createHash('sha256').update(String(i)).digest().subarray(0, Math.min(32, size - offset)), offset);
  }
  return out;
}

/** A multi-platform image as an artifact set: the main artifact is an image index over amd64 and arm64. */
function multiPlatformSet(options: SetOptions = {}) {
  const amd = platformImage('amd64');
  const arm = platformImage('arm64');
  const imageIndex = enc(
    JSON.stringify({
      schemaVersion: 2,
      mediaType: 'application/vnd.oci.image.index.v1+json',
      manifests: [
        { mediaType: 'application/vnd.oci.image.manifest.v1+json', digest: `sha256:${sha(amd.manifest)}`, size: amd.manifest.length, platform: { os: 'linux', architecture: 'amd64' } },
        { mediaType: 'application/vnd.oci.image.manifest.v1+json', digest: `sha256:${sha(arm.manifest)}`, size: arm.manifest.length, platform: { os: 'linux', architecture: 'arm64' } },
      ],
    }),
  );
  const main = sha(imageIndex);
  const name = (bytes: Uint8Array) => (options.layout === 'slash' ? `blobs/sha256/${sha(bytes)}` : `blobs/sha256.${sha(bytes)}`);
  const blobs = [imageIndex, amd.manifest, amd.config, amd.layer, arm.manifest, arm.config].map((bytes) => ({ name: name(bytes), bytes }));
  if (options.arm !== 'missing') {
    blobs.push({ name: name(arm.layer), bytes: options.arm === 'altered' ? enc('a root filesystem nobody signed\n') : arm.layer });
  }
  const annotations =
    options.annotation === 'none'
      ? undefined
      : { [options.annotation === 'gardener' ? 'cloud.gardener.ocm/main' : 'software.ocm/main']: `sha256:${main}` };
  const index = JSON.stringify({
    schemaVersion: 2,
    mediaType: 'application/vnd.oci.image.index.v1+json',
    manifests: [
      { mediaType: 'application/vnd.oci.image.index.v1+json', digest: `sha256:${main}`, size: imageIndex.length, annotations: { 'org.opencontainers.image.ref.name': '1.0.0' } },
      ...(options.secondTopLevel
        ? [{ mediaType: 'application/vnd.oci.image.manifest.v1+json', digest: `sha256:${sha(amd.manifest)}`, size: amd.manifest.length }]
        : []),
    ],
    ...(annotations ? { annotations } : {}),
  });
  const tar = new Uint8Array(
    writeTar([
      { name: 'index.json', bytes: index },
      { name: 'oci-layout', bytes: '{"imageLayoutVersion":"1.0.0"}' },
      ...blobs,
      ...(options.padding ? [{ name: 'padding.bin', bytes: noise(options.padding) }] : []),
    ]),
  );
  return { tar, main, index, amdManifest: sha(amd.manifest) };
}

const ociDigest = (value: string) => ({ hashAlgorithm: 'SHA-256', normalisationAlgorithm: 'ociArtifactDigest/v1', value });

async function inMemoryVerdict(options: SetOptions = {}, value?: string) {
  const { tar, main } = multiPlatformSet(options);
  const { subjects, info } = await inspectBlob(await gzipped(tar), undefined);
  return { verdict: await checkDeclaredDigest(subjects, ociDigest(value ?? main)), subjects, info };
}

describe('artifact sets in memory (a blob the walk loaded)', () => {
  it('checks every manifest, config and layer below a multi-platform index', async () => {
    const { verdict, info } = await inMemoryVerdict();
    expect(verdict).toBe('match');
    expect(info.kind).toBe('oci-artifact');
    expect(info.oci!.layers).toHaveLength(2);
    expect(info.oci!.config).toBeUndefined(); // an index has a config per manifest
  });

  it('calls an altered layer of the second platform a mismatch, though the index matches', async () => {
    expect((await inMemoryVerdict({ arm: 'altered' })).verdict).toBe('mismatch');
  });

  it('cannot confirm a set that lacks a layer, and counts it', async () => {
    const { verdict, subjects } = await inMemoryVerdict({ arm: 'missing' });
    expect(verdict).toBe('unchecked');
    expect(subjects.artifactPartsMissing).toBe(1);
  });

  it('reads the OCI image layout spelling blobs/<alg>/<hex>', async () => {
    expect((await inMemoryVerdict({ layout: 'slash' })).verdict).toBe('match');
    expect((await inMemoryVerdict({ layout: 'slash', arm: 'altered' })).verdict).toBe('mismatch');
  });

  it('takes the main artifact from the legacy gardener annotation too', async () => {
    expect((await inMemoryVerdict({ annotation: 'gardener' })).verdict).toBe('match');
  });

  it('takes the only listed artifact without an annotation, and guesses none among several', async () => {
    expect((await inMemoryVerdict({ annotation: 'none' })).verdict).toBe('match');
    expect((await inMemoryVerdict({ annotation: 'none', secondTopLevel: true })).verdict).toBe('unchecked');
  });

  it('lets the annotation decide: a declaration naming another artifact of the set does not match', async () => {
    expect((await inMemoryVerdict({ secondTopLevel: true })).verdict).toBe('match');
    const { amdManifest } = multiPlatformSet({ secondTopLevel: true });
    expect((await inMemoryVerdict({ secondTopLevel: true }, amdManifest)).verdict).toBe('mismatch');
  });
});

describe('artifact sets with repeated entries', () => {
  /** The multi-platform set with extra tar entries appended under names it already has. */
  async function withRepeats(extra: (main: string) => { name: string; bytes: Uint8Array | string }[]) {
    const { tar, main } = multiPlatformSet();
    const appended = new Uint8Array(writeTar(extra(main)));
    // writeTar ends each archive with two zero blocks; the repeats go before them.
    const joined = new Uint8Array([...tar.subarray(0, tar.length - 1024), ...appended]);
    const { subjects } = await inspectBlob(await gzipped(joined), undefined);
    const inMemory = await checkDeclaredDigest(subjects, ociDigest(main));
    const found = await readSourceSet(bufferSource(await gzipped(joined)));
    const offSource = found ? await artifactSetDigest(found.set, found.parts, ociDigest(main)) : undefined;
    return { inMemory, offSource };
  }

  it('calls a second, different entry under the main artifact name a mismatch', async () => {
    const result = await withRepeats((main) => [{ name: `blobs/sha256.${main}`, bytes: '{"schemaVersion":2,"manifests":[]}' }]);
    expect(result).toEqual({ inMemory: 'mismatch', offSource: 'mismatch' });
  });

  it('names no main artifact when two index files differ', async () => {
    const result = await withRepeats(() => [{ name: 'index.json', bytes: JSON.stringify({ schemaVersion: 2, manifests: [] }) }]);
    expect(result).toEqual({ inMemory: 'unchecked', offSource: 'unchecked' });
  });

  it('accepts a repeated entry with the same bytes', async () => {
    const { index } = multiPlatformSet();
    const result = await withRepeats(() => [{ name: 'index.json', bytes: index }]);
    expect(result).toEqual({ inMemory: 'match', offSource: 'match' });
  });
});

describe('artifact sets read off a source (past the load cap)', () => {
  it('reads a gzip set in pieces with the same verdicts', async () => {
    for (const [arm, expected] of [
      ['intact', 'match'],
      ['altered', 'mismatch'],
      ['missing', 'unchecked'],
    ] as const) {
      const { tar, main } = multiPlatformSet({ arm });
      const found = await readSourceSet(bufferSource(await gzipped(tar)));
      expect(found?.compressed).toBe(true);
      expect(await artifactSetDigest(found!.set, found!.parts, ociDigest(main))).toBe(expected);
      expect(found!.parts.missing).toBe(arm === 'missing' ? 1 : 0);
    }
  });

  it('reads an uncompressed set, and nothing that is no set', async () => {
    const { tar, main } = multiPlatformSet();
    const found = await readSourceSet(bufferSource(tar));
    expect(found?.compressed).toBe(false);
    expect(await artifactSetDigest(found!.set, found!.parts, ociDigest(main))).toBe('match');

    expect(await readSourceSet(bufferSource(await gzipped(enc('just some text, compressed'))))).toBeUndefined();
    const plainTar = new Uint8Array(writeTar([{ name: 'readme.txt', bytes: 'no index here' }]));
    expect(await readSourceSet(bufferSource(plainTar))).toBeUndefined();
    const truncated = (await gzipped(tar)).subarray(0, 200);
    expect(await readSourceSet(bufferSource(truncated))).toBeUndefined();
  });

  it('leaves a SHA-512 layer too large to read whole unconfirmed', async () => {
    const big = new Uint8Array(5 * 1024 * 1024); // past the manifest cap: only SHA-256 streams
    const config = enc('{"os":"linux"}');
    const manifest = enc(
      JSON.stringify({
        schemaVersion: 2,
        config: { digest: `sha256:${sha(config)}`, size: config.length },
        layers: [{ digest: `sha512:${sha(big, 'sha512')}`, size: big.length }],
      }),
    );
    const tar = new Uint8Array(
      writeTar([
        { name: 'index.json', bytes: JSON.stringify({ schemaVersion: 2, manifests: [{ digest: `sha256:${sha(manifest)}`, size: manifest.length }] }) },
        { name: `blobs/sha256.${sha(manifest)}`, bytes: manifest },
        { name: `blobs/sha256.${sha(config)}`, bytes: config },
        { name: `blobs/sha512.${sha(big, 'sha512')}`, bytes: big },
      ]),
    );
    const found = await readSourceSet(bufferSource(await gzipped(tar)));
    expect(found!.parts.state).toBe('incomplete');
    expect(await artifactSetDigest(found!.set, found!.parts, ociDigest(sha(manifest)))).toBe('unchecked');
  });
});

/** A CTF whose one component version carries the given resources and blobs. */
function ctfWith(resources: string, blobs: { name: string; bytes: Uint8Array }[]): Uint8Array {
  const cd = `meta:
  schemaVersion: v2
component:
  name: acme.org/images
  version: 1.0.0
  provider: ACME Corp
  sources: []
  componentReferences: []
  resources:
${resources}`;
  const cdDigest = `sha256:${sha(cd)}`;
  const manifest = JSON.stringify({
    schemaVersion: 2,
    mediaType: 'application/vnd.oci.image.manifest.v1+json',
    config: { mediaType: 'application/vnd.ocm.software.component.config.v1+json', digest: `sha256:${'c'.repeat(64)}`, size: 2 },
    layers: [
      { mediaType: 'application/vnd.ocm.software.component-descriptor.v2+yaml', digest: cdDigest, size: cd.length },
      ...blobs.map((blob) => ({ mediaType: 'application/octet-stream', digest: blob.name.replace('blobs/', '').replace('.', ':'), size: blob.bytes.length })),
    ],
  });
  const manifestDigest = `sha256:${sha(manifest)}`;
  const index = JSON.stringify({
    schemaVersion: 1,
    artifacts: [{ repository: 'component-descriptors/acme.org/images', tag: '1.0.0', digest: manifestDigest }],
  });
  return new Uint8Array(
    writeTar([
      { name: 'artifact-index.json', bytes: index },
      { name: `blobs/${manifestDigest.replace(':', '.')}`, bytes: manifest },
      { name: `blobs/${cdDigest.replace(':', '.')}`, bytes: cd },
      ...blobs,
    ]),
  );
}

/** Blobs stay index-only (above 1 KB), descriptors and manifests load. */
const UNMATERIALIZED = { materializeEntryMax: 1024 };

async function setDelivery(options: SetOptions = {}) {
  // Padded past the load cap: the set is read in pieces, never whole.
  const { tar, main } = multiPlatformSet({ ...options, padding: 4096 });
  const stored = await gzipped(tar);
  const ref = `sha256:${sha(stored)}`;
  const resource = `    - name: multi-platform-image
      version: 1.0.0
      type: ociImage
      relation: local
      access:
        type: localBlob
        localReference: ${ref}
        mediaType: application/vnd.oci.image.index.v1+tar+gzip
      digest:
        hashAlgorithm: SHA-256
        normalisationAlgorithm: ociArtifactDigest/v1
        value: ${main}
`;
  return { ctf: ctfWith(resource, [{ name: `blobs/sha256.${sha(stored)}`, bytes: stored }]), ref, main, stored };
}

describe('artifact sets in a delivery', () => {
  it('judges a set past the load cap within the hash budget', async () => {
    const { ctf } = await setDelivery();
    const { bundle } = await readOcmBundle('images.ctf.tar', ctf, UNMATERIALIZED);
    const image = bundle!.componentVersions[0]!.resources[0]!;
    expect(image.transport).toBe('transported');
    expect(image.blob).toMatchObject({ kind: 'oci-artifact', compressed: true, digestCheck: 'match' });
    expect(image.blob!.oci!.layers).toHaveLength(2);
    expect(image.blob!.previews![0]!.text).toContain('"manifests"');
  });

  it('reports an altered layer as a mismatch and a missing one as a finding', async () => {
    const altered = await readOcmBundle('images.ctf.tar', (await setDelivery({ arm: 'altered' })).ctf, UNMATERIALIZED);
    const cv = altered.bundle!.componentVersions[0]!;
    expect(cv.resources[0]!.blob!.digestCheck).toBe('mismatch');
    expect(cv.diagnostics.some((d) => d.code === 'OCM_DIGEST_MISMATCH')).toBe(true);

    const missing = await readOcmBundle('images.ctf.tar', (await setDelivery({ arm: 'missing' })).ctf, UNMATERIALIZED);
    expect(missing.bundle!.componentVersions[0]!.resources[0]!.blob!.digestCheck).toBe('unchecked');
    const finding = missing.bundle!.componentVersions[0]!.diagnostics.find((d) => d.code === 'OCM_ARTIFACT_SET_INCOMPLETE');
    expect(finding?.message).toContain('"multi-platform-image": 1 blob(s)');
    const { markdown } = acceptanceReport({ bundle: missing.bundle!, toolVersion: '2.5.0-test', generatedAt: '2026-12-11T12:00:00Z' });
    expect(markdown).toContain('1 blob(s) the stored artifact set names are not in it');
  });

  it('defers a set past the budget and judges it on demand', async () => {
    const intact = await setDelivery();
    const { bundle } = await readOcmBundle('images.ctf.tar', intact.ctf, { ...UNMATERIALIZED, eagerHashBudget: 0 });
    expect(bundle!.componentVersions[0]!.resources[0]!.blob!.digestCheck).toBe('pending');
    expect(await digestDeliveryBlob(bufferSource(intact.ctf), intact.ref, ociDigest(intact.main))).toBe('match');

    const altered = await setDelivery({ arm: 'altered' });
    expect(await digestDeliveryBlob(bufferSource(altered.ctf), altered.ref, ociDigest(altered.main))).toBe('mismatch');
    const missing = await setDelivery({ arm: 'missing' });
    expect(await digestDeliveryBlob(bufferSource(missing.ctf), missing.ref, ociDigest(missing.main))).toBe('unchecked');
  });

  it('hands out a set only when it holds against its declaration', async () => {
    const intact = await setDelivery();
    const ok = await extractDeliveryBlob(bufferSource(intact.ctf), intact.ref, ociDigest(intact.main));
    expect(ok).toEqual({ ok: true, bytes: intact.stored });
    const altered = await setDelivery({ arm: 'altered' });
    expect(await extractDeliveryBlob(bufferSource(altered.ctf), altered.ref, ociDigest(altered.main))).toEqual({
      ok: false,
      reason: 'mismatch',
    });
  });
});

describe('access types and digest markers', () => {
  const payload = enc('legacy payload\n');
  const payloadSha = sha(payload);
  const generic = (value: string) => `      digest:
        hashAlgorithm: SHA-256
        normalisationAlgorithm: genericBlobDigest/v1
        value: ${value}
`;
  const resource = (name: string, access: string, digest = '') => `    - name: ${name}
      version: 1.0.0
      type: blob
      relation: local
      access:
${access}${digest}`;

  it('reads localOciBlob as a local blob, the reference in its digest field', async () => {
    const ctf = ctfWith(
      resource('legacy', `        type: localOciBlob\n        digest: sha256:${payloadSha}\n`, generic(payloadSha)) +
        resource('legacy-v1', `        type: localOciBlob/v1\n        digest: sha256:${payloadSha}\n`, generic(payloadSha)) +
        resource('legacy-gone', `        type: localOciBlob\n        digest: sha256:${'0'.repeat(64)}\n`),
      [{ name: `blobs/sha256.${payloadSha}`, bytes: payload }],
    );
    const { bundle } = await readOcmBundle('legacy.ctf.tar', ctf);
    const [legacy, legacyV1, gone] = bundle!.componentVersions[0]!.resources;
    expect(legacy!.transport).toBe('transported');
    expect(legacy!.blob!.digestCheck).toBe('match');
    expect(legacyV1!.transport).toBe('transported');
    expect(gone!.transport).toBe('broken');
    expect(bundle!.completeness.unknown).toBe(0);
  });

  it('reads access type none as no transport, not as an unknown access', async () => {
    const ctf = ctfWith(resource('described', '        type: none\n') + resource('described-too', '        type: None\n'), []);
    const { bundle } = await readOcmBundle('none.ctf.tar', ctf);
    expect(bundle!.componentVersions[0]!.resources.map((r) => r.transport)).toEqual(['none', 'none']);
    expect(bundle!.completeness.unknown).toBe(0);
  });

  it('names relativeOciReference as an access it does not resolve', async () => {
    const ctf = ctfWith(resource('relative', '        type: relativeOciReference\n        reference: acme.org/images/app:1.0.0\n'), []);
    const { bundle } = await readOcmBundle('relative.ctf.tar', ctf);
    const cv = bundle!.componentVersions[0]!;
    expect(cv.resources[0]!.transport).toBe('unknown');
    expect(cv.diagnostics.find((d) => d.code === 'OCM_ACCESS_RELATIVE_OCI_REFERENCE')?.message).toContain('"relative"');
  });

  it('treats NO-DIGEST and EXCLUDE-FROM-SIGNATURE as no digest: no verdict, nothing deferred', async () => {
    const big = new Uint8Array(4096).fill(1);
    const marker = `      digest:
        hashAlgorithm: NO-DIGEST
        normalisationAlgorithm: EXCLUDE-FROM-SIGNATURE
        value: NO-DIGEST
`;
    const ctf = ctfWith(resource('excluded', `        type: localBlob\n        localReference: sha256:${sha(big)}\n`, marker), [
      { name: `blobs/sha256.${sha(big)}`, bytes: big },
    ]);
    const { bundle } = await readOcmBundle('marked.ctf.tar', ctf, { ...UNMATERIALIZED, eagerHashBudget: 0 });
    const excluded = bundle!.componentVersions[0]!.resources[0]!;
    expect(excluded.transport).toBe('transported');
    expect(excluded.blob!.digestCheck).toBeUndefined();
    expect(bundle!.digestsDeferred).toBeUndefined();
    const summary = digestSummary(bundle!);
    expect(summary).toMatchObject({ noDigest: 1, unchecked: 0, pending: 0 });
    const { markdown, json } = acceptanceReport({ bundle: bundle!, toolVersion: '2.5.0-test', generatedAt: '2026-12-11T12:00:00Z' });
    expect(markdown).toContain('1 without a digest by design');
    expect((json.digests as { noDigest: number }).noDigest).toBe(1);
    expect(await digestDeliveryBlob(bufferSource(ctf), `sha256:${sha(big)}`, { hashAlgorithm: 'NO-DIGEST', normalisationAlgorithm: 'EXCLUDE-FROM-SIGNATURE', value: 'NO-DIGEST' })).toBeUndefined();
  });
});
