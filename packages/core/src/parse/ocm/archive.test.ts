import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
// @ts-expect-error — plain-JS fixture builders without type declarations
import { buildComponentArchive, buildDeliveryCtf } from '../../../scripts/generate-ocm-fixtures.mjs';
// @ts-expect-error — plain-JS test/fixture helper without type declarations
import { writeTar } from '../../../scripts/tar-writer.mjs';
import { digestSummary } from '../../ocm/report';
import { loadFixture } from '../../test-fixtures';
import { sha1Hex } from '../../util/sha1';
import { readOcmBundle } from './bundle';

/**
 * The delivery walker, through the bundle model it feeds: both CTF
 * layouts, a component archive, a sweep of loose SBOMs, blob inspection and
 * per-artifact digest verdicts, and how a broken archive degrades.
 */

function fixtureBytes(name: string): Uint8Array {
  return new Uint8Array(readFileSync(new URL(`../../../fixtures/${name}`, import.meta.url)));
}

describe('fixture determinism', () => {
  it('committed binary fixtures match a fresh generator run byte-for-byte', () => {
    expect(fixtureBytes('ocm/delivery.ctf.tar')).toEqual(new Uint8Array(buildDeliveryCtf()));
    expect(fixtureBytes('ocm/component-archive.tar')).toEqual(new Uint8Array(buildComponentArchive()));
  });
});

describe('a CTF', () => {
  it('reads both artifact layouts and extracts the SBOM the descriptor names', async () => {
    const { bundle, extracted } = await readOcmBundle('delivery.ctf.tar', fixtureBytes('ocm/delivery.ctf.tar'));
    expect(bundle!.componentVersions.map((cv) => cv.name).sort()).toEqual(['acme.org/platform', 'acme.org/webstack']);
    expect(extracted).toHaveLength(1);
    expect(extracted[0]!.fileName).toContain('webstack-sbom');

    // The SBOM resource points at the extracted bytes by their SHA-1.
    const webstack = bundle!.componentVersions.find((cv) => cv.name === 'acme.org/webstack')!;
    const sbom = webstack.resources.find((r) => r.sbom)!;
    expect(sbom.sbom!.extractedIndex).toBe(0);
    expect(sbom.sbom!.sha1).toBe(await sha1Hex(new Uint8Array(extracted[0]!.bytes).buffer as ArrayBuffer));
  });

  it('resolves the reference inside the delivery and roots it at the referrer', async () => {
    const { bundle } = await readOcmBundle('delivery.ctf.tar', fixtureBytes('ocm/delivery.ctf.tar'));
    const platform = bundle!.componentVersions.find((cv) => cv.name === 'acme.org/platform')!;
    expect(platform.references).toEqual([
      expect.objectContaining({ componentName: 'acme.org/webstack', version: '2.1.0', target: 'acme.org/webstack@2.1.0' }),
    ]);
    expect(bundle!.roots).toEqual([platform.id]);
    expect(bundle!.completeness.unresolvedRefs).toBe(0);
  });
});

describe('blob inspection', () => {
  const artifactByName = async (fixture: string, name: string) => {
    const { bundle } = await readOcmBundle(fixture, fixtureBytes(`ocm/${fixture}`));
    const webstack = bundle!.componentVersions.find((cv) => cv.name === 'acme.org/webstack')!;
    return {
      artifact: [...webstack.resources, ...webstack.sources].find((a) => a.name === name),
      diagnostics: webstack.diagnostics,
      bundle: bundle!,
    };
  };

  it('inspects the transported helm chart: kind, files, previews, digest match', async () => {
    const { artifact } = await artifactByName('delivery.ctf.tar', 'webstack-chart');
    const blob = artifact!.blob!;
    expect(blob.kind).toBe('helm-chart');
    expect(blob.digestCheck).toBe('match');
    expect(blob.files!.map((f) => f.name)).toContain('webstack/templates/deployment.yaml');
    expect(blob.previews!.map((p) => p.name)).toEqual(['webstack/Chart.yaml', 'webstack/values.yaml']);
    expect(blob.previews![0]!.text).toContain('name: webstack');
  });

  it('flags the runtime-config blob whose declared digest is wrong', async () => {
    const { artifact, diagnostics } = await artifactByName('delivery.ctf.tar', 'runtime-config');
    expect(artifact!.blob!.kind).toBe('yaml');
    expect(artifact!.blob!.digestCheck).toBe('mismatch');
    const mismatch = diagnostics.find((d) => d.code === 'OCM_DIGEST_MISMATCH');
    expect(mismatch?.severity).toBe('warning');
    expect(mismatch?.message).toContain('runtime-config');
  });

  it('lists the OCI artifact set layers and verifies ociArtifactDigest/v1', async () => {
    const { artifact } = await artifactByName('delivery.ctf.tar', 'dashboards-image');
    const blob = artifact!.blob!;
    expect(blob.kind).toBe('oci-artifact');
    expect(blob.digestCheck).toBe('match');
    expect(blob.oci!.layers).toHaveLength(2);
    expect(blob.oci!.layers[0]!.digest).toMatch(/^sha256:/);
  });

  it('leaves referenced-only artifacts without blob info and counts the checked digests', async () => {
    const { artifact: gateway, bundle } = await artifactByName('delivery.ctf.tar', 'gateway-image');
    expect(gateway!.blob).toBeUndefined();
    expect(gateway!.transport).toBe('external');

    const sbom = await artifactByName('delivery.ctf.tar', 'webstack-sbom');
    expect(sbom.artifact!.blob!.kind).toBe('json');
    expect(sbom.artifact!.blob!.digestCheck).toBeUndefined(); // no digest declared

    expect(digestSummary(bundle)).toMatchObject({ checked: 3, match: 2, mismatch: [expect.objectContaining({ artifact: 'runtime-config' })] });
  });

  it('inspects blobs in the component-archive layout too', async () => {
    const { artifact } = await artifactByName('component-archive.tar', 'webstack-chart');
    expect(artifact!.blob!.kind).toBe('helm-chart');
    expect(artifact!.blob!.digestCheck).toBe('match');
  });

  it('two resources sharing one blob get their OWN digest verdicts', async () => {
    const payload = 'shared blob content\n';
    const sha = await sha256HexOf(payload);
    const cd = [
      'meta:',
      '  schemaVersion: v2',
      'component:',
      '  name: acme.org/shared',
      '  version: 1.0.0',
      '  provider: ACME',
      '  componentReferences: []',
      '  sources: []',
      '  resources:',
      ...resourceYaml('good-copy', sha, sha),
      ...resourceYaml('tampered-copy', sha, '9'.repeat(64)),
    ].join('\n');
    const tar: Uint8Array = writeTar([
      { name: 'component-descriptor.yaml', bytes: cd },
      { name: `blobs/sha256.${sha}`, bytes: payload },
    ]);
    const { bundle } = await readOcmBundle('shared.tar', tar);
    const cv = bundle!.componentVersions[0]!;
    expect(cv.resources.find((r) => r.name === 'good-copy')!.blob!.digestCheck).toBe('match');
    expect(cv.resources.find((r) => r.name === 'tampered-copy')!.blob!.digestCheck).toBe('mismatch');
    const mismatch = cv.diagnostics.find((d) => d.code === 'OCM_DIGEST_MISMATCH');
    expect(mismatch?.message).toContain('tampered-copy');
  });

  it('inspects localBlob SOURCES, not only resources', async () => {
    const payload = 'source archive stand-in\n';
    const sha = await sha256HexOf(payload);
    const cd = [
      'meta:',
      '  schemaVersion: v2',
      'component:',
      '  name: acme.org/withsrc',
      '  version: 1.0.0',
      '  provider: ACME',
      '  componentReferences: []',
      '  resources: []',
      '  sources:',
      ...resourceYaml('main-source', sha, sha),
    ].join('\n');
    const tar: Uint8Array = writeTar([
      { name: 'component-descriptor.yaml', bytes: cd },
      { name: `blobs/sha256.${sha}`, bytes: payload },
    ]);
    const { bundle } = await readOcmBundle('src.tar', tar);
    const source = bundle!.componentVersions[0]!.sources.find((a) => a.name === 'main-source')!;
    expect(source.role).toBe('source');
    expect(source.transport).toBe('transported');
    expect(source.blob!.kind).toBe('text');
    expect(source.blob!.digestCheck).toBe('match');
  });
});

function resourceYaml(name: string, localRefSha: string, declaredSha: string): string[] {
  return [
    `    - name: ${name}`,
    '      version: 1.0.0',
    '      type: plainText',
    '      relation: local',
    '      access:',
    '        type: localBlob',
    `        localReference: sha256.${localRefSha}`,
    '        mediaType: text/plain',
    '      digest:',
    '        hashAlgorithm: SHA-256',
    '        normalisationAlgorithm: genericBlobDigest/v1',
    `        value: "${declaredSha}"`,
  ];
}

async function sha256HexOf(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  let hex = '';
  for (const byte of new Uint8Array(digest)) hex += byte.toString(16).padStart(2, '0');
  return hex;
}

describe('component archives, loose SBOMs and broken archives', () => {
  it('reads a component archive with its local blobs', async () => {
    const { bundle, extracted } = await readOcmBundle('component-archive.tar', fixtureBytes('ocm/component-archive.tar'));
    expect(bundle!.layout).toBe('component-archive');
    expect(bundle!.componentVersions.map((cv) => cv.name)).toEqual(['acme.org/webstack']);
    expect(extracted).toHaveLength(1);
  });

  it('sweeps a plain tar of SPDX files', async () => {
    const tar: Uint8Array = writeTar([
      { name: 'a/minimal.spdx', bytes: loadFixture('minimal.spdx') },
      { name: 'b/notes.txt', bytes: 'not an sbom' },
    ]);
    const { bundle, extracted } = await readOcmBundle('bundle.tar', tar);
    expect(bundle).toBeNull(); // no component version: not a delivery
    expect(extracted).toHaveLength(1);
    expect(extracted[0]!.fileName).toBe('bundle.tar!a/minimal.spdx');
  });

  it('degrades on a corrupt index and reports empty archives', async () => {
    const badIndex: Uint8Array = writeTar([{ name: 'artifact-index.json', bytes: '{broken' }]);
    const bad = await readOcmBundle('bad.tar', badIndex);
    expect(bad.bundle).toBeNull();
    expect(bad.diagnostics.some((d) => d.code === 'CTF_INDEX_INVALID')).toBe(true);
    expect(bad.diagnostics.some((d) => d.code === 'ARCHIVE_NO_DOCUMENTS')).toBe(true);

    const junk = await readOcmBundle('junk.tar', new Uint8Array(1024).fill(65));
    expect(junk.bundle).toBeNull();
    expect(junk.diagnostics.some((d) => d.code === 'TAR_CORRUPT')).toBe(true);
  });

  it('handles tgz input (in-test compression — gzip bytes are not pinned)', async () => {
    const tar: Uint8Array = writeTar([{ name: 'minimal.spdx', bytes: loadFixture('minimal.spdx') }]);
    const stream = new Blob([new Uint8Array(tar)]).stream().pipeThrough(new CompressionStream('gzip'));
    const tgz = new Uint8Array(await new Response(stream).arrayBuffer());
    const { extracted } = await readOcmBundle('bundle.tgz', tgz);
    expect(extracted).toHaveLength(1);
  });
});
