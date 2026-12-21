import { describe, expect, it } from 'vitest';
import { loadFixture } from '../../test-fixtures';
import { bundleFromDescriptor, bundleFromDescriptors } from './bundle';

/**
 * How a bare component descriptor reads into the bundle model: identity,
 * provider, labels, repository contexts, signatures, artifacts with their
 * identity and digest, references, for the v2 schema and best-effort for
 * v3alpha1. A descriptor nobody can name is refused, never opened as a
 * delivery of nothing.
 */

async function cvOf(fixture: string) {
  const { bundle, diagnostics } = await bundleFromDescriptor(fixture.split('/').pop()!, loadFixture(fixture));
  expect(diagnostics).toEqual([]);
  expect(bundle!.componentVersions).toHaveLength(1);
  return bundle!.componentVersions[0]!;
}

describe('a v2 descriptor', () => {
  it('reads a provider with labels that the ocm CLI wrote as a JSON string as that provider', async () => {
    const text = [
      'meta:',
      '  schemaVersion: v2',
      'component:',
      '  name: acme.org/labelled',
      '  version: 1.0.0',
      `  provider: '{"name":"ACME","labels":[{"name":"acme.org/team","value":"platform","signing":true}]}'`,
      '  componentReferences: []',
      '  resources: []',
      '  sources: []',
    ].join('\n');
    const { bundle } = await bundleFromDescriptor('labelled.yaml', text);
    expect(bundle!.componentVersions[0]!.provider).toEqual({
      name: 'ACME',
      labels: [{ name: 'acme.org/team', value: 'platform', signing: true }],
    });
    const plain = await bundleFromDescriptor('plain.yaml', text.replace(/ {2}provider: .*/, "  provider: '{not json'"));
    expect(plain.bundle!.componentVersions[0]!.provider).toEqual({ name: '{not json' });
  });

  it('reads the identity, provider, creation time, labels, contexts and signatures', async () => {
    const cv = await cvOf('ocm/cd-v2.yaml');
    expect(cv).toMatchObject({
      id: 'acme.org/webstack@2.1.0',
      schemaVersion: 'v2',
      provider: { name: 'ACME Corp' },
      creationTime: '2026-06-01T10:00:00Z',
    });
    expect(cv.labels).toEqual([
      { name: 'acme.org/release-train', value: 'spring-2026', signing: true },
      { name: 'acme.org/build', value: { pipeline: 'web-ci', run: 4711 } },
    ]);
    expect(cv.repositoryContexts).toEqual([{ type: 'OCIRegistry', baseUrl: 'registry.example.org/acme' }]);
    expect(cv.signatures).toHaveLength(1);
    expect(cv.signatures![0]).toMatchObject({
      name: 'acme-release-signature',
      algorithm: 'RSASSA-PKCS1-V1_5',
      mediaType: 'application/vnd.ocm.signature.rsa',
      issuer: 'CN=acme-release',
      digest: { hashAlgorithm: 'SHA-256', normalisationAlgorithm: 'jsonNormalisation/v3' },
    });
    expect(cv.diagnostics).toEqual([]);
  });

  it('reads each artifact with its type, relation, identity, access, digest and labels', async () => {
    const cv = await cvOf('ocm/cd-v2.yaml');
    expect(cv.resources.map((r) => [r.name, r.type, r.access?.type, r.transport])).toEqual([
      ['gateway-image', 'ociImage', 'ociArtifact', 'external'],
      ['deploy-chart', 'helmChart', 'localBlob', 'broken'],
      ['webstack-sbom', 'sbom', 'localBlob', 'broken'],
      ['telemetry-bundle', 'blob', 's3', 'external'],
    ]);
    const gateway = cv.resources[0]!;
    expect(gateway).toMatchObject({
      role: 'resource',
      relation: 'local',
      extraIdentity: { architecture: 'amd64' },
      digest: { hashAlgorithm: 'SHA-256', normalisationAlgorithm: 'ociArtifactDigest/v1' },
      location: expect.stringContaining('registry.example.org/acme/gateway'),
    });
    expect(gateway.labels?.[0]).toMatchObject({ name: 'acme.org/scan-status', value: 'passed' });
    expect(cv.sources).toHaveLength(1);
    expect(cv.sources[0]).toMatchObject({ name: 'webstack-src', role: 'source' });
    expect(cv.sources[0]!.access?.raw.repoUrl).toBe('https://example.org/acme/webstack');
  });

  it('reads references with the digest recorded for them, and keeps the component node verbatim', async () => {
    const cv = await cvOf('ocm/cd-v2.yaml');
    expect(cv.references).toEqual([
      expect.objectContaining({
        name: 'identity',
        componentName: 'acme.org/identity',
        version: '1.4.2',
        digest: expect.objectContaining({ normalisationAlgorithm: 'jsonNormalisation/v3' }),
      }),
      expect.objectContaining({ name: 'runtime', componentName: 'acme.org/runtime', version: '3.0.0' }),
    ]);
    const component = cv.raw.component as Record<string, unknown>;
    expect(component.resources).toBeDefined();
    expect(component.labels).toBeDefined();
  });
});

describe('a v3alpha1 descriptor', () => {
  it('reads the metadata and spec shape, with a best-effort note', async () => {
    const cv = await cvOf('ocm/cd-v3alpha1.yaml');
    expect(cv).toMatchObject({ id: 'acme.org/webstack@2.1.0', provider: { name: 'ACME Corp' } });
    expect(cv.references).toEqual([
      expect.objectContaining({ componentName: 'acme.org/identity', version: '1.4.2' }),
    ]);
    expect(cv.resources.some((r) => r.name === 'gateway-image')).toBe(true);
    expect(cv.diagnostics.map((d) => d.code)).toContain('OCM_V3ALPHA1');
  });
});

describe('a descriptor without a name and version', () => {
  const broken = loadFixture('negative/ocm-broken.yaml');

  it('is refused on its own', async () => {
    const { bundle, diagnostics } = await bundleFromDescriptor('ocm-broken.yaml', broken);
    expect(bundle).toBeNull();
    expect(diagnostics.map((d) => d.code)).toEqual(['OCM_CD_MALFORMED']);
  });

  it('is left out of several, which open without it', async () => {
    const { bundle, diagnostics } = await bundleFromDescriptors('folder', [
      { fileName: 'ocm-broken.yaml', text: broken },
      { fileName: 'cd-v2.yaml', text: loadFixture('ocm/cd-v2.yaml') },
    ]);
    expect(bundle!.componentVersions.map((cv) => cv.id)).toEqual(['acme.org/webstack@2.1.0']);
    expect(diagnostics.map((d) => d.code)).toEqual(['OCM_CD_MALFORMED']);
    const alone = await bundleFromDescriptors('folder', [{ fileName: 'ocm-broken.yaml', text: broken }]);
    expect(alone.bundle).toBeNull();
    expect(alone.diagnostics.map((d) => d.code)).toEqual(['OCM_CD_MALFORMED']);
  });
});
