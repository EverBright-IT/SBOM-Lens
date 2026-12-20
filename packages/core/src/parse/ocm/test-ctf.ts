// @ts-expect-error — plain-JS test/fixture helper without type declarations
import { writeTar } from '../../../scripts/tar-writer.mjs';

/**
 * Test support: build minimal flat-layout CTFs from descriptor texts.
 * Digest strings are lookup keys for the walk, not verified hashes, so
 * stable fakes keep the fixtures readable. Imported by tests only.
 */

export function ctfOf(cds: string[]): Uint8Array {
  const hex = (i: number, c: string) => c.repeat(63) + i.toString(16);
  const entries: { name: string; bytes: string }[] = [];
  const artifacts = cds.map((cd, i) => {
    const cdDigest = `sha256:${hex(i, 'a')}`;
    const manifestDigest = `sha256:${hex(i, 'b')}`;
    const manifest = JSON.stringify({
      schemaVersion: 2,
      mediaType: 'application/vnd.oci.image.manifest.v1+json',
      layers: [
        {
          mediaType: 'application/vnd.ocm.software.component-descriptor.v2+yaml',
          digest: cdDigest,
          size: cd.length,
        },
      ],
    });
    entries.push({ name: `blobs/${manifestDigest.replace(':', '.')}`, bytes: manifest });
    entries.push({ name: `blobs/${cdDigest.replace(':', '.')}`, bytes: cd });
    return { repository: `component-descriptors/cv-${i}`, tag: `${i}`, digest: manifestDigest };
  });
  const index = JSON.stringify({ schemaVersion: 1, artifacts });
  return new Uint8Array(writeTar([{ name: 'artifact-index.json', bytes: index }, ...entries]));
}

export function cd(name: string, version: string, refs: [string, string][], extra = ''): string {
  const references =
    refs.length === 0
      ? '  componentReferences: []\n'
      : `  componentReferences:\n${refs
          .map(([n, v]) => `    - name: ${n.split('/').pop()}\n      componentName: ${n}\n      version: ${v}\n`)
          .join('')}`;
  return `meta:\n  schemaVersion: v2\ncomponent:\n  name: ${name}\n  version: ${version}\n  provider: ACME Corp\n  sources: []\n  resources: []\n${references}${extra}`;
}

/**
 * A v2 descriptor as the legacy ocm CLI and Gardener's release tooling
 * write it: every key in alphabetical order, so `component:` opens the text
 * and `meta:` follows the last resource. `resources` external images pad it
 * past detect()'s 64 KiB head; `signatures` entries follow `meta:`.
 */
export function sortedCd(
  name: string,
  version: string,
  refs: [string, string][],
  { resources = 0, signatures = 0 }: { resources?: number; signatures?: number } = {},
): string {
  const lines = ['component:'];
  if (refs.length === 0) lines.push('  componentReferences: []');
  else lines.push('  componentReferences:');
  for (const [n, v] of refs) {
    lines.push(
      `  - componentName: ${n}`,
      '    extraIdentity: {}',
      `    name: ${n.split('/').pop()}`,
      `    version: ${v}`,
    );
  }
  lines.push(
    "  creationTime: '2026-12-07T13:57:39Z'",
    `  name: ${name}`,
    '  provider: ACME Corp',
    '  repositoryContexts:',
    '  - baseUrl: registry.example.org/releases',
    '    type: ociRegistry',
    resources === 0 ? '  resources: []' : '  resources:',
  );
  for (let i = 0; i < resources; i++) {
    lines.push(
      '  - access:',
      `      imageReference: registry.example.org/releases/acme/image-${i}:${version}`,
      '      type: ociRegistry',
      '    labels:',
      '    - name: acme.org/owner',
      `      value: team-${i}`,
      `    name: image-${i}`,
      '    relation: external',
      '    type: ociImage',
      `    version: ${version}`,
    );
  }
  lines.push(
    '  sources: []',
    `  version: ${version}`,
    'meta:',
    '  schemaVersion: v2',
    'nestedDigests: []',
  );
  lines.push(signatures === 0 ? 'signatures: []' : 'signatures:');
  for (let i = 0; i < signatures; i++) {
    lines.push(
      '- digest:',
      '    hashAlgorithm: SHA-256',
      '    normalisationAlgorithm: jsonNormalisation/v2',
      `    value: ${'ab'.repeat(32)}`,
      `  name: signer-${i}`,
      '  signature:',
      '    algorithm: RSASSA-PSS',
      '    mediaType: application/vnd.ocm.signature.rsa',
      `    value: ${'cd'.repeat(512)}`,
    );
  }
  return `${lines.join('\n')}\n`;
}
