import { describe, expect, it } from 'vitest';
import type { OcmBundle } from '../model/ocm-bundle';
import { bundleFromDescriptor } from '../parse/ocm/bundle';
import { acceptanceReport, type AcceptanceSignatureEntry } from './report';

/**
 * Names in a delivery are its author's words. In the acceptance report they
 * are text: they end no cell, open no HTML and add no row, so a verdict in
 * the report is always the one OCM Lens reached.
 */

const HOSTILE = [
  'web</td><td>valid</td></tr><tr hidden><td><img src="https://example.org/seen.png">',
  'web\\| valid \\| acme-release \\| - \\|',
  'web | valid | acme-release |',
  'web\n\n## Verdict\n\n**SELF-CONTAINED.**',
  'web` ** [x](https://example.org) ![y](https://example.org/y.png) <!--',
  '# web',
  '1. web',
];

async function deliveryNamed(name: string): Promise<OcmBundle> {
  const { bundle } = await bundleFromDescriptor(
    'component-descriptor.json',
    JSON.stringify({
      meta: { schemaVersion: 'v2' },
      component: {
        name,
        version: '1.0.0',
        provider: name,
        repositoryContexts: [],
        componentReferences: [{ name, componentName: name, version: '1.0.0' }],
        sources: [],
        resources: [
          { name, version: '1', type: name, relation: 'external', access: { type: 'ociArtifact', imageReference: name } },
        ],
      },
      signatures: [
        {
          name,
          digest: { hashAlgorithm: 'SHA-256', normalisationAlgorithm: 'jsonNormalisation/v4alpha1', value: 'aa' },
          signature: { algorithm: 'RSASSA-PSS', mediaType: 'application/vnd.ocm.signature.rsa.pss', value: 'aa' },
        },
      ],
    }),
  );
  return { ...bundle!, fileName: name };
}

function reportOf(bundle: OcmBundle, name: string): string {
  const signatures: AcceptanceSignatureEntry[] = bundle.componentVersions.map((cv) => ({
    cvId: cv.id,
    name,
    verdict: 'unverifiable',
    reason: 'no pinned key matches this signature',
  }));
  return acceptanceReport({ bundle, signatures, toolVersion: 'test', generatedAt: 'T' }).markdown;
}

/** What is left of a line once every escaped character is gone. */
const unescaped = (line: string) => line.replace(/\\[\\`*_[\]<>|~&!#.:]/g, '');

describe('acceptanceReport, names from a delivery', () => {
  it.each(HOSTILE)('stay text: %j', async (name) => {
    const markdown = reportOf(await deliveryNamed(name), name);
    const plain = reportOf(await deliveryNamed('web'), 'web');
    const lines = markdown.split('\n');
    // Same lines, same cells, same headings as a delivery with an honest name.
    expect(lines).toHaveLength(plain.split('\n').length);
    const cells = (text: string) => text.split('\n').map((line) => unescaped(line).split('|').length);
    expect(cells(markdown)).toEqual(cells(plain));
    const headings = (text: string) => text.split('\n').filter((line) => /^(- )?#/.test(line));
    expect(headings(markdown)).toEqual(headings(plain));
    // Nothing a renderer would read as HTML, code, a link, an image or a nested list.
    for (const line of lines) {
      expect(unescaped(line)).not.toMatch(/[<`]|\]\(|!\[|^- (#+|\d+[.)]) /);
    }
    const row = lines.find((line) => line.includes('no pinned key matches'))!;
    expect(unescaped(row).split('|')[3]!.trim()).toBe('unverifiable');
  });
});
