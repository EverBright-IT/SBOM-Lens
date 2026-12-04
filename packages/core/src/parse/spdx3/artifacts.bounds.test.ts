import { describe, expect, it, vi } from 'vitest';

// Counts how often the parser reads an artifact node: once per node and
// role, however many packages name it.
vi.mock('./terms', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./terms')>();
  return {
    ...actual,
    hasTrPurposeMarker: vi.fn(actual.hasTrPurposeMarker),
    isSourceArtifactNode: vi.fn(actual.isSourceArtifactNode),
    refLocators: vi.fn(actual.refLocators),
  };
});

import type { SbomDocument } from '../../model/document';
import { parseDocument } from '../parser';
import * as terms from './terms';

/**
 * The artifacts of SPDX 3 packages on input sized to cost: one artifact
 * node can be named by any number of packages and can carry any number of
 * hashes, locations and purposes. Each node is read once per role, its
 * lists are bounded, and every package that names it shares the result.
 */

const B = 'https://acme.example';
const ci = '_:ci';
const PACKAGES = 300;
const LIST = 100;
const MARKER = 'software_additionalPurpose field is used to indicate the properties of BSI TR-03183-2';
const hex = (seed: number) => seed.toString(16).padStart(8, '0').repeat(16);

function sharedArtifactDocument(): string {
  const packages = Array.from({ length: PACKAGES }, (_, i) => ({
    type: 'software_Package',
    spdxId: `${B}/pkg/${i}`,
    creationInfo: ci,
    name: `pkg-${i}`,
    software_packageVersion: '1.0.0',
  }));
  const hashes = Array.from({ length: LIST }, (_, i) => ({ type: 'Hash', algorithm: 'sha512', hashValue: hex(i) }));
  const urls = (kind: string) => Array.from({ length: LIST }, (_, i) => `https://downloads.acme.example/${kind}/${i}`);
  const graph = [
    { type: 'CreationInfo', '@id': ci, specVersion: '3.0.1', created: '2026-12-01T10:00:00Z' },
    { type: 'SpdxDocument', spdxId: `${B}/doc`, creationInfo: ci, name: 'doc', rootElement: [`${B}/pkg/0`] },
    ...packages,
    {
      type: 'software_File',
      spdxId: `${B}/file/shared`,
      creationInfo: ci,
      name: 'shared.tar.gz',
      verifiedUsing: [...hashes, { type: 'Hash', algorithm: 'sha512', hashValue: 'f'.repeat(2000) }],
      software_additionalPurpose: Array.from({ length: LIST }, (_, i) => `purpose-${i}`),
      comment: MARKER,
      externalRef: [{ type: 'ExternalRef', externalRefType: 'binaryArtifact', locator: urls('bin') }],
    },
    {
      type: 'software_File',
      spdxId: `${B}/file/source`,
      creationInfo: ci,
      name: 'shared-src.tar.gz',
      software_primaryPurpose: 'source',
      verifiedUsing: hashes,
      externalRef: [{ type: 'ExternalRef', externalRefType: 'sourceArtifact', locator: urls('src') }],
    },
    ...packages.map((pkg, i) => ({
      type: 'Relationship',
      spdxId: `${B}/rel/dist-${i}`,
      creationInfo: ci,
      from: pkg.spdxId,
      relationshipType: 'hasDistributionArtifact',
      to: [`${B}/file/shared`],
    })),
    {
      type: 'Relationship',
      spdxId: `${B}/rel/generates`,
      creationInfo: ci,
      from: `${B}/file/source`,
      relationshipType: 'generates',
      to: packages.map((pkg) => pkg.spdxId),
    },
  ];
  return JSON.stringify({ '@context': 'https://spdx.org/rdf/3.0.1/spdx-context.jsonld', '@graph': graph });
}

const artifactsOf = (document: SbomDocument, name: string) => document.elements.find((e) => e.name === name)!.artifacts!;

describe('SPDX 3 artifacts named by many packages', () => {
  it('reads each artifact node once per role and shares the statement', () => {
    vi.mocked(terms.hasTrPurposeMarker).mockClear();
    vi.mocked(terms.isSourceArtifactNode).mockClear();
    vi.mocked(terms.refLocators).mockClear();
    const text = sharedArtifactDocument();
    const { document } = parseDocument({ fileName: 'shared.spdx3.json', text, sha1: 'e'.repeat(40), byteSize: text.length });

    const first = artifactsOf(document!, 'pkg-0');
    const last = artifactsOf(document!, `pkg-${PACKAGES - 1}`);
    expect(first.map((a) => a.role)).toEqual(['distribution', 'source']);
    expect(last[0]).toBe(first[0]);
    expect(last[1]).toBe(first[1]);

    expect(vi.mocked(terms.hasTrPurposeMarker)).toHaveBeenCalledTimes(1);
    expect(vi.mocked(terms.isSourceArtifactNode)).toHaveBeenCalledTimes(1);
    expect(vi.mocked(terms.refLocators)).toHaveBeenCalledTimes(2);
  });

  it('bounds the hashes, locations and purposes of an artifact, and says so', () => {
    const text = sharedArtifactDocument();
    const { document } = parseDocument({ fileName: 'shared.spdx3.json', text, sha1: 'e'.repeat(40), byteSize: text.length });
    const [distribution, source] = artifactsOf(document!, 'pkg-0');

    expect(distribution!.checksums).toHaveLength(64);
    expect(distribution!.locators).toHaveLength(16);
    expect(distribution!.purposes).toHaveLength(16);
    expect(distribution!.marked).toBe(true);
    expect(source!.checksums).toHaveLength(64);
    expect(source!.locators).toHaveLength(16);
    // A value of 2000 characters is no digest; it is not read as one.
    expect(distribution!.checksums!.every((c) => c.value.length <= 1024)).toBe(true);
    expect(document!.diagnostics.map((d) => d.code)).toContain('SPDX3_ARTIFACTS_CAPPED');
  });
});

describe('the TR marker on a distribution artifact', () => {
  const marked = (comment: string) => terms.hasTrPurposeMarker({ comment });

  it('needs both names on one line, the purposes first, in any case', () => {
    expect(marked(MARKER)).toBe(true);
    expect(marked('SOFTWARE_ADDITIONALPURPOSE per tr-03183-2')).toBe(true);
    expect(marked('TR-03183-2 lists software_additionalPurpose')).toBe(false);
    expect(marked('software_additionalPurpose\nTR-03183-2')).toBe(false);
    expect(marked('no marker here')).toBe(false);
  });

  it('reads a long comment in one pass', { timeout: 20_000 }, () => {
    // About 2 MB that repeat the first name and never carry the second:
    // a backtracking pattern needs minutes for this, one pass milliseconds.
    expect(marked('software_additionalPurpose '.repeat(80_000))).toBe(false);
  });
});
