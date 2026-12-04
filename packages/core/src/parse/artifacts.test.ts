import { describe, expect, it } from 'vitest';
import type { SbomDocument } from '../model/document';
import { parseDocument } from './parser';

/**
 * Artifact statements (TR-03183-2 5.2.2, 5.2.4, 5.2.5; appendix 8.2 tables
 * 9, 11, 12): what a component states about its deployable form and its
 * source code. Kept apart from the element's own checksums, so the version
 * diff, the delivery acceptance and the OCM binding keep reading what the
 * component itself states.
 */

const parse = (fileName: string, text: string) => parseDocument({ fileName, text, sha1: 'd'.repeat(40), byteSize: text.length });
const artifactsOf = (document: SbomDocument | null, name: string) => document!.elements.find((e) => e.name === name)!.artifacts;
const H1 = 'a'.repeat(128);
const H2 = 'b'.repeat(128);
const MARKER = 'software_additionalPurpose field is used to indicate the properties of BSI TR-03183-2';

describe('artifact statements in SPDX 3', () => {
  const B = 'https://acme.example';
  const ci = '_:ci';
  const head = [
    { type: 'CreationInfo', '@id': ci, specVersion: '3.0.1', created: '2026-12-01T10:00:00Z' },
    { type: 'SpdxDocument', spdxId: `${B}/doc`, creationInfo: ci, name: 'doc', rootElement: [`${B}/pkg/app`] },
    { type: 'software_Package', spdxId: `${B}/pkg/app`, creationInfo: ci, name: 'app', software_packageVersion: '1.0.0' },
  ];
  const rel = (name: string, from: string, relationshipType: string, to: string[]) => ({
    type: 'Relationship',
    spdxId: `${B}/rel/${name}`,
    creationInfo: ci,
    from,
    relationshipType,
    to,
  });
  const spdx3 = (nodes: unknown[]) => JSON.stringify({ '@context': 'https://spdx.org/rdf/3.0.1/spdx-context.jsonld', '@graph': [...head, ...nodes] });

  it('reads the distribution artifact: its hash, its purposes with the TR marker, and its binaryArtifact reference', () => {
    const { document, diagnostics } = parse(
      'a.spdx3.json',
      spdx3([
        {
          type: 'software_File',
          spdxId: `${B}/file/dist`,
          creationInfo: ci,
          name: 'app-1.0.0.tar.gz',
          verifiedUsing: [{ type: 'Hash', algorithm: 'sha512', hashValue: H1 }],
          software_additionalPurpose: ['archive', 'container'],
          comment: MARKER,
          externalRef: [{ type: 'ExternalRef', externalRefType: 'binaryArtifact', locator: ['https://downloads.acme.example/app-1.0.0.tar.gz'] }],
        },
        rel('dist', `${B}/pkg/app`, 'hasDistributionArtifact', [`${B}/file/dist`]),
      ]),
    );
    expect(artifactsOf(document, 'app')).toEqual([
      {
        role: 'distribution',
        spdxId: `${B}/file/dist`,
        name: 'app-1.0.0.tar.gz',
        locators: ['https://downloads.acme.example/app-1.0.0.tar.gz'],
        checksums: [{ algorithm: 'SHA512', value: H1 }],
        purposes: ['archive', 'container'],
        marked: true,
      },
    ]);
    // The component's own checksums stay what it states itself.
    expect(document!.elements.find((e) => e.name === 'app')!.checksums).toBeUndefined();
    expect(diagnostics.map((d) => d.code)).not.toContain('SPDX3_SCHEMA_NONSTANDARD_TERM');
  });

  it('reads the source artifact a source element generates, and nothing from other generates', () => {
    const { document } = parse(
      'a.spdx3.json',
      spdx3([
        {
          type: 'software_File',
          spdxId: `${B}/file/src`,
          creationInfo: ci,
          name: 'app-1.0.0-src.tar.gz',
          software_primaryPurpose: 'source',
          verifiedUsing: [{ type: 'Hash', algorithm: 'sha512', hashValue: H2 }],
          externalRef: [{ type: 'ExternalRef', externalRefType: 'sourceArtifact', locator: ['https://git.acme.example/app.tar.gz'] }],
        },
        { type: 'software_Package', spdxId: `${B}/pkg/builder`, creationInfo: ci, name: 'builder', software_packageVersion: '9' },
        rel('src', `${B}/file/src`, 'generates', [`${B}/pkg/app`]),
        rel('built', `${B}/pkg/builder`, 'generates', [`${B}/pkg/app`]),
      ]),
    );
    expect(artifactsOf(document, 'app')).toEqual([
      {
        role: 'source',
        spdxId: `${B}/file/src`,
        name: 'app-1.0.0-src.tar.gz',
        locators: ['https://git.acme.example/app.tar.gz'],
        checksums: [{ algorithm: 'SHA512', value: H2 }],
      },
    ]);
  });

  it('reads the TR spellings: a binaryArtifact property, the SourceArtifact type and the abstract class, and names them', () => {
    const { document, diagnostics } = parse(
      'a.spdx3.json',
      spdx3([
        { type: 'software_File', spdxId: `${B}/file/dist`, creationInfo: ci, name: 'app.bin', binaryArtifact: 'https://downloads.acme.example/app.bin' },
        {
          type: 'software_SoftwareArtifact',
          spdxId: `${B}/src`,
          creationInfo: ci,
          software_primaryPurpose: 'source',
          verifiedUsing: [{ type: 'Hash', algorithm: 'sha512', hashValue: H2 }],
          externalRef: [{ type: 'ExternalRef', externalRefType: 'SourceArtifact', locator: 'https://git.acme.example/app.tar.gz' }],
        },
        { type: 'software_SoftwareArtifact', spdxId: `${B}/loose`, creationInfo: ci, name: 'loose' },
        rel('dist', `${B}/pkg/app`, 'hasDistributionArtifact', [`${B}/file/dist`]),
        rel('src', `${B}/src`, 'generates', [`${B}/pkg/app`]),
      ]),
    );
    expect(artifactsOf(document, 'app')).toEqual([
      { role: 'distribution', spdxId: `${B}/file/dist`, name: 'app.bin', locators: ['https://downloads.acme.example/app.bin'] },
      { role: 'source', spdxId: `${B}/src`, locators: ['https://git.acme.example/app.tar.gz'], checksums: [{ algorithm: 'SHA512', value: H2 }] },
    ]);
    // The abstract class never becomes a component of its own.
    expect(document!.elements.map((e) => e.name)).toEqual(['app', 'app.bin']);
    const terms = diagnostics.find((d) => d.code === 'SPDX3_SCHEMA_NONSTANDARD_TERM')?.message ?? '';
    expect(terms).toContain('binaryArtifact');
    expect(terms).toContain('SourceArtifact');
    expect(diagnostics.find((d) => d.code === 'SPDX3_SCHEMA_ABSTRACT_TYPE')?.message).toContain('1 read as an artifact, 1 not read');
  });

  it('reads every distribution artifact up to a bound, and says when it stopped', () => {
    const files = Array.from({ length: 20 }, (_, i) => ({ type: 'software_File', spdxId: `${B}/file/${i}`, creationInfo: ci, name: `part-${i}` }));
    const { document, diagnostics } = parse(
      'a.spdx3.json',
      spdx3([...files, rel('dist', `${B}/pkg/app`, 'hasDistributionArtifact', files.map((f) => f.spdxId))]),
    );
    expect(artifactsOf(document, 'app')).toHaveLength(16);
    expect(diagnostics.find((d) => d.code === 'SPDX3_ARTIFACTS_CAPPED')).toBeDefined();
  });
});

describe('artifact statements in CycloneDX', () => {
  const bom = (references: unknown[]) =>
    JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      metadata: { component: { type: 'application', 'bom-ref': 'app', name: 'app', version: '1.0.0', externalReferences: references } },
    });

  it('reads distribution and source-distribution references, with or without url, and nothing else', () => {
    const { document } = parse(
      'a.cdx.json',
      bom([
        { type: 'distribution', url: 'https://downloads.acme.example/app.bin', hashes: [{ alg: 'SHA-512', content: H1 }] },
        { type: 'distribution', hashes: [{ alg: 'SHA-256', content: 'c'.repeat(64) }] },
        { type: 'source-distribution', url: 'https://git.acme.example/app.tar.gz', hashes: [{ alg: 'SHA-512', content: H2 }] },
        { type: 'rfc-9116', url: 'https://acme.example/.well-known/security.txt' },
        { type: 'vcs', url: 'https://git.acme.example/app.git' },
      ]),
    );
    expect(artifactsOf(document, 'app')).toEqual([
      { role: 'distribution', locators: ['https://downloads.acme.example/app.bin'], checksums: [{ algorithm: 'SHA512', value: H1 }] },
      { role: 'distribution', checksums: [{ algorithm: 'SHA256', value: 'c'.repeat(64) }] },
      { role: 'source', locators: ['https://git.acme.example/app.tar.gz'], checksums: [{ algorithm: 'SHA512', value: H2 }] },
    ]);
    expect(document!.elements[0]!.checksums).toBeUndefined();
  });

  it('keeps a bounded number of hashes per reference, and says when it stopped', () => {
    const hashes = Array.from({ length: 70 }, (_, i) => ({ alg: 'SHA-256', content: i.toString(16).padStart(64, '0') }));
    const { document, diagnostics } = parse('a.cdx.json', bom([{ type: 'distribution', hashes }]));
    expect(artifactsOf(document, 'app')![0]!.checksums).toHaveLength(64);
    expect(diagnostics.find((d) => d.code === 'CDX_ARTIFACTS_CAPPED')).toBeDefined();
  });

  it('does not read a value longer than any digest as an artifact hash', () => {
    const { document, diagnostics } = parse(
      'a.cdx.json',
      bom([{ type: 'distribution', hashes: [{ alg: 'SHA-512', content: H1 }, { alg: 'SHA-512', content: 'f'.repeat(2000) }] }]),
    );
    expect(artifactsOf(document, 'app')![0]!.checksums).toEqual([{ algorithm: 'SHA512', value: H1 }]);
    expect(diagnostics.find((d) => d.code === 'CDX_ARTIFACTS_CAPPED')).toBeDefined();
  });
});
