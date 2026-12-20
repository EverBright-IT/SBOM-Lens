import type { SbomDocument, SbomElement } from '@sbomlens/core';
import { SPDX23_DOCS, SPDX3_DOCS, cdxDocsFor } from '@sbomlens/core';
import { parseOcmComponentDescriptor, registerOcmParser } from '@sbomlens/core/ocm';
import { loadFixtureDocument, loadedFromText } from '@sbomlens/core/test-fixtures';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { docsFor, elementIdLabel } from './specDocs';

/**
 * Which field documentation a document gets. A wrong pick is a confidently
 * wrong tooltip: an SPDX text and link on a CycloneDX field, or the reverse.
 */

const fixture = (name: string): SbomDocument => loadFixtureDocument(name).document;

const urlsOf = (docs: ReturnType<typeof docsFor>): string[] =>
  [
    ...Object.values(docs.document),
    ...Object.values(docs.package),
    ...Object.values(docs.file),
    docs.relationshipType,
  ].flatMap((doc) => (doc?.specUrl ? [doc.specUrl] : []));

describe('docsFor', () => {
  it.each(['cdx/origin.cdx.json', 'cdx/origin.cdx.xml'])(
    'gives the CycloneDX BOM %s the CycloneDX 1.6 texts',
    (name) => {
      const doc = fixture(name);
      const docs = docsFor(doc);
      expect(docs).toBe(cdxDocsFor('CycloneDX-1.6'));
      const urls = urlsOf(docs);
      expect(urls.length).toBeGreaterThanOrEqual(20);
      for (const url of urls) expect(url).toMatch(/^https:\/\/cyclonedx\.org\/docs\/1\.6\/json\/#/);
    },
  );

  it("follows the BOM's own specVersion", () => {
    expect(docsFor(fixture('cdx/crypto.cdx.json'))).toBe(cdxDocsFor('CycloneDX-1.7'));
    const old = loadedFromText(
      'old.cdx.json',
      JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.4', components: [] }),
    );
    expect(docsFor(old.document).package.versionInfo?.specUrl).toBe(
      'https://cyclonedx.org/docs/1.4/json/#metadata_component_version',
    );
  });

  it('leaves SPDX 2.3 and SPDX 3 documents their own sets', () => {
    expect(docsFor(fixture('minimal.spdx.json'))).toBe(SPDX23_DOCS);
    expect(docsFor(fixture('minimal.spdx'))).toBe(SPDX23_DOCS);
    expect(docsFor(fixture('spdx3/webstack.spdx3.json'))).toBe(SPDX3_DOCS);
  });

  describe('in a build with deliveries', () => {
    afterEach(() => {
      vi.doUnmock('../../app/brand');
      vi.resetModules();
    });

    it('gives an OCM descriptor the OCM set and a BOM the CycloneDX one', async () => {
      registerOcmParser(parseOcmComponentDescriptor);
      const descriptor = fixture('ocm/cd-v2.yaml');
      expect(descriptor.spec.model).toBe('ocm');

      vi.resetModules();
      vi.doMock('../../app/brand', () => ({ HAS_DELIVERIES: true }));
      const flavored = await import('./specDocs');
      const { OCM_DOCS } = await import('@sbomlens/core/ocm');
      expect(flavored.docsFor(descriptor)).toBe(OCM_DOCS);
      expect(urlsOf(flavored.docsFor(fixture('cdx/origin.cdx.json')))).toEqual(
        urlsOf(cdxDocsFor('CycloneDX-1.6')),
      );
    });
  });
});

describe('elementIdLabel', () => {
  const label = (doc: SbomDocument, match: (element: SbomElement) => boolean): [string, string] => {
    const element = doc.elements.find(match)!;
    return [elementIdLabel(doc, element), element.spdxId];
  };

  it.each(['cdx/origin.cdx.json', 'cdx/origin.cdx.xml'])(
    'calls the id of a component in %s its bom-ref',
    (name) => {
      expect(label(fixture(name), (element) => element.name === 'ecme-auth')).toEqual([
        'bom-ref',
        'ecme-auth',
      ]);
    },
  );

  it('does not pass a generated id off as a bom-ref', () => {
    const { document } = loadedFromText(
      'ids.cdx.json',
      JSON.stringify({
        bomFormat: 'CycloneDX',
        specVersion: '1.6',
        components: [
          { type: 'library', name: 'no-ref' },
          { type: 'library', name: 'first', 'bom-ref': 'twice' },
          { type: 'library', name: 'second', 'bom-ref': 'twice' },
        ],
      }),
    );
    expect(label(document, (element) => element.name === 'no-ref')).toEqual([
      'Generated id',
      'SPDXRef-no-ref',
    ]);
    expect(label(document, (element) => element.name === 'first')).toEqual(['bom-ref', 'twice']);
    expect(label(document, (element) => element.name === 'second')).toEqual([
      'Generated id',
      'twice-2',
    ]);
  });

  it('keeps SPDXID for SPDX documents', () => {
    for (const name of ['minimal.spdx', 'minimal.spdx.json', 'spdx3/webstack.spdx3.json']) {
      expect(label(fixture(name), () => true)[0], name).toBe('SPDXID');
    }
  });
});
