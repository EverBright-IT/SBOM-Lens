import { describe, expect, it } from 'vitest';
import type { SbomDocument, SbomElement } from '../../model/document';
import { loadFixture, loadedFromText } from '../../test-fixtures';
import { parseDocument } from '../parser';
import { parseCdxJson } from './json';
import { COUNTRY_MAX, ENTITIES_PER_LIST } from './limits';

/**
 * What a CycloneDX BOM states about origin: the country in the address of a
 * component's supplier and manufacturer (1.6+ organizationalEntity.address,
 * "the country name or the two-letter ISO 3166-1 country code"), and the
 * supplier of the described component in metadata.supplier. Read verbatim,
 * only together with the name of the same organization, never derived.
 */

function parse(extra: Record<string, unknown>): SbomDocument {
  const text = JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, ...extra });
  const { document } = parseDocument({ fileName: 'origin.cdx.json', text, sha1: 'b'.repeat(40), byteSize: text.length });
  if (!document) throw new Error('no document');
  return document;
}

function byName(doc: SbomDocument, name: string): SbomElement {
  const element = doc.elements.find((e) => e.name === name);
  if (!element) throw new Error(`no element ${name}`);
  return element;
}

const fixture = (name: string) => loadedFromText(name, loadFixture(`cdx/${name}`)).document;

describe('origin statements in CycloneDX', () => {
  it('reads the supplier country as the BOM writes it, a code or a name', () => {
    const doc = fixture('origin.cdx.json');
    expect(byName(doc, 'ecme-auth')).toMatchObject({ supplier: 'ECME Software GmbH', supplierCountry: 'AT' });
    expect(byName(doc, 'acme-ui-kit')).toMatchObject({ supplier: 'ACME Corp', supplierCountry: 'Germany' });
    expect(byName(doc, 'log-shipper')).toMatchObject({ supplier: 'ECME Data Inc.', supplierCountry: 'US' });
    expect(byName(doc, 'json-tools').supplier).toBe('Acme Corp');
    expect(byName(doc, 'json-tools').supplierCountry).toBeUndefined();
  });

  it('reads the manufacturer country with the originator, and nothing for authors or a publisher', () => {
    const doc = fixture('origin.cdx.json');
    const pdf = byName(doc, 'pdf-render');
    expect(pdf).toMatchObject({ originator: 'ECME Labs AG (oss@ecme-labs.example)', originatorCountry: 'CH' });
    expect(pdf.supplier).toBeUndefined();
    expect(pdf.supplierCountry).toBeUndefined();
    const cache = byName(doc, 'tiny-cache');
    expect(cache).toMatchObject({ supplier: 'ECME Maintainers', originator: 'R. Example (r@ecme.example)' });
    expect(cache.supplierCountry).toBeUndefined();
    expect(cache.originatorCountry).toBeUndefined();
  });

  it('gives the described component the supplier metadata.supplier names when it states none of its own', () => {
    const doc = fixture('origin.cdx.json');
    expect(byName(doc, 'acme-portal')).toMatchObject({ supplier: 'ACME Corp', supplierCountry: 'DE' });
    expect(doc.describedSupplier).toEqual({ name: 'ACME Corp', country: 'DE' });
  });

  it("keeps the described component's own supplier over metadata.supplier, and metadata.supplier over a publisher", () => {
    const own = parse({
      metadata: {
        supplier: { name: 'Meta Supplier', address: { country: 'FR' } },
        component: { type: 'application', name: 'app', supplier: { name: 'Own Supplier' }, publisher: 'Publisher' },
      },
    });
    expect(byName(own, 'app').supplier).toBe('Own Supplier');
    expect(byName(own, 'app').supplierCountry).toBeUndefined();
    expect(own.describedSupplier).toEqual({ name: 'Meta Supplier', country: 'FR' });

    const meta = parse({
      metadata: { supplier: { name: 'Meta Supplier' }, component: { type: 'application', name: 'app', publisher: 'Publisher' } },
    });
    expect(byName(meta, 'app').supplier).toBe('Meta Supplier');
  });

  it('never hands metadata.supplier to a component that is not the described one', () => {
    const doc = parse({
      metadata: { supplier: { name: 'Meta Supplier', address: { country: 'FR' } } },
      components: [{ type: 'library', name: 'lib' }],
    });
    expect(byName(doc, 'lib').supplier).toBeUndefined();
    expect(doc.describedSupplier).toEqual({ name: 'Meta Supplier', country: 'FR' });
  });

  it('reads no country without the name of the organization it belongs to', () => {
    const doc = parse({
      metadata: { supplier: { address: { country: 'DE' } } },
      components: [
        { type: 'library', name: 'a', supplier: { address: { country: 'DE' } }, publisher: 'Pub' },
        { type: 'library', name: 'b', manufacturer: { address: { country: 'DE' } } },
      ],
    });
    expect(byName(doc, 'a')).toMatchObject({ supplier: 'Pub' });
    expect(byName(doc, 'a').supplierCountry).toBeUndefined();
    expect(byName(doc, 'b').originator).toBeUndefined();
    expect(byName(doc, 'b').originatorCountry).toBeUndefined();
    expect(doc.describedSupplier).toBeUndefined();
  });

  it('trims surrounding whitespace, ignores an empty or non-string country and never maps one', () => {
    const doc = parse({
      components: [
        { type: 'library', name: 'a', supplier: { name: 'A', address: { country: '  de \n' } } },
        { type: 'library', name: 'b', supplier: { name: 'B', address: { country: '   ' } } },
        { type: 'library', name: 'c', supplier: { name: 'C', address: { country: 49 } } },
        { type: 'library', name: 'd', supplier: { name: 'D', address: 'DE' } },
        { type: 'library', name: 'e', supplier: { name: 'E', address: { country: 'DE-BY' } } },
      ],
    });
    expect(byName(doc, 'a').supplierCountry).toBe('de');
    for (const name of ['b', 'c', 'd']) expect(byName(doc, name).supplierCountry, name).toBeUndefined();
    expect(byName(doc, 'e').supplierCountry).toBe('DE-BY');
    expect(doc.diagnostics.map((d) => d.code)).not.toContain('CDX_COUNTRY_CAPPED');
  });

  it('reads own keys only', () => {
    // JSON.parse never yields inherited keys; objects built here do.
    const inheritedAddress = Object.create({ address: { country: 'YY' } }) as Record<string, unknown>;
    inheritedAddress.name = 'Inherited address';
    const inheritedCountry = { name: 'Inherited country', address: Object.create({ country: 'XX' }) as Record<string, unknown> };
    const root = {
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      components: [
        { type: 'library', name: 'p', supplier: inheritedAddress },
        { type: 'library', name: 'q', supplier: inheritedCountry },
      ],
    };
    const { document } = parseCdxJson({ fileName: 'own.cdx.json', text: '', sha1: 'c'.repeat(40), byteSize: 0 }, root, 'json');
    expect(byName(document!, 'p').supplier).toBe('Inherited address');
    expect(byName(document!, 'p').supplierCountry).toBeUndefined();
    expect(byName(document!, 'q').supplierCountry).toBeUndefined();
  });

  it('joins the distinct countries of a manufacturer list in order', () => {
    const doc = parse({
      components: [
        {
          type: 'library',
          name: 'm',
          manufacturer: [
            { name: 'A', address: { country: 'DE' } },
            { name: 'B', address: { country: 'AT' } },
            { name: 'C', address: { country: 'DE' } },
            { address: { country: 'FR' } },
          ],
        },
      ],
    });
    expect(byName(doc, 'm')).toMatchObject({ originator: 'A, B, C', originatorCountry: 'DE, AT' });
  });

  it('bounds a country and a manufacturer list, and says so', () => {
    const long = 'X'.repeat(COUNTRY_MAX + 1);
    const many = Array.from({ length: ENTITIES_PER_LIST + 3 }, (_, i) => ({ name: `M${i}`, address: { country: `C${i}` } }));
    const doc = parse({
      components: [
        { type: 'library', name: 'long', supplier: { name: 'L', address: { country: long } } },
        { type: 'library', name: 'edge', supplier: { name: 'E', address: { country: 'Y'.repeat(COUNTRY_MAX) } } },
        { type: 'library', name: 'many', manufacturer: many },
      ],
    });
    expect(byName(doc, 'long').supplier).toBe('L');
    expect(byName(doc, 'long').supplierCountry).toBeUndefined();
    expect(byName(doc, 'edge').supplierCountry).toHaveLength(COUNTRY_MAX);
    expect(byName(doc, 'many').originatorCountry?.split(', ')).toHaveLength(ENTITIES_PER_LIST);
    const capped = doc.diagnostics.filter((d) => d.code === 'CDX_COUNTRY_CAPPED');
    expect(capped).toHaveLength(1);
    expect(capped[0]!.severity).toBe('warning');
    expect(capped[0]!.message).toContain('Source tab');
    // Only the length can cut a country now: a list reads no more organizations than countries.
    expect(capped[0]!.message).not.toContain('distinct countries');
    expect(doc.diagnostics.map((d) => d.code)).toContain('CDX_MANUFACTURERS_CAPPED');
  });

  it('copies no address of the BOM manufacturer into a field', () => {
    const doc = fixture('origin.cdx.json');
    expect(doc.creators).toEqual(['Tool: acme-sbom-gen-1.4.0', 'Organization: ACME Corp (sbom@acme.example)']);
    expect(JSON.stringify({ ...doc, elements: [], diagnostics: [] })).not.toContain('Berlin');
  });

  it('reads the same origin statements from the XML twin', () => {
    const json = fixture('origin.cdx.json');
    const xml = fixture('origin.cdx.xml');
    const facts = (doc: SbomDocument) =>
      doc.elements.map((e) => ({
        name: e.name,
        kind: e.kind,
        supplier: e.supplier,
        supplierCountry: e.supplierCountry,
        originator: e.originator,
        originatorCountry: e.originatorCountry,
      }));
    expect(facts(xml)).toEqual(facts(json));
    expect(xml.describedSupplier).toEqual(json.describedSupplier);
  });

  it('keeps the whole address in the raw node of the XML twin', () => {
    const xml = fixture('origin.cdx.xml');
    const raw = byName(xml, 'log-shipper').raw;
    expect(raw.kind).toBe('json');
    expect(raw.kind === 'json' ? raw.value.supplier : undefined).toEqual({
      name: 'ECME Data Inc.',
      address: { country: 'US', region: 'CA' },
    });
  });
});

describe('the organization a country belongs to', () => {
  it('reads no country for NONE, NOASSERTION or a bare prefix behind "Organization: "', () => {
    const doc = parse({
      components: ['Organization: NONE', 'Organization: NOASSERTION', 'Organization: '].map((name, i) => ({
        type: 'library',
        name: `p${i}`,
        supplier: { name, address: { country: 'CN' } },
      })),
    });
    for (const element of doc.elements) expect(element.supplierCountry, element.supplier).toBeUndefined();
  });

  it('says when only the BOM\'s own manufacturer list was cut', () => {
    const makers = Array.from({ length: 20 }, (_, i) => ({ name: `Maker ${i}` }));
    const doc = parse({ metadata: { manufacturer: makers }, components: [{ type: 'library', name: 'lib' }] });
    expect(doc.creators.filter((c) => c.startsWith('Organization: '))).toHaveLength(16);
    expect(doc.diagnostics.map((d) => d.code)).toContain('CDX_MANUFACTURERS_CAPPED');
  });

  it('reads no country for a blank, NONE or NOASSERTION name', () => {
    const doc = parse({
      components: [
        { type: 'library', name: 'blank', supplier: { name: '   ', address: { country: 'CN' } } },
        { type: 'library', name: 'noassertion', supplier: { name: 'NOASSERTION', address: { country: 'RU' } } },
        { type: 'library', name: 'none', supplier: { name: 'NONE', address: { country: 'BR' } } },
        { type: 'library', name: 'maker', manufacturer: { name: ' ', address: { country: 'KP' } } },
      ],
    });
    for (const name of ['blank', 'noassertion', 'none']) expect(byName(doc, name).supplierCountry, name).toBeUndefined();
    expect(byName(doc, 'maker').originatorCountry).toBeUndefined();
  });

  it('reads the first 16 organizations of a manufacturer list, their countries only, and says it stopped', () => {
    const makers = Array.from({ length: 20 }, (_, i) => ({ name: `Maker ${i}`, address: { country: `C${i}` } }));
    const doc = parse({ components: [{ type: 'library', name: 'lib', manufacturer: makers }] });
    const lib = byName(doc, 'lib');
    expect(lib.originator).toBe(Array.from({ length: 16 }, (_, i) => `Maker ${i}`).join(', '));
    expect(lib.originatorCountry?.split(', ')).toEqual(Array.from({ length: 16 }, (_, i) => `C${i}`));
    expect(doc.diagnostics.map((d) => d.code)).toContain('CDX_MANUFACTURERS_CAPPED');

    // A country stated only by an organization past the bound is not read.
    const late = Array.from({ length: 20 }, (_, i) => (i === 18 ? { name: 'Late', address: { country: 'XX' } } : { name: `Maker ${i}` }));
    expect(byName(parse({ components: [{ type: 'library', name: 'lib', manufacturer: late }] }), 'lib').originatorCountry).toBeUndefined();

    const sixteen = parse({ components: [{ type: 'library', name: 'lib', manufacturer: makers.slice(0, 16) }] });
    expect(sixteen.diagnostics.map((d) => d.code)).not.toContain('CDX_MANUFACTURERS_CAPPED');
    // The BOM's own manufacturer list names its creators within the same bound.
    const creators = parse({ metadata: { manufacturer: makers } }).creators.filter((c) => c.startsWith('Organization: '));
    expect(creators).toHaveLength(16);
  });
});
