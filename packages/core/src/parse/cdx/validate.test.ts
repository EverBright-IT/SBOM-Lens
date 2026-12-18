import { describe, expect, it } from 'vitest';
import { loadFixture } from '../../test-fixtures';
import { parseDocument } from '../parser';
import { validateCdxStructure } from './validate';

/**
 * Spec lint (CDX_SCHEMA_*): one negative case per rule, plus the counter-proof
 * that the shipped CycloneDX fixture produces ZERO spec findings.
 */

/** A spec-clean 1.6 BOM, so each test breaks exactly one thing. */
function clean(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: 'urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79',
    version: 1,
    components: [{ 'bom-ref': 'pkg:npm/left-pad@1.0.0', type: 'library', name: 'left-pad', purl: 'pkg:npm/left-pad@1.0.0' }],
    ...overrides,
  };
}

function codes(root: Record<string, unknown>): string[] {
  return validateCdxStructure(root).map((d) => d.code);
}

describe('validateCdxStructure', () => {
  it('passes a clean BOM', () => {
    expect(codes(clean())).toEqual([]);
  });

  it('reports an unknown specVersion', () => {
    expect(codes(clean({ specVersion: '2.0' }))).toContain('CDX_SCHEMA_UNKNOWN_SPEC_VERSION');
  });

  it('accepts every known 1.x version', () => {
    for (const specVersion of ['1.4', '1.5', '1.6', '1.7']) {
      expect(codes(clean({ specVersion }))).toEqual([]);
    }
  });

  it('reports a serialNumber that is not a urn:uuid', () => {
    expect(codes(clean({ serialNumber: '3e671687-395b-41f5-a30f-a58921a69b79' }))).toContain('CDX_SCHEMA_BAD_SERIAL_NUMBER');
  });

  it('reports a version that is not a positive integer', () => {
    expect(codes(clean({ version: 0 }))).toContain('CDX_SCHEMA_BAD_VERSION');
    expect(codes(clean({ version: '1' }))).toContain('CDX_SCHEMA_BAD_VERSION');
  });

  it('reports a component type outside the vocabulary', () => {
    const root = clean({ components: [{ type: 'microservice', name: 'a' }] });
    expect(codes(root)).toContain('CDX_SCHEMA_BAD_COMPONENT_TYPE');
  });

  it('reports a duplicate bom-ref', () => {
    const root = clean({
      components: [
        { 'bom-ref': 'ref-1', type: 'library', name: 'a' },
        { 'bom-ref': 'ref-1', type: 'library', name: 'b' },
      ],
    });
    expect(codes(root)).toContain('CDX_SCHEMA_DUPLICATE_BOM_REF');
  });

  it('finds problems in nested assemblies too', () => {
    const root = clean({
      components: [
        { type: 'application', name: 'app', components: [{ type: 'nonsense', name: 'nested' }] },
      ],
    });
    expect(codes(root)).toContain('CDX_SCHEMA_BAD_COMPONENT_TYPE');
  });

  it('reports a hash whose length does not match its algorithm', () => {
    const root = clean({
      components: [{ type: 'library', name: 'a', hashes: [{ alg: 'SHA-256', content: 'abcd' }] }],
    });
    expect(codes(root)).toContain('CDX_SCHEMA_BAD_HASH');
  });

  it('accepts the CycloneDX spelling of hash algorithms', () => {
    const root = clean({
      components: [{ type: 'library', name: 'a', hashes: [{ alg: 'BLAKE2b-256', content: 'a'.repeat(64) }] }],
    });
    expect(codes(root)).toEqual([]);
  });

  it('reports a purl that is not a purl', () => {
    const root = clean({ components: [{ type: 'library', name: 'a', purl: 'npm/a@1.0.0' }] });
    expect(codes(root)).toContain('CDX_SCHEMA_BAD_PURL');
  });

  it('reports a malformed license expression', () => {
    const root = clean({ components: [{ type: 'library', name: 'a', licenses: [{ expression: 'MIT AND' }] }] });
    expect(codes(root)).toContain('CDX_SCHEMA_BAD_LICENSE_EXPRESSION');
  });

  it('reports a license carrying both id and name', () => {
    const root = clean({
      components: [{ type: 'library', name: 'a', licenses: [{ license: { id: 'MIT', name: 'MIT License' } }] }],
    });
    expect(codes(root)).toContain('CDX_SCHEMA_BAD_LICENSE_EXPRESSION');
  });

  it('checks the metadata component as well', () => {
    const root = clean({ metadata: { component: { type: 'wrong', name: 'product' } } });
    expect(codes(root)).toContain('CDX_SCHEMA_BAD_COMPONENT_TYPE');
  });

  it('keeps every finding a warning', () => {
    const found = validateCdxStructure(clean({ specVersion: '9.9', version: -1 }));
    expect(found.length).toBeGreaterThan(0);
    expect(found.every((d) => d.severity === 'warning')).toBe(true);
  });

  it('counter-proof: the shipped fixture produces no spec findings', () => {
    const root = JSON.parse(loadFixture('cdx/minimal.cdx.json')) as Record<string, unknown>;
    expect(validateCdxStructure(root)).toEqual([]);
  });
});

describe('CycloneDX lint depth', () => {
  it('stops where the parser stops and loads a BOM nested thousands of levels deep', () => {
    // The text is written level by level: JSON.stringify recurses on Node 22
    // and would overflow on this depth before the parser saw it.
    const levels = 3000;
    const leaf = JSON.stringify({ type: 'library', name: 'leaf', hashes: [{ alg: 'SHA-256', content: 'zz' }] });
    let nested = '';
    for (let level = levels - 1; level >= 0; level--) nested += `{"type":"library","name":"level-${level}","components":[`;
    nested += leaf + ']}'.repeat(levels);
    const head = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      metadata: { component: { type: 'application', name: 'app', version: '1.0.0', hashes: [{ alg: 'SHA-256', content: 'not-a-digest' }] } },
    });
    const text = `${head.slice(0, -1)},"components":[${nested}]}`;
    const { document, diagnostics } = parseDocument({ fileName: 'deep.cdx.json', text, sha1: '6'.repeat(40), byteSize: text.length });
    expect(document).not.toBeNull();
    expect(diagnostics.map((d) => d.code)).toContain('CDX_NESTING_CAPPED');
    // Findings above the cap are still reported; the leaf below it is not visited.
    const hashes = diagnostics.find((d) => d.code === 'CDX_SCHEMA_BAD_HASH')?.message ?? '';
    expect(hashes).toContain('app');
    expect(hashes).not.toContain('leaf');
  });
});

describe('CycloneDX top-level keys', () => {
  const codesOf = (text: string, fileName = 'root.cdx.json') =>
    parseDocument({ fileName, text, sha1: '7'.repeat(40), byteSize: text.length }).diagnostics;

  it('names a key the schema does not define at the top level, and loads the BOM', () => {
    const text = JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, 'x-sovbom': { vendors: [] }, components: [] });
    const result = parseDocument({ fileName: 'x.cdx.json', text, sha1: '7'.repeat(40), byteSize: text.length });
    expect(result.document).not.toBeNull();
    const finding = result.diagnostics.find((d) => d.code === 'CDX_SCHEMA_UNKNOWN_ROOT_KEY');
    expect(finding?.severity).toBe('warning');
    expect(finding?.message).toBe(
      '1 top-level key(s) that CycloneDX does not define: x-sovbom. A validator that follows the schema rejects such a BOM. Its content is not copied into a field or export; the Source tab shows the file as written.',
    );
  });

  it('accepts every top-level key of CycloneDX 1.6 and 1.7, citations included', () => {
    const text = JSON.stringify({
      $schema: 'http://cyclonedx.org/schema/bom-1.7.schema.json',
      bomFormat: 'CycloneDX',
      specVersion: '1.7',
      serialNumber: 'urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79',
      version: 1,
      metadata: {},
      components: [],
      services: [],
      externalReferences: [],
      dependencies: [],
      compositions: [],
      vulnerabilities: [],
      annotations: [],
      formulation: [],
      declarations: {},
      definitions: {},
      citations: [],
      properties: [],
      signature: {},
    });
    expect(codesOf(text).map((d) => d.code)).not.toContain('CDX_SCHEMA_UNKNOWN_ROOT_KEY');
  });

  it('cuts a long key in the message and names an unknown XML element in the BOM namespace', () => {
    const long = `k${'e'.repeat(100)}`;
    const json = codesOf(JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', [long]: 1 })).find((d) => d.code === 'CDX_SCHEMA_UNKNOWN_ROOT_KEY');
    expect(json?.message).toContain(`${long.slice(0, 64)}...`);
    expect(json?.message).not.toContain(long);
    const xml =
      '<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1"><components/><extension>x</extension></bom>';
    expect(codesOf(xml, 'x.cdx.xml').find((d) => d.code === 'CDX_SCHEMA_UNKNOWN_ROOT_KEY')?.message).toContain(': extension.');
  });

  it('keeps what an XML namespace and its attributes state, and names elements that only JSON has', () => {
    const xml =
      '<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6" serialNumber="urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79" version="2">' +
      '<bomFormat>X</bomFormat><specVersion>1.2</specVersion><serialNumber>urn:uuid:00000000-0000-0000-0000-000000000000</serialNumber><version>9</version><signature/>' +
      '<components><component type="library"><name>lib</name></component></components></bom>';
    const result = parseDocument({ fileName: 'x.cdx.xml', text: xml, sha1: '7'.repeat(40), byteSize: xml.length });
    expect(result.document?.spec.version).toBe('CycloneDX-1.6');
    expect(result.document?.namespace).toContain('3e671687-395b-41f5-a30f-a58921a69b79');
    const finding = result.diagnostics.find((d) => d.code === 'CDX_SCHEMA_UNKNOWN_ROOT_KEY');
    // Five elements, the first three named (a tally names three).
    expect(finding?.message).toMatch(/^5 top-level key\(s\) that CycloneDX does not define: bomFormat, specVersion, serialNumber/);
  });

  it('names a properties value that is not a list and a property with an empty name', () => {
    const json = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      metadata: { properties: 'x' },
      properties: [{ name: '', value: 'y' }],
      components: [{ type: 'library', name: 'lib', properties: { name: 'a', value: 'b' } }],
    });
    const finding = codesOf(json).find((d) => d.code === 'CDX_SCHEMA_BAD_PROPERTY');
    expect(finding?.message).toContain('metadata: not a list');
    expect(finding?.message).toContain('lib: not a list');
    expect(finding?.message).toContain('BOM: no name');
  });

  it('leaves an XML element in another namespace alone, an XML signature in the default namespace too', () => {
    // The XML schema ends <bom> with xs:any namespace="##other": a signature
    // as .NET and Java signers write it (xmlns on the element, no prefix) is
    // valid there and is no top-level key.
    const signed = (tail: string) =>
      `<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1"><components><component type="library"><name>lib</name></component></components>${tail}</bom>`;
    for (const tail of [
      '<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo/><SignatureValue>AA==</SignatureValue></Signature>',
      '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo/></ds:Signature>',
    ]) {
      const text = signed(tail);
      const result = parseDocument({ fileName: 'x.cdx.xml', text, sha1: '7'.repeat(40), byteSize: text.length });
      expect(result.diagnostics.map((d) => d.code), tail.slice(0, 24)).not.toContain('CDX_SCHEMA_UNKNOWN_ROOT_KEY');
      expect(result.document?.elements.map((e) => e.name)).toEqual(['lib']);
    }
    // Redeclaring the BOM's own namespace keeps an element in it.
    const own =
      '<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1"><extension xmlns="http://cyclonedx.org/schema/bom/1.6">x</extension></bom>';
    expect(codesOf(own, 'x.cdx.xml').find((d) => d.code === 'CDX_SCHEMA_UNKNOWN_ROOT_KEY')?.message).toContain(': extension.');
  });
});
