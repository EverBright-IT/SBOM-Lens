import { describe, expect, it } from 'vitest';
import { parseDocument } from '../parser';
import { OCCURRENCE_LIMITS, newOccurrenceBudget, readOccurrences } from './occurrences';

/**
 * evidence.occurrences: where a component was found. Read for every
 * component (the field is not crypto-specific), verbatim, and bounded per
 * component, per document and per string, so a hostile BOM cannot fill the
 * page; what is left out is counted and said.
 */

const occurrence = (location: string, extra: Record<string, unknown> = {}) => ({ location, ...extra });

function parse(components: unknown[]) {
  const text = JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, components });
  return parseDocument({ fileName: 'occ.cdx.json', text, sha1: 'a'.repeat(40), byteSize: text.length });
}

describe('readOccurrences', () => {
  it('keeps location, line, offset, symbol and context verbatim', () => {
    const read = readOccurrences(
      { occurrences: [occurrence('src/a.c', { line: 3, offset: 7, symbol: 'f', additionalContext: 'EVP_sha256()', 'bom-ref': 'o1' })] },
      newOccurrenceBudget(),
    );
    expect(read.occurrences).toEqual([{ location: 'src/a.c', line: 3, offset: 7, symbol: 'f', additionalContext: 'EVP_sha256()' }]);
    expect(read.stated).toBeUndefined();
  });

  it('reads integer strings as numbers and drops a line or offset that is no non-negative integer', () => {
    const read = readOccurrences(
      { occurrences: [occurrence('a', { line: '12', offset: -1 }), occurrence('b', { line: 1.5, offset: 'x' })] },
      newOccurrenceBudget(),
    );
    expect(read.occurrences).toEqual([{ location: 'a', line: 12 }, { location: 'b' }]);
  });

  it('skips entries without a location, which state nothing to show', () => {
    const read = readOccurrences({ occurrences: [{ line: 3 }, 'x', occurrence('kept')] }, newOccurrenceBudget());
    expect(read.occurrences).toEqual([{ location: 'kept' }]);
    expect(read.stated).toBeUndefined();
  });

  it('keeps at most the per-component bound and counts what the BOM states', () => {
    const budget = newOccurrenceBudget();
    const many = Array.from({ length: OCCURRENCE_LIMITS.perElement + 44 }, (_, i) => occurrence(`f${i}.java`));
    const read = readOccurrences({ occurrences: many }, budget);
    expect(read.occurrences).toHaveLength(OCCURRENCE_LIMITS.perElement);
    expect(read.stated).toBe(OCCURRENCE_LIMITS.perElement + 44);
    expect(budget.capped).toBe(true);
  });

  it('shares one bound across the document', () => {
    const limits = { ...OCCURRENCE_LIMITS, perElement: 4, perDocument: 6 };
    const budget = newOccurrenceBudget(limits);
    const four = { occurrences: Array.from({ length: 4 }, (_, i) => occurrence(`f${i}`)) };
    expect(readOccurrences(four, budget, limits).occurrences).toHaveLength(4);
    expect(readOccurrences(four, budget, limits).occurrences).toHaveLength(2);
    const third = readOccurrences(four, budget, limits);
    expect(third.occurrences).toBeUndefined();
    expect(third.stated).toBe(4);
    expect(budget.capped).toBe(true);
  });

  it('leaves out an over-long location and omits over-long text fields instead of cutting them', () => {
    const budget = newOccurrenceBudget();
    const read = readOccurrences(
      {
        occurrences: [
          occurrence('x'.repeat(OCCURRENCE_LIMITS.locationMax + 1)),
          occurrence('ok', { symbol: 's'.repeat(OCCURRENCE_LIMITS.textMax + 1), additionalContext: 'short' }),
        ],
      },
      budget,
    );
    expect(read.occurrences).toEqual([{ location: 'ok', additionalContext: 'short' }]);
    expect(read.stated).toBe(2);
    expect(budget.capped).toBe(true);
  });

  it('reads nothing from an evidence without occurrences', () => {
    expect(readOccurrences(undefined, newOccurrenceBudget())).toEqual({});
    expect(readOccurrences({ identity: [] }, newOccurrenceBudget())).toEqual({});
    expect(readOccurrences({ occurrences: 'x' }, newOccurrenceBudget())).toEqual({});
  });
});

describe('occurrences in the CycloneDX reader', () => {
  it('attaches occurrences to any component, not only to cryptographic assets', () => {
    const result = parse([{ type: 'library', 'bom-ref': 'lib', name: 'lib', evidence: { occurrences: [occurrence('lib/a.jar')] } }]);
    expect(result.document!.elements[0]!.occurrences).toEqual([{ location: 'lib/a.jar' }]);
    expect(result.diagnostics.map((d) => d.code)).not.toContain('CDX_OCCURRENCES_CAPPED');
  });

  it('says when occurrences were left out', () => {
    const many = Array.from({ length: OCCURRENCE_LIMITS.perElement + 1 }, (_, i) => occurrence(`f${i}`));
    const result = parse([{ type: 'library', 'bom-ref': 'lib', name: 'lib', evidence: { occurrences: many } }]);
    const element = result.document!.elements[0]!;
    expect(element.occurrences).toHaveLength(OCCURRENCE_LIMITS.perElement);
    expect(element.occurrencesStated).toBe(OCCURRENCE_LIMITS.perElement + 1);
    expect(result.diagnostics.find((d) => d.code === 'CDX_OCCURRENCES_CAPPED')?.severity).toBe('warning');
  });

  it('reads the XML form, occurrence attributes left aside', () => {
    const xml = [
      '<?xml version="1.0"?>',
      '<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">',
      '  <components>',
      '    <component type="library" bom-ref="lib"><name>lib</name>',
      '      <evidence><occurrences>',
      '        <occurrence bom-ref="o1"><location>a.c</location><line>4</line><offset>2</offset></occurrence>',
      '      </occurrences></evidence>',
      '    </component>',
      '    <component type="library" bom-ref="one"><name>one</name>',
      '      <evidence><occurrences><occurrence><location>b.c</location></occurrence></occurrences></evidence>',
      '    </component>',
      '  </components>',
      '</bom>',
    ].join('\n');
    const result = parseDocument({ fileName: 'occ.cdx.xml', text: xml, sha1: 'b'.repeat(40), byteSize: xml.length });
    const [lib, one] = result.document!.elements;
    expect(lib!.occurrences).toEqual([{ location: 'a.c', line: 4, offset: 2 }]);
    expect(one!.occurrences).toEqual([{ location: 'b.c' }]);
  });

  it('names an occurrence without a location as a spec finding', () => {
    const result = parse([{ type: 'library', 'bom-ref': 'lib', name: 'lib', evidence: { occurrences: [{ line: 4 }] } }]);
    expect(result.diagnostics.find((d) => d.code === 'CDX_SCHEMA_OCCURRENCE_NO_LOCATION')?.message).toContain('lib');
  });
});
