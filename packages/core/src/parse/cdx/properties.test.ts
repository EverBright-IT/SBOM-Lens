import { describe, expect, it } from 'vitest';
import type { SbomDocument } from '../../model/document';
import { evaluateProfile } from '../../profile/evaluate';
import type { ComplianceProfile, ProfileCheck } from '../../profile/model';
import { PROFILE_SCHEMA_V4 } from '../../profile/model';
import { loadFixture, loadedFromText } from '../../test-fixtures';
import { emptyWorkspace } from '../../workspace/workspace';
import { PROPERTY_LIMITS, newPropertyBudget, readProperties } from './properties';

/**
 * CycloneDX properties[] (name/value), on components, in the metadata and at
 * the top level of the BOM: verbatim, in order, duplicates kept (the schema
 * allows them), bounded per list, per document and per string, and counted
 * where something was left out. A profile row that reads properties is not
 * evaluated on a component whose list was cut.
 */

const bom = (extra: Record<string, unknown>) =>
  JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, ...extra });

const load = (extra: Record<string, unknown>) => loadedFromText('props.cdx.json', bom(extra));

const prop = (name: string, value?: unknown) => (value === undefined ? { name } : { name, value });

describe('readProperties', () => {
  it('keeps name and value verbatim and in order, a repeated name included', () => {
    const read = readProperties([prop('a:x', ' 1 '), prop('a:x', '2'), prop('b', 'https://example.org/x')], newPropertyBudget());
    expect(read.properties).toEqual([
      { name: 'a:x', value: ' 1 ' },
      { name: 'a:x', value: '2' },
      { name: 'b', value: 'https://example.org/x' },
    ]);
    expect(read.stated).toBeUndefined();
  });

  it('reads a property without a value as an empty value, as the XML form does', () => {
    expect(readProperties([prop('flag')], newPropertyBudget()).properties).toEqual([{ name: 'flag', value: '' }]);
  });

  it('skips entries without a name or with a value that is not a string', () => {
    const read = readProperties([{ value: 'v' }, prop('', 'v'), prop('n', 5), prop('m', null), 'x', prop('ok', 'y')], newPropertyBudget());
    expect(read.properties).toEqual([{ name: 'ok', value: 'y' }]);
    expect(read.stated).toBeUndefined();
  });

  it('keeps at most the per-list bound and counts what the list states', () => {
    const limits = { ...PROPERTY_LIMITS, perList: 3 };
    const budget = newPropertyBudget(limits);
    const read = readProperties(['1', '2', '3', '4', '5'].map((n) => prop(n, n)), budget, limits);
    expect(read.properties?.map((p) => p.name)).toEqual(['1', '2', '3']);
    expect(read.stated).toBe(5);
    expect(budget.capped).toBe(true);
  });

  it('leaves out an over-long name or value instead of cutting it', () => {
    const limits = { ...PROPERTY_LIMITS, nameMax: 4, valueMax: 3 };
    const budget = newPropertyBudget(limits);
    const read = readProperties([prop('long-name', 'v'), prop('ok', 'long'), prop('fine', 'abc')], budget, limits);
    expect(read.properties).toEqual([{ name: 'fine', value: 'abc' }]);
    expect(read.stated).toBe(3);
    expect(budget.capped).toBe(true);
  });

  it('shares one budget per document', () => {
    const limits = { ...PROPERTY_LIMITS, perDocument: 4 };
    const budget = newPropertyBudget(limits);
    const first = readProperties(['a', 'b', 'c'].map((n) => prop(n, n)), budget, limits);
    const second = readProperties(['d', 'e', 'f'].map((n) => prop(n, n)), budget, limits);
    expect(first.properties).toHaveLength(3);
    expect(second.properties?.map((p) => p.name)).toEqual(['d']);
    expect(second.stated).toBe(3);
  });

  it('answers nothing for a value that is no list', () => {
    expect(readProperties({ name: 'a', value: 'b' }, newPropertyBudget())).toEqual({});
    expect(readProperties(undefined, newPropertyBudget())).toEqual({});
  });
});

describe('properties in the parsed BOM', () => {
  it('reads the metadata and top-level properties of the BOM', () => {
    const doc = load({
      metadata: { properties: [prop('acme:build', '4711')] },
      properties: [prop('acme:bom', 'top')],
      components: [{ type: 'library', name: 'lib', properties: [prop('c', 'd')] }],
    }).document;
    expect(doc.documentProperties).toEqual({
      metadata: { entries: [{ name: 'acme:build', value: '4711' }] },
      bom: { entries: [{ name: 'acme:bom', value: 'top' }] },
    });
    expect(doc.elements[0]!.properties).toEqual([{ name: 'c', value: 'd' }]);
  });

  it('marks a component whose list was cut, and says so once', () => {
    const many = Array.from({ length: PROPERTY_LIMITS.perList + 10 }, (_, i) => prop(`p${i}`, 'v'));
    const doc = load({ components: [{ type: 'library', name: 'lib', properties: many }] }).document;
    expect(doc.elements[0]!.properties).toHaveLength(PROPERTY_LIMITS.perList);
    expect(doc.elements[0]!.propertiesStated).toBe(PROPERTY_LIMITS.perList + 10);
    const capped = doc.diagnostics.filter((d) => d.code === 'CDX_PROPERTIES_CAPPED');
    expect(capped).toHaveLength(1);
    expect(capped[0]!.severity).toBe('warning');
    expect(capped[0]!.message).toContain('Source tab');
  });

  it('names malformed entries in the spec lint and still loads', () => {
    const doc = load({
      metadata: { properties: [{ value: 'no name' }] },
      components: [{ type: 'library', name: 'lib', properties: [prop('n', 7), prop('ok', 'y')] }],
    }).document;
    const finding = doc.diagnostics.find((d) => d.code === 'CDX_SCHEMA_BAD_PROPERTY');
    expect(finding?.severity).toBe('warning');
    expect(finding?.message).toMatch(/^2 property entr/);
    expect(doc.elements[0]!.properties).toEqual([{ name: 'ok', value: 'y' }]);
  });

  it('reads the same properties from the XML twin', () => {
    const json = loadedFromText('origin.cdx.json', loadFixture('cdx/origin.cdx.json')).document;
    const xml = loadedFromText('origin.cdx.xml', loadFixture('cdx/origin.cdx.xml')).document;
    expect(xml.documentProperties).toEqual(json.documentProperties);
    expect(json.documentProperties?.metadata?.entries).toHaveLength(2);
    const props = (doc: SbomDocument) => doc.elements.map((e) => [e.name, e.properties ?? []]);
    expect(props(xml)).toEqual(props(json));
  });

  it('lists the 17 facts per component of a SovBOM-shaped file and copies no x-sovbom content', () => {
    const doc = loadedFromText('sovbom-shaped.cdx.json', loadFixture('cdx/sovbom-shaped.cdx.json')).document;
    const components = doc.elements.filter((e) => e.name !== 'ACME Colo Hosting (example)');
    expect(components).toHaveLength(6);
    for (const component of components) {
      expect(component.properties, component.name).toHaveLength(17);
      expect(component.properties!.every((p) => p.name.startsWith('sovbom:'))).toBe(true);
    }
    expect(doc.documentProperties?.metadata?.entries.map((p) => p.name)).toContain('sovbom:valid-until');
    const fields = JSON.stringify({ ...doc, elements: doc.elements.map((e) => ({ ...e, raw: null })) });
    expect(fields).not.toContain('hq-jurisdiction');
    expect(fields).not.toContain('US CLOUD Act');
  });

  it('reads 200,000 properties without slowing down', { timeout: 20_000 }, () => {
    const components = Array.from({ length: 200 }, (_, c) => ({
      type: 'library',
      name: `lib${c}`,
      properties: Array.from({ length: 1000 }, (_, i) => prop(`ns:p${i}`, `value ${i}`)),
    }));
    const doc = load({ components }).document;
    expect(doc.elements.reduce((n, e) => n + (e.properties?.length ?? 0), 0)).toBe(200_000);
    expect(doc.diagnostics.map((d) => d.code)).not.toContain('CDX_PROPERTIES_CAPPED');
  });
});

describe('profile rows that read properties', () => {
  const v4 = (check: ProfileCheck): ComplianceProfile => ({ schema: PROFILE_SCHEMA_V4, name: 'v4', checks: [check] });
  const cut = Array.from({ length: PROPERTY_LIMITS.perList + 1 }, (_, i) => prop(i === PROPERTY_LIMITS.perList ? 'bsi:component:filename' : `p${i}`, 'x'));

  it('are not evaluated when a component that lost properties does not answer the check with the ones kept', () => {
    const loaded = load({ components: [{ type: 'library', name: 'lib', properties: cut }, { type: 'library', name: 'other' }] });
    // The file name sits past the bound: "not stated" could be "stated past it".
    const fileName = evaluateProfile(emptyWorkspace, loaded, v4({ id: 'f', type: 'package-coverage', field: 'fileName' })).results[0]!;
    expect(fileName.actual).toBe('not evaluated: the properties of a component in scope were not read in full');
    expect(fileName.pass).toBe(false);
    expect(fileName.coverage).toMatchObject({ satisfied: 0, total: 2 });
    // Properties it does keep answer "states properties": lib does, other states none.
    const properties = evaluateProfile(emptyWorkspace, loaded, v4({ id: 'p', type: 'package-coverage', field: 'properties' })).results[0]!;
    expect(properties.actual).toBeUndefined();
    expect(properties.coverage).toMatchObject({ satisfied: 1, total: 2 });
  });

  it('are evaluated when every component that lost properties answers the check with the ones kept', () => {
    const notes = prop('acme:notes', 'n'.repeat(PROPERTY_LIMITS.valueMax + 1));
    const loaded = load({
      components: [
        { type: 'library', name: 'a', properties: [prop('bsi:component:filename', 'a.jar'), notes] },
        { type: 'library', name: 'b', properties: [prop('bsi:component:filename', 'b.jar')] },
      ],
    });
    expect(loaded.document.elements.find((e) => e.name === 'a')?.propertiesStated).toBe(2);
    const result = evaluateProfile(emptyWorkspace, loaded, v4({ id: 'f', type: 'package-coverage', field: 'fileName' })).results[0]!;
    expect(result.actual).toBeUndefined();
    expect(result.coverage).toMatchObject({ satisfied: 2, total: 2 });
  });

  it('read as before when no list was cut, and other rows ignore the bound', () => {
    const loaded = load({
      components: [
        { type: 'library', name: 'lib', supplier: { name: 'S' }, properties: cut },
        { type: 'library', name: 'other', properties: [prop('bsi:component:filename', 'other.jar')] },
      ],
    });
    const supplier = evaluateProfile(emptyWorkspace, loaded, v4({ id: 's', type: 'package-coverage', field: 'supplier' })).results[0]!;
    expect(supplier.coverage).toMatchObject({ satisfied: 1, total: 2 });
    const whole = load({ components: [{ type: 'library', name: 'other', properties: [prop('bsi:component:filename', 'other.jar')] }] });
    const fileName = evaluateProfile(emptyWorkspace, whole, v4({ id: 'f', type: 'package-coverage', field: 'fileName' })).results[0]!;
    expect(fileName.actual).toBeUndefined();
    expect(fileName.coverage).toMatchObject({ satisfied: 1, total: 1 });
  });
});
