import { describe, expect, it } from 'vitest';
import type { SbomElement } from '../model/document';
import { emptyFacets, searchWorkspace } from '../graph/search';
import { parseOcmComponentDescriptor } from '../parse/ocm/cd';
import { registerOcmParser } from '../parse/parser';
import { loadFixture, loadedFromText } from '../test-fixtures';
import { addDocuments, emptyWorkspace } from '../workspace/workspace';
import type { LoadedDocument } from '../workspace/workspace';
import {
  NO_SUPPLIER,
  SPELLING_CHARS_PER_ROW,
  SUPPLIER_LIMITS,
  statedOriginator,
  statedSupplier,
  supplierList,
  supplierListToCsv,
  supplierListToJson,
} from './suppliers';

/**
 * The supplier list: per supplier (or originator) as the documents state
 * it, packages, countries, licences and documents. Counts and statements
 * only; nothing is merged that the documents spell differently, nothing is
 * derived, and SPDX states no country.
 */

// The OCM fixture below parses only once descriptors are wired in.
registerOcmParser(parseOcmComponentDescriptor);

const workspace = (...loaded: LoadedDocument[]) => addDocuments(emptyWorkspace, loaded).workspace;
const origin = () => loadedFromText('origin.cdx.json', loadFixture('cdx/origin.cdx.json'));

function spdx(name: string, packages: { name: string; supplier?: string; originator?: string; license?: string }[]) {
  const lines = [
    'SPDXVersion: SPDX-2.3',
    'DataLicense: CC0-1.0',
    'SPDXID: SPDXRef-DOCUMENT',
    `DocumentName: ${name}`,
    `DocumentNamespace: https://example.org/spdxdocs/${name}`,
    'Creator: Organization: ACME',
    'Created: 2026-12-01T10:00:00Z',
    '',
  ];
  packages.forEach((pkg, i) => {
    lines.push(`PackageName: ${pkg.name}`, `SPDXID: SPDXRef-P${i}`, 'PackageDownloadLocation: NOASSERTION');
    if (pkg.supplier) lines.push(`PackageSupplier: ${pkg.supplier}`);
    if (pkg.originator) lines.push(`PackageOriginator: ${pkg.originator}`);
    if (pkg.license) lines.push(`PackageLicenseDeclared: ${pkg.license}`);
    lines.push('');
  });
  return loadedFromText(`${name}.spdx`, lines.join('\n'));
}

const element = (fields: Partial<SbomElement>) => fields as SbomElement;

describe('statedSupplier and statedOriginator', () => {
  it('drop the SPDX Organization prefix and read NOASSERTION, NONE and blanks as none', () => {
    expect(statedSupplier(element({ supplier: 'Organization: ACME Corp' }))).toBe('ACME Corp');
    expect(statedSupplier(element({ supplier: '  ACME Corp ' }))).toBe('ACME Corp');
    expect(statedSupplier(element({ supplier: 'Person: Jane Example' }))).toBe('Person: Jane Example');
    for (const supplier of ['NOASSERTION', 'NONE', '   ', undefined]) {
      expect(statedSupplier(element({ supplier })), String(supplier)).toBeUndefined();
    }
    expect(statedOriginator(element({ originator: 'Organization: ECME (oss@ecme.example)' }))).toBe('ECME');
  });

  it('read NONE, NOASSERTION and a bare prefix behind "Organization: " as none', () => {
    for (const supplier of ['Organization: NONE', 'Organization: NOASSERTION', 'Organization: ', 'Organization:   NONE ']) {
      expect(statedSupplier(element({ supplier })), supplier).toBeUndefined();
    }
  });

  it('drop the contact after each name of a joined creator list', () => {
    // The CycloneDX reader joins a manufacturer list and the authors as "name (contact), name (contact)".
    expect(statedOriginator(element({ originator: 'A Example (a@acme.example), B Example (b@acme.example)' }))).toBe('A Example, B Example');
    expect(statedOriginator(element({ originator: 'ACME, Inc. (oss@acme.example)' }))).toBe('ACME, Inc.');
    expect(statedOriginator(element({ originator: 'ACME Corp (DE), ECME (https://ecme.example)' }))).toBe('ACME Corp (DE), ECME');
  });

  it('drop a trailing contact in parentheses, the e-mail or URL part of the SPDX syntax, and nothing else', () => {
    expect(statedSupplier(element({ supplier: 'Organization: ACME Corp (sbom@acme.example)' }))).toBe('ACME Corp');
    expect(statedSupplier(element({ supplier: 'ACME Engineering (https://acme.example)' }))).toBe('ACME Engineering');
    expect(statedSupplier(element({ supplier: 'Person: Jane Example (jane@example.org)' }))).toBe('Person: Jane Example');
    expect(statedSupplier(element({ supplier: 'ACME Corp (DE)' }))).toBe('ACME Corp (DE)');
    expect(statedSupplier(element({ supplier: 'ACME (Deutschland) GmbH' }))).toBe('ACME (Deutschland) GmbH');
    expect(statedSupplier(element({ supplier: '(oss@acme.example)' }))).toBe('(oss@acme.example)');
  });
});

describe('supplierList', () => {
  it('counts the packages of each supplier as the BOM states it, with countries and licences', () => {
    const list = supplierList(workspace(origin()));
    expect(list).toMatchObject({
      role: 'supplier',
      packagesTotal: 8,
      withName: 6,
      withCountry: 4,
      documents: 1,
      documentsWithoutCountryField: 0,
      formatsWithoutCountryField: [],
    });
    const row = (name: string) => list.rows.find((r) => r.name === name)!;
    expect(row('ACME Corp')).toMatchObject({
      packages: 2,
      described: 1,
      documents: 1,
      countries: [
        { value: 'DE', packages: 1 },
        { value: 'Germany', packages: 1 },
      ],
      withoutCountry: 0,
      licenses: [{ value: 'Apache-2.0', packages: 2 }],
      withoutLicense: 0,
      alsoWrittenAs: ['Acme Corp'],
    });
    expect(row('Acme Corp')).toMatchObject({ packages: 1, countries: [], withoutCountry: 1, alsoWrittenAs: ['ACME Corp'] });
    expect(row('ECME Software GmbH').countries).toEqual([{ value: 'AT', packages: 1 }]);
    expect(row('ECME Maintainers')).toMatchObject({ packages: 1, withoutCountry: 1 });
    expect(row('ECME Maintainers').alsoWrittenAs).toBeUndefined();
    expect(list.rows.at(-1)).toMatchObject({ name: NO_SUPPLIER, packages: 2, withoutLicense: 1 });
  });

  it('orders by packages, then name, with the packages that state no supplier last', () => {
    const names = supplierList(workspace(origin())).rows.map((r) => r.name);
    expect(names).toEqual(['ACME Corp', 'Acme Corp', 'ECME Data Inc.', 'ECME Maintainers', 'ECME Software GmbH', NO_SUPPLIER]);
  });

  it('lists by originator on request, with the manufacturer country', () => {
    const list = supplierList(workspace(origin()), { role: 'originator' });
    expect(list.role).toBe('originator');
    expect(list.rows.find((r) => r.name === 'ECME Labs AG')?.countries).toEqual([{ value: 'CH', packages: 1 }]);
    expect(list.rows.find((r) => r.name === 'R. Example')).toMatchObject({ packages: 1, withoutCountry: 1 });
    expect(list.rows.at(-1)).toMatchObject({ name: NO_SUPPLIER, packages: 6 });
    expect(list.withCountry).toBe(1);
  });

  it('joins an SPDX and a CycloneDX spelling of the same name, and says SPDX states no country', () => {
    const ws = workspace(
      origin(),
      spdx('cascade', [
        { name: 'busybox', supplier: 'Organization: ACME Corp (sbom@acme.example)', license: 'GPL-2.0-only' },
        { name: 'musl', supplier: 'NOASSERTION', license: 'MIT' },
      ]),
    );
    const list = supplierList(ws);
    expect(list.rows.find((r) => r.name === 'ACME Corp')).toMatchObject({ packages: 3, documents: 2, withoutCountry: 1 });
    expect(list).toMatchObject({
      packagesTotal: 10,
      noAssertion: 1,
      documents: 2,
      documentsWithoutCountryField: 1,
      formatsWithoutCountryField: ['spdx'],
    });
    expect(list.rows.at(-1)).toMatchObject({ name: NO_SUPPLIER, packages: 3 });
  });

  it('names the format without a country field: SPDX, an OCM component descriptor, or both', () => {
    const ocm = () => loadedFromText('cd-v2.yaml', loadFixture('ocm/cd-v2.yaml'));
    expect(ocm().document.spec.model).toBe('ocm');
    expect(supplierList(workspace(ocm()))).toMatchObject({
      documents: 1,
      documentsWithoutCountryField: 1,
      formatsWithoutCountryField: ['ocm'],
    });
    const mixed = supplierList(workspace(ocm(), spdx('cascade', [{ name: 'zlib', supplier: 'Organization: ECME' }]), origin()));
    expect(mixed).toMatchObject({ documents: 3, documentsWithoutCountryField: 2, formatsWithoutCountryField: ['spdx', 'ocm'] });
  });

  it('leaves files out and counts a package once per document it appears in', () => {
    const a = spdx('a', [{ name: 'zlib', supplier: 'Organization: ECME' }]);
    const b = spdx('b', [{ name: 'zlib', supplier: 'Organization: ECME' }]);
    const list = supplierList(workspace(a, b));
    expect(list.rows).toEqual([expect.objectContaining({ name: 'ECME', packages: 2, documents: 2 })]);
    const portal = supplierList(workspace(origin())).rows.find((r) => r.name === 'ACME Corp')!;
    expect(portal.packages).toBe(2); // portal.conf is a file
  });

  it('can be scoped to documents', () => {
    const a = spdx('a', [{ name: 'zlib', supplier: 'Organization: ECME' }]);
    const b = spdx('b', [{ name: 'curl', supplier: 'Organization: ACME' }]);
    const ws = workspace(a, b);
    const list = supplierList(ws, { docs: new Set([b.document.id]) });
    expect(list.rows.map((r) => r.name)).toEqual(['ACME']);
    expect(list.documents).toBe(1);
  });

  it('bounds the distinct countries and licences kept per row, and counts the rest', () => {
    const limits = { ...SUPPLIER_LIMITS, valuesPerRow: 2 };
    const loaded = loadedFromText(
      'many.cdx.json',
      JSON.stringify({
        bomFormat: 'CycloneDX',
        specVersion: '1.6',
        components: ['A1', 'B2', 'C3', 'D4'].map((country, i) => ({
          type: 'library',
          name: `lib${i}`,
          supplier: { name: 'ECME', address: { country } },
          licenses: [{ license: { id: ['MIT', 'ISC', 'Zlib', 'BSD-2-Clause'][i] } }],
        })),
      }),
    );
    const row = supplierList(workspace(loaded), { limits }).rows[0]!;
    expect(row.countries).toHaveLength(2);
    expect(row.countriesLeftOut).toBe(2);
    expect(row.licenses).toHaveLength(2);
    expect(row.licensesLeftOut).toBe(2);
  });

  it('stays linear on hostile names: long runs of separators, parentheses and @ signs', { timeout: 10_000 }, () => {
    const n = 200_000;
    const names = [
      `ACME${'.'.repeat(n)}x`,
      `ACME${' ,'.repeat(n / 2)}`,
      `x (${'@'.repeat(n)}z`,
      `x ${'('.repeat(n)}a@b)`,
      `${'('.repeat(n)}`,
    ];
    const loaded = loadedFromText(
      'hostile.cdx.json',
      JSON.stringify({
        bomFormat: 'CycloneDX',
        specVersion: '1.6',
        components: names.map((name, i) => ({ type: 'library', name: `h${i}`, supplier: { name }, publisher: 'p' })),
      }),
    );
    const list = supplierList(workspace(loaded));
    expect(list.rows).toHaveLength(5);
    expect(list.rows.every((r) => r.name.length > n / 2)).toBe(true);
    // The contact part goes, the long run before it stays as written.
    expect(list.rows.some((r) => r.name === `x ${'('.repeat(n - 1)}`)).toBe(true);
  });

  it('lists 50,000 packages of 1,000 suppliers in one pass', { timeout: 10_000 }, () => {
    const components = Array.from({ length: 50_000 }, (_, i) => ({
      type: 'library',
      name: `lib${i}`,
      supplier: { name: `Supplier ${i % 1000}`, address: { country: i % 2 === 0 ? 'DE' : 'AT' } },
    }));
    const loaded = loadedFromText('big.cdx.json', JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', components }));
    const list = supplierList(workspace(loaded));
    expect(list.rows).toHaveLength(1000);
    expect(list.rows.every((r) => r.packages === 50)).toBe(true);
  });
});

describe('supplier list exports', () => {
  it('writes CSV with every text cell guarded and the none row as an empty name', () => {
    const csv = supplierListToCsv(supplierList(workspace(origin())));
    const lines = csv.split('\r\n');
    expect(lines[0]).toBe(
      'supplier,packages,share_percent,described,countries,packages_without_country,licenses,packages_without_license,documents,also_written_as',
    );
    expect(lines[1]).toBe('ACME Corp,2,25,1,"DE (1); Germany (1)",0,Apache-2.0 (2),0,1,Acme Corp');
    expect(lines.at(-2)).toMatch(/^,2,25,0,,2,/);
    expect(csv.endsWith('\r\n')).toBe(true);
    expect(supplierListToCsv(supplierList(workspace(origin()), { role: 'originator' }))).toMatch(/^originator,packages,share_percent,/);

    const hostile = loadedFromText(
      'h.cdx.json',
      JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', components: [{ type: 'library', name: 'x', supplier: { name: '=HYPERLINK("http://example.org")', address: { country: '+49' } } }] }),
    );
    const row = supplierListToCsv(supplierList(workspace(hostile))).split('\r\n')[1]!;
    expect(row.startsWith(`"'=HYPERLINK(""http://example.org"")"`)).toBe(true);
    expect(row).toContain("'+49 (1)");
  });

  it('writes JSON with its schema id, a null name for the none row, and the tool only from the caller', () => {
    const list = supplierList(workspace(origin()));
    const json = JSON.parse(supplierListToJson(list, { generatedAt: '2026-12-09T12:00:00Z' })) as Record<string, unknown>;
    expect(json).toMatchObject({ schema: 'sbomlens-supplier-list/v1', generatedAt: '2026-12-09T12:00:00Z', role: 'supplier' });
    expect(json).not.toHaveProperty('tool');
    const suppliers = json.suppliers as { name: string | null }[];
    expect(suppliers.at(-1)!.name).toBeNull();
    const withTool = JSON.parse(supplierListToJson(list, { generatedAt: 'x', tool: { name: 'Viewer', version: '1.0.0' } })) as Record<string, unknown>;
    expect(withTool.tool).toEqual({ name: 'Viewer', version: '1.0.0' });
  });
});

describe('the supplier facet', () => {
  it('finds exactly the packages a row counts, the none row included', () => {
    const ws = workspace(origin());
    const names = (role: 'supplier' | 'originator', wanted: string) =>
      searchWorkspace(ws, '', { ...emptyFacets, kinds: new Set(['package']), suppliers: { role, names: new Set([wanted]) } }, 1000)
        .hits.map((h) => h.element.name)
        .sort();
    expect(names('supplier', 'ACME Corp')).toEqual(['acme-portal', 'acme-ui-kit']);
    expect(names('supplier', NO_SUPPLIER)).toEqual(['legacy-shim', 'pdf-render']);
    expect(names('originator', 'ECME Labs AG')).toEqual(['pdf-render']);
  });
});

describe('other spellings of a supplier', () => {
  /** Distinct names that share one spelling key: trailing punctuation over ".,;:". */
  function spellings(count: number): string[] {
    const marks = ['.', ',', ';', ':'];
    const out: string[] = [];
    for (let n = 0; out.length < count; n++) {
      let tail = '';
      let k = n;
      do {
        tail += marks[k % 4];
        k = Math.floor(k / 4);
      } while (k > 0);
      out.push(`Acme GmbH${tail}`);
    }
    return out;
  }

  it('lists eight other spellings per row and counts the rest, at the cost of the number of names', { timeout: 30_000 }, () => {
    const count = 20_000;
    const names = spellings(count);
    expect(new Set(names).size).toBe(count);
    const text = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      components: names.map((name, i) => ({ type: 'library', name: `p${i}`, supplier: { name } })),
    });
    const list = supplierList(workspace(loadedFromText('spellings.cdx.json', text)));
    expect(list.rows).toHaveLength(count);
    for (const row of [list.rows[0]!, list.rows[count - 1]!]) {
      expect(row.alsoWrittenAs).toHaveLength(8);
      expect(row.alsoWrittenAs).not.toContain(row.name);
      expect(row.alsoWrittenAsLeftOut).toBe(count - 1 - 8);
    }
    expect(supplierListToCsv(list).split('\r\n')[1]).toContain(`and ${count - 9} more`);
    const json = JSON.parse(supplierListToJson(list, { generatedAt: '2026-12-11T00:00:00Z' }));
    expect(json.suppliers[0].alsoWrittenAsLeftOut).toBe(count - 9);
  });

  it('exports a supplier name that reads as cells as text', () => {
    const text = JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, components: [{ type: 'library', name: 'p', supplier: { name: '@a1/b1' } }] });
    const csv = supplierListToCsv(supplierList(workspace(loadedFromText('cells.cdx.json', text))));
    expect(csv.split('\r\n')[1]!.startsWith("'@a1/b1,1,")).toBe(true);
  });

  it('lists only short spellings, so a long name is not repeated in every row of its group', { timeout: 30_000 }, () => {
    // A run of spaces folds into one: the long name shares the key of its
    // short case variants and sorts first, into the head every row lists.
    const long = `Acme${' '.repeat(5_000)}Software GmbH`;
    const base = 'acme software gmbh';
    const variants: string[] = [];
    for (let i = 0; variants.length < 2_000; i++) {
      let letter = 0;
      variants.push([...base].map((c) => (c === ' ' ? c : (i >> letter++) & 1 ? c.toUpperCase() : c)).join(''));
    }
    const names = [long, ...variants];
    const text = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      components: names.map((name, i) => ({ type: 'library', name: `p${i}`, supplier: { name } })),
    });
    const list = supplierList(workspace(loadedFromText('long.cdx.json', text)));
    expect(list.rows).toHaveLength(names.length);
    for (const row of list.rows) {
      const listed = row.alsoWrittenAs ?? [];
      expect(listed.join('').length, row.name.slice(0, 20)).toBeLessThanOrEqual(SPELLING_CHARS_PER_ROW);
      expect(listed.length + (row.alsoWrittenAsLeftOut ?? 0)).toBe(names.length - 1);
    }
    expect(list.rows.find((r) => r.name === long)?.alsoWrittenAs).toHaveLength(8);
    // The long name appears once in each export: in its own row.
    const count = (haystack: string) => haystack.split(long).length - 1;
    expect(count(supplierListToCsv(list))).toBe(1);
    expect(count(supplierListToJson(list, { generatedAt: '2026-12-14T00:00:00Z' }))).toBe(1);
  });

  it('counts "Organization: NONE" with the packages that state none', () => {
    const text = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      components: [
        { type: 'library', name: 'a', supplier: { name: 'Organization: NONE', address: { country: 'CN' } } },
        { type: 'library', name: 'b', supplier: { name: 'NOASSERTION' } },
      ],
    });
    const list = supplierList(workspace(loadedFromText('none.cdx.json', text)));
    expect(list.rows.map((r) => r.name)).toEqual([NO_SUPPLIER]);
    expect(list).toMatchObject({ withName: 0, noAssertion: 2, withCountry: 0 });
  });

  it('names every other spelling when there are few, without a count', () => {
    const text = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      components: ['ACME GmbH', 'Acme GmbH', 'ACME GmbH.'].map((name, i) => ({ type: 'library', name: `p${i}`, supplier: { name } })),
    });
    const row = supplierList(workspace(loadedFromText('few.cdx.json', text))).rows.find((r) => r.name === 'Acme GmbH')!;
    expect(row.alsoWrittenAs).toEqual(['ACME GmbH', 'ACME GmbH.']);
    expect(row.alsoWrittenAsLeftOut).toBeUndefined();
  });
});
