import { describe, expect, it } from 'vitest';
import { loadedFromText } from '../test-fixtures';
import { addDocuments, emptyWorkspace } from '../workspace/workspace';
import type { LicenseReviewPolicy } from './license-review';
import { licenseReview, licenseReviewHeadline, licenseReviewToCsv, licenseReviewToJson, licenseReviewToMarkdown } from './license-review';

/**
 * What the review does with a document that says more than one thing about a
 * package, or says it in a form the readers cannot take apart: several
 * licences all count, no statement hides another, and what cannot be read is
 * unclear, never fine. The same rule in all formats.
 */

const review = (fileName: string, text: string, policy?: LicenseReviewPolicy) =>
  licenseReview(addDocuments(emptyWorkspace, [loadedFromText(fileName, text)]).workspace, policy ? { policy } : {});

const strict: LicenseReviewPolicy = {
  name: 'strict',
  origin: 'own',
  policy: { classes: { permissive: 'allow', 'limited-copyleft': 'review', copyleft: 'deny', restricted: 'deny', unclear: 'review', none: 'review' } },
};

const cdxText = (components: object[]) => JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, components });
const component = (licenses: object[], extra: object = {}) => ({ type: 'library', name: 'acme-lib', version: '1.0', licenses, ...extra });
const cdxRow = (licenses: object[], policy?: LicenseReviewPolicy) => review('a.cdx.json', cdxText([component(licenses)]), policy).rows[0]!;

describe('several licence entries of a CycloneDX component', () => {
  const gpl = { license: { id: 'GPL-3.0-only' } };

  it('reads every entry on its own: an OR in one never splits the list', () => {
    for (const licenses of [
      [{ license: { name: 'MIT OR Apache-2.0' } }, gpl],
      [gpl, { license: { name: 'MIT OR Apache-2.0' } }],
      [{ expression: 'MIT OR Apache-2.0' }, gpl],
      [{ license: { name: 'MIT) OR (MIT' } }, gpl],
      [{ license: { name: 'MIT OR MIT' } }, gpl, { license: { name: 'ISC OR MIT' } }],
    ]) {
      expect(cdxRow(licenses), JSON.stringify(licenses)).toMatchObject({ class: 'copyleft', look: true });
      expect(cdxRow(licenses, strict), JSON.stringify(licenses)).toMatchObject({ level: 'deny', look: true });
    }
    expect(cdxRow([{ expression: 'MIT OR Apache-2.0' }, gpl]).reason).toBe('names GPL-3.0-only; the BOM lists several licences without AND or OR, read as AND');
  });

  it('keeps the strictest entry next to one that is no SPDX expression, and says that one is not', () => {
    const licenses = [{ license: { name: 'Acme Custom License' } }, { license: { id: 'SSPL-1.0' } }];
    expect(cdxRow(licenses)).toMatchObject({ class: 'restricted', look: true });
    expect(cdxRow(licenses, strict)).toMatchObject({ level: 'deny' });
    expect(cdxRow(licenses).reason).toBe(
      'names SSPL-1.0; 1 entry is not an SPDX expression; the BOM lists several licences without AND or OR, read as AND',
    );
    const mild = [{ license: { name: 'Acme Custom License' } }, { license: { id: 'MIT' } }];
    expect(cdxRow(mild)).toMatchObject({ class: 'unclear', look: true });
    expect(cdxRow(mild).reason).toBe('1 entry is not an SPDX expression; the BOM lists several licences without AND or OR, read as AND');
  });

  it('counts an entry with only a text or an address as unclear, never as absent', () => {
    for (const other of [{ license: { text: { content: 'GNU GENERAL PUBLIC LICENSE' } } }, { license: { url: 'https://acme.example/eula' } }, { license: {} }, {}]) {
      expect(cdxRow([other, { license: { id: 'MIT' } }]), JSON.stringify(other)).toMatchObject({ class: 'unclear', look: true });
      expect(cdxRow([other, { license: { id: 'MIT' } }], strict), JSON.stringify(other)).toMatchObject({ level: 'review' });
      expect(cdxRow([other]), JSON.stringify(other)).toMatchObject({ look: true });
    }
  });

  it('loses no entry to a field the schema does not know', () => {
    const mit = { license: { id: 'MIT' } };
    for (const entry of [
      { acknowledgement: 'Declared', license: { id: 'GPL-3.0-only' } },
      { license: { id: 'GPL-3.0-only', acknowledgement: 'detected' } },
      { license: { id: 'MIT', name: 'GPL-3.0-only' } },
      { license: { id: 'MIT', name: 'GPL-3.0-only OR AGPL-3.0-only' } },
    ]) {
      expect(cdxRow([mit, entry]), JSON.stringify(entry)).toMatchObject({ class: 'copyleft', look: true });
    }
    for (const entry of [{ license: { id: { text: 'GPL-3.0-only' }, name: 'MIT' } }, { expression: ['GPL-3.0-only'], license: { id: 'MIT' } }]) {
      expect(cdxRow([entry]), JSON.stringify(entry)).toMatchObject({ class: 'unclear', look: true });
    }
    // A title next to the id says nothing else.
    expect(cdxRow([{ license: { id: 'MIT', name: 'MIT License' } }])).toMatchObject({ license: 'MIT', class: 'permissive', look: false });
    expect(cdxRow([{ license: { id: 'MIT', name: 'mit' } }])).toMatchObject({ license: 'MIT', look: false });
  });

  it('says once that no entry is an SPDX expression', () => {
    expect(cdxRow([{ license: { name: '(MIT OR ISC' } }, { license: { name: 'GPL-3.0-only)' } }]).reason).toBe(
      '2 entries are not an SPDX expression; the BOM lists several licences without AND or OR, read as AND',
    );
  });

  it('does not fall back to a milder declared licence when the concluded one cannot be read', () => {
    const row = cdxRow([
      { acknowledgement: 'concluded', license: { text: { content: 'GNU GENERAL PUBLIC LICENSE' }, acknowledgement: 'concluded' } },
      { license: { id: 'MIT', acknowledgement: 'declared' } },
    ]);
    expect(row).toMatchObject({ readFrom: 'concluded', class: 'unclear', look: true });
  });

  it('reads the XML form alike', () => {
    const xml = `<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1"><components><component type="library"><name>acme-lib</name><version>1.0</version><licenses><license><name>MIT OR Apache-2.0</name></license><license><id>GPL-3.0-only</id></license></licenses></component></components></bom>`;
    expect(review('a.cdx.xml', xml).rows[0]).toMatchObject({ class: 'copyleft', look: true });
  });

  it('leaves one entry as it was: the term is not named again', () => {
    expect(cdxRow([{ license: { id: 'MIT' } }])).toMatchObject({ class: 'permissive', look: false, reason: 'ScanCode category: Permissive' });
    expect(cdxRow([{ expression: 'MIT OR GPL-2.0-only' }])).toMatchObject({ class: 'permissive', look: false });
  });
});

describe('several licences of an SPDX 3 package', () => {
  const B = 'https://acme.example/d#';
  const listed = (id: string) => `https://spdx.org/licenses/${id}`;
  const spdx3 = (nodes: object[]) =>
    JSON.stringify({
      '@context': 'https://spdx.org/rdf/3.0.1/spdx-context.jsonld',
      '@graph': [
        { type: 'CreationInfo', '@id': '_:c', specVersion: '3.0.1', created: '2026-01-01T00:00:00Z', createdBy: [`${B}org`] },
        { type: 'Organization', spdxId: `${B}org`, creationInfo: '_:c', name: 'ACME' },
        { type: 'SpdxDocument', spdxId: `${B}doc`, creationInfo: '_:c', name: 'd', rootElement: [`${B}p`] },
        { type: 'software_Package', spdxId: `${B}p`, creationInfo: '_:c', name: 'acme-lib', software_packageVersion: '1.0' },
        ...nodes,
      ],
    });
  let n = 0;
  const licence = (to: unknown, type = 'hasConcludedLicense') => ({ type: 'Relationship', spdxId: `${B}r${n++}`, creationInfo: '_:c', from: `${B}p`, relationshipType: type, to });
  const row = (nodes: object[], policy?: LicenseReviewPolicy) => review('d.spdx3.json', spdx3(nodes), policy).rows[0]!;

  it('takes every target and every relationship: the package is governed by each', () => {
    for (const nodes of [
      [licence([listed('MIT'), listed('GPL-3.0-only')])],
      [licence([listed('GPL-3.0-only')]), licence([listed('MIT')])],
      [licence([listed('MIT')]), licence([listed('GPL-3.0-only')])],
    ]) {
      expect(row(nodes)).toMatchObject({ class: 'copyleft', look: true });
      expect(row(nodes).license).toMatch(/^(MIT AND GPL-3\.0-only|GPL-3\.0-only AND MIT)$/);
      expect(row(nodes, strict)).toMatchObject({ level: 'deny' });
    }
  });

  it('reads a licence written into the relationship itself', () => {
    const inline = { type: 'simplelicensing_LicenseExpression', spdxId: `${B}inline`, creationInfo: '_:c', simplelicensing_licenseExpression: 'GPL-3.0-only' };
    expect(row([licence([inline, listed('MIT')])])).toMatchObject({ class: 'copyleft', look: true });
  });

  it('names one licence once, and keeps a group together', () => {
    expect(row([licence([listed('MIT')]), licence([listed('MIT')])]).license).toBe('MIT');
    const either = { type: 'simplelicensing_LicenseExpression', spdxId: `${B}either`, creationInfo: '_:c', simplelicensing_licenseExpression: 'MIT or ISC' };
    expect(row([either, licence([`${B}either`, listed('GPL-2.0-only')])]).license).toBe('(MIT OR ISC) AND GPL-2.0-only');
  });

  it('never lets a member of a set open a group of its own', () => {
    const member = (text: string, id: string) => ({ type: 'simplelicensing_LicenseExpression', spdxId: `${B}${id}`, creationInfo: '_:c', simplelicensing_licenseExpression: text });
    const set = { type: 'expandedlicensing_ConjunctiveLicenseSet', spdxId: `${B}set`, creationInfo: '_:c', expandedlicensing_member: [`${B}m`, listed('GPL-3.0-only')] };
    expect(row([member('(MIT)OR(ISC)', 'm'), set, licence([`${B}set`])])).toMatchObject({ class: 'copyleft', look: true });
    expect(row([member('MIT) OR (MIT', 'm'), set, licence([`${B}set`])])).toMatchObject({ look: true });
    expect(row([member('MIT) OR (MIT', 'm'), licence([`${B}m`, listed('GPL-3.0-only')])]).look).toBe(true);
  });

  it('holds a package at unclear when one of its statements cannot be read, whatever the others say', () => {
    const mystery = { type: 'expandedlicensing_Mystery', spdxId: `${B}mystery`, creationInfo: '_:c' };
    expect(row([mystery, licence([listed('MIT'), `${B}mystery`])])).toMatchObject({ class: 'unclear', look: true });
    expect(row([mystery, licence([`${B}mystery`]), licence([listed('MIT')], 'hasDeclaredLicense')])).toMatchObject({ readFrom: 'concluded', class: 'unclear', look: true });
    expect(row([mystery, licence([listed('GPL-3.0-only'), `${B}mystery`])])).toMatchObject({ class: 'copyleft', look: true });
  });
});

describe('licence fields of an SPDX 2 package in a form the spec does not allow', () => {
  const json = (pkg: object) =>
    JSON.stringify({
      spdxVersion: 'SPDX-2.3', dataLicense: 'CC0-1.0', SPDXID: 'SPDXRef-DOCUMENT', name: 'd', documentNamespace: 'https://acme.example/d',
      creationInfo: { created: '2026-01-01T00:00:00Z', creators: ['Tool: acme'] },
      packages: [{ SPDXID: 'SPDXRef-a', name: 'acme-lib', versionInfo: '1.0', downloadLocation: 'NOASSERTION', ...pkg }],
    });

  it('counts a concluded licence that is no text as unclear, not as missing', () => {
    for (const licenseConcluded of [['GPL-3.0-only'], { id: 'GPL-3.0-only' }, 3]) {
      const row = review('d.spdx.json', json({ licenseConcluded, licenseDeclared: 'MIT' })).rows[0]!;
      expect(row, JSON.stringify(licenseConcluded)).toMatchObject({ readFrom: 'concluded', class: 'unclear', look: true });
    }
    expect(review('d.spdx.json', json({ licenseConcluded: null, licenseDeclared: 'MIT' })).rows[0]).toMatchObject({ class: 'permissive', look: false });
  });

  it('does not let a repeated tag replace what the first one said', () => {
    const tv = (tags: string[]) =>
      ['SPDXVersion: SPDX-2.3', 'DataLicense: CC0-1.0', 'SPDXID: SPDXRef-DOCUMENT', 'DocumentName: d', 'DocumentNamespace: https://acme.example/d', 'Creator: Tool: acme', 'Created: 2026-01-01T00:00:00Z', '', 'PackageName: acme-lib', 'SPDXID: SPDXRef-a', 'PackageVersion: 1.0', 'PackageDownloadLocation: NOASSERTION', ...tags, ''].join('\n');
    const repeated = review('d.spdx', tv(['PackageLicenseConcluded: GPL-3.0-only', 'PackageLicenseConcluded: MIT']));
    expect(repeated.rows[0]).toMatchObject({ look: true });
    expect(repeated.rows[0]!.class).not.toBe('permissive');
    expect(review('d.spdx', tv(['PackageLicenseConcluded: MIT', 'PackageLicenseConcluded: MIT'])).rows[0]).toMatchObject({ class: 'permissive', look: false });
  });

  it('says so in the diagnostics', () => {
    const loaded = loadedFromText('d.spdx.json', json({ licenseConcluded: ['GPL-3.0-only'] }));
    expect(loaded.document.elements[0]!.licenseUnread).toEqual(['concluded']);
  });
});

describe('what the review leaves out', () => {
  const mit = component([{ license: { id: 'MIT' } }]);
  const gpl = [{ license: { id: 'GPL-3.0-only' } }];

  it('reviews an image that states a licence and leaves out only those that state none', () => {
    const r = review('a.cdx.json', cdxText([mit, { type: 'container', name: 'acme-tool', version: '1', licenses: gpl }, { type: 'container', name: 'acme-base', version: '1' }, { type: 'operating-system', name: 'acme-os', version: '1', licenses: [{ license: { name: 'NOASSERTION' } }] }]));
    expect(r.rows.find((row) => row.name === 'acme-tool')).toMatchObject({ class: 'copyleft', look: true });
    expect(r.images).toEqual({ packages: 2, names: ['acme-base', 'acme-os'] });
    expect(licenseReviewHeadline(r).answer).toBe('1 of 2 application packages needs a look');
  });

  it('counts the files, and how many of them state a licence to look at', () => {
    const r = review('a.cdx.json', cdxText([mit, { type: 'file', name: 'libgpl.so', licenses: gpl }, { type: 'file', name: 'libmit.so', licenses: [{ license: { id: 'MIT' } }] }, { type: 'file', name: 'data.bin' }]));
    expect(r.files).toEqual({ files: 3, look: 1, names: ['libgpl.so'] });
    const meta = { generatedAt: '2026-01-01T00:00:00Z' };
    expect(licenseReviewToMarkdown(r, meta)).toContain('Files are not reviewed: 1 of 3 files states a licence to look at (libgpl.so).');
    expect(JSON.parse(licenseReviewToJson(r, meta)).totals.files).toEqual({ files: 3, look: 1, names: ['libgpl.so'] });
    expect(review('a.cdx.json', cdxText([mit])).files).toEqual({ files: 0, look: 0, names: [] });
  });

  it('applies the policy to the files as well', () => {
    const r = review('a.cdx.json', cdxText([mit, { type: 'file', name: 'libmpl.so', licenses: [{ license: { id: 'MPL-2.0' } }] }]), { name: 'p', origin: 'own', policy: { licenses: { 'MPL-2.0': 'allow', MIT: 'allow' } } });
    expect(r.files).toEqual({ files: 1, look: 0, names: [] });
  });
});

describe('rows and exports stay in proportion to the document', () => {
  it('keeps packages of two ecosystems apart', () => {
    const r = review('a.cdx.json', cdxText([component([{ license: { id: 'MIT' } }], { purl: 'pkg:npm/acme-lib@1.0' }), component([{ license: { id: 'MIT' } }], { purl: 'pkg:pypi/acme-lib@1.0' })]));
    expect(r.rows.map((row) => row.purlType).sort()).toEqual(['npm', 'pypi']);
  });

  it('cuts a very long licence text in every export and says how long it was', () => {
    const long = Array.from({ length: 3000 }, () => 'GPL-2.0-only').join(' AND ');
    const r = review('a.cdx.json', cdxText([component([{ expression: long }])]));
    expect(r.rows[0]!.license).toHaveLength(long.length);
    const meta = { generatedAt: '2026-01-01T00:00:00Z' };
    for (const text of [licenseReviewToCsv(r), licenseReviewToJson(r, meta), licenseReviewToMarkdown(r, meta)]) {
      expect(text.length).toBeLessThan(12_000);
      expect(text).toContain(`(${long.length} characters)`);
    }
  });

  it('names a document with a very long file name by its start', () => {
    const r = review(`${'x'.repeat(50_000)}.cdx.json`, cdxText(Array.from({ length: 50 }, (_, i) => component([{ license: { id: 'MIT' } }], { name: `lib-${i}` }))));
    expect(licenseReviewToCsv(r).length).toBeLessThan(60_000);
  });
});
