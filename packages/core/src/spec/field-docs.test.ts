import { describe, expect, it } from 'vitest';
import type { SbomDocument, SbomElement } from '../model/document';
import { loadedFromText } from '../test-fixtures';
import type { CdxDocs, CdxFieldDoc } from './cdx-field-docs';
import { cdxDocsFor } from './cdx-field-docs';
import { SPDX23_DOCS } from './spdx23-field-docs';

/** Guards the generated spec docs against a broken regeneration. */
describe('SPDX 2.3 field docs (generated)', () => {
  it('carries descriptions for the fields the detail views show', () => {
    for (const key of ['versionInfo', 'supplier', 'downloadLocation', 'licenseConcluded']) {
      expect(SPDX23_DOCS.package[key]?.description, key).toBeTruthy();
    }
    for (const key of ['documentNamespace', 'created', 'creators']) {
      expect(SPDX23_DOCS.document[key]?.description, key).toBeTruthy();
    }
    expect(SPDX23_DOCS.file.fileName?.description).toBeTruthy();
  });

  it('carries the spec enums', () => {
    expect(SPDX23_DOCS.package.primaryPackagePurpose?.enum).toContain('CONTAINER');
    expect(SPDX23_DOCS.relationshipType?.enum).toContain('CONTAINS');
    expect(SPDX23_DOCS.relationshipType?.enum?.length).toBeGreaterThan(40);
  });

  it('links every shown field into the rendered spec', () => {
    const origin = 'https://spdx.github.io/spdx-spec/v2.3/';
    expect(SPDX23_DOCS.package.versionInfo?.specUrl).toBe(
      `${origin}package-information/#73-package-version-field`,
    );
    expect(SPDX23_DOCS.document.documentNamespace?.specUrl).toBe(
      `${origin}document-creation-information/#65-spdx-document-namespace-field`,
    );
    expect(SPDX23_DOCS.relationshipType?.specUrl).toBe(
      `${origin}relationships-between-SPDX-elements/#111-relationship-field`,
    );
    for (const group of [SPDX23_DOCS.document, SPDX23_DOCS.package, SPDX23_DOCS.file]) {
      for (const [key, doc] of Object.entries(group)) {
        expect(doc.specUrl, key).toMatch(new RegExp(`^${origin.replaceAll('.', '\\.')}`));
      }
    }
  });
});

describe('SPDX 3.0.1 field docs (hand-curated)', () => {
  it('links every entry into the 3.0.1 model pages and carries the spec name', async () => {
    const { SPDX3_DOCS } = await import('./spdx3-field-docs');
    const all = [
      ...Object.values(SPDX3_DOCS.document),
      ...Object.values(SPDX3_DOCS.package),
      ...Object.values(SPDX3_DOCS.file),
      SPDX3_DOCS.relationshipType,
    ];
    expect(all.length).toBeGreaterThanOrEqual(20);
    for (const doc of all) {
      expect(doc.specName).toBe('SPDX 3.0.1');
      expect(doc.description.length).toBeGreaterThan(20);
      // Only the 3.0.1 model pages — a v2.3 link here would be the exact
      // mistake this set exists to prevent.
      expect(doc.specUrl).toMatch(/^https:\/\/spdx\.github\.io\/spdx-spec\/v3\.0\.1\/model\//);
    }
  });

  it('covers the field keys the detail views look up', async () => {
    const { SPDX3_DOCS } = await import('./spdx3-field-docs');
    for (const key of ['documentNamespace', 'spdxVersion', 'created', 'creators', 'dataLicense', 'externalDocumentRefs']) {
      expect(SPDX3_DOCS.document[key], `document.${key}`).toBeDefined();
    }
    for (const key of [
      'versionInfo',
      'primaryPackagePurpose',
      'supplier',
      'originator',
      'downloadLocation',
      'licenseConcluded',
      'licenseDeclared',
      'externalRefs',
      'checksums',
      'SPDXID',
    ]) {
      expect(SPDX3_DOCS.package[key], `package.${key}`).toBeDefined();
    }
    expect(SPDX3_DOCS.file.checksums).toBeDefined();
  });
});

describe('OCM field docs (hand-curated)', () => {
  it('links every entry into the ocm-spec repo and carries the OCM spec name', async () => {
    const { OCM_DOCS } = await import('./ocm-field-docs');
    const all = [
      ...Object.values(OCM_DOCS.document),
      ...Object.values(OCM_DOCS.package),
      OCM_DOCS.relationshipType,
    ];
    expect(all.length).toBeGreaterThanOrEqual(10);
    for (const doc of all) {
      expect(doc.specName).toBe('OCM');
      expect(doc.description.length).toBeGreaterThan(20);
      expect(doc.specUrl).toMatch(
        /^https:\/\/github\.com\/open-component-model\/ocm-spec\/blob\/main\/doc\/01-model\//,
      );
    }
  });

  it('covers the field keys the detail views look up', async () => {
    const { OCM_DOCS } = await import('./ocm-field-docs');
    for (const key of ['documentNamespace', 'spdxVersion', 'created', 'creators', 'externalDocumentRefs']) {
      expect(OCM_DOCS.document[key], `document.${key}`).toBeDefined();
    }
    for (const key of ['versionInfo', 'primaryPackagePurpose', 'downloadLocation', 'checksums', 'SPDXID']) {
      expect(OCM_DOCS.package[key], `package.${key}`).toBeDefined();
    }
  });
});

describe('CycloneDX field docs (hand-curated)', () => {
  const VERSIONS = ['1.2', '1.3', '1.4', '1.5', '1.6', '1.7'] as const;

  const entries = (docs: CdxDocs): [string, CdxFieldDoc][] => [
    ...Object.entries(docs.document).map(([key, doc]): [string, CdxFieldDoc] => [`document.${key}`, doc]),
    ...Object.entries(docs.package).map(([key, doc]): [string, CdxFieldDoc] => [`package.${key}`, doc]),
    ...Object.entries(docs.file).map(([key, doc]): [string, CdxFieldDoc] => [`file.${key}`, doc]),
    ['relationshipType', docs.relationshipType],
  ];

  it.each(VERSIONS)('names CycloneDX and links into cyclonedx.org for a %s BOM', (version) => {
    const all = entries(cdxDocsFor(`CycloneDX-${version}`));
    expect(all.length).toBeGreaterThanOrEqual(20);
    for (const [key, doc] of all) {
      const page = /^https:\/\/cyclonedx\.org\/docs\/(1\.[2-7])\/json\/#[\w-]+$/.exec(doc.specUrl ?? '')?.[1];
      expect(page, key).toBeDefined();
      // Without a specName the tooltip falls back to "SPDX 2.3"; with another
      // version than the link's it would announce the wrong page.
      expect(doc.specName, key).toBe(`CycloneDX ${page}`);
      expect(doc.description.length, key).toBeGreaterThan(40);
      expect(JSON.stringify(doc), key).not.toContain('spdx.github.io');
    }
  });

  /**
   * The anchors the pages have for the fields linked here, read from
   * cyclonedx.org/docs/1.x/json/ on 2026-12-20. Add an anchor only after
   * looking it up on the page: one that does not exist opens the page at
   * its top, and a field missing from a version has no anchor there.
   */
  const IN_EVERY_VERSION = [
    'serialNumber',
    'specVersion',
    'metadata_timestamp',
    'metadata_tools',
    'metadata_supplier',
    'externalReferences',
    'dependencies',
  ];
  const UNTIL_1_4 = [
    'metadata_component_type',
    'metadata_component_bom-ref',
    'metadata_component_supplier',
    'metadata_component_author',
    'metadata_component_version',
    'metadata_component_description',
    'metadata_component_hashes',
    'metadata_component_licenses',
    'metadata_component_copyright',
    'metadata_component_externalReferences',
  ];
  const SINCE_1_5 = [
    'metadata_tools_oneOf_i0_components_items_type',
    'metadata_tools_oneOf_i0_components_items_bom-ref',
    'metadata_tools_oneOf_i0_components_items_supplier',
    'metadata_tools_oneOf_i0_components_items_author',
    'metadata_tools_oneOf_i0_components_items_version',
    'metadata_tools_oneOf_i0_components_items_description',
    'metadata_tools_oneOf_i0_components_items_hashes',
    'metadata_tools_oneOf_i0_components_items_licenses',
    'metadata_tools_oneOf_i0_components_items_copyright',
    'metadata_tools_oneOf_i0_components_items_externalReferences',
  ];
  const SINCE_1_6 = [
    'metadata_tools_oneOf_i0_components_items_manufacturer',
    'metadata_tools_oneOf_i0_components_items_supplier_address_country',
  ];
  const ANCHORS: Record<string, string[]> = {
    '1.2': [...IN_EVERY_VERSION, ...UNTIL_1_4],
    '1.3': [...IN_EVERY_VERSION, ...UNTIL_1_4],
    '1.4': [...IN_EVERY_VERSION, ...UNTIL_1_4],
    '1.5': [...IN_EVERY_VERSION, ...SINCE_1_5],
    '1.6': [...IN_EVERY_VERSION, ...SINCE_1_5, ...SINCE_1_6],
    '1.7': [...IN_EVERY_VERSION, ...SINCE_1_5, ...SINCE_1_6],
  };

  it.each(VERSIONS)('links a %s BOM only to anchors its pages have', (version) => {
    for (const [key, doc] of entries(cdxDocsFor(`CycloneDX-${version}`))) {
      const [, page, anchor] = /\/docs\/(1\.\d)\/json\/#(.+)$/.exec(doc.specUrl ?? '') ?? [];
      expect(ANCHORS[page ?? ''], `${key} opens ${page}#${anchor}`).toContain(anchor);
      // The BOM's own version, or a later one for a field that came later.
      expect(Number(page?.slice(2)), key).toBeGreaterThanOrEqual(Number(version.slice(2)));
    }
  });

  it("follows the BOM's version, and links a later field to the version that introduced it", () => {
    const url = (version: string, key: string) => cdxDocsFor(`CycloneDX-${version}`).package[key]?.specUrl;
    const origin = 'https://cyclonedx.org/docs';
    expect(url('1.4', 'versionInfo')).toBe(`${origin}/1.4/json/#metadata_component_version`);
    expect(url('1.6', 'versionInfo')).toBe(`${origin}/1.6/json/#metadata_tools_oneOf_i0_components_items_version`);
    // manufacturer and address arrived in 1.6; before that, author names the creator.
    expect(url('1.5', 'originator')).toBe(`${origin}/1.5/json/#metadata_tools_oneOf_i0_components_items_author`);
    expect(url('1.7', 'originator')).toBe(`${origin}/1.7/json/#metadata_tools_oneOf_i0_components_items_manufacturer`);
    const country = '1.6/json/#metadata_tools_oneOf_i0_components_items_supplier_address_country';
    expect(url('1.4', 'supplierCountry')).toBe(`${origin}/${country}`);
    expect(cdxDocsFor('CycloneDX-1.4').package.supplierCountry?.specName).toBe('CycloneDX 1.6');
  });

  it.each([
    ['CycloneDX-1.0', '1.2'],
    ['CycloneDX-1.1', '1.2'],
    ['CycloneDX-1.8', '1.7'],
    ['CycloneDX-1.10', '1.7'],
    ['CycloneDX-2.0', '1.7'],
    ['CycloneDX-unknown', '1.7'],
    ['CycloneDX-1.4/../../evil', '1.7'],
    ['CycloneDX-1.4\n', '1.7'],
  ])('reads %j as %s: the string comes from the file and never enters a link', (stated, page) => {
    expect(cdxDocsFor(stated)).toBe(cdxDocsFor(`CycloneDX-${page}`));
  });

  // Every row of the detail view a doc key belongs to, and the model field
  // it shows. A row the parser starts to fill needs a text, a text for a row
  // it never fills documents nothing.
  const DOCUMENT_ROWS: Record<string, (doc: SbomDocument) => unknown> = {
    documentNamespace: (doc) => doc.namespace ?? undefined,
    spdxVersion: (doc) => doc.spec.version,
    created: (doc) => doc.created,
    creators: (doc) => doc.creators[0],
    supplier: (doc) => doc.describedSupplier?.name,
    supplierCountry: (doc) => doc.describedSupplier?.country,
    dataLicense: (doc) => doc.dataLicense,
    comment: (doc) => doc.comment,
    externalDocumentRefs: (doc) => doc.externalDocumentRefs[0],
  };
  const PACKAGE_ROWS: Record<string, (element: SbomElement) => unknown> = {
    versionInfo: (element) => element.version,
    primaryPackagePurpose: (element) => element.purpose,
    supplier: (element) => element.supplier,
    supplierCountry: (element) => element.supplierCountry,
    originator: (element) => element.originator,
    originatorCountry: (element) => element.originatorCountry,
    downloadLocation: (element) => element.downloadLocation,
    licenseConcluded: (element) => element.licenseConcluded,
    licenseDeclared: (element) => element.licenseDeclared,
    copyrightText: (element) => element.copyright,
    description: (element) => element.description,
    comment: (element) => element.comment,
    SPDXID: (element) => element.spdxId,
    externalRefs: (element) => element.externalRefs?.[0],
    checksums: (element) => element.checksums?.[0],
  };
  const FILE_ROWS: Record<string, (element: SbomElement) => unknown> = {
    licenseConcluded: (element) => element.licenseConcluded,
    copyrightText: (element) => element.copyright,
    comment: (element) => element.comment,
    checksums: (element) => element.checksums?.[0],
  };

  const JSON_BOM = JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: 'urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79',
    version: 2,
    metadata: {
      timestamp: '2026-12-01T10:00:00Z',
      licenses: [{ license: { id: 'CC0-1.0' } }],
      tools: { components: [{ type: 'application', name: 'acme-gen', version: '2.0' }] },
      supplier: { name: 'ACME Corp', address: { country: 'DE' } },
      component: { type: 'application', 'bom-ref': 'app', name: 'acme-web' },
    },
    externalReferences: [{ type: 'bom', url: 'urn:cdx:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/1' }],
    components: ['library', 'file'].map((type) => ({
      type,
      'bom-ref': `a-${type}`,
      name: `a-${type}`,
      version: '1.0.0',
      supplier: { name: 'ECME GmbH', address: { country: 'AT' } },
      manufacturer: { name: 'ECME Labs AG', address: { country: 'CH' } },
      description: 'an example',
      hashes: [{ alg: 'SHA-256', content: 'ab'.repeat(32) }],
      licenses: [
        { license: { id: 'MIT', acknowledgement: 'declared' } },
        { license: { id: 'Apache-2.0', acknowledgement: 'concluded' } },
      ],
      copyright: '(c) 2026 ECME GmbH',
      externalReferences: [{ type: 'distribution', url: 'https://ecme.example/a.tgz', comment: 'a mirror' }],
    })),
  });
  const xmlComponent = (type: string) =>
    `<component type="${type}" bom-ref="a-${type}">` +
    '<supplier><name>ECME GmbH</name><address><country>AT</country></address></supplier>' +
    '<manufacturer><name>ECME Labs AG</name><address><country>CH</country></address></manufacturer>' +
    `<name>a-${type}</name><version>1.0.0</version><description>an example</description>` +
    `<hashes><hash alg="SHA-256">${'ab'.repeat(32)}</hash></hashes>` +
    '<licenses><license acknowledgement="declared"><id>MIT</id></license>' +
    '<license acknowledgement="concluded"><id>Apache-2.0</id></license></licenses>' +
    '<copyright>(c) 2026 ECME GmbH</copyright><externalReferences><reference type="distribution">' +
    '<url>https://ecme.example/a.tgz</url><comment>a mirror</comment></reference></externalReferences></component>';
  const XML_BOM =
    '<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6" ' +
    'serialNumber="urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79" version="2"><metadata>' +
    '<timestamp>2026-12-01T10:00:00Z</timestamp><tools><components><component type="application">' +
    '<name>acme-gen</name><version>2.0</version></component></components></tools>' +
    '<component type="application" bom-ref="app"><name>acme-web</name></component>' +
    '<supplier><name>ACME Corp</name><address><country>DE</country></address></supplier>' +
    '<licenses><license><id>CC0-1.0</id></license></licenses></metadata>' +
    `<components>${xmlComponent('library')}${xmlComponent('file')}</components>` +
    '<externalReferences><reference type="bom"><url>urn:cdx:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/1</url>' +
    '</reference></externalReferences></bom>';

  it.each([
    ['JSON', 'rows.cdx.json', JSON_BOM],
    ['XML', 'rows.cdx.xml', XML_BOM],
  ])('documents exactly the rows the parser fills from a %s BOM', (_serialization, fileName, text) => {
    const { document } = loadedFromText(fileName, text);
    const docs = cdxDocsFor(document.spec.version);
    const library = document.elements.find((element) => element.name === 'a-library')!;
    const file = document.elements.find((element) => element.name === 'a-file')!;
    expect([library.kind, file.kind]).toEqual(['package', 'file']);

    const filled = <T>(rows: Record<string, (subject: T) => unknown>, subject: T) =>
      Object.keys(rows)
        .filter((key) => rows[key]!(subject) !== undefined)
        .sort();
    expect(Object.keys(docs.document).sort()).toEqual(filled(DOCUMENT_ROWS, document));
    expect(Object.keys(docs.package).sort()).toEqual(filled(PACKAGE_ROWS, library));
    expect(Object.keys(docs.file).sort()).toEqual(filled(FILE_ROWS, file));
    // The rows no CycloneDX field stands behind, spelled out.
    expect(docs.document.dataLicense).toBeUndefined();
    expect(docs.document.comment).toBeUndefined();
    expect(docs.package.downloadLocation).toBeUndefined();
    expect(docs.package.comment).toBeUndefined();
  });
});
