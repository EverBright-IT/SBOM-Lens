import { describe, expect, it } from 'vitest';
import { hasUniqueIdentifier } from '../../model/document';
import { parseDocument } from '../parser';
import { loadedFromText } from '../../test-fixtures';
import { addDocuments, emptyWorkspace } from '../../workspace/workspace';

/**
 * CycloneDX 1.x JSON → document model: component mapping (purl, CPE, files,
 * hashes, licenses), dependencies, and the BOM-Link cascade — a parent BOM
 * linking a child by urn:cdx resolves through the same namespace matcher
 * SPDX cascades use.
 */

const CHILD_SERIAL = 'urn:uuid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';

function bom(extra: Record<string, unknown>): string {
  return JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, ...extra });
}

function input(fileName: string, text: string) {
  return { fileName, text, sha1: 'f'.repeat(39) + fileName.length.toString(16), byteSize: text.length };
}

describe('parseCdxJson', () => {
  it('maps components with purl, CPE, supplier, hashes, and licenses', () => {
    const text = bom({
      serialNumber: CHILD_SERIAL,
      metadata: {
        timestamp: '2026-05-01T00:00:00Z',
        authors: [{ name: 'ACME Security' }],
        tools: { components: [{ name: 'acme-gen', version: '2.0' }] },
        component: { type: 'application', 'bom-ref': 'root', name: 'acme-web', version: '1.0.0' },
      },
      components: [
        {
          type: 'library',
          'bom-ref': 'lib-a',
          name: 'left-pad',
          version: '1.3.0',
          purl: 'pkg:npm/left-pad@1.3.0',
          cpe: 'cpe:2.3:a:acme:left-pad:1.3.0:*:*:*:*:*:*:*',
          supplier: { name: 'ACME Corp' },
          hashes: [{ alg: 'SHA-256', content: 'AB'.repeat(32) }],
          // Both placements the 1.6 schema allows for `acknowledgement`:
          // beside `expression`, and inside the `license` object.
          licenses: [
            { license: { id: 'MIT' } },
            { expression: 'Apache-2.0', acknowledgement: 'concluded' },
            { license: { id: 'BSD-3-Clause', acknowledgement: 'concluded' } },
          ],
          description: 'padding',
        },
        { type: 'file', 'bom-ref': 'f-1', name: './src/app.js', hashes: [{ alg: 'SHA-1', content: 'c'.repeat(40) }] },
      ],
      dependencies: [{ ref: 'root', dependsOn: ['lib-a'] }],
    });
    const { document } = parseDocument(input('acme.cdx.json', text));
    expect(document).not.toBeNull();
    const doc = document!;

    expect(doc.spec).toMatchObject({ model: 'cyclonedx', version: 'CycloneDX-1.6', serialization: 'json' });
    expect(doc.namespace).toBe('urn:cdx:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/1');
    expect(doc.name).toBe('acme-web');
    expect(doc.created).toBe('2026-05-01T00:00:00Z');
    expect(doc.creators).toEqual(['Tool: acme-gen-2.0', 'Person: ACME Security']);
    expect(doc.describes).toEqual(['root']);

    const lib = doc.elements.find((e) => e.name === 'left-pad')!;
    expect(lib).toMatchObject({
      kind: 'package',
      version: '1.3.0',
      purl: 'pkg:npm/left-pad@1.3.0',
      supplier: 'ACME Corp',
      purpose: 'LIBRARY',
      licenseDeclared: 'MIT',
      licenseConcluded: 'Apache-2.0 AND BSD-3-Clause',
    });
    expect(lib.checksums).toEqual([{ algorithm: 'SHA256', value: 'ab'.repeat(32) }]);
    // The CPE lands as a SECURITY external reference — the VEX overlay's
    // CPE matching reads exactly this shape.
    expect(lib.externalRefs).toContainEqual({
      category: 'SECURITY',
      type: 'cpe23Type',
      locator: 'cpe:2.3:a:acme:left-pad:1.3.0:*:*:*:*:*:*:*',
    });

    const file = doc.elements.find((e) => e.name === './src/app.js')!;
    expect(file.kind).toBe('file');
    expect(file.purpose).toBeUndefined();

    expect(doc.relationships).toContainEqual({
      from: { kind: 'local', spdxId: 'root' },
      type: 'DEPENDS_ON',
      to: { kind: 'local', spdxId: 'lib-a' },
    });
  });

  it('reports unmapped dependency refs instead of guessing', () => {
    const text = bom({ components: [], dependencies: [{ ref: 'ghost', dependsOn: ['also-ghost'] }] });
    const { document, diagnostics } = parseDocument(input('deps.cdx.json', text));
    expect(document).not.toBeNull();
    expect(diagnostics.some((d) => d.code === 'CDX_DEPENDENCIES_UNMAPPED')).toBe(true);
  });

  it('turns BOM-Links into external document refs with element fragments', () => {
    const text = bom({
      metadata: { component: { type: 'application', 'bom-ref': 'root', name: 'parent' } },
      components: [
        {
          type: 'library',
          'bom-ref': 'uses-child',
          name: 'child-user',
          externalReferences: [
            { type: 'bom', url: `urn:cdx:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/1#comp-x` },
            { type: 'website', url: 'https://acme.example' },
          ],
        },
      ],
      dependencies: [{ ref: 'root', dependsOn: ['urn:cdx:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/1'] }],
    });
    const { document } = parseDocument(input('parent.cdx.json', text));
    const doc = document!;

    expect(doc.externalDocumentRefs).toHaveLength(1);
    expect(doc.externalDocumentRefs[0]).toMatchObject({
      uri: 'urn:cdx:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/1',
    });
    const docRef = doc.externalDocumentRefs[0]!.docRef;
    // The component carrying the link depends on the element over there...
    expect(doc.relationships).toContainEqual({
      from: { kind: 'local', spdxId: 'uses-child' },
      type: 'DEPENDS_ON',
      to: { kind: 'external', docRef, spdxId: 'comp-x' },
    });
    // ...and a dependsOn BOM-Link points at the document as a whole.
    expect(doc.relationships).toContainEqual({
      from: { kind: 'local', spdxId: 'root' },
      type: 'DEPENDS_ON',
      to: { kind: 'external', docRef, spdxId: null },
    });
  });

  it('resolves a BOM-Link cascade through the existing namespace matcher', () => {
    const parent = bom({
      serialNumber: 'urn:uuid:11111111-2222-3333-4444-555555555555',
      metadata: { component: { type: 'application', 'bom-ref': 'root', name: 'parent-app' } },
      components: [
        {
          type: 'library',
          'bom-ref': 'sub',
          name: 'subsystem',
          externalReferences: [{ type: 'bom', url: `${CHILD_SERIAL.replace('urn:uuid:', 'urn:cdx:')}/1` }],
        },
      ],
    });
    const child = bom({
      serialNumber: CHILD_SERIAL,
      metadata: { component: { type: 'application', 'bom-ref': 'root', name: 'child-app' } },
    });

    const loadedParent = loadedFromText('parent.cdx.json', parent);
    const loadedChild = loadedFromText('child.cdx.json', child);
    const { workspace } = addDocuments(emptyWorkspace, [loadedParent, loadedChild]);

    const resolutions = [...workspace.resolutions.values()];
    expect(resolutions).toHaveLength(1);
    expect(resolutions[0]).toMatchObject({
      status: 'resolved',
      targetDocId: loadedChild.document.id,
    });
  });

  it('fragment ids match the child document verbatim (nesting invariant)', () => {
    // The parent addresses a NON-root element of the child; the fragment
    // must equal the child element's spdxId so the tree nests the addressed
    // element instead of silently falling back to the child's root.
    const parent = bom({
      components: [
        {
          type: 'library',
          'bom-ref': 'edge',
          name: 'edge',
          externalReferences: [{ type: 'bom', url: 'urn:cdx:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/1#jwt-lib' }],
        },
      ],
    });
    const child = bom({
      serialNumber: CHILD_SERIAL,
      metadata: { component: { type: 'application', 'bom-ref': 'auth-root', name: 'auth' } },
      components: [{ type: 'library', 'bom-ref': 'jwt-lib', name: 'jwt-lib', version: '9.2.1' }],
    });
    const loadedParent = loadedFromText('parent.cdx.json', parent);
    const loadedChild = loadedFromText('child.cdx.json', child);

    const externalRel = loadedParent.document.relationships.find((r) => r.to.kind === 'external')!;
    const fragment = externalRel.to.kind === 'external' ? externalRel.to.spdxId : null;
    expect(fragment).toBe('jwt-lib');
    expect(loadedChild.indexes.elementBySpdxId.has(fragment!)).toBe(true);
  });

  it('matches BOM-Link URNs case-insensitively', () => {
    const parent = bom({
      metadata: { component: { type: 'application', 'bom-ref': 'r', name: 'p' } },
      components: [
        {
          type: 'library',
          'bom-ref': 's',
          name: 's',
          externalReferences: [{ type: 'bom', url: 'URN:CDX:AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE/1' }],
        },
      ],
    });
    const child = bom({
      serialNumber: 'urn:uuid:AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE',
      metadata: { component: { type: 'application', 'bom-ref': 'r', name: 'c' } },
    });
    const { workspace } = addDocuments(emptyWorkspace, [
      loadedFromText('p.cdx.json', parent),
      loadedFromText('c.cdx.json', child),
    ]);
    expect([...workspace.resolutions.values()][0]).toMatchObject({ status: 'resolved' });
  });

  it('tolerates a digit-string BOM version and unknown cpe forms', () => {
    const text = bom({
      serialNumber: CHILD_SERIAL,
      version: '2',
      components: [{ type: 'library', 'bom-ref': 'x', name: 'x', cpe: 'cpe:weird' }],
    });
    const { document } = parseDocument(input('v.cdx.json', text));
    expect(document!.namespace).toBe('urn:cdx:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/2');
    expect(document!.elements[0]!.externalRefs).toContainEqual({
      category: 'SECURITY',
      type: 'cpe',
      locator: 'cpe:weird',
    });
  });
});

describe('CycloneDX reading gaps', () => {
  const subject = { type: 'application', 'bom-ref': 'app', name: 'app', version: '1.0.0' };
  const evaluateWith = async (text: string, profileName: 'ntia' | 'bsi') => {
    const { evaluateProfile } = await import('../../profile/evaluate');
    const profile = profileName === 'ntia' ? (await import('../../profile/ntia')).NTIA_PROFILE : (await import('../../profile/bsi')).BSI_TR_03183_PROFILE;
    return evaluateProfile(emptyWorkspace, loadedFromText('gaps.cdx.json', text), profile);
  };

  it('reads an explicitly empty dependency entry as the statement "no dependencies"', async () => {
    const text = bom({
      metadata: { component: subject },
      components: [{ type: 'library', 'bom-ref': 'lib', name: 'lib', version: '2.0.0' }],
      dependencies: [{ ref: 'app', dependsOn: ['lib'] }, { ref: 'lib', dependsOn: [] }],
    });
    const { document } = parseDocument(input('deps.cdx.json', text));
    expect(document!.relationships).toContainEqual({
      from: { kind: 'local', spdxId: 'lib' },
      type: 'DEPENDS_ON',
      to: { kind: 'special', value: 'NONE' },
    });
  });

  it('lets a leaf SBOM pass the dependency checks', async () => {
    // TR-03183-2 appendix 8.2: components without dependencies are declared as empty elements.
    const text = bom({ metadata: { component: subject }, dependencies: [{ ref: 'app' }] });
    const { document } = parseDocument(input('leaf.cdx.json', text));
    expect(document!.relationships).toContainEqual({
      from: { kind: 'local', spdxId: 'app' },
      type: 'DEPENDS_ON',
      to: { kind: 'special', value: 'NONE' },
    });
    expect((await evaluateWith(text, 'ntia')).results.find((r) => r.id === 'relationships')?.pass).toBe(true);
    expect((await evaluateWith(text, 'bsi')).results.find((r) => r.id === 'primary-dependencies')?.pass).toBe(true);
  });

  it('adds no NONE edge when the targets only fail to resolve', () => {
    const text = bom({ metadata: { component: subject }, dependencies: [{ ref: 'app', dependsOn: ['ghost'] }] });
    const result = parseDocument(input('ghost.cdx.json', text));
    expect(result.document!.relationships.filter((r) => r.type === 'DEPENDS_ON')).toEqual([]);
    expect(result.diagnostics.map((d) => d.code)).toContain('CDX_DEPENDENCIES_UNMAPPED');
  });

  it('reads a dependsOn that is no list of bom-refs as no statement, not as "no dependencies"', async () => {
    for (const dependsOn of ['lib', { ref: 'lib' }, [1, null], [{ ref: 'lib' }]]) {
      const text = bom({ metadata: { component: subject }, dependencies: [{ ref: 'app', dependsOn }] });
      const result = parseDocument(input('bad-deps.cdx.json', text));
      expect(result.document!.relationships.filter((r) => r.type === 'DEPENDS_ON'), JSON.stringify(dependsOn)).toEqual([]);
      expect(result.diagnostics.map((d) => d.code), JSON.stringify(dependsOn)).toContain('CDX_DEPENDENCY_UNREADABLE');
      expect((await evaluateWith(text, 'bsi')).results.find((r) => r.id === 'primary-dependencies')?.pass).toBe(false);
    }
  });

  it('says when vulnerabilities are present but not read, and reads the compositions', () => {
    const text = bom({
      metadata: { component: subject },
      components: [{ type: 'library', 'bom-ref': 'lib', name: 'lib' }],
      vulnerabilities: [{ id: 'CVE-2026-0001' }, { id: 'CVE-2026-0002' }],
      compositions: [{ aggregate: 'complete', assemblies: ['app'] }],
    });
    const { document, diagnostics } = parseDocument(input('vulns.cdx.json', text));
    expect(diagnostics.find((d) => d.code === 'CDX_VULNERABILITIES_NOT_READ')).toMatchObject({ severity: 'info' });
    expect(diagnostics.find((d) => d.code === 'CDX_VULNERABILITIES_NOT_READ')?.message).toContain('2 vulnerabilit');
    expect(diagnostics.map((d) => d.code)).not.toContain('CDX_COMPOSITIONS_NOT_READ');
    expect(document!.compositions).toHaveLength(1);
  });

  it('reads a component type that exists only on the prototype chain as plain text', () => {
    const text = bom({
      metadata: { component: subject },
      components: [
        { type: 'constructor', 'bom-ref': 'a', name: 'a' },
        { type: '__proto__', 'bom-ref': 'b', name: 'b' },
        { type: 'toString', 'bom-ref': 'c', name: 'c' },
      ],
    });
    const { document } = parseDocument(input('proto.cdx.json', text));
    const purposes = Object.fromEntries(document!.elements.map((e) => [e.name, e.purpose]));
    expect(purposes).toMatchObject({ a: 'CONSTRUCTOR', b: '__PROTO__', c: 'TOSTRING' });
  });

  it('states "no dependencies" for an entry that only provides', () => {
    const text = bom({
      metadata: { component: subject },
      components: [
        { type: 'library', 'bom-ref': 'crypto', name: 'crypto' },
        { type: 'cryptographic-asset', 'bom-ref': 'aes', name: 'AES' },
      ],
      dependencies: [{ ref: 'crypto', provides: ['aes'] }],
    });
    const rels = parseDocument(input('provides.cdx.json', text)).document!.relationships;
    expect(rels).toContainEqual({ from: { kind: 'local', spdxId: 'crypto' }, type: 'PROVIDES', to: { kind: 'local', spdxId: 'aes' } });
    expect(rels).toContainEqual({ from: { kind: 'local', spdxId: 'crypto' }, type: 'DEPENDS_ON', to: { kind: 'special', value: 'NONE' } });
  });

  it('never states "none" next to targets, and states it once per component', () => {
    const text = bom({
      metadata: { component: subject },
      components: [
        { type: 'library', 'bom-ref': 'lib', name: 'lib' },
        { type: 'library', 'bom-ref': 'leaf', name: 'leaf' },
      ],
      // Spec-invalid repeats of one ref: the reader must not contradict itself.
      dependencies: [{ ref: 'app', dependsOn: [] }, { ref: 'app', dependsOn: ['lib'] }, { ref: 'leaf' }, { ref: 'leaf', dependsOn: [] }],
    });
    const none = parseDocument(input('repeat.cdx.json', text)).document!.relationships.filter(
      (r) => r.type === 'DEPENDS_ON' && r.to.kind === 'special',
    );
    expect(none).toEqual([{ from: { kind: 'local', spdxId: 'leaf' }, type: 'DEPENDS_ON', to: { kind: 'special', value: 'NONE' } }]);
  });

  it('suffixes many duplicate bom-refs and names in linear time', () => {
    const count = 6000;
    const components = [
      ...Array.from({ length: count }, () => ({ type: 'library', 'bom-ref': 'dup', name: 'dup' })),
      ...Array.from({ length: count }, () => ({ type: 'library', name: 'same name' })),
    ];
    const text = bom({ metadata: { component: subject }, components });
    const started = performance.now();
    const { document } = parseDocument(input('dups.cdx.json', text));
    const elapsed = performance.now() - started;
    const ids = document!.elements.map((e) => e.spdxId);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids).toContain(`dup-${count}`);
    expect(ids).toContain(`SPDXRef-same-name-${count}`);
    expect(elapsed).toBeLessThan(1500);
  });
});

describe('CycloneDX shapes as TR-03183-2 appendix 8.2 prints them (read and named)', () => {
  const parse = (extra: Record<string, unknown>) => {
    const result = parseDocument(input('tr.cdx.json', bom(extra)));
    expect(result.document).not.toBeNull();
    return result;
  };
  const shapes = (diagnostics: { code: string; message: string }[]) =>
    diagnostics.find((d) => d.code === 'CDX_SCHEMA_NONSTANDARD_SHAPE')?.message;

  it('reads a manufacturer list and a url given as a string, for the BOM and for a component', () => {
    const { document, diagnostics } = parse({
      metadata: {
        timestamp: '2026-12-01T00:00:00Z',
        manufacturer: [{ name: 'ACME Corp', url: 'https://acme.example' }],
        component: {
          type: 'application',
          'bom-ref': 'app',
          name: 'app',
          version: '1.0.0',
          manufacturer: [{ name: 'ACME Engineering', contact: [{ email: 'dev@acme.example' }] }, { name: 'ACME Labs', url: 'https://labs.acme.example' }],
        },
      },
    });
    expect(document!.creators).toEqual(['Organization: ACME Corp (https://acme.example)']);
    expect(document!.elements[0]!.originator).toBe('ACME Engineering (dev@acme.example), ACME Labs (https://labs.acme.example)');
    const message = shapes(diagnostics);
    expect(message).toMatch(/^4 value\(s\)/);
    expect(message).toContain('metadata.manufacturer: a list');
  });

  it('names nothing when the manufacturer is one object with a url list', () => {
    const { document, diagnostics } = parse({
      metadata: {
        manufacturer: { name: 'ACME Corp', url: ['https://acme.example'], contact: [{ email: 'sbom@acme.example' }] },
        component: { type: 'application', 'bom-ref': 'app', name: 'app', version: '1.0.0' },
      },
    });
    expect(document!.creators).toEqual(['Organization: ACME Corp (sbom@acme.example)']);
    expect(shapes(diagnostics)).toBeUndefined();
  });

  it('reads swid.tagId as an identifier of the component (table 11)', () => {
    const { document } = parse({
      metadata: { component: { type: 'application', 'bom-ref': 'app', name: 'app', version: '1.0.0', swid: { tagId: 'example.acme.app-1.0.0', name: 'app' } } },
    });
    const app = document!.elements[0]!;
    expect(app.externalRefs).toContainEqual({ category: 'SECURITY', type: 'swid', locator: 'example.acme.app-1.0.0' });
    expect(hasUniqueIdentifier(app)).toBe(true);
  });
});

describe('CycloneDX persistent identifiers (1.6)', () => {
  const GITOID = 'gitoid:blob:sha1:a94a8fe5ccb19ba61c4c0873d391e987982fbbd3';
  const GITOID_256 = 'gitoid:blob:sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';
  const SWHID = 'swh:1:cnt:94a9ed024d3859793618152ea559a168bbcbb5e2';
  const component = (name: string, ids: Record<string, unknown>) => ({ type: 'library', 'bom-ref': name, name, ...ids });
  const read = (...components: Record<string, unknown>[]) =>
    parseDocument(input('ids.cdx.json', bom({ components }))).document!.elements;

  it('takes no absence for an identifier, and keeps a bounded number of them', () => {
    const [none] = read(component('none', { swhid: ['NOASSERTION', ' NONE '], omniborId: 'NOASSERTION' }));
    expect(none!.externalRefs).toBeUndefined();
    const [many] = read(component('many', { swhid: Array.from({ length: 100_000 }, (_, i) => `swh:1:cnt:${i}`) }));
    expect(many!.externalRefs).toHaveLength(64);
  });

  it('reads omniborId and swhid as identifiers of the component, in order', () => {
    const [both] = read(component('both', { omniborId: [GITOID, GITOID_256], swhid: [SWHID] }));
    expect(both!.externalRefs).toEqual([
      { category: 'PERSISTENT-ID', type: 'omniborId', locator: GITOID },
      { category: 'PERSISTENT-ID', type: 'omniborId', locator: GITOID_256 },
      { category: 'PERSISTENT-ID', type: 'swhid', locator: SWHID },
    ]);
  });

  it('counts a component that states only one of them as identified', () => {
    const elements = read(
      component('only-swhid', { swhid: [SWHID] }),
      component('only-omnibor', { omniborId: [GITOID] }),
      component('neither', {}),
    );
    expect(elements.map((element) => [element.name, hasUniqueIdentifier(element)])).toEqual([
      ['only-swhid', true],
      ['only-omnibor', true],
      ['neither', false],
    ]);
  });

  it('reads a single string as one entry and nothing from empty or non-string entries', () => {
    const [one, empty] = read(component('one', { swhid: SWHID }), component('empty', { omniborId: ['', '  '], swhid: [42, null] }));
    expect(one!.externalRefs).toEqual([{ category: 'PERSISTENT-ID', type: 'swhid', locator: SWHID }]);
    expect(empty!.externalRefs).toBeUndefined();
    expect(hasUniqueIdentifier(empty!)).toBe(false);
  });
});
