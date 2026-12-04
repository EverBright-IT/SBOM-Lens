import { describe, expect, it } from 'vitest';
import { parseDocument } from '../parser';
import { readCompositions } from './compositions';

/**
 * CycloneDX compositions: how complete an enumeration of assemblies or
 * dependencies is (TR-03183-2 5.2.2, appendix 8.2 table 9). Read from the
 * BOM's own key, resolved through this BOM's bom-refs, bounded, and never
 * attached to a component by guess. Small limits stand in for the real ones.
 */

const resolver = (known: Record<string, string>, ambiguous: string[] = []) => (ref: string) =>
  ambiguous.includes(ref) ? 'ambiguous' : Object.hasOwn(known, ref) ? known[ref] : undefined;

describe('readCompositions', () => {
  it('resolves each list through the bom-refs of this BOM and counts what names nothing here', () => {
    const read = readCompositions(
      [
        {
          'bom-ref': 'c1',
          aggregate: 'complete',
          assemblies: ['app', 'lib', 'app', 'urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#x'],
          dependencies: ['app', 'svc', 'nowhere'],
        },
      ],
      resolver({ app: 'id-app', lib: 'id-lib' }),
    );
    expect(read.unread).toBeUndefined();
    expect(read.compositions).toEqual([
      { aggregate: 'complete', bomRef: 'c1', assemblies: ['id-app', 'id-lib'], dependencies: ['id-app'], unresolved: 3 },
    ]);
    expect(read.unresolved).toBe(3);
  });

  it('attaches an ambiguous bom-ref to nothing', () => {
    const read = readCompositions([{ aggregate: 'complete', dependencies: ['dup'] }], resolver({ dup: 'id-dup' }, ['dup']));
    expect(read.compositions[0]).toMatchObject({ dependencies: [], unresolved: 1 });
  });

  it('keeps a composition without lists and one without an aggregate, with what they state', () => {
    const read = readCompositions([{ aggregate: 'unknown' }, { dependencies: ['app'] }], resolver({ app: 'id-app' }));
    expect(read.compositions).toEqual([
      { aggregate: 'unknown', assemblies: [], dependencies: [], unresolved: 0 },
      { assemblies: [], dependencies: ['id-app'], unresolved: 0 },
    ]);
  });

  it('reads the identifier the TR prints as ref when bom-ref is absent', () => {
    expect(readCompositions([{ ref: 'comp-a', aggregate: 'complete' }], resolver({})).compositions[0]!.bomRef).toBe('comp-a');
    expect(readCompositions([{ 'bom-ref': 'b', ref: 'a', aggregate: 'complete' }], resolver({})).compositions[0]!.bomRef).toBe('b');
  });

  it('reads only own keys: an aggregate or list on the prototype chain is not there', () => {
    const entry = JSON.parse('{"__proto__": {"aggregate": "complete", "dependencies": ["app"]}}') as Record<string, unknown>;
    const read = readCompositions([entry], resolver({ app: 'id-app' }));
    expect(read.compositions).toEqual([{ assemblies: [], dependencies: [], unresolved: 0 }]);
  });

  it('says a value that is not a list was not read, and skips entries that are not objects', () => {
    expect(readCompositions('complete', resolver({}))).toMatchObject({ compositions: [], unread: 'malformed' });
    expect(readCompositions({ aggregate: 'complete' }, resolver({}))).toMatchObject({ unread: 'malformed' });
    const mixed = readCompositions([{ aggregate: 'complete' }, 'x', 7], resolver({}));
    expect(mixed.unread).toBeUndefined();
    expect(mixed.skipped).toBe(2);
    expect(mixed.compositions).toHaveLength(1);
    for (const absent of [undefined, null]) {
      const read = readCompositions(absent, resolver({}));
      expect(read.compositions).toEqual([]);
      expect(read.unread).toBeUndefined();
    }
  });

  it('stops at its bounds for compositions and references, and says the read is incomplete', () => {
    const many = Array.from({ length: 5 }, () => ({ aggregate: 'complete', dependencies: ['app'] }));
    const byCount = readCompositions(many, resolver({ app: 'id-app' }), { compositions: 3, refs: 100 });
    expect(byCount).toMatchObject({ unread: 'capped' });
    expect(byCount.compositions).toHaveLength(3);
    const byRefs = readCompositions([{ aggregate: 'complete', dependencies: ['app', 'app', 'app', 'app'] }], resolver({ app: 'id-app' }), {
      compositions: 10,
      refs: 2,
    });
    expect(byRefs).toMatchObject({ unread: 'capped' });
  });
});

describe('compositions in a CycloneDX BOM', () => {
  const json = JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: { component: { type: 'application', 'bom-ref': 'app', name: 'app', version: '1.0.0' } },
    components: [{ type: 'library', 'bom-ref': 'lib', name: 'lib', version: '2.0.0' }],
    services: [{ 'bom-ref': 'svc', name: 'api' }],
    dependencies: [{ ref: 'app', dependsOn: ['lib'] }, { ref: 'lib', dependsOn: [] }],
    compositions: [
      { 'bom-ref': 'c1', aggregate: 'complete', dependencies: ['app', 'lib'] },
      { aggregate: 'unknown', assemblies: ['svc', 'ghost'] },
      { aggregate: 'sort-of' },
    ],
  });
  const xml =
    '<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">' +
    '<metadata><component type="application" bom-ref="app"><name>app</name><version>1.0.0</version></component></metadata>' +
    '<components><component type="library" bom-ref="lib"><name>lib</name><version>2.0.0</version></component></components>' +
    '<services><service bom-ref="svc"><name>api</name></service></services>' +
    '<dependencies><dependency ref="app"><dependency ref="lib"/></dependency><dependency ref="lib"/></dependencies>' +
    '<compositions>' +
    '<composition bom-ref="c1"><aggregate>complete</aggregate><dependencies><dependency ref="app"/><dependency ref="lib"/></dependencies></composition>' +
    '<composition><aggregate>unknown</aggregate><assemblies><assembly ref="svc"/><assembly ref="ghost"/></assemblies></composition>' +
    '<composition><aggregate>sort-of</aggregate></composition>' +
    '</compositions></bom>';

  it.each([
    ['comp.cdx.json', json],
    ['comp.cdx.xml', xml],
  ])('reads them in %s, resolved to components, with the parser note and the two lint findings', (fileName, text) => {
    const { document, diagnostics } = parseDocument({ fileName, text, sha1: '7'.repeat(40), byteSize: text.length });
    expect(document!.compositions).toEqual([
      { aggregate: 'complete', bomRef: 'c1', assemblies: [], dependencies: ['app', 'lib'], unresolved: 0 },
      { aggregate: 'unknown', assemblies: [], dependencies: [], unresolved: 2 },
      { aggregate: 'sort-of', assemblies: [], dependencies: [], unresolved: 0 },
    ]);
    const codes = diagnostics.map((d) => d.code);
    expect(codes).not.toContain('CDX_COMPOSITIONS_NOT_READ');
    expect(diagnostics.find((d) => d.code === 'CDX_COMPOSITIONS_UNRESOLVED')).toMatchObject({ severity: 'info' });
    expect(diagnostics.find((d) => d.code === 'CDX_SCHEMA_COMPOSITION_BAD_AGGREGATE')?.message).toContain('sort-of');
    // The service is a known bom-ref; only the ghost dangles.
    const dangling = diagnostics.find((d) => d.code === 'CDX_SCHEMA_COMPOSITION_DANGLING_REF')?.message ?? '';
    expect(dangling).toContain('ghost');
    expect(dangling).not.toContain('svc');
  });

  it('says when compositions is not a list', () => {
    const text = JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, compositions: 'complete' });
    const { document, diagnostics } = parseDocument({ fileName: 'bad.cdx.json', text, sha1: '8'.repeat(40), byteSize: text.length });
    expect(document!.compositionsUnread).toBe('malformed');
    expect(diagnostics.find((d) => d.code === 'CDX_COMPOSITIONS_MALFORMED')).toMatchObject({ severity: 'warning' });
  });

  it('attaches a composition naming a bom-ref that two components carry to neither', () => {
    const text = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      components: [
        { type: 'library', 'bom-ref': 'dup', name: 'one' },
        { type: 'library', 'bom-ref': 'dup', name: 'two' },
      ],
      compositions: [{ aggregate: 'complete', dependencies: ['dup'] }],
    });
    const { document } = parseDocument({ fileName: 'dup.cdx.json', text, sha1: '9'.repeat(40), byteSize: text.length });
    expect(document!.compositions).toEqual([{ aggregate: 'complete', assemblies: [], dependencies: [], unresolved: 1 }]);
  });

  it('attaches a bom-ref a component shares with a service, a tool or a skipped component to neither', () => {
    const text = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      metadata: { tools: { components: [{ type: 'application', 'bom-ref': 'tool', name: 'generator' }] } },
      components: [
        { type: 'library', 'bom-ref': 'svc', name: 'one' },
        { type: 'library', 'bom-ref': 'tool', name: 'two' },
        { type: 'library', 'bom-ref': 'nameless', name: 'three' },
        { type: 'library', 'bom-ref': 'nameless' },
        { type: 'library', 'bom-ref': 'nested', name: 'four' },
      ],
      services: [{ 'bom-ref': 'api', name: 'api', services: [{ 'bom-ref': 'nested', name: 'inner' }] }, { 'bom-ref': 'svc', name: 'other' }],
      compositions: [{ aggregate: 'complete', dependencies: ['svc', 'tool', 'nameless', 'nested'] }],
    });
    const { document } = parseDocument({ fileName: 'shared.cdx.json', text, sha1: '8'.repeat(40), byteSize: text.length });
    expect(document!.compositions).toEqual([{ aggregate: 'complete', assemblies: [], dependencies: [], unresolved: 4 }]);
  });
});
