import { describe, expect, it } from 'vitest';
import type { Relationship, SbomDocument } from '../model/document';
import { dependencySubjectEnd, isDependencyRelationship } from '../model/document';
import { parseDocument } from '../parse/parser';
import { dependencyFacts } from './dependencies';

/**
 * Per component: does the document enumerate its dependencies (TR-03183-2
 * 5.2.2), and how complete does it say that enumeration is? One pass over
 * the relationships and the compositions, memoized per document.
 */

const local = (spdxId: string) => ({ kind: 'local' as const, spdxId });
const special = (value: 'NONE' | 'NOASSERTION') => ({ kind: 'special' as const, value });
const rel = (from: Relationship['from'], type: string, to: Relationship['to'], extra: Partial<Relationship> = {}): Relationship => ({ from, type, to, ...extra });
const doc = (relationships: Relationship[], extra: Partial<SbomDocument> = {}): SbomDocument =>
  ({
    id: 'd',
    spec: { model: 'spdx-3', version: 'SPDX-3.0.1', serialization: 'json' },
    spdxId: 'doc',
    name: 'd',
    namespace: null,
    creators: [],
    describes: [],
    externalDocumentRefs: [],
    elements: [],
    relationships,
    diagnostics: [],
    ...extra,
  }) as SbomDocument;

describe('the direction of a dependency relationship', () => {
  const FORWARD = ['DEPENDS_ON', 'HAS_OPTIONAL_DEPENDENCY', 'HAS_PROVIDED_DEPENDENCY', 'CONTAINS', 'HAS_PREREQUISITE', 'STATIC_LINK', 'DYNAMIC_LINK', 'HAS_STATIC_LINK', 'HAS_DYNAMIC_LINK', 'HAS_OPTIONAL_COMPONENT'];
  const REVERSE = [
    'DEPENDENCY_OF',
    'DEV_DEPENDENCY_OF',
    'BUILD_DEPENDENCY_OF',
    'RUNTIME_DEPENDENCY_OF',
    'OPTIONAL_DEPENDENCY_OF',
    'PROVIDED_DEPENDENCY_OF',
    'TEST_DEPENDENCY_OF',
    'CONTAINED_BY',
    'PREREQUISITE_FOR',
    'OPTIONAL_COMPONENT_OF',
    'DEV_TOOL_OF',
    'BUILD_TOOL_OF',
  ];

  it('classifies every type the dependency check accepts, and nothing else', () => {
    for (const type of FORWARD) expect(dependencySubjectEnd(rel(local('a'), type, local('b'))), type).toBe('from');
    for (const type of REVERSE) expect(dependencySubjectEnd(rel(local('a'), type, local('b'))), type).toBe('to');
    for (const type of [...FORWARD, ...REVERSE]) expect(isDependencyRelationship(rel(local('a'), type, local('b'))), type).toBe(true);
    for (const type of ['DESCRIBES', 'GENERATES', 'HAS_DISTRIBUTION_ARTIFACT', 'OTHER']) {
      expect(dependencySubjectEnd(rel(local('a'), type, local('b'))), type).toBeUndefined();
    }
    expect(dependencySubjectEnd(rel(local('a'), 'CONTAINS', local('b'), { derived: true }))).toBeUndefined();
  });
});

describe('dependencyFacts', () => {
  it('gives the statement to the end whose dependencies are enumerated', () => {
    const facts = dependencyFacts(doc([rel(local('app'), 'DEPENDS_ON', local('lib')), rel(local('lib'), 'DEPENDENCY_OF', local('svc'))]));
    expect(facts.get('app')?.stated).toBe(true);
    expect(facts.get('svc')?.stated).toBe(true);
    expect(facts.get('lib')?.stated).toBeUndefined();
  });

  it('counts the explicit none, not a NOASSERTION, not a derived edge, not a special or external subject', () => {
    const facts = dependencyFacts(
      doc([
        rel(local('leaf'), 'DEPENDS_ON', special('NONE')),
        rel(local('vague'), 'DEPENDS_ON', special('NOASSERTION')),
        rel(local('root'), 'CONTAINS', local('child'), { derived: true }),
        rel({ kind: 'external', docRef: 'DocumentRef-x', spdxId: 'far' }, 'DEPENDS_ON', local('near')),
      ]),
    );
    expect(facts.get('leaf')?.stated).toBe(true);
    expect(facts.get('vague')).toBeUndefined();
    expect(facts.get('root')).toBeUndefined();
    expect(facts.get('near')).toBeUndefined();
    expect(facts.get('far')).toBeUndefined();
  });

  it('reads an SPDX 3 completeness only when every enumerating relationship states one, and folds none', () => {
    const facts = dependencyFacts(
      doc([
        rel(local('all'), 'DEPENDS_ON', local('x'), { completeness: 'complete' }),
        rel(local('all'), 'CONTAINS', local('y'), { completeness: 'complete' }),
        rel(local('gap'), 'DEPENDS_ON', local('x'), { completeness: 'complete' }),
        rel(local('gap'), 'DEPENDS_ON', local('y')),
        rel(local('mixed'), 'DEPENDS_ON', local('x'), { completeness: 'incomplete' }),
        rel(local('mixed'), 'DEPENDS_ON', local('y'), { completeness: 'complete' }),
        rel(local('odd'), 'DEPENDS_ON', local('x'), { completeness: 'partial' }),
        rel(local('vague'), 'DEPENDS_ON', local('x'), { completeness: 'noAssertion' }),
      ]),
    );
    expect(facts.get('all')).toEqual({ stated: true, completeness: ['complete'] });
    expect(facts.get('gap')).toEqual({ stated: true, completeness: [] });
    expect(facts.get('mixed')).toEqual({ stated: true, completeness: ['complete', 'incomplete'] });
    expect(facts.get('odd')).toEqual({ stated: true, completeness: [] });
    expect(facts.get('vague')).toEqual({ stated: true, completeness: ['noAssertion'] });
  });

  it('reads the CycloneDX completeness from the compositions that name a component, not_specified excepted', () => {
    const facts = dependencyFacts(
      doc([rel(local('app'), 'DEPENDS_ON', local('lib'))], {
        spec: { model: 'cyclonedx', version: 'CycloneDX-1.6', serialization: 'json' },
        compositions: [
          { aggregate: 'complete', assemblies: [], dependencies: ['app'], unresolved: 0 },
          { aggregate: 'incomplete_third_party_only', assemblies: ['app'], dependencies: [], unresolved: 0 },
          { aggregate: 'not_specified', assemblies: [], dependencies: ['lib'], unresolved: 0 },
          { aggregate: 'sort-of', assemblies: [], dependencies: ['lib'], unresolved: 0 },
          { aggregate: 'unknown', assemblies: [], dependencies: ['tool'], unresolved: 0 },
          { assemblies: [], dependencies: ['tool'], unresolved: 0 },
        ],
      }),
    );
    expect(facts.get('app')).toEqual({ stated: true, completeness: ['complete', 'incomplete_third_party_only'] });
    expect(facts.get('lib')).toBeUndefined();
    // A composition may speak about a component that has no dependency entry.
    expect(facts.get('tool')).toEqual({ stated: false, completeness: ['unknown'] });
  });

  it('computes once per document', () => {
    const document = doc([rel(local('app'), 'DEPENDS_ON', local('lib'))]);
    expect(dependencyFacts(document)).toBe(dependencyFacts(document));
  });

  it('gives no statement for a CycloneDX entry whose targets do not resolve, and one for the empty entry', () => {
    const text = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      metadata: { component: { type: 'application', 'bom-ref': 'app', name: 'app' } },
      components: [{ type: 'library', 'bom-ref': 'lib', name: 'lib' }],
      dependencies: [{ ref: 'app', dependsOn: ['ghost'] }, { ref: 'lib', dependsOn: [] }],
    });
    const { document } = parseDocument({ fileName: 'd.cdx.json', text, sha1: 'e'.repeat(40), byteSize: text.length });
    const facts = dependencyFacts(document!);
    expect(facts.get('app')).toBeUndefined();
    expect(facts.get('lib')?.stated).toBe(true);
  });
});
