import type { SbomDocument } from '../model/document';
import { dependencySubjectEnd } from '../model/document';

/**
 * Per component: does the document enumerate its dependencies, and how
 * complete does it say that enumeration is (TR-03183-2 5.2.2, appendix 8.2
 * table 9)? Computed in one pass over the relationships and one over the
 * compositions, and memoized per document, so a profile reads it per
 * component by lookup instead of a scan per component.
 *
 * - A dependency relationship enumerates a dependency of the end
 *   dependencySubjectEnd names; a derived edge enumerates nothing.
 * - The explicit "no dependencies" (an edge to NONE) is a statement; an edge
 *   to NOASSERTION states nothing and takes no part in completeness.
 * - SPDX 3: the completeness sits on each relationship, and a component has
 *   a completeness only when every relationship enumerating its
 *   dependencies carries a value from the vocabulary. Values that differ
 *   are all kept, never folded into one.
 * - CycloneDX: every composition that names the component in its
 *   assemblies or dependencies, with any aggregate from the vocabulary but
 *   not_specified. A composition may speak about a component that has no
 *   dependency entry; the two facts are independent.
 */

export interface DependencyFact {
  /** The document enumerates the component's dependencies, the explicit "none" included. */
  stated: boolean;
  /** The completeness values stated for that enumeration, distinct and in vocabulary order; empty when not stated. */
  completeness: string[];
}

/** SPDX 3 RelationshipCompleteness; TR-03183-2 table 9 lists all three. */
const SPDX3_COMPLETENESS = ['complete', 'incomplete', 'noAssertion'];
/** CycloneDX aggregateType without not_specified, which states nothing. */
const CDX_AGGREGATES = [
  'complete',
  'incomplete',
  'incomplete_first_party_only',
  'incomplete_first_party_proprietary_only',
  'incomplete_first_party_opensource_only',
  'incomplete_third_party_only',
  'incomplete_third_party_proprietary_only',
  'incomplete_third_party_opensource_only',
  'unknown',
];
const RANK = new Map([...CDX_AGGREGATES, 'noAssertion'].map((value, index) => [value, index]));
const SPDX3_VALUES = new Set(SPDX3_COMPLETENESS);
const CDX_VALUES = new Set(CDX_AGGREGATES);

interface Tally {
  stated: boolean;
  relationships: number;
  valued: number;
  values: Set<string>;
}

const memo = new WeakMap<SbomDocument, ReadonlyMap<string, DependencyFact>>();

export function dependencyFacts(doc: SbomDocument): ReadonlyMap<string, DependencyFact> {
  const cached = memo.get(doc);
  if (cached) return cached;

  const tallies = new Map<string, Tally>();
  const tallyOf = (spdxId: string): Tally => {
    let tally = tallies.get(spdxId);
    if (!tally) {
      tally = { stated: false, relationships: 0, valued: 0, values: new Set() };
      tallies.set(spdxId, tally);
    }
    return tally;
  };

  for (const rel of doc.relationships) {
    const end = dependencySubjectEnd(rel);
    if (end === undefined) continue;
    const subject = end === 'from' ? rel.from : rel.to;
    const object = end === 'from' ? rel.to : rel.from;
    if (subject.kind !== 'local') continue;
    if (object.kind === 'special' && object.value === 'NOASSERTION') continue;
    const tally = tallyOf(subject.spdxId);
    tally.stated = true;
    tally.relationships++;
    if (rel.completeness !== undefined && SPDX3_VALUES.has(rel.completeness)) {
      tally.valued++;
      tally.values.add(rel.completeness);
    }
  }
  // Completeness from relationships holds only when every one carries it.
  for (const tally of tallies.values()) {
    if (tally.valued !== tally.relationships) tally.values.clear();
  }

  for (const composition of doc.compositions ?? []) {
    if (composition.aggregate === undefined || !CDX_VALUES.has(composition.aggregate)) continue;
    for (const spdxId of [...composition.assemblies, ...composition.dependencies]) {
      tallyOf(spdxId).values.add(composition.aggregate);
    }
  }

  const facts = new Map<string, DependencyFact>();
  for (const [spdxId, tally] of tallies) {
    const completeness = [...tally.values].sort((a, b) => (RANK.get(a) ?? RANK.size) - (RANK.get(b) ?? RANK.size));
    facts.set(spdxId, { stated: tally.stated, completeness });
  }
  memo.set(doc, facts);
  return facts;
}
