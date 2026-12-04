import type { Diagnostic } from '../../model/diagnostics';
import { asRecordArray, asString, isRecord } from '../../util/narrow';
import type { Tally } from '../spec-lint';
import { checksumProblem, createLint, createTally, isAbsoluteUri, licenseExpressionError } from '../spec-lint';
import { isVocabularyIndividual } from './individuals';
import {
  ABSTRACT_ARTIFACT_TYPE,
  TR_IDENTIFIER_KEYS,
  identifierEntries,
  isSourceArtifactNode,
  licenseExpressionOf,
  nonstandardProfilePrefix,
  termTail,
} from './terms';

/**
 * Spec lint for SPDX 3.0.x documents. Deliberately limited to the JSON-LD
 * level — node shape, identifier form, creation info, hashes, relationship
 * completeness, references that point nowhere, and the grammar of
 * LicenseExpression elements. The full 3.x model is expressed in SHACL;
 * reimplementing it would be a second product, and every rule that cannot be
 * checked cheaply would only produce noise.
 *
 * One vocabulary is deliberately NOT checked: relationshipType. SPDX 3 defines
 * its own (camelCase) set, we vendor no list of it, and reusing the 2.3
 * vocabulary would flag legal 3.x types like `hasDeclaredLicense`. A wrong
 * warning is worse than a missing one.
 *
 * Nor is @context checked: content detection already requires an
 * spdx.org/rdf/3.x context, so a document without one never reaches this
 * parser. A rule that cannot fire is worse than no rule, because it suggests
 * a check that is not actually happening.
 */

/** Concrete element types we know require creationInfo (§ 5.2 Element). */
const ELEMENT_TYPES = new Set([
  'SpdxDocument',
  'Sbom',
  'Bom',
  'Package',
  'AIPackage',
  'DatasetPackage',
  'File',
  'Snippet',
  'Relationship',
  'LifecycleScopedRelationship',
  'Person',
  'Organization',
  'Tool',
  'Agent',
  'SoftwareAgent',
]);

/** RelationshipCompleteness (§ Core vocabulary). */
const COMPLETENESS = new Set(['complete', 'incomplete', 'noAssertion']);

/** `software_Package` and `Package` are the same type in different profiles. */
function localType(node: Record<string, unknown>): string {
  const type = asString(node.type) ?? asString(node['@type']) ?? '';
  const underscore = type.lastIndexOf('_');
  return underscore === -1 ? type : type.slice(underscore + 1);
}

function nodeId(node: Record<string, unknown>): string | undefined {
  return asString(node.spdxId) ?? asString(node['@id']);
}

export function validateSpdx3Structure(
  graph: Record<string, unknown>[],
  byId: Map<string, Record<string, unknown>>,
): Diagnostic[] {
  const lint = createLint();
  const { warn } = lint;

  const missingType = createTally();
  const badId = createTally();
  const missingCreationInfo = createTally();
  const badHash = createTally();
  const incompleteRelationship = createTally();
  const badLicense = createTally();
  const singleValueList = createTally();
  const nonstandardTerm = createTally();
  const badCompleteness = createTally();
  const abstractType = createTally();
  let abstractRead = 0;

  // Which nodes a relationship ties to a package as its artifact: the
  // targets of hasDistributionArtifact, and the sources of generates (read
  // when the node says it is source). The parser reads the abstract
  // SoftwareArtifact class by exactly this rule (parse/spdx3/json.ts).
  const distributionTargets = new Set<string>();
  const generating = new Set<string>();
  for (const node of graph) {
    const type = localType(node);
    if (type !== 'Relationship' && type !== 'LifecycleScopedRelationship') continue;
    const relType = asString(node.relationshipType);
    const tail = relType !== undefined ? termTail(relType) : undefined;
    if (tail === 'hasDistributionArtifact') for (const to of toRefs(node.to)) if (to !== undefined) distributionTargets.add(to);
    if (tail === 'generates') {
      const from = asString(node.from);
      if (from !== undefined) generating.add(from);
    }
  }

  for (const node of graph) {
    const type = localType(node);
    const id = nodeId(node);
    const label = id ?? `(${type || 'untyped node'})`;

    if (type === '') missingType.add(id ?? '(node without spdxId)');

    // § 5.2: spdxId is an IRI. Blank nodes (`_:x`) are legal JSON-LD and used
    // by real generators for CreationInfo, so they are not IRIs and not wrong.
    if (id !== undefined && !id.startsWith('_:') && !isAbsoluteUri(id)) badId.add(id);

    // Every Element carries creationInfo; helper objects (CreationInfo, Hash,
    // ExternalMap, ...) do not. Checked against a whitelist of element types so
    // that unknown types never produce a false warning.
    if (ELEMENT_TYPES.has(type) && node.creationInfo === undefined) missingCreationInfo.add(label);

    for (const problem of hashProblems(node.verifiedUsing)) badHash.add(`${label}: ${problem}`);

    if (type === 'Relationship' || type === 'LifecycleScopedRelationship') {
      const missing = ['from', 'relationshipType'].filter((field) => node[field] === undefined);
      if (missing.length > 0) incompleteRelationship.add(`${label} (no ${missing.join('/')})`);
      // RelationshipCompleteness is a closed vocabulary (complete,
      // incomplete, noAssertion); the parser keeps any value verbatim.
      const completeness = asString(node.completeness);
      if (completeness !== undefined && !COMPLETENESS.has(completeness.slice(Math.max(completeness.lastIndexOf('/'), completeness.lastIndexOf('#')) + 1))) {
        badCompleteness.add(`${label} (${completeness})`);
      }
    }

    // The JSON schema has rootElement as a list; TR-03183-2 appendix 8.2
    // (table 10) writes one value. The parser reads both; the lint names it.
    if ((type === 'SpdxDocument' || type === 'Sbom' || type === 'Bom') && typeof node.rootElement === 'string') {
      singleValueList.add(`${label}: rootElement`);
    }

    // Terms printed as the TR's appendix 8.2 prints them (parse/spdx3/terms.ts).
    for (const key of TR_IDENTIFIER_KEYS) {
      if (!Object.hasOwn(node, key)) continue;
      const shadowed = Object.hasOwn(node, 'externalIdentifier');
      nonstandardTerm.add(`${label}: ${key} for externalIdentifier${shadowed ? ', not read because externalIdentifier is present' : ''}`);
    }
    for (const entry of identifierEntries(node)) {
      if (asString(entry.externalIdentifierType) === 'packageURL') nonstandardTerm.add(`${label}: packageURL for packageUrl`);
    }
    const rawType = asString(node.type) ?? asString(node['@type']) ?? '';
    const prefix = nonstandardProfilePrefix(rawType);
    if (prefix !== undefined) nonstandardTerm.add(`${label}: ${prefix} for ${prefix.toLowerCase()}`);
    if (Object.hasOwn(node, 'binaryArtifact')) {
      nonstandardTerm.add(`${label}: a binaryArtifact property, where SPDX 3.0.1 has an externalRef of type binaryArtifact`);
    }
    for (const ref of asRecordArray(node.externalRef)) {
      const refType = asString(ref.externalRefType);
      if (refType !== undefined && termTail(refType) === 'SourceArtifact') nonstandardTerm.add(`${label}: SourceArtifact for sourceArtifact`);
    }
    if (rawType === ABSTRACT_ARTIFACT_TYPE) {
      const read = id !== undefined && (distributionTargets.has(id) || (generating.has(id) && isSourceArtifactNode(node)));
      if (read) abstractRead++;
      abstractType.add(label);
    }
    if (type === 'LicenseExpression' && Object.hasOwn(node, 'licenseExpression')) {
      const conflict = licenseExpressionOf(node, rawType) === null;
      nonstandardTerm.add(
        `${label}: licenseExpression for simplelicensing_licenseExpression${conflict ? ', which differs from it, so neither is read' : ''}`,
      );
    }

    // SimpleLicensing: a LicenseExpression element carries the expression as
    // a string in the 3.0.1 expression syntax (its Annex widens 2.3 Annex D:
    // lower-case operators and AdditionRef- after WITH are legal). Grammar
    // only; whether an id is on the license list is a profile question, see
    // parse/spec-lint.ts.
    if (type === 'LicenseExpression') {
      // The same key the parser reads; a conflict between the two spellings
      // is named once, with the terms above.
      const expression = licenseExpressionOf(node, asString(node.type) ?? asString(node['@type']) ?? '');
      const problem =
        expression === null
          ? undefined
          : expression === undefined
            ? 'no simplelicensing_licenseExpression'
            : licenseExpressionError(expression, { spdx3: true });
      if (problem) badLicense.add(`${label}: ${problem}`);
    }
  }

  lint.warnTally('SPDX3_SCHEMA_MISSING_TYPE', missingType, (count, list) => `${count} graph node(s) without a type: ${list}.`);
  lint.warnTally('SPDX3_SCHEMA_BAD_SPDXID', badId, (count, list) => `${count} spdxId(s) are neither an absolute IRI nor a blank node: ${list}.`);
  lint.warnTally(
    'SPDX3_SCHEMA_MISSING_CREATION_INFO',
    missingCreationInfo,
    (count, list) => `${count} element(s) without creationInfo, which SPDX 3 requires on every element: ${list}.`,
  );
  lint.warnTally('SPDX3_SCHEMA_BAD_HASH', badHash, (count, list) => `${count} hash(es) do not match their algorithm: ${list}.`);
  lint.warnTally(
    'SPDX3_SCHEMA_INCOMPLETE_RELATIONSHIP',
    incompleteRelationship,
    (count, list) => `${count} relationship(s) without from/relationshipType: ${list}.`,
  );
  lint.warnTally(
    'SPDX3_SCHEMA_ABSTRACT_TYPE',
    abstractType,
    (count, list) =>
      `${count} node(s) of the abstract class ${ABSTRACT_ARTIFACT_TYPE}, as BSI TR-03183-2 appendix 8.2 prints the source artifact (${abstractRead} read as an artifact, ${count - abstractRead} not read): ${list}. A node of an abstract class is neither a package nor a file; it is read only as the artifact of the package a relationship ties it to.`,
  );
  lint.warnTally(
    'SPDX3_SCHEMA_BAD_COMPLETENESS',
    badCompleteness,
    (count, list) => `${count} relationship(s) with a completeness outside the SPDX 3 vocabulary (complete, incomplete, noAssertion): ${list}.`,
  );
  lint.warnTally(
    'SPDX3_SCHEMA_NONSTANDARD_TERM',
    nonstandardTerm,
    (count, list) =>
      `${count} term(s) spelled as BSI TR-03183-2 appendix 8.2 prints them, not as SPDX 3.0.1 defines them (read here where unambiguous; tools that follow the format may not find them): ${list}.`,
  );
  lint.warnTally(
    'SPDX3_SCHEMA_NONSTANDARD_SHAPE',
    singleValueList,
    (count, list) =>
      `${count} value(s) written as a single string where the SPDX 3.0.1 JSON schema expects a list (read as a one-entry list here; tools that follow the schema may not): ${list}.`,
  );
  lint.warnTally(
    'SPDX3_SCHEMA_BAD_LICENSE_EXPRESSION',
    badLicense,
    (count, list) => `${count} LicenseExpression element(s) whose expression does not parse as an SPDX license expression: ${list}.`,
  );

  validateSpecVersion(graph, warn);
  validateReferences(graph, byId, lint);

  return lint.diagnostics;
}

/** § 5.3 CreationInfo: specVersion states which model version applies. */
function validateSpecVersion(graph: Record<string, unknown>[], warn: (code: string, message: string) => void): void {
  for (const node of graph) {
    if (localType(node) !== 'CreationInfo') continue;
    const specVersion = asString(node.specVersion);
    if (specVersion === undefined) {
      warn('SPDX3_SCHEMA_BAD_SPEC_VERSION', 'CreationInfo has no specVersion.');
    } else if (!/^3\.\d+(\.\d+)?$/.test(specVersion)) {
      warn('SPDX3_SCHEMA_BAD_SPEC_VERSION', `CreationInfo specVersion "${specVersion}" is not an SPDX 3 version.`);
    }
    return; // one report is enough; documents carry one creation info in practice
  }
}

/**
 * Relationship ends must resolve: either inside this graph, or through an
 * ExternalMap import that names the external IRI. An end pointing nowhere
 * silently loses an edge downstream.
 */
function validateReferences(
  graph: Record<string, unknown>[],
  byId: Map<string, Record<string, unknown>>,
  lint: { warnTally: (code: string, tally: Tally, render: (count: number, sample: string) => string) => void },
): void {
  const imported = new Set<string>();
  for (const node of graph) {
    for (const entry of asRecordArray(node.import)) {
      const externalId = asString(entry.externalSpdxId);
      if (externalId) imported.add(externalId);
    }
  }

  const dangling = createTally({ unique: true });
  const resolves = (ref: string) =>
    ref.startsWith('_:') || byId.has(ref) || imported.has(ref) || isWellKnownIri(ref) || isVocabularyIndividual(ref);

  for (const node of graph) {
    const type = localType(node);
    if (type !== 'Relationship' && type !== 'LifecycleScopedRelationship') continue;
    const ends = [asString(node.from), ...toRefs(node.to)].filter((r): r is string => r !== undefined);
    for (const ref of ends) {
      if (!resolves(ref)) dangling.add(ref);
    }
  }

  lint.warnTally(
    'SPDX3_SCHEMA_DANGLING_REF',
    dangling,
    (count, list) => `${count} relationship end(s) point at an spdxId that is neither in the graph nor imported: ${list}.`,
  );
}

/**
 * IRIs no document defines and none needs to import: the SPDX License List
 * (`https://spdx.org/licenses/<id>`, the spdxId of every ListedLicense) and
 * the vocabulary individuals such as NoAssertionLicense and NoneLicense
 * (`https://spdx.org/rdf/3.x/terms/...`). A licence relationship pointing at
 * one of them is the normal case, not a dangling reference.
 */
function isWellKnownIri(ref: string): boolean {
  return /^https?:\/\/spdx\.org\/(licenses\/|rdf\/3\.\d+(\.\d+)?\/terms\/)/.test(ref);
}

/** `to` is a list in 3.x, but single-value shorthand appears in the wild. */
function toRefs(value: unknown): (string | undefined)[] {
  if (Array.isArray(value)) return value.map((v) => (typeof v === 'string' ? v : isRecord(v) ? nodeId(v) : undefined));
  return [typeof value === 'string' ? value : isRecord(value) ? nodeId(value) : undefined];
}

function hashProblems(value: unknown): string[] {
  const problems: string[] = [];
  for (const entry of asRecordArray(value)) {
    const algorithm = asString(entry.algorithm);
    const hashValue = asString(entry.hashValue);
    if (algorithm === undefined || hashValue === undefined) continue; // dropped by the parser
    const problem = checksumProblem(algorithm, hashValue);
    if (problem) problems.push(problem);
  }
  return problems;
}
