import type { CryptoElementExt } from '../model/crypto';
import type { AlgorithmIdentity } from '../analysis/crypto-identity';
import { identifyAlgorithm } from '../analysis/crypto-identity';
import type { DependencyFact } from '../analysis/dependencies';
import { dependencyFacts } from '../analysis/dependencies';
import type { Checksum, SbomDocument, SbomElement, VulnerabilityData } from '../model/document';
import { effectiveLicense, hasUniqueIdentifier, isDependencyRelationship } from '../model/document';
import type { LicenseExpressionOptions } from '../parse/spec-lint';
import { licenseIdsInExpression } from '../parse/spec-lint';
import { isDeprecatedLicenseId, isKnownLicenseId } from '../spec/spdx-license-ids';
import type { LoadedDocument, WorkspaceState } from '../workspace/workspace';
import type { ComplianceProfile, CryptoField, DocumentField, PackageField, ProfileCheck, ProfileSpecBaseline } from './model';
import type { PatternBudget, PatternMatcher } from './pattern-matcher';
import { compilePattern } from './pattern-matcher';

/**
 * Profile evaluation. Field semantics live in the two extractors below and
 * mirror analysis/quality.ts EXACTLY — the NTIA parity test pins them
 * against each other, so a predicate change must touch both or CI fails.
 * The two predicates both sides share (dependency relationships, unique
 * identifiers) live in model/document.ts for that reason.
 */

export interface CoverageStat {
  satisfied: number;
  total: number;
  /** Rounded for display; gating uses exact cross-multiplication. */
  percent: number;
  /** Absent = informational meter (never gates). */
  threshold?: number;
}

export interface ProfileCheckResult {
  id: string;
  label: string;
  kind: 'boolean' | 'coverage';
  pass: boolean;
  /**
   * Boolean checks: the observed value, truncated, for tooltips/reports. On
   * any check: the reason its pattern was not evaluated (the check fails).
   */
  actual?: string;
  coverage?: CoverageStat;
  /** v4: a boolean check the profile marked as a meter; reported, never gated. */
  informational?: boolean;
  /**
   * What the total counts: v5 'crypto' (cryptographic assets, not
   * packages), v6 'described' (the primary component).
   */
  subject?: 'crypto' | 'described';
  /**
   * v6, `subject: "described"`: why the primary component is missing or
   * smaller than described (no primary, only files, ids that are no
   * element). Fixed wording with counts, never text from the document.
   */
  subjectNote?: string;
  /**
   * v7 crypto meters: how many classes were read from the OID or the name
   * of a 1.6 asset rather than stated (analysis/crypto-identity.ts). Fixed
   * wording with counts, never text from the document.
   */
  scopeNote?: string;
}

export interface ProfileReport {
  profileName: string;
  /** Carried so every rendering path can show what the profile is and is not. */
  profileDescription?: string;
  /** The requirement source, so a reader can check the mapping themselves. */
  profileSpecUrl?: string;
  packagesTotal: number;
  /** v5: elements carrying cryptoProperties, the scope crypto-coverage meters count over. */
  cryptoAssetsTotal: number;
  results: ProfileCheckResult[];
  gatedPassed: number;
  gatedFailed: number;
  informational: number;
  /** Coverage meters with nothing in scope (0/0), which pass by construction. */
  noneInScope: number;
}

/**
 * The share a coverage result shows next to its counts: the percent, or why
 * there is none. A check that was not evaluated, a primary component that
 * is missing (0 of 0 fails there) and a meter with nothing in scope (0 of 0
 * passes there) never show a percent: the first two would read as a
 * measured 0 %, the last as a measured 100 %.
 */
export function coverageShare(result: ProfileCheckResult): string {
  if (result.actual !== undefined) return 'not evaluated';
  const coverage = result.coverage;
  if (!coverage) return '';
  if (coverage.total === 0) return result.subject === 'described' ? 'no primary' : 'none in scope';
  return `${coverage.percent}%`;
}

type CryptoElement = SbomElement & { crypto: CryptoElementExt };

const MS_PER_DAY = 86_400_000;
const ACTUAL_MAX = 120;

/**
 * Matching work one report may spend on its patterns, in matcher steps (one
 * automaton state looked at for one position of a value). Patterns are
 * matched in linear time, but pattern size times the text of every value
 * still has no ceiling of its own: this is it. A report on a large document
 * with ordinary patterns uses a small fraction; past the limit the checks
 * that still have a pattern to match are reported as not evaluated, the same
 * on every machine, instead of holding the page.
 */
export const PATTERN_WORK_MAX = 200_000_000;
const PATTERN_WORK_NOTE = 'not evaluated: the pattern work limit of one report was reached';
const COMPLETENESS_UNREAD_NOTE = 'not evaluated: the compositions could not be read in full';
const PROPERTIES_UNREAD_NOTE = 'not evaluated: the properties of a component in scope were not read in full';
/**
 * Package fields read from CycloneDX properties (directly, or as the
 * fallback for a field CycloneDX has no place for). On a component whose
 * property list was cut, "not stated" could be "stated past the bound".
 */
const PROPERTY_FIELDS: ReadonlySet<PackageField> = new Set<PackageField>([
  'properties',
  'fileName',
  'supportLevel',
  'validUntil',
  'executableProperty',
  'archiveProperty',
  'structuredProperty',
]);

/**
 * `ws` is unused by v1 checks but stays in the signature for future
 * resolution-based checks; `opts.now` makes created-recency deterministic,
 * `opts.patternWork` replaces PATTERN_WORK_MAX.
 */
export function evaluateProfile(
  ws: WorkspaceState,
  loaded: LoadedDocument,
  profile: ComplianceProfile,
  opts?: { now?: number; patternWork?: number },
): ProfileReport {
  void ws;
  const doc = loaded.document;
  const now = opts?.now ?? Date.now();
  const packages = doc.elements.filter((el) => el.kind === 'package');
  // SPDX 3 documents may carry the 3.0.1 additions the 2.x grammar lacks.
  const dialect: LicenseExpressionOptions = { spdx3: doc.spec.model === 'spdx-3' };
  const cryptoElements = doc.elements.filter((el): el is CryptoElement => el.crypto !== undefined);
  // Refs between assets (a certificate to its signature algorithm) resolve by bom-ref.
  const cryptoByRef: ReadonlyMap<string, CryptoElementExt> = new Map(cryptoElements.map((el) => [el.spdxId, el.crypto]));
  // One allowance of matching work for the whole report, shared by its checks.
  const work: PatternBudget = { remaining: opts?.patternWork ?? PATTERN_WORK_MAX };
  // v6: the primary component, resolved once per report for every check on it.
  let described: DescribedSubject | undefined;
  const describedSubject = (): DescribedSubject => (described ??= resolveDescribed(loaded));
  // v6: dependency statements and completeness per component, worked out
  // once per document and read per component by lookup.
  const context: PackageFieldContext = { dependencies: () => dependencyFacts(doc) };
  // v7: the class of each algorithm asset, the algorithms cipher suites use,
  // and the assets a stated relationship names, each worked out once per
  // report and only when a check asks.
  const identities = new Map<string, AlgorithmIdentity | undefined>();
  const identityOf = (el: CryptoElement): AlgorithmIdentity | undefined => {
    if (!identities.has(el.id)) identities.set(el.id, identifyAlgorithm(el.name, el.crypto));
    return identities.get(el.id);
  };
  let suiteRefs: ReadonlySet<string> | undefined;
  const suiteAlgorithmRefs = (): ReadonlySet<string> =>
    (suiteRefs ??= new Set(cryptoElements.flatMap((el) => (el.crypto.protocol?.cipherSuites ?? []).flatMap((suite) => suite.algorithms ?? []))));
  let linked: ReadonlySet<string> | undefined;
  const cryptoContext: CryptoFieldContext = {
    identifiedFamily: (el) => {
      const identity = identityOf(el);
      return identity?.identified ? identity.family : undefined;
    },
    linked: () => (linked ??= linkedSpdxIds(doc)),
  };
  const readNotStated = (el: CryptoElement): boolean => {
    const identity = identityOf(el);
    return identity?.identified === true && identity.source !== 'stated';
  };
  const stopped = (check: { pattern?: string }) => check.pattern !== undefined && work.exhausted === true;

  // Preconditions gate FIRST: a requirement source that only accepts a
  // format must show that mismatch as a failing check, not bury it in the
  // profile description. Boolean kind = gated by the tally below.
  const preconditions: ProfileCheckResult[] = [];
  if (profile.requires?.spec !== undefined) {
    const accepted = Array.isArray(profile.requires.spec) ? profile.requires.spec : [profile.requires.spec];
    preconditions.push({
      id: 'format-baseline',
      label: `Format baseline: ${accepted.map((t) => BASELINE_LABEL[t]).join(' or ')}`,
      kind: 'boolean',
      pass: accepted.some((t) => baselineSatisfied(t, doc)),
      actual: doc.spec.version,
    });
  }

  const checkResults = profile.checks.map((check, index): ProfileCheckResult => {
    const id = check.id ?? `${check.type}-${index}`;
    const label = check.label ?? defaultLabel(check);

    const meter = 'informational' in check && check.informational ? { informational: true } : {};
    switch (check.type) {
      case 'document-field': {
        // v6: the absence check reads the parser's three-valued fact.
        if (check.field === 'vulnerabilityData') {
          return { id, label, kind: 'boolean', ...vulnerabilityAbsence(doc.vulnerabilityData), ...meter };
        }
        const value = extractDocumentField(loaded, check.field);
        const present = Array.isArray(value) ? value.length > 0 : Boolean(value);
        const pass = present && matchesModifiers(value, work, check.pattern, check.values);
        if (stopped(check)) return { id, label, kind: 'boolean', pass: false, actual: PATTERN_WORK_NOTE, ...meter };
        // A primary named only by ids that are no element: say why it is missing.
        const unresolved = check.field === 'describes' && !present ? doc.describes.length : 0;
        const actual = unresolved > 0 ? unresolvedDescribesNote(unresolved) : renderActual(value);
        return { id, label, kind: 'boolean', pass, actual, ...meter };
      }
      case 'relationships': {
        // Dependency statements only: a lone DESCRIBES, or the containment a
        // parser derives from a flat CycloneDX components[] list, enumerates
        // no dependencies (TR-03183-2 5.2.2, NTIA "dependency relationship").
        const count = doc.relationships.filter(isDependencyRelationship).length;
        return {
          id,
          label,
          kind: 'boolean',
          pass: count >= (check.minCount ?? 1),
          actual: `${count} dependency relationship(s) of ${doc.relationships.length}`,
          ...meter,
        };
      }
      case 'created-recency': {
        const created = doc.created ? Date.parse(doc.created) : Number.NaN;
        const pass = Number.isFinite(created) && now - created <= check.maxAgeDays * MS_PER_DAY;
        return { id, label, kind: 'boolean', pass, actual: doc.created ?? 'missing', ...meter };
      }
      case 'package-coverage': {
        // v5: a purpose filter scopes the meter; the total is what is in scope.
        // v6: subject "described" scopes it to the primary component; a
        // described id that is no element counts as unsatisfied.
        const primary = check.subject === 'described' ? describedSubject() : undefined;
        const scope = primary ? primary.packages : check.purposes ? packagesWithPurpose(packages, check.purposes) : packages;
        const subjectFields = primary ? { subject: 'described' as const, ...(primary.note ? { subjectNote: primary.note } : {}) } : {};
        // Completeness read from part of the compositions would be a guess.
        if (check.field === 'dependencyCompleteness' && doc.compositionsUnread !== undefined) {
          const total = scope.length + (primary?.unresolved ?? 0);
          return {
            id,
            label,
            kind: 'coverage',
            pass: false,
            actual: COMPLETENESS_UNREAD_NOTE,
            ...subjectFields,
            coverage: { satisfied: 0, total, percent: 0, threshold: check.threshold },
          };
        }
        const readsProperties = PROPERTY_FIELDS.has(check.field);
        let satisfied = 0;
        // Components whose property list was cut and whose kept properties
        // do not answer the check: they may state it past the bound.
        let undecided = 0;
        for (const element of scope) {
          const value =
            check.field === 'checksum' && check.algorithms
              ? hasChecksumAlgorithm(element.checksums, check.algorithms)
              : check.field === 'deployableChecksum' && check.algorithms
                ? hasChecksumAlgorithm(deployableChecksums(element), check.algorithms)
                : extractPackageField(element, check.field, context);
          const present = typeof value === 'boolean' ? value : Boolean(value);
          if (
            present &&
            matchesModifiers(value, work, check.pattern, check.values) &&
            licenseIdsSatisfied(value, check.licenseIds, check.allowDeprecated, dialect)
          ) {
            satisfied++;
          } else if (readsProperties && element.propertiesStated !== undefined) {
            undecided++;
          }
        }
        const total = scope.length + (primary?.unresolved ?? 0);
        // A bound never turns "states it" into "does not".
        if (undecided > 0) {
          return {
            id,
            label,
            kind: 'coverage',
            pass: false,
            actual: PROPERTIES_UNREAD_NOTE,
            ...subjectFields,
            coverage: { satisfied: 0, total, percent: 0, threshold: check.threshold },
          };
        }
        // Nothing in scope passes a gate by construction, except for the
        // primary component: a check on it never passes without one.
        const percent = total === 0 ? (primary ? 0 : 100) : Math.round((satisfied / total) * 100);
        // Cross-multiplication: no float division decides a gate.
        const pass =
          check.threshold === undefined || (primary !== undefined && total === 0 ? false : satisfied * 100 >= check.threshold * total);
        return {
          id,
          label,
          kind: 'coverage',
          pass: pass && !stopped(check),
          ...(stopped(check) ? { actual: PATTERN_WORK_NOTE } : {}),
          ...subjectFields,
          coverage: { satisfied, total, percent, threshold: check.threshold },
        };
      }
      case 'crypto-coverage': {
        // v5: the scope is every element carrying cryptoProperties, narrowed
        // by asset type, primitive and family; the total is what is in scope.
        // `values` compare case-insensitively here, like the filters do: the
        // vocabulary is the BOM author's spelling, not the profile's.
        // v7: the class identified from a stated family, the OID or the name,
        // and the algorithms a cipher suite lists.
        const scope = cryptoElements.filter(
          (el) =>
            matchesFilter(el.crypto.assetType, check.assetTypes) &&
            matchesFilter(el.crypto.algorithm?.primitive, check.primitives) &&
            matchesFilter(el.crypto.algorithm?.family, check.families) &&
            (check.identifiedAs === undefined || matchesFilter(cryptoContext.identifiedFamily(el), check.identifiedAs)) &&
            (check.inCipherSuites !== true ||
              (el.crypto.assetType?.toLowerCase() === 'algorithm' && suiteAlgorithmRefs().has(el.spdxId))),
        );
        let satisfied = 0;
        let satisfiedByReading = 0;
        for (const el of scope) {
          const value = extractCryptoField(el, check.field, cryptoByRef, cryptoContext);
          const present = typeof value === 'boolean' ? value : Boolean(value);
          if (present && matchesModifiers(value, work, check.pattern, check.values, { caseInsensitiveValues: true })) {
            satisfied++;
            if (check.field === 'identifiedFamily' && readNotStated(el)) satisfiedByReading++;
          }
        }
        const total = scope.length;
        const percent = total === 0 ? 100 : Math.round((satisfied / total) * 100);
        const pass = check.threshold === undefined || satisfied * 100 >= check.threshold * total;
        // Say how much of the meter rests on a class read rather than stated.
        const scopeByReading = check.identifiedAs !== undefined ? scope.filter(readNotStated).length : 0;
        const scopeNote =
          scopeByReading > 0
            ? `${scopeByReading} of ${total} in scope identified from the OID or the name, not from a stated algorithmFamily`
            : satisfiedByReading > 0
              ? `${satisfiedByReading} of ${satisfied} identified from the OID or the name, not from a stated algorithmFamily`
              : undefined;
        return {
          id,
          label,
          kind: 'coverage',
          subject: 'crypto',
          pass: pass && !stopped(check),
          ...(stopped(check) ? { actual: PATTERN_WORK_NOTE } : {}),
          ...(scopeNote !== undefined ? { scopeNote } : {}),
          coverage: { satisfied, total, percent, threshold: check.threshold },
        };
      }
    }
  });

  const results = [...preconditions, ...checkResults];

  let gatedPassed = 0;
  let gatedFailed = 0;
  let informational = 0;
  let noneInScope = 0;
  for (const result of results) {
    const gated = (result.kind === 'boolean' && !result.informational) || result.coverage?.threshold !== undefined;
    if (!gated) informational++;
    else if (result.pass) gatedPassed++;
    else gatedFailed++;
    // A missing primary component is not "nothing in scope": it says why.
    if (result.coverage?.total === 0 && result.subject !== 'described') noneInScope++;
  }

  return {
    profileName: profile.name,
    ...(profile.description ? { profileDescription: profile.description } : {}),
    ...(profile.specUrl ? { profileSpecUrl: profile.specUrl } : {}),
    packagesTotal: packages.length,
    cryptoAssetsTotal: cryptoElements.length,
    results,
    gatedPassed,
    gatedFailed,
    informational,
    noneInScope,
  };
}

/** Case-insensitive purpose match; a package without a purpose is never in scope. */
function packagesWithPurpose(packages: SbomElement[], purposes: string[]): SbomElement[] {
  const wanted = new Set(purposes.map((p) => p.toUpperCase()));
  return packages.filter((p) => p.purpose !== undefined && wanted.has(p.purpose.toUpperCase()));
}

/** No filter: everything is in scope. A filter: the value must be stated and listed (case-insensitive). */
function matchesFilter(value: string | undefined, wanted: string[] | undefined): boolean {
  if (wanted === undefined) return true;
  if (value === undefined) return false;
  const lower = value.toLowerCase();
  return wanted.some((w) => w.toLowerCase() === lower);
}

/**
 * What a crypto asset states for a field: a value for string fields,
 * presence for the rest. `name` is the component name, the one place a 1.6
 * CBOM names its algorithm (algorithmFamily arrived in 1.7).
 */
function extractCryptoField(
  el: CryptoElement,
  field: CryptoField,
  byRef: ReadonlyMap<string, CryptoElementExt>,
  context: CryptoFieldContext,
): string | boolean | undefined {
  const c = el.crypto;
  switch (field) {
    // v7
    case 'identifiedFamily':
      return context.identifiedFamily(el);
    case 'occurrences':
      // What the BOM states, not what the reader kept: an asset whose
      // occurrences all fell to a bound still says where it is used.
      return (el.occurrencesStated ?? el.occurrences?.length ?? 0) > 0;
    case 'linked':
      return context.linked().has(el.spdxId);
    case 'name':
      return el.name;
    case 'assetType':
      return c.assetType;
    case 'primitive':
      return c.algorithm?.primitive;
    case 'family':
      return c.algorithm?.family;
    case 'parameterSet':
      return c.algorithm?.parameterSet;
    case 'curve':
      return c.algorithm?.ellipticCurve ?? c.algorithm?.curve;
    case 'mode':
      return c.algorithm?.mode;
    case 'padding':
      return c.algorithm?.padding;
    case 'executionEnvironment':
      return c.algorithm?.executionEnvironment;
    case 'securityLevel':
      return c.algorithm?.classicalSecurityLevel !== undefined || c.algorithm?.nistQuantumSecurityLevel !== undefined;
    case 'certificateSubject':
      return c.certificate?.subjectName;
    case 'certificateIssuer':
      return c.certificate?.issuerName;
    case 'certificateValidity':
      return c.certificate?.notValidAfter !== undefined;
    case 'certificateState':
      return c.certificate?.states && c.certificate.states.length > 0 ? c.certificate.states.join(', ') : undefined;
    case 'certificateSignature':
      // 1.6 signatureAlgorithmRef and a 1.7 relation typed signatureAlgorithm
      // say it outright; a relation typed `algorithm` counts when it points
      // at an asset whose primitive is signature.
      return (c.related ?? []).some(
        (r) =>
          /signature/i.test(r.type) ||
          (r.type.toLowerCase() === 'algorithm' && byRef.get(r.ref)?.algorithm?.primitive?.toLowerCase() === 'signature'),
      );
    case 'materialState':
      return c.material?.state;
    case 'materialExpiration':
      return c.material?.expirationDate !== undefined;
    case 'materialSecuredBy':
      return c.material?.securedBy?.mechanism;
    case 'protocolVersion':
      return c.protocol?.version;
    case 'cipherSuites':
      return (c.protocol?.cipherSuites?.length ?? 0) > 0;
    case 'related':
      return (c.related?.length ?? 0) > 0;
    case 'oid':
      return c.oid;
  }
}

/** v7: what some crypto fields read beyond the asset itself, worked out once per report. */
interface CryptoFieldContext {
  identifiedFamily: (el: CryptoElement) => string | undefined;
  linked: () => ReadonlySet<string>;
}

/**
 * v7 `linked`: the assets a stated relationship names. An asset a component
 * provides (PROVIDES), and either end of a dependency or containment the
 * document states. A containment the parser derived from a flat components
 * list does not count, and neither does an explicit "no dependencies":
 * neither says where the asset is used.
 */
function linkedSpdxIds(doc: SbomDocument): ReadonlySet<string> {
  const linked = new Set<string>();
  for (const rel of doc.relationships) {
    const provides = rel.type === 'PROVIDES';
    if (!provides && !isDependencyRelationship(rel)) continue;
    if (rel.to.kind === 'special') continue;
    if (rel.to.kind === 'local') linked.add(rel.to.spdxId);
    if (!provides && rel.from.kind === 'local') linked.add(rel.from.spdxId);
  }
  return linked;
}

/** Mirrors documentQuality's document block. */
function extractDocumentField(loaded: LoadedDocument, field: DocumentField): string | string[] | undefined {
  const doc = loaded.document;
  switch (field) {
    case 'name':
      return doc.name || undefined;
    case 'namespace':
      return doc.namespace ?? undefined;
    case 'created':
      return doc.created;
    case 'creators':
      return doc.creators;
    case 'dataLicense':
      return doc.dataLicense;
    case 'comment':
      return doc.comment;
    // v4
    case 'sbomType':
      return doc.sbomType;
    case 'describes':
      // Only ids that are elements of this document: a describes may name an
      // id the document never defines (SPDX 2 and 3 do not require it to
      // resolve), and a primary that is not there is not declared.
      return doc.describes.filter((spdxId) => loaded.indexes.elementBySpdxId.has(spdxId));
    case 'externalDocumentRefs':
      return doc.externalDocumentRefs.map((ref) => ref.uri);
    case 'vulnerabilityData':
      return undefined; // evaluated by the absence check, never as a value
  }
}

/** v6, `absent: true` on vulnerabilityData (TR-03183-2 3.1): passes on none, and only on none. */
function vulnerabilityAbsence(data: VulnerabilityData | undefined): { pass: boolean; actual: string } {
  if (data === undefined) return { pass: false, actual: 'not evaluated: this document type is not read for vulnerability data' };
  switch (data.state) {
    case 'none':
      return { pass: true, actual: 'none' };
    case 'present':
      return { pass: false, actual: `${data.entries} vulnerability entr${data.entries === 1 ? 'y' : 'ies'}` };
    case 'unreadable':
      return { pass: false, actual: 'not evaluated: vulnerability data is present in a form that could not be read' };
  }
}

interface DescribedSubject {
  /** The described elements that are packages. */
  packages: SbomElement[];
  /** Described ids that are no element of the document. */
  unresolved: number;
  /** Why the primary is missing or smaller than described, when it is. */
  note?: string;
}

/**
 * v6, `subject: "described"`: the primary component, read off the
 * document's described ids. Files are left out (a document may describe its
 * LICENSE next to the package) and named; an id that is no element is a
 * primary that states nothing.
 */
function resolveDescribed(loaded: LoadedDocument): DescribedSubject {
  const doc = loaded.document;
  const packages: SbomElement[] = [];
  let files = 0;
  let unresolved = 0;
  for (const spdxId of new Set(doc.describes)) {
    const index = loaded.indexes.elementBySpdxId.get(spdxId);
    const element = index !== undefined ? doc.elements[index] : undefined;
    if (element === undefined) unresolved++;
    else if (element.kind === 'package') packages.push(element);
    else files++;
  }
  const notes: string[] = [];
  if (packages.length === 0 && files === 0 && unresolved === 0) notes.push('no primary component declared');
  if (packages.length === 0 && files > 0) notes.push(`the document describes ${count(files, 'file element')} and no package`);
  if (packages.length > 0 && files > 0) notes.push(`${count(files, 'described file element')} not counted`);
  if (unresolved > 0) notes.push(unresolvedDescribesNote(unresolved));
  return { packages, unresolved, ...(notes.length > 0 ? { note: notes.join('; ') } : {}) };
}

function count(n: number, noun: string): string {
  return `${n} ${noun}${n === 1 ? '' : 's'}`;
}

function unresolvedDescribesNote(count: number): string {
  return count === 1
    ? '1 described id is not an element of this document'
    : `${count} described ids are not elements of this document`;
}

const EMPTYISH = new Set(['NOASSERTION', 'NONE']);

/**
 * CycloneDX property names accepted as the FDA lifecycle fields. CycloneDX
 * has no normative field for either (taxonomy issue #104 is still open), so
 * these are the conventions this engine reads, spelled out in the FDA
 * profile description. Matched on the property name, case-insensitively.
 */
const SUPPORT_LEVEL_PROPERTY = /^(?:fda:)?(?:lifecycle:)?support[-_]?level$/i;
const END_OF_SUPPORT_PROPERTY = /^(?:fda:)?(?:lifecycle:)?(?:end[-_]?of[-_]?(?:support|life)|eos|eol|valid[-_]?until)$/i;
/**
 * The BSI CycloneDX property taxonomy (TR-03183-2 appendix 8.2, footnote 22)
 * carries the component filename, which CycloneDX itself has no field for.
 */
const FILE_NAME_PROPERTY = /^bsi:component:filename$/i;

function propertyValue(element: SbomElement, name: RegExp): string | undefined {
  return element.properties?.find((p) => name.test(p.name) && p.value.trim() !== '')?.value;
}

/**
 * v4 `licenseIds`: every identifier in the expression must be on the SPDX
 * License List ('known') or on the list or a LicenseRef ('known-or-ref');
 * deprecated identifiers fail unless `allowDeprecated` (default true).
 * Non-string values (booleans, absent) are not this modifier's business.
 */
function licenseIdsSatisfied(
  value: string | boolean | undefined,
  licenseIds: 'known' | 'known-or-ref' | undefined,
  allowDeprecated: boolean | undefined,
  dialect: LicenseExpressionOptions,
): boolean {
  if (licenseIds === undefined || typeof value !== 'string') return true;
  const ids = licenseIdsInExpression(value, dialect);
  if (ids.length === 0) return false; // NOASSERTION/NONE or nothing parseable
  return ids.every((id) => {
    if (/^(DocumentRef-[^:]+:)?LicenseRef-/.test(id)) return licenseIds === 'known-or-ref';
    if (!isKnownLicenseId(id)) return false;
    return allowDeprecated !== false || !isDeprecatedLicenseId(id);
  });
}

/** v2 `algorithms` modifier: only a checksum in the allow-list satisfies. */
function hasChecksumAlgorithm(checksums: readonly Checksum[] | undefined, algorithms: string[]): boolean {
  const allowed = new Set(algorithms.map(normalizeAlgorithm));
  return (checksums ?? []).some((checksum) => allowed.has(normalizeAlgorithm(checksum.algorithm)));
}

/**
 * v6: hashes of the deployable form, where TR-03183-2 appendix 8.2 states
 * them (the SPDX 3 distribution artifact, the CycloneDX distribution
 * reference) and on the component itself.
 */
function deployableChecksums(element: SbomElement): Checksum[] {
  const out = [...(element.checksums ?? [])];
  for (const artifact of element.artifacts ?? []) if (artifact.role === 'distribution') out.push(...(artifact.checksums ?? []));
  return out;
}

/** v6: the BSI properties (TR-03183-2 5.2.2, appendix 8.2 table 9) as their CycloneDX property names. */
const BSI_PROPERTY = {
  executable: /^bsi:component:executable$/i,
  archive: /^bsi:component:archive$/i,
  structured: /^bsi:component:structured$/i,
} as const;

/**
 * v6: one BSI property of a component, in the CycloneDX vocabulary
 * (executable / non-executable, archive / no archive, structured /
 * unstructured). CycloneDX states it as a bsi:component property, SPDX 3 as
 * software_additionalPurpose on the distribution artifact: `executable`,
 * `archive`, `container` (structured) and `firmware` (unstructured). A
 * missing executable or archive token says "no" only when the artifact
 * carries the TR's marker comment; structured needs one of its two tokens,
 * and both at once state nothing.
 */
function bsiProperty(element: SbomElement, kind: keyof typeof BSI_PROPERTY): string | undefined {
  const stated = propertyValue(element, BSI_PROPERTY[kind])?.trim();
  if (stated) return stated;
  const artifacts = (element.artifacts ?? []).filter((artifact) => artifact.role === 'distribution');
  const purposes = new Set(artifacts.flatMap((artifact) => (artifact.purposes ?? []).map((purpose) => purpose.toLowerCase())));
  const marked = artifacts.some((artifact) => artifact.marked === true);
  switch (kind) {
    case 'executable':
      return purposes.has('executable') ? 'executable' : marked ? 'non-executable' : undefined;
    case 'archive':
      return purposes.has('archive') ? 'archive' : marked ? 'no archive' : undefined;
    case 'structured': {
      const structured = purposes.has('container');
      const unstructured = purposes.has('firmware');
      return structured && !unstructured ? 'structured' : unstructured && !structured ? 'unstructured' : undefined;
    }
  }
}

/** v6: the URIs of a component's distribution or source artifacts, one per line. */
function artifactLocators(element: SbomElement, role: 'distribution' | 'source'): string | undefined {
  const locators = (element.artifacts ?? []).filter((artifact) => artifact.role === role).flatMap((artifact) => artifact.locators ?? []);
  return locators.length > 0 ? locators.join('\n') : undefined;
}

/** v6: the security.txt URL (TR-03183-2 5.2.5): CycloneDX rfc-9116, SPDX 3 securityOther as table 12 maps it. */
function securityTxt(element: SbomElement): string | undefined {
  const urls = (element.externalRefs ?? []).filter((ref) => ref.type === 'rfc-9116' || ref.type === 'securityOther').map((ref) => ref.locator);
  return urls.length > 0 ? urls.join('\n') : undefined;
}

function normalizeAlgorithm(algorithm: string): string {
  return algorithm.toUpperCase().replace(/-/g, '');
}

/** v6: what some package fields read beyond the element itself, computed once per report. */
interface PackageFieldContext {
  dependencies: () => ReadonlyMap<string, DependencyFact>;
}

/**
 * Mirrors documentQuality's package predicates. Boolean returns are
 * present/absent facts (pattern/values never apply — enforced by validation).
 */
function extractPackageField(
  element: SbomElement,
  field: PackageField,
  context: PackageFieldContext,
): string | boolean | undefined {
  switch (field) {
    // v6 (TR-03183-2 5.2.2): the component's dependencies are enumerated
    // (the explicit none included), and the completeness the document
    // states for that enumeration, every distinct value, never one folded.
    case 'dependencies':
      return context.dependencies().get(element.spdxId)?.stated ?? false;
    case 'dependencyCompleteness': {
      const values = context.dependencies().get(element.spdxId)?.completeness ?? [];
      return values.length > 0 ? values.join(', ') : undefined;
    }
    // v6 (TR-03183-2 5.2.2, 5.2.4, 5.2.5): the deployable form and the source.
    case 'deployableChecksum':
      return deployableChecksums(element).length > 0;
    case 'executableProperty':
      return bsiProperty(element, 'executable');
    case 'archiveProperty':
      return bsiProperty(element, 'archive');
    case 'structuredProperty':
      return bsiProperty(element, 'structured');
    case 'sourceUri':
      return artifactLocators(element, 'source');
    case 'deployableUri':
      return artifactLocators(element, 'distribution');
    case 'securityTxt':
      return securityTxt(element);
    case 'version':
      return element.version;
    case 'supplier':
      return element.supplier && !EMPTYISH.has(element.supplier) ? element.supplier : undefined;
    case 'purl':
      return element.purl;
    case 'uniqueId':
      return hasUniqueIdentifier(element);
    case 'checksum':
      return (element.checksums?.length ?? 0) > 0;
    case 'license':
      return effectiveLicense(element);
    case 'downloadLocation':
      return element.downloadLocation && !EMPTYISH.has(element.downloadLocation)
        ? element.downloadLocation
        : undefined;
    case 'purpose':
      return element.purpose;
    case 'copyright':
      return element.copyright && !EMPTYISH.has(element.copyright) ? element.copyright : undefined;
    case 'originator':
      return element.originator && !EMPTYISH.has(element.originator)
        ? element.originator
        : undefined;
    // v4
    case 'fileName':
      // The model field (SPDX 2 packageFileName, the SPDX 3 distribution
      // artifact) first; CycloneDX carries it only as the BSI property.
      return element.fileName ?? propertyValue(element, FILE_NAME_PROPERTY);
    case 'supportLevel': {
      // The model field (SPDX 3 supportLevel) first; CycloneDX has no
      // normative field, so the documented property names are read as the
      // fallback. Anything spelled differently is deliberately not guessed.
      const level = element.supportLevel ?? propertyValue(element, SUPPORT_LEVEL_PROPERTY);
      return level && level.toLowerCase() !== 'noassertion' ? level : undefined;
    }
    case 'validUntil':
      return element.validUntil ?? propertyValue(element, END_OF_SUPPORT_PROPERTY);
    case 'licenseDeclared':
      return element.licenseDeclared && !EMPTYISH.has(element.licenseDeclared) ? element.licenseDeclared : undefined;
    case 'licenseConcluded':
      return element.licenseConcluded && !EMPTYISH.has(element.licenseConcluded) ? element.licenseConcluded : undefined;
    case 'properties':
      // Rendered as "name=value" lines so a pattern can target one property.
      // The value is multi-line and patterns run without flags, so anchor a
      // name with (^|\n), e.g. (^|\n)fda:lifecycle:support-level=.
      return element.properties && element.properties.length > 0
        ? element.properties.map((p) => `${p.name}=${p.value}`).join('\n')
        : undefined;
    // v5
    case 'description':
      return element.description && element.description.trim() !== '' ? element.description : undefined;
  }
}

/**
 * pattern/values apply to string values (AND-ed); on arrays (creators) the
 * quantifier is SOME — at least one entry must satisfy both modifiers.
 */
function matchesModifiers(
  value: string | string[] | boolean | undefined,
  work: PatternBudget,
  pattern?: string,
  values?: string[],
  opts?: { caseInsensitiveValues?: boolean },
): boolean {
  if (pattern === undefined && values === undefined) return true;
  if (typeof value === 'boolean' || value === undefined) return true;
  const candidates = Array.isArray(value) ? value : [value];
  const matcher = pattern === undefined ? undefined : compiledPattern(pattern);
  const fold = (s: string) => (opts?.caseInsensitiveValues ? s.toLowerCase() : s);
  const allowed = values?.map(fold);
  return candidates.some(
    (candidate) =>
      (matcher === undefined || (matcher !== null && matcher.test(candidate, work))) &&
      (allowed === undefined || allowed.includes(fold(candidate))),
  );
}

const compiledPatterns = new Map<string, PatternMatcher | null>();

/**
 * A pattern compiled once, or null when it cannot be matched (a back
 * reference, say). Validation refuses such patterns at import, but a profile
 * persisted before a gate existed can still reach here: a pattern that does
 * not run matches nothing, because a check whose pattern did not run has not
 * been satisfied. No pattern reaches RegExp (see pattern-matcher.ts).
 */
function compiledPattern(pattern: string): PatternMatcher | null {
  const known = compiledPatterns.get(pattern);
  if (known !== undefined) return known;
  const compiled = compilePattern(pattern);
  const matcher = compiled.ok ? compiled.matcher : null;
  if (compiledPatterns.size >= 256) compiledPatterns.clear();
  compiledPatterns.set(pattern, matcher);
  return matcher;
}

function renderActual(value: string | string[] | undefined): string {
  const text = Array.isArray(value) ? value.join(' · ') : (value ?? '');
  if (!text) return 'missing';
  return text.length > ACTUAL_MAX ? `${text.slice(0, ACTUAL_MAX - 3)}...` : text;
}

function defaultLabel(check: ProfileCheck): string {
  switch (check.type) {
    case 'document-field':
      return `Document ${check.field}`;
    case 'relationships':
      return 'Relationships';
    case 'created-recency':
      return `Created within ${check.maxAgeDays} days`;
    case 'package-coverage':
      return `Packages with ${check.field}`;
    case 'crypto-coverage':
      return `Cryptographic assets with ${check.field}`;
  }
}

const BASELINE_LABEL: Record<ProfileSpecBaseline, string> = {
  'spdx-3': 'SPDX 3.0.1 or later',
  'cdx-1.6': 'CycloneDX 1.6 or later',
};

/**
 * spdx-3 means SPDX with specVersion >= 3.0.1, cdx-1.6 CycloneDX with
 * specVersion >= 1.6 (numeric compare of the version parts; a pre-release
 * suffix is ignored). An SPDX 3 document whose version could not be read
 * ("SPDX-3.x") cannot confirm the floor and fails closed; the spec lint
 * already reports the missing specVersion.
 */
/**
 * A released version number and nothing else: TR-03183-2 section 4 accepts
 * only officially published format versions, so a pre-release or any other
 * suffix (1.7-beta, 3.1-rc1), a padded or malformed number, and the parsers'
 * fallbacks (SPDX-3.x, CycloneDX-unknown) never satisfy the baseline. A
 * plain number the format has not published yet is not detected.
 */
const RELEASE_VERSION = /^(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})(?:\.(0|[1-9]\d{0,3}))?$/;

function releaseVersion(version: string, prefix: string): [number, number, number] | undefined {
  if (!version.startsWith(prefix)) return undefined;
  const match = RELEASE_VERSION.exec(version.slice(prefix.length));
  return match ? [Number(match[1]), Number(match[2]), Number(match[3] ?? 0)] : undefined;
}

function baselineSatisfied(token: ProfileSpecBaseline, doc: SbomDocument): boolean {
  if (token === 'spdx-3') {
    if (doc.spec.model !== 'spdx-3') return false;
    const version = releaseVersion(doc.spec.version, 'SPDX-');
    if (!version) return false;
    const [major, minor, patch] = version;
    return major > 3 || (major === 3 && (minor > 0 || patch >= 1));
  }
  if (doc.spec.model !== 'cyclonedx') return false;
  const version = releaseVersion(doc.spec.version, 'CycloneDX-');
  if (!version) return false;
  const [major, minor] = version;
  return major > 1 || (major === 1 && minor >= 6);
}
