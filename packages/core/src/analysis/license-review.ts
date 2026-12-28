import type { SbomElement } from '../model/document';
import type { DocumentId, ElementId } from '../model/ids';
import type { LicenseField } from '../parse/cdx/licenses';
import { cdxLicenseEntries } from '../parse/cdx/licenses';
import type { LicenseExpressionOptions } from '../parse/spec-lint';
import type { LicensePolicy, LicensePolicyLevel } from '../profile/model';
import type { LicenseClass } from '../spec/license-classes';
import { LICENSE_CLASSES, LICENSE_CLASS_LABEL, LICENSE_CLASS_SOURCE } from '../spec/license-classes';
import { compareText } from '../util/collate';
import { csvCell } from '../util/csv';
import { markdownText } from '../util/markdown';
import type { WorkspaceState } from '../workspace/workspace';
import type { DecisiveTerm, ExpressionClassifier, ExpressionVerdict, LicensePolicyEvaluator, PolicyDecision, PolicyVerdict } from './license-expression';
import { EXPRESSION_CLASS_ORDER, combinePolicyVerdicts, combineVerdicts, createExpressionClassifier, createLicensePolicyEvaluator, describeDecisive, statesLicense } from './license-expression';
import { splitPurl } from './purl';

/**
 * The licence review: every package of the loaded documents sorted for a
 * person to look at, by licence class (spec/license-classes.ts, from the
 * ScanCode LicenseDB, whose categories are not legally precise) or by a
 * licence policy its user picked (a starter list or a profile of schema v8).
 *
 * - Application packages and system packages are counted apart: a package
 *   whose purl type is deb, rpm, apk, alpm or qpkg comes with the operating
 *   system; every other package counts as an application package. An image
 *   (purl type oci or docker, purpose CONTAINER or OPERATING-SYSTEM) that
 *   states no licence of its own is left out, and named; one that states a
 *   licence is a package like any other. Files are not reviewed: they are
 *   counted, with how many of them state a licence to look at.
 * - The value evaluated is the concluded licence, else the declared one.
 *   Several statements about one package (the entries of a CycloneDX list)
 *   are evaluated one by one and all hold: the strictest decides. A
 *   statement the readers could not take apart is unclear, never absent.
 * - "Look" means any class but permissive without a policy, any level but
 *   allow with one. What the policy does not name is review.
 * - Rows with the same ecosystem, name, version and licence value fold into
 *   one with a count. They are sorted by level or class, then by name, in a fixed
 *   collation rather than the machine's locale.
 *
 * Every expression is evaluated once per dialect; every loop over packages
 * is one pass. Nothing here interprets an obligation or a compatibility.
 */

export type LicenseReviewGroup = 'application' | 'system';

/** Purl types of packages that come with the operating system. */
export const SYSTEM_PURL_TYPES: ReadonlySet<string> = new Set(['deb', 'rpm', 'apk', 'alpm', 'qpkg']);
const IMAGE_PURL_TYPES: ReadonlySet<string> = new Set(['oci', 'docker']);
const IMAGE_PURPOSES: ReadonlySet<string> = new Set(['CONTAINER', 'OPERATING-SYSTEM']);

/** Where a policy comes from: a starter list this build ships, a profile its user loaded on this device, one that came with the opened files, or one the deployment catalog rolls out. */
export type LicenseReviewPolicyOrigin = 'starter' | 'own' | 'opened' | 'catalog';

export interface LicenseReviewPolicy {
  name: string;
  origin: LicenseReviewPolicyOrigin;
  policy: LicensePolicy;
  /** For a starter list: the line under the answer, which says what the list is for. */
  detail?: string;
}

export interface LicenseReviewLimits {
  /** Documents listed per row; a row spanning more counts the rest. */
  documentsPerRow: number;
  /** Identifiers listed for the packages that need no look. */
  frequentIds: number;
  /** Image names, and file names, listed. */
  imageNames: number;
}

export const LICENSE_REVIEW_LIMITS: LicenseReviewLimits = { documentsPerRow: 8, frequentIds: 12, imageNames: 8 };

export interface LicenseReviewOptions {
  policy?: LicenseReviewPolicy;
  limits?: LicenseReviewLimits;
  /** Tests count evaluations through these; the review makes its own otherwise. */
  classifier?: ExpressionClassifier;
  evaluator?: LicensePolicyEvaluator;
}

export interface LicenseReviewRow {
  name: string;
  version?: string;
  /** The value evaluated, as written; absent when the package states none, or (with readFrom) none that could be read. */
  license?: string;
  /** The field it came from: the concluded licence, else the declared one. */
  readFrom?: 'concluded' | 'declared';
  group: LicenseReviewGroup;
  /** The purl type, lower case, when the package states a purl. */
  purlType?: string;
  class: LicenseClass;
  /** With a policy only. */
  level?: LicensePolicyLevel;
  /** The terms that decide the class, or the level with a policy. */
  decisive: readonly DecisiveTerm[];
  decisiveCount: number;
  /** A short reason, in words the review chose; never text from the document beyond identifiers. */
  reason: string;
  /** The note of the policy rule that decided, as the policy writes it. */
  note?: string;
  look: boolean;
  /** Packages folded into this row. */
  packages: number;
  /** The first of them, for the way into the tree. */
  elementId: ElementId;
  /** Positions in LicenseReview.documents of the documents the row's packages appear in, the first documentsPerRow. */
  documents: number[];
  documentsLeftOut?: number;
}

export type ClassCounts = Record<LicenseClass, number>;
export type LevelCounts = Record<LicensePolicyLevel, number>;

export interface LicenseReviewSummary {
  packages: number;
  classes: ClassCounts;
  /** With a policy only. */
  levels?: LevelCounts;
  /** Packages to look at. */
  look: number;
  /** Packages whose licence names a licence of the class copyleft, whatever it is combined with. */
  namingCopyleft: number;
  /** The purl types of the group's packages, each once, in order of first appearance. */
  purlTypes: string[];
}

export interface LicenseReviewDocument {
  name: string;
  fileName: string;
  sha1: string;
}

export interface CountedIdentifier {
  value: string;
  packages: number;
}

export interface LicenseReview {
  policy?: { name: string; origin: LicenseReviewPolicyOrigin; detail?: string };
  source: typeof LICENSE_CLASS_SOURCE;
  documents: LicenseReviewDocument[];
  application: LicenseReviewSummary;
  system: LicenseReviewSummary;
  /** The images left out: they state no licence of their own. */
  images: { packages: number; names: string[] };
  /** Files are not reviewed: how many there are, how many state a licence to look at, and the first of those by name. */
  files: { files: number; look: number; names: string[] };
  /** Every row, application and system, in review order. */
  rows: LicenseReviewRow[];
  /** The terms that decide the application packages needing no look, with their exception, most packages first. */
  frequentIds: CountedIdentifier[];
  /** The group the answer counts: application, or system when the documents list no application package. */
  focus: LicenseReviewGroup;
}

/** Display labels per level: a loaded policy decides, a starter list only points. */
export function levelLabel(level: LicensePolicyLevel, origin: LicenseReviewPolicyOrigin): string {
  if (origin === 'starter') return level === 'deny' ? 'Look first' : level === 'review' ? 'Review' : 'Nothing flagged';
  return level === 'deny' ? 'Denied' : level === 'review' ? 'Review' : 'Allowed';
}

const LEVEL_ORDER: Readonly<Record<LicensePolicyLevel, number>> = { deny: 0, review: 1, allow: 2 };

/** The rank of a class in an expression (permissive mildest); no statement never meets a stated licence here. */
function rankOf(cls: LicenseClass): number {
  return cls === 'none' ? -1 : EXPRESSION_CLASS_ORDER.indexOf(cls);
}
/** Review order of the classes: what to look at first comes first. */
const CLASS_ORDER: Readonly<Record<LicenseClass, number>> = {
  restricted: 0,
  copyleft: 1,
  'limited-copyleft': 2,
  unclear: 3,
  none: 4,
  permissive: 5,
};

function emptyClasses(): ClassCounts {
  return { permissive: 0, 'limited-copyleft': 0, copyleft: 0, restricted: 0, unclear: 0, none: 0 };
}

function emptySummary(withPolicy: boolean): LicenseReviewSummary {
  return {
    packages: 0,
    classes: emptyClasses(),
    ...(withPolicy && { levels: { allow: 0, review: 0, deny: 0 } }),
    look: 0,
    namingCopyleft: 0,
    purlTypes: [],
  };
}

/** The type of a purl, read from its start alone: the rest can be long, and the same for many packages. */
function purlTypeOf(element: SbomElement): string | undefined {
  return element.purl ? splitPurl(element.purl.slice(0, PURL_HEAD))?.segments[0]?.toLowerCase() : undefined;
}
/** `pkg:`, a type and what follows; the longest registered type has a dozen characters. */
const PURL_HEAD = 128;

function isImage(element: SbomElement, purlType: string | undefined): boolean {
  return (purlType !== undefined && IMAGE_PURL_TYPES.has(purlType)) || IMAGE_PURPOSES.has((element.purpose ?? '').toUpperCase());
}

/** Stands for a statement no reader could take apart: no SPDX expression, so it reads as unclear. */
const UNREADABLE = '?';

/** What a document says about the licence of an element in one field. */
interface Statement {
  /** The value as the readers joined it, for display. */
  value?: string;
  /** The statements to evaluate one by one; UNREADABLE for one that could not be read. */
  parts: readonly string[];
}

const NOTHING: Statement = { parts: [] };

/**
 * The licence statements of a field, or none when it says nothing. The
 * entries of a CycloneDX list come from the raw node, because the readers
 * join them into one text for display and the review must not read that
 * text: an operator inside one entry would change what the others say.
 */
function statementOf(element: SbomElement, field: LicenseField, cyclonedx: boolean): Statement {
  const value = field === 'concluded' ? element.licenseConcluded : element.licenseDeclared;
  let parts: string[];
  if (cyclonedx && element.raw.kind === 'json' && Object.prototype.hasOwnProperty.call(element.raw.value, 'licenses')) {
    parts = cdxLicenseEntries(element.raw.value.licenses, field).map((entry) => entry ?? UNREADABLE);
  } else {
    parts = value !== undefined ? [value] : [];
    if (element.licenseUnread?.includes(field)) parts.push(UNREADABLE);
  }
  if (!parts.some(statesLicense)) return value !== undefined ? { value, parts: [] } : NOTHING;
  // Next to a statement, one that states nothing (NOASSERTION) leaves open what else applies.
  if (parts.length > 1) parts = parts.map((part) => (statesLicense(part) ? part : UNREADABLE));
  return { ...(value !== undefined && { value }), parts };
}

const states = (statement: Statement): boolean => statement.parts.length > 0;

/** The concluded statement, else the declared one. */
function firstStatement(element: SbomElement, cyclonedx: boolean): Statement {
  const concluded = statementOf(element, 'concluded', cyclonedx);
  return states(concluded) ? concluded : statementOf(element, 'declared', cyclonedx);
}

/** Longest licence text, and longest name of a file, an export repeats per row; both can be shared by many rows. */
const LICENSE_TEXT_MAX = 4096;
const NAME_MAX = 200;

/** A text up to `max` characters, else its start and how long it is. */
function clip(text: string, max: number): string {
  return text.length <= max ? text : `${text.slice(0, max)}... (${text.length} characters)`;
}

/** Why a term is unclear, after the identifiers it names. */
const UNCLEAR_WHY: Readonly<Record<NonNullable<DecisiveTerm['unclear']>, string>> = {
  ref: 'a LicenseRef the source does not classify',
  unlisted: 'not on the SPDX License List',
  exception: 'with an exception the list does not know',
};
/** The same, when the term is the whole value and is not named again. */
const UNCLEAR_ALONE: Readonly<Record<NonNullable<DecisiveTerm['unclear']>, string>> = {
  ref: 'a LicenseRef the source does not classify',
  unlisted: 'not on the SPDX License List',
  exception: 'an exception the list does not know',
};

/**
 * Without a policy: what the class rests on. A value that is one term is not
 * named again (the licence column shows it); the reason gives its ScanCode
 * category, or why it is unclear. A compound value names its deciding terms.
 */
function classReason(verdict: ExpressionVerdict, value: string | undefined): string {
  if (verdict.form === 'none') {
    const stated = value?.trim();
    return stated === 'NONE' || stated === 'NOASSERTION' ? `No licence stated (${stated})` : 'No licence stated';
  }
  if (verdict.form === 'text') return value === undefined ? 'The licence statement cannot be read' : 'Not an SPDX expression';
  const first = verdict.decisive[0];
  if (verdict.single && first) return first.category ? `ScanCode category: ${first.category}` : UNCLEAR_ALONE[first.unclear ?? 'unlisted'];
  const names = describeDecisive(verdict);
  if (verdict.decisiveCount === 1 && first?.unclear) return `${names}, ${UNCLEAR_WHY[first.unclear]}`;
  return names;
}

/** With a policy: the rule or class that decided; a compound value also names its deciding terms. */
function policyReason(decision: PolicyDecision, verdict: { decisive: readonly DecisiveTerm[]; decisiveCount: number; single: boolean }, classVerdict: ExpressionVerdict, value: string | undefined): string {
  const how =
    decision.source === 'license' || decision.source === 'pair' || decision.source === 'prefix'
      ? `rule ${decision.key}`
      : decision.source === 'class'
        ? `class ${LICENSE_CLASS_LABEL[decision.key as LicenseClass]}`
        : decision.source === 'exception'
          ? 'an exception the list does not know'
          : `class ${LICENSE_CLASS_LABEL[decision.key as LicenseClass]}, not in the policy`;
  if (classVerdict.form === 'none') return `No licence stated (${how})`;
  if (classVerdict.form === 'text') return `${value === undefined ? 'The licence statement cannot be read' : 'Not an SPDX expression'} (${how})`;
  return verdict.single ? how : `${describeDecisive(verdict)} (${how})`;
}

interface RowBuilder extends LicenseReviewRow {
  docs: Set<number>;
  /** Whether the value names a licence of the class copyleft. */
  namesCopyleft: boolean;
  /** For application rows that need no look: every term that decides them, with its exception. */
  ids?: readonly string[];
}

export function licenseReview(ws: WorkspaceState, options: LicenseReviewOptions = {}): LicenseReview {
  const limits = options.limits ?? LICENSE_REVIEW_LIMITS;
  const policy = options.policy;
  const classifier = options.classifier ?? createExpressionClassifier();
  const evaluator = policy ? (options.evaluator ?? createLicensePolicyEvaluator(policy.policy)) : undefined;
  const summaries: Record<LicenseReviewGroup, LicenseReviewSummary> = {
    application: emptySummary(policy !== undefined),
    system: emptySummary(policy !== undefined),
  };
  const purlTypes: Record<LicenseReviewGroup, Set<string>> = { application: new Set(), system: new Set() };
  const documents: LicenseReviewDocument[] = [];
  const images = { packages: 0, names: [] as string[] };
  const files = { files: 0, look: 0, names: [] as string[] };
  const numbers = new Map<string, number>();
  const numberOf = (text: string): number => {
    let n = numbers.get(text);
    if (n === undefined) numbers.set(text, (n = numbers.size));
    return n;
  };
  const classOf = (statement: Statement, dialect: LicenseExpressionOptions): ExpressionVerdict =>
    combineVerdicts(statement.parts.map((part) => classifier.classify(part, dialect)));
  const levelOf = (statement: Statement, dialect: LicenseExpressionOptions): PolicyVerdict =>
    combinePolicyVerdicts(statement.parts.map((part) => evaluator!.evaluate(part, dialect)));
  const needsLook = (statement: Statement, dialect: LicenseExpressionOptions): boolean =>
    evaluator ? levelOf(statement, dialect).level !== 'allow' : classOf(statement, dialect).class !== 'permissive';
  const rows = new Map<string, RowBuilder>();

  for (const docId of ws.order) {
    const loaded = ws.documents.get(docId as DocumentId);
    if (!loaded) continue;
    const position = documents.length;
    documents.push({ name: loaded.document.name, fileName: loaded.source.fileName, sha1: loaded.source.sha1 });
    const dialect: LicenseExpressionOptions = { spdx3: loaded.document.spec.model === 'spdx-3' };
    const cyclonedx = loaded.document.spec.model === 'cyclonedx';
    for (const element of loaded.document.elements) {
      if (element.kind === 'file') {
        files.files++;
        const said = firstStatement(element, cyclonedx);
        if (states(said) && needsLook(said, dialect)) {
          files.look++;
          if (files.names.length < limits.imageNames) files.names.push(clip(element.name, NAME_MAX));
        }
        continue;
      }
      if (element.kind !== 'package') continue;
      const purlType = purlTypeOf(element);
      const concluded = statementOf(element, 'concluded', cyclonedx);
      const declaredHere = statementOf(element, 'declared', cyclonedx);
      if (isImage(element, purlType) && !states(concluded) && !states(declaredHere)) {
        images.packages++;
        if (images.names.length < limits.imageNames) images.names.push(element.name);
        continue;
      }
      const group: LicenseReviewGroup = purlType !== undefined && SYSTEM_PURL_TYPES.has(purlType) ? 'system' : 'application';
      const readFrom = states(concluded) ? 'concluded' : states(declaredHere) ? 'declared' : undefined;
      const said = readFrom === 'concluded' ? concluded : readFrom === 'declared' ? declaredHere : NOTHING;
      const value = readFrom ? said.value : (concluded.value ?? declaredHere.value);
      const license = readFrom ? value?.trim() : undefined;

      // Class, level and reason are worked out per package: rows fold only
      // when all three agree, so a hint about one package never stands for,
      // or hides behind, another.
      const verdict = readFrom ? classOf(said, dialect) : classifier.classify(value, dialect);
      const declared = readFrom === 'concluded' && states(declaredHere) ? classOf(declaredHere, dialect) : undefined;
      const stricter = declared !== undefined && rankOf(declared.class) > rankOf(verdict.class);
      let look = verdict.class !== 'permissive' || stricter;
      let level: LicensePolicyLevel | undefined;
      let decisive = verdict.decisive;
      let decisiveCount = verdict.decisiveCount;
      let decidingTerms = verdict.decidingTerms;
      let note: string | undefined;
      // What the reason adds about the package, after what decided.
      let aside = '';
      if (declared && declared.class !== verdict.class) aside += `; the declared licence reads as ${LICENSE_CLASS_LABEL[declared.class]}`;
      let reason: string;
      if (evaluator) {
        const decided = readFrom ? levelOf(said, dialect) : evaluator.evaluate(value, dialect);
        level = decided.level;
        // With a policy only the levels count: a declared licence the policy
        // does not allow holds an allowed concluded one at review, whatever
        // the two classes. A person looks; nothing is denied for it.
        if (declared && level === 'allow' && levelOf(declaredHere, dialect).level !== 'allow') {
          level = 'review';
          aside += declared.class !== verdict.class ? ', which the policy does not allow' : '; the policy does not allow the declared licence';
        }
        look = level !== 'allow';
        decisive = decided.decisive;
        decisiveCount = decided.decisiveCount;
        decidingTerms = decided.decidingTerms;
        if (decided.decision.note !== undefined) note = decided.decision.note;
        reason = policyReason(decided.decision, decided, verdict, license);
      } else {
        if (stricter) aside += ', stricter than the concluded one';
        // Of several statements the hints below say which cannot be read.
        reason = said.parts.length > 1 && verdict.form === 'text' ? '' : classReason(verdict, readFrom ? license : value);
      }
      if (said.parts.length > 1) {
        const unread = said.parts.filter((part) => classifier.classify(part, dialect).form === 'text').length;
        if (unread > 0) aside += cyclonedx ? `; ${unread} ${unread === 1 ? 'entry is' : 'entries are'} not an SPDX expression` : '; another licence statement cannot be read';
        if (cyclonedx) aside += '; the BOM lists several licences without AND or OR, read as AND';
      }
      // Without a deciding term the hints are the reason.
      reason = reason === '' ? aside.slice(2) : reason + aside;
      // Long values are shared by many packages: the key names them by number.
      const key = [group, purlType ?? '', numberOf(element.name), numberOf(element.version ?? ''), license === undefined ? '' : numberOf(license), readFrom ?? '', verdict.class, level ?? '', numberOf(reason)].join('|');

      let row = rows.get(key);
      if (!row) {
        row = {
          name: element.name,
          ...(element.version !== undefined && { version: element.version }),
          ...(license !== undefined && { license }),
          ...(readFrom && { readFrom }),
          group,
          ...(purlType !== undefined && { purlType }),
          class: verdict.class,
          ...(level && { level }),
          decisive,
          decisiveCount,
          reason,
          ...(note !== undefined && { note }),
          look,
          packages: 0,
          elementId: element.id,
          documents: [],
          docs: new Set(),
          namesCopyleft: verdict.named.includes('copyleft'),
        };
        if (group === 'application' && !row.look) row.ids = decidingTerms;
        rows.set(key, row);
      }
      row.packages++;
      if (!row.docs.has(position)) {
        row.docs.add(position);
        if (row.documents.length < limits.documentsPerRow) row.documents.push(position);
      }

      const summary = summaries[group];
      summary.packages++;
      summary.classes[row.class]++;
      if (summary.levels && row.level) summary.levels[row.level]++;
      if (row.look) summary.look++;
      if (row.namesCopyleft) summary.namingCopyleft++;
      if (purlType !== undefined) purlTypes[group].add(purlType);
    }
  }

  // The terms that decide the packages needing nothing, most packages first:
  // every deciding term of each row, not the sample, and not the operands
  // that decide nothing (MIT OR GPL-2.0-only counts MIT only).
  const idCounts = new Map<string, number>();
  for (const row of rows.values()) {
    for (const id of row.ids ?? []) idCounts.set(id, (idCounts.get(id) ?? 0) + row.packages);
  }
  const frequentIds = [...idCounts.entries()]
    .map(([value, packages]) => ({ value, packages }))
    .sort((a, b) => b.packages - a.packages || compareText(a.value, b.value))
    .slice(0, limits.frequentIds);

  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the builder fields stay behind
  const sorted = [...rows.values()].map(({ docs, namesCopyleft, ids, ...row }): LicenseReviewRow => {
    const left = docs.size - row.documents.length;
    return left > 0 ? { ...row, documentsLeftOut: left } : row;
  });
  // Application packages first, so a list or an export starts with what a
  // person needs; then level or class, then name.
  sorted.sort(
    (a, b) =>
      Number(a.group === 'system') - Number(b.group === 'system') ||
      (a.level && b.level ? LEVEL_ORDER[a.level] - LEVEL_ORDER[b.level] : 0) ||
      CLASS_ORDER[a.class] - CLASS_ORDER[b.class] ||
      compareText(a.name, b.name) ||
      compareText(a.version ?? '', b.version ?? '') ||
      compareText(a.license ?? '', b.license ?? ''),
  );

  for (const group of ['application', 'system'] as const) summaries[group].purlTypes = [...purlTypes[group]];

  return {
    ...(policy && { policy: { name: policy.name, origin: policy.origin, ...(policy.detail !== undefined && { detail: policy.detail }) } }),
    source: LICENSE_CLASS_SOURCE,
    documents,
    application: summaries.application,
    system: summaries.system,
    images,
    files,
    rows: sorted,
    frequentIds,
    focus: summaries.application.packages === 0 && summaries.system.packages > 0 ? 'system' : 'application',
  };
}

const plural = (count: number, one: string, many: string) => (count === 1 ? one : many);
/** Every number of the answer and the summary lines in one grouping, whatever the machine. */
const fmt = (count: number) => count.toLocaleString('en-US');

export interface LicenseReviewHeadline {
  /** The large answer line. */
  answer: string;
  /** The small line under it: what the answer is sorted by. */
  detail: string;
}

/**
 * The answer line and the line under it, in the words of the review. The
 * only text in them that the review did not write is the name of a policy;
 * `name` lets an export escape it (Markdown) and nothing else.
 */
export function licenseReviewHeadline(review: LicenseReview, options: { name?: (text: string) => string } = {}): LicenseReviewHeadline {
  const summary = review[review.focus];
  const total = summary.packages;
  const kind = review.focus === 'system' ? 'system' : 'application';
  const packages = `${fmt(total)} ${kind} ${plural(total, 'package', 'packages')}`;
  const policy = review.policy;
  const name = (text: string) => (options.name ? options.name(text) : text);

  let detail: string;
  if (!policy) detail = `Sorted by licence class, source: ${LICENSE_CLASS_SOURCE.name}. Not legal advice.`;
  else if (policy.origin === 'starter') detail = policy.detail ?? `Starter list "${name(policy.name)}". A starting point to edit, not legal advice.`;
  else if (policy.origin === 'catalog') detail = `Decisions from "${name(policy.name)}", rolled out with this deployment.`;
  else if (policy.origin === 'opened') detail = `Decisions from "${name(policy.name)}", which came with the opened files.`;
  else detail = `Decisions from "${name(policy.name)}", loaded on this device.`;

  if (total === 0) return { answer: 'No packages to review', detail };

  if (!policy) {
    const look = summary.look;
    if (look === 0) return { answer: total === 1 ? `1 ${kind} package, nothing to look at` : `None of ${packages} needs a look`, detail };
    return { answer: `${fmt(look)} of ${packages} ${plural(look, 'needs', 'need')} a look`, detail };
  }

  // With a policy the answer names its scope first: the counts are of
  // the group the answer is about.
  const levels = summary.levels!;
  const parts = levelParts(levels, policy.origin);
  if (parts.length === 0) return { answer: policy.origin === 'starter' ? `Nothing flagged in ${packages}` : `Nothing denied or to review in ${packages}`, detail };
  if (policy.origin !== 'starter' && levels.allow > 0) parts.push(`${fmt(levels.allow)} allowed`);
  return { answer: `Of ${packages}: ${parts.join(', ')}`, detail };
}

/**
 * The levels to look at, in words: "2 denied, 3 to review" for a policy
 * someone decided, "2 to look at first, 3 to review" for a starter list;
 * empty when there are none.
 */
export function levelParts(levels: LevelCounts, origin: LicenseReviewPolicyOrigin): string[] {
  const parts: string[] = [];
  if (levels.deny > 0) parts.push(`${fmt(levels.deny)} ${origin === 'starter' ? 'to look at first' : 'denied'}`);
  if (levels.review > 0) parts.push(`${fmt(levels.review)} to review`);
  return parts;
}

/** The files, which the review does not cover: how many of them state a licence to look at. */
export function licenseReviewFilesLine(review: LicenseReview): string {
  const { files, look } = review.files;
  return `Files are not reviewed: ${fmt(look)} of ${fmt(files)} ${plural(files, 'file', 'files')} ${plural(look, 'states', 'state')} a licence to look at`;
}

const POLICY_ORIGIN: Readonly<Record<LicenseReviewPolicyOrigin, string>> = {
  starter: 'starter list',
  own: 'loaded on this device',
  opened: 'came with the opened files',
  catalog: 'deployment catalog',
};

/** The policy as exports name it. */
function policyName(review: LicenseReview): string {
  if (!review.policy) return 'Licence classes only';
  const origin = POLICY_ORIGIN[review.policy.origin];
  return `${review.policy.name} (${origin})`;
}

function sourceLine(): string {
  const s = LICENSE_CLASS_SOURCE;
  return `${s.name}, index of ${s.retrieved} (SHA-256 ${s.sha256}), ${s.license}`;
}

function categories(row: LicenseReviewRow): string {
  return [...new Set(row.decisive.flatMap((t) => (t.category ? [t.category] : [])))].join('; ');
}

function levelText(row: LicenseReviewRow, review: LicenseReview): string {
  return row.level && review.policy ? levelLabel(row.level, review.policy.origin) : '';
}

/** The licence value as an export writes it. */
function licenseText(row: LicenseReviewRow): string {
  return clip(row.license ?? '', LICENSE_TEXT_MAX);
}

function documentsText(row: LicenseReviewRow, review: LicenseReview): string {
  const listed = row.documents.map((i) => `${clip(review.documents[i]!.fileName, NAME_MAX)} (SHA-1 ${review.documents[i]!.sha1})`);
  if (row.documentsLeftOut) listed.push(`and ${row.documentsLeftOut} more`);
  return listed.join('; ');
}

const NOT_ADVICE =
  'Sorted by the classes of the ScanCode LicenseDB, whose categories are not legally precise, or by the policy named above. This review interprets no obligations and no compatibility and is not legal advice.';

export interface LicenseReviewExportMeta {
  generatedAt: string;
  /** The application writing the file; the core names none. */
  tool?: { name: string; version: string };
}

/** Summary and the rows to look at. Every text from a document goes through markdownText. */
export function licenseReviewToMarkdown(review: LicenseReview, meta: LicenseReviewExportMeta): string {
  // The answer is the review's own words and numbers; only the policy name in it is escaped.
  const headline = licenseReviewHeadline(review, { name: markdownText });
  const lines: string[] = ['# Licence review', ''];
  lines.push(`- Generated: ${meta.generatedAt}`);
  if (meta.tool) lines.push(`- Tool: ${markdownText(`${meta.tool.name} ${meta.tool.version}`)}`);
  lines.push(`- Policy: ${markdownText(policyName(review))}`);
  lines.push(`- Classes: ${sourceLine()}`);
  lines.push(`- Documents: ${fmt(review.documents.length)}`);
  for (const doc of review.documents) lines.push(`  - Document: ${markdownText(doc.fileName)} (SHA-1 ${doc.sha1})`);
  lines.push('', `**${headline.answer}**`, '', headline.detail, '');

  const withLevels = review.policy !== undefined;
  lines.push('| Class | Application packages | System packages |', '| --- | ---: | ---: |');
  for (const cls of LICENSE_CLASSES) lines.push(`| ${LICENSE_CLASS_LABEL[cls]} | ${review.application.classes[cls]} | ${review.system.classes[cls]} |`);
  if (withLevels) {
    lines.push('', '| Level | Application packages | System packages |', '| --- | ---: | ---: |');
    for (const level of ['deny', 'review', 'allow'] as const) {
      lines.push(`| ${levelLabel(level, review.policy!.origin)} | ${review.application.levels![level]} | ${review.system.levels![level]} |`);
    }
  }
  lines.push('');
  if (review.system.packages > 0) {
    lines.push(
      `System packages (${review.system.purlTypes.map(markdownText).join(', ')}): ${fmt(review.system.packages)}, of them ${fmt(review.system.namingCopyleft)} name a copyleft licence.`,
      '',
    );
  }
  if (review.images.packages > 0) {
    lines.push(
      `Left out: ${fmt(review.images.packages)} ${plural(review.images.packages, 'image', 'images')} (${review.images.names.map(markdownText).join(', ')}${review.images.packages > review.images.names.length ? ', and more' : ''}), which state no licence of their own.`,
      '',
    );
  }
  if (review.files.look > 0) lines.push(`${licenseReviewFilesLine(review)} (${review.files.names.map(markdownText).join(', ')}${review.files.look > review.files.names.length ? ', and more' : ''}).`, '');

  const look = review.rows.filter((row) => row.look && row.group === review.focus);
  lines.push(`## To look at (${fmt(look.length)} ${plural(look.length, 'row', 'rows')})`, '');
  if (look.length === 0) lines.push('Nothing to look at.', '');
  else {
    lines.push(`| Package | Version | Licence | ${withLevels ? 'Level | ' : ''}Class | Reason | Note | Packages |`);
    lines.push(`| --- | --- | --- | ${withLevels ? '--- | ' : ''}--- | --- | --- | ---: |`);
    for (const row of look) {
      const cells = [
        markdownText(row.name),
        markdownText(row.version ?? ''),
        markdownText(licenseText(row)),
        ...(withLevels ? [levelText(row, review)] : []),
        LICENSE_CLASS_LABEL[row.class],
        markdownText(row.reason),
        markdownText(row.note ?? ''),
        String(row.packages),
      ];
      lines.push(`| ${cells.join(' | ')} |`);
    }
    lines.push('');
  }
  lines.push(NOT_ADVICE, '');
  return lines.join('\n');
}

const CSV_HEADER = [
  'group',
  'name',
  'version',
  'license',
  'read_from',
  'class',
  'scancode_category',
  'level',
  'look',
  'reason',
  'note',
  'packages',
  'documents',
  'policy',
  'class_source',
].join(',');

/** One line per row, application and system; every text cell through csvCell, CRLF line ends. */
export function licenseReviewToCsv(review: LicenseReview): string {
  const policy = csvCell(policyName(review));
  const source = csvCell(sourceLine());
  const lines = [CSV_HEADER];
  for (const row of review.rows) {
    lines.push(
      [
        row.group,
        csvCell(row.name),
        csvCell(row.version ?? ''),
        csvCell(licenseText(row)),
        row.readFrom ?? '',
        row.class,
        csvCell(categories(row)),
        row.level ?? '',
        row.look ? 'yes' : 'no',
        csvCell(row.reason),
        csvCell(row.note ?? ''),
        String(row.packages),
        csvCell(documentsText(row, review)),
        policy,
        source,
      ].join(','),
    );
  }
  return lines.join('\r\n') + '\r\n';
}

/** `sbomlens-license-review/v1`: the policy, the source, the documents with SHA-1, totals and every row. */
export function licenseReviewToJson(review: LicenseReview, meta: LicenseReviewExportMeta, policy?: LicensePolicy): string {
  const summary = (s: LicenseReviewSummary) => ({
    packages: s.packages,
    look: s.look,
    namingCopyleft: s.namingCopyleft,
    classes: s.classes,
    ...(s.levels && { levels: s.levels }),
    purlTypes: s.purlTypes,
  });
  return (
    JSON.stringify(
      {
        schema: 'sbomlens-license-review/v1',
        generatedAt: meta.generatedAt,
        ...(meta.tool && { tool: meta.tool }),
        policy: review.policy ? { name: review.policy.name, origin: review.policy.origin, ...(policy && { licensePolicy: policy }) } : null,
        classSource: { ...LICENSE_CLASS_SOURCE, note: 'ScanCode says its categories are not legally precise' },
        documents: review.documents,
        headline: licenseReviewHeadline(review),
        totals: { application: summary(review.application), system: summary(review.system), images: review.images, files: review.files },
        packages: review.rows.map((row) => ({
          group: row.group,
          name: row.name,
          ...(row.version !== undefined && { version: row.version }),
          ...(row.license !== undefined && { license: licenseText(row) }),
          ...(row.readFrom && { readFrom: row.readFrom }),
          ...(row.purlType !== undefined && { purlType: row.purlType }),
          class: row.class,
          ...(row.level && { level: row.level }),
          look: row.look,
          decisive: row.decisive,
          decisiveCount: row.decisiveCount,
          reason: row.reason,
          ...(row.note !== undefined && { note: row.note }),
          packages: row.packages,
          documents: row.documents,
          ...(row.documentsLeftOut !== undefined && { documentsLeftOut: row.documentsLeftOut }),
        })),
      },
      null,
      2,
    ) + '\n'
  );
}
