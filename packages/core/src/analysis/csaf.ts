import type { Diagnostic } from '../model/diagnostics';
import { diag } from '../model/diagnostics';
import { createLint, createTally } from '../parse/spec-lint';
import { asRecordArray, asString, asStringArray, isRecord } from '../util/narrow';
import { lintCsafTr03191 } from './csaf-tr03191';
import type { VexDocument, VexProductHash, VexProductRef, VexRemediation, VexStatement, VexStatus } from './vex';

/**
 * CSAF 2.0 and 2.1 → the neutral VexDocument the rest of the app already
 * consumes. CSAF is the BSI exchange format and, unlike OpenVEX, separates
 * identity from assertion: a `product_tree` names products (branches, full
 * product names, relationships) and hangs an identifier on each, while the
 * `vulnerabilities[].product_status` buckets reference those products by id.
 * The work here is resolving that indirection to purls (or CPEs — BSI-CERT
 * advisories often carry only a CPE) and mapping the status buckets onto
 * VexStatus; once a VexDocument comes out, matchVex, the time rule, the
 * overlay UI and coverage are all shared with OpenVEX. CSAF 2.1 (csd04,
 * 2026-10-21) renames release_date to disclosure_date, replaces scores with
 * metrics, adds the `unknown` bucket and makes distribution mandatory; the
 * reader takes both versions and says which one it read.
 *
 * This handles the CSAF VEX profile and the security-advisory profile alike
 * (both carry product_status), and accepts the profiles without a
 * vulnerabilities list (csaf_base, informational advisory) as documents with
 * no statements, so an advisory folder loads whole. It is a viewer, not a
 * scanner: it renders what the document says, and stays tolerant — a
 * malformed vulnerability or an unresolvable product is skipped with a
 * diagnostic, never thrown.
 *
 * Product identification goes beyond purl and CPE: the file hashes a
 * product_identification_helper carries are kept, and matchVex compares
 * them with element checksums. That is the link TR-03191 section 4.4 asks
 * for ("hash values of the primary components ... in accordance with BSI
 * TR-03183-2"), and it works when no purl exists at all.
 */

/**
 * CSAF advisories with a large product tree run bigger than OpenVEX files;
 * this cap is separate from MAX_VEX_BYTES so the OpenVEX gate stays tight.
 */
export const MAX_CSAF_BYTES = 8 * 1024 * 1024;

/**
 * Flags, remediations and threats may name product groups instead of
 * products, every vulnerability anew. A group is resolved once per document
 * (its distinct members), and once per vulnerability to the products that
 * vulnerability lists; remediations then assign each listed member to every
 * remediation that names the group. All of this work, lookups and
 * assignments, is counted against one bound per document; past it, group
 * targets are not applied any more (product_ids still are), and the
 * document says so (CSAF_GROUP_EXPANSION_CAPPED).
 */
export const CSAF_GROUP_EXPANSION_MAX = 2_000_000;

/**
 * File hashes kept per product. A product names the files it consists of,
 * and every hash is a key a statement is filed under for matching, so the
 * number is bounded; the hashes past it are not used, and the document says
 * so (CSAF_PRODUCT_HASHES_CAPPED).
 */
export const CSAF_PRODUCT_HASHES_MAX = 64;

/**
 * product_status bucket → the VexStatus it means. The affected and fixed
 * groups are the sets mandatory test 6.1.6 treats as one (first_affected,
 * known_affected, last_affected; first_fixed, fixed, recommended), the same
 * sets the TR-03191 fixing-versions row in csaf-tr03191.ts reads, so parser
 * and measurement agree. CSAF 2.1's `unknown` is handled apart: it yields
 * no statement (see parseCsaf). Order is display-neutral.
 */
const STATUS_BUCKETS: ReadonlyArray<readonly [string, VexStatus]> = [
  ['known_affected', 'affected'],
  ['first_affected', 'affected'], // "first versions ... known to be affected"
  ['last_affected', 'affected'], // "last versions in a release train known to be affected"
  ['known_not_affected', 'not_affected'],
  ['fixed', 'fixed'],
  ['first_fixed', 'fixed'], // "contain the first fix", not necessarily the recommended versions
  ['recommended', 'fixed'], // "have a fix ... and are the vendor-recommended versions for fixing it"
  ['under_investigation', 'under_investigation'],
];

/**
 * TLP labels per CSAF version: 2.1 retires WHITE for CLEAR, adds AMBER+STRICT
 * and makes document.distribution with its tlp.label mandatory.
 */
const TLP_LABELS: Record<string, readonly string[]> = {
  '2.0': ['AMBER', 'GREEN', 'RED', 'WHITE'],
  '2.1': ['AMBER', 'AMBER+STRICT', 'CLEAR', 'GREEN', 'RED'],
};

/** One product's resolved identifiers, gathered from the product tree. */
interface ProductIdent {
  purl?: string;
  /** CPE 2.2/2.3 string; matching against it is a separate concern. */
  cpe?: string;
  /** File hashes from product_identification_helper.hashes[].file_hashes. */
  hashes?: VexProductHash[];
}

/**
 * Cheap content sniff, same contract as sniffVex/sniffProfile: run on the
 * shared ingest funnel before the SBOM pipeline. A CSAF document is JSON with
 * a `document.csaf_version` and a `document.category`; `vulnerabilities` is
 * optional, because the base and informational profiles omit it.
 */
export function sniffCsaf(text: string): { isCsaf: true; raw: unknown } | { isCsaf: false } {
  if (text.length > MAX_CSAF_BYTES) return { isCsaf: false };
  const head = text.trimStart();
  if (!head.startsWith('{') || !text.includes('csaf_version')) return { isCsaf: false };
  try {
    const raw: unknown = JSON.parse(text);
    if (
      isRecord(raw) &&
      isRecord(raw.document) &&
      typeof raw.document.csaf_version === 'string' &&
      typeof raw.document.category === 'string' &&
      (raw.vulnerabilities === undefined || Array.isArray(raw.vulnerabilities))
    ) {
      return { isCsaf: true, raw };
    }
  } catch {
    // Marker present but not valid JSON — let the SBOM pipeline report it.
  }
  return { isCsaf: false };
}

/**
 * Tolerant CSAF parser. Resolves the product tree once, then walks every
 * vulnerability's status buckets, resolving product ids to purls and grouping
 * products that share the same justification/action/impact into one statement
 * (so a per-product annotation is never mis-attributed to a sibling).
 */
export function parseCsaf(fileName: string, raw: unknown): VexDocument {
  const diagnostics: Diagnostic[] = [];
  const root = isRecord(raw) ? raw : {};
  const docNode = isRecord(root.document) ? root.document : {};
  const tracking = isRecord(docNode.tracking) ? docNode.tracking : {};

  const treeStats: TreeStats = { hashesCapped: 0 };
  const products = resolveProductTree(root.product_tree, treeStats);
  const groupMembers = resolveProductGroups(root.product_tree);
  const statements: VexStatement[] = [];
  const groupBudget: GroupBudget = { left: CSAF_GROUP_EXPANSION_MAX, capped: false };
  // Annotation texts and remediations as small numbers: the key that groups
  // products is built per product, and must not cost the length of a text
  // or of a remediation list each time.
  const textIds = new Map<string, number>();
  const textId = (text: string | undefined): number => {
    const value = text ?? '';
    let id = textIds.get(value);
    if (id === undefined) {
      id = textIds.size;
      textIds.set(value, id);
    }
    return id;
  };
  const remediationIds: RemediationIds = { byContent: new Map(), byRemediation: new Map() };

  asRecordArray(root.vulnerabilities).forEach((vuln, index) => {
    const vulnerability = vulnName(vuln);
    if (!vulnerability) {
      diagnostics.push(
        diag('warning', 'CSAF_VULN_SKIPPED', `Vulnerability ${index + 1} has no CVE or tracking id.`),
      );
      return;
    }
    const productStatus = isRecord(vuln.product_status) ? vuln.product_status : {};
    const aliases = vulnAliases(vuln, vulnerability);
    const description = notesText(vuln.notes);
    // CSAF 2.1 renamed release_date to disclosure_date; both are the date the
    // vulnerability was disclosed, not the date of this statement, and the
    // time rule falls back to the document's tracking date without one.
    // flags[].date is deliberately not used: it dates one product's
    // justification and would split the grouping below by product.
    const timestamp = asString(vuln.disclosure_date) ?? asString(vuln.release_date);
    // Flags and remediations name their products (CSAF 2.0 sections 3.2.3.5
    // and 3.2.3.12, kept in 2.1: product_ids or group_ids MUST be present),
    // so an entry without either applies to nobody and is reported as a
    // schema finding below. A threat may omit both, and then describes the
    // vulnerability for every product.
    // Annotations are read for the products of the status buckets only, and
    // a group is reduced to those products once for all four readers.
    const listed = new Set<string>();
    for (const [bucket] of STATUS_BUCKETS) for (const pid of asStringArray(productStatus[bucket])) listed.add(pid);
    const groups = new ListedGroups(groupMembers, listed, groupBudget);
    const flags = annotationsByProduct(vuln.flags, 'label', groups, false);
    const remediationTexts = annotationsByProduct(vuln.remediations, 'details', groups, false);
    const remediationLists = remediationsByProduct(vuln.remediations, groups, groupBudget, remediationIds);
    const impacts = annotationsByProduct(asRecordArray(vuln.threats).filter((t) => asString(t.category) === 'impact'), 'details', groups, true);

    for (const [bucket, status] of STATUS_BUCKETS) {
      // A product named twice in one bucket is one product of the statement.
      const productIds = [...new Set(asStringArray(productStatus[bucket]))];
      if (productIds.length === 0) continue;

      // Group by the (justification, action, impact, remediations) tuple so
      // products that share annotations collapse into one statement,
      // matching OpenVEX shape, and a per-product annotation is never
      // attributed to a sibling.
      const groups = new Map<string, VexProductRef[]>();
      const meta = new Map<
        string,
        { justification?: string; actionStatement?: string; impactStatement?: string; remediations?: VexRemediation[] }
      >();
      for (const pid of productIds) {
        const ident = products.get(pid);
        // purl preferred, then CPE, then a file hash; each has its own match key.
        const firstHash = ident?.hashes?.[0];
        const idRef = ident?.purl ?? ident?.cpe ?? (firstHash ? `hash:${firstHash.algorithm}:${firstHash.value}` : undefined);
        if (!idRef) {
          diagnostics.push(
            diag(
              'info',
              'CSAF_PRODUCT_UNRESOLVED',
              `${vulnerability}: product "${pid}" has no resolvable identifier; skipped.`,
            ),
          );
          continue;
        }
        // A justification is only meaningful for not_affected (VEX contract).
        const justification = status === 'not_affected' ? flags.get(pid) : undefined;
        const actionStatement = remediationTexts.get(pid);
        const impactStatement = impacts.get(pid);
        const remediations = remediationLists.get(pid);
        const key = `${textId(justification)}|${textId(actionStatement)}|${textId(impactStatement)}|${(remediations ?? [])
          .map((remediation) => remediationIds.byRemediation.get(remediation))
          .join(',')}`;
        const list = groups.get(key) ?? [];
        list.push({ id: idRef, subcomponents: [], ...(ident?.hashes ? { hashes: ident.hashes } : {}) });
        groups.set(key, list);
        if (!meta.has(key)) {
          meta.set(key, {
            ...(justification !== undefined ? { justification } : {}),
            ...(actionStatement !== undefined ? { actionStatement } : {}),
            ...(impactStatement !== undefined ? { impactStatement } : {}),
            ...(remediations !== undefined && remediations.length > 0 ? { remediations } : {}),
          });
        }
      }

      for (const [key, refs] of groups) {
        const m = meta.get(key) ?? {};
        statements.push({
          vulnerability,
          ...(aliases.length > 0 ? { aliases } : {}),
          ...(description !== undefined ? { description } : {}),
          products: refs,
          status,
          ...(m.justification !== undefined ? { justification: m.justification } : {}),
          ...(m.impactStatement !== undefined ? { impactStatement: m.impactStatement } : {}),
          ...(m.actionStatement !== undefined ? { actionStatement: m.actionStatement } : {}),
          ...(m.remediations !== undefined ? { remediations: m.remediations } : {}),
          ...(timestamp !== undefined ? { timestamp } : {}),
        });
      }
    }

    // CSAF 2.1 product_status.unknown: "it is not known whether these
    // versions are or are not affected", and no investigation is promised.
    // No statement is derived: OpenVEX has no such status, and
    // under_investigation would promise a result the document withholds.
    // The package then shows no statement, which docs/vex.md defines as
    // never an all-clear; the count is said here.
    const unknown = asStringArray(productStatus.unknown).length;
    if (unknown > 0) {
      diagnostics.push(
        diag(
          'info',
          'CSAF_STATUS_UNKNOWN',
          `${vulnerability}: ${unknown} product(s) have status unknown (CSAF 2.1: not investigated, may never be determined); no statement is derived.`,
        ),
      );
    }
  });

  if (groupBudget.capped) {
    diagnostics.push(
      diag(
        'warning',
        'CSAF_GROUP_EXPANSION_CAPPED',
        `Flags, remediations and threats name product groups for more than ${CSAF_GROUP_EXPANSION_MAX.toLocaleString('en-US')} member lookups and assignments; the group targets past that point are not applied, product_ids are.`,
      ),
    );
  }
  if (treeStats.hashesCapped > 0) {
    diagnostics.push(
      diag(
        'warning',
        'CSAF_PRODUCT_HASHES_CAPPED',
        `${treeStats.hashesCapped} product(s) list more than ${CSAF_PRODUCT_HASHES_MAX} distinct file hashes; the hashes past that point are not used for matching.`,
      ),
    );
  }

  // Beyond the depth cap the tree is not read; saying so beats reporting the
  // unread products as undefined.
  const capped = treeCapped(root.product_tree);
  if (capped) {
    diagnostics.push(
      diag(
        'warning',
        'CSAF_TREE_CAPPED',
        `product_tree nests deeper than ${MAX_BRANCH_DEPTH} levels; products below that depth are not read and mandatory test 6.1.1 is not measured.`,
      ),
    );
  }
  diagnostics.push(...csafSchemaFindings(root, definedProductIds(root.product_tree), capped));

  const publisher = isRecord(docNode.publisher) ? docNode.publisher : undefined;
  const trackingVersion = asString(tracking.version);
  const versionNumber = trackingVersion !== undefined ? Number.parseInt(trackingVersion, 10) : Number.NaN;
  const distribution = isRecord(docNode.distribution) ? docNode.distribution : undefined;
  const tlp = distribution && isRecord(distribution.tlp) ? asString(distribution.tlp.label) : undefined;

  // CSAF 2.0 section 3.2.1.12.4: the tracking id is unique per publisher,
  // and namespace plus id identify a document globally. Keyed that way, two
  // publishers reusing one id never displace each other; the tracking id
  // stays available for display.
  const trackingId = asString(tracking.id);
  const publisherNamespace = publisher ? asString(publisher.namespace) : undefined;
  const id = trackingId !== undefined ? (publisherNamespace ? `${publisherNamespace}#${trackingId}` : trackingId) : fileName;

  return {
    id,
    fileName,
    format: 'csaf',
    ...(asString(docNode.csaf_version) !== undefined ? { specVersion: asString(docNode.csaf_version)! } : {}),
    ...(trackingId !== undefined ? { trackingId } : {}),
    ...(publisher && asString(publisher.name) !== undefined ? { author: asString(publisher.name)! } : {}),
    ...(asString(tracking.current_release_date) !== undefined
      ? { timestamp: asString(tracking.current_release_date)! }
      : asString(tracking.initial_release_date) !== undefined
        ? { timestamp: asString(tracking.initial_release_date)! }
        : {}),
    ...(Number.isInteger(versionNumber) ? { version: versionNumber } : {}),
    ...(asString(docNode.title) !== undefined ? { title: asString(docNode.title)! } : {}),
    ...(asString(docNode.category) !== undefined ? { category: asString(docNode.category)! } : {}),
    ...(tlp !== undefined ? { tlp } : {}),
    ...(asString(tracking.status) !== undefined ? { status: asString(tracking.status)! } : {}),
    tr03191: lintCsafTr03191(root, products),
    statements,
    diagnostics,
  };
}

/**
 * The few CSAF schema facts this reader depends on, as spec findings
 * (`CSAF_SCHEMA_*`, so isSpecFinding tells them from parser notes). Not a
 * schema validator: the OASIS csaf-validator owns that; these are the
 * mandatory pieces whose absence breaks consumption, most importantly a
 * product id used in a vulnerability that the product tree never defines
 * (CSAF 2.0 mandatory test 6.1.1).
 */
function csafSchemaFindings(root: Record<string, unknown>, defined: ReadonlySet<string>, capped = false): Diagnostic[] {
  const lint = createLint();
  const docNode = isRecord(root.document) ? root.document : {};
  const tracking = isRecord(docNode.tracking) ? docNode.tracking : {};

  const version = asString(docNode.csaf_version);
  if (version !== undefined && !/^2\.[01]$/.test(version)) {
    lint.warn('CSAF_SCHEMA_BAD_VERSION', `document.csaf_version "${version}" is not a CSAF version this reader knows (2.0, 2.1).`);
  }

  const missingTracking = ['id', 'version', 'status', 'initial_release_date', 'current_release_date'].filter(
    (field) => asString(tracking[field]) === undefined,
  );
  if (missingTracking.length > 0) {
    lint.warn('CSAF_SCHEMA_MISSING_TRACKING', `document.tracking lacks the mandatory ${missingTracking.join(', ')}.`);
  }

  const publisher = isRecord(docNode.publisher) ? docNode.publisher : {};
  const missingPublisher = ['category', 'name', 'namespace'].filter((field) => asString(publisher[field]) === undefined);
  if (missingPublisher.length > 0) {
    lint.warn('CSAF_SCHEMA_MISSING_PUBLISHER', `document.publisher lacks the mandatory ${missingPublisher.join(', ')}.`);
  }

  // The TLP vocabulary is the schema's, exact spelling (the chip normalises
  // a "TLP:" prefix for display only); 2.1 makes distribution mandatory.
  const distribution = isRecord(docNode.distribution) ? docNode.distribution : undefined;
  const tlpLabel = distribution && isRecord(distribution.tlp) ? asString(distribution.tlp.label) : undefined;
  // Object.hasOwn: the version string comes from the document.
  const labels = version !== undefined && Object.hasOwn(TLP_LABELS, version) ? TLP_LABELS[version] : undefined;
  if (version === '2.1' && tlpLabel === undefined) {
    lint.warn('CSAF_SCHEMA_MISSING_DISTRIBUTION', 'document.distribution.tlp.label is mandatory in CSAF 2.1.');
  } else if (tlpLabel !== undefined && labels !== undefined && !labels.includes(tlpLabel)) {
    lint.warn(
      'CSAF_SCHEMA_BAD_TLP_LABEL',
      `distribution.tlp.label "${tlpLabel}" is not a label CSAF ${version} defines (${labels.join(', ')}).`,
    );
  }

  const badCve = createTally({ unique: true });
  const undefinedProduct = createTally({ unique: true });
  const untargetedRemediation = createTally();
  const untargetedFlag = createTally();
  const untargeted = (entry: Record<string, unknown>) =>
    asStringArray(entry.product_ids).length === 0 && asStringArray(entry.group_ids).length === 0;
  const tree = isRecord(root.product_tree) ? root.product_tree : {};
  // 6.1.1 names every place a product id may be referenced from.
  for (const group of asRecordArray(tree.product_groups)) {
    for (const pid of asStringArray(group.product_ids)) if (!defined.has(pid)) undefinedProduct.add(pid);
  }
  for (const rel of asRecordArray(tree.relationships)) {
    for (const field of ['product_reference', 'relates_to_product_reference']) {
      const pid = asString(rel[field]);
      if (pid !== undefined && !defined.has(pid)) undefinedProduct.add(pid);
    }
  }
  asRecordArray(root.vulnerabilities).forEach((vuln, index) => {
    const name = asString(vuln.cve) ?? `vulnerability ${index + 1}`;
    const cve = asString(vuln.cve);
    if (cve !== undefined && !/^CVE-\d{4}-\d{4,}$/.test(cve)) badCve.add(cve);
    const status = isRecord(vuln.product_status) ? vuln.product_status : {};
    for (const ids of Object.values(status)) {
      for (const pid of asStringArray(ids)) if (!defined.has(pid)) undefinedProduct.add(pid);
    }
    // 2.0 scores and 2.1 metrics name their products as `products`; 2.1's
    // first_known_exploitation_dates do too.
    for (const list of [vuln.remediations, vuln.flags, vuln.threats, vuln.scores, vuln.metrics, vuln.first_known_exploitation_dates]) {
      for (const entry of asRecordArray(list)) {
        for (const pid of [...asStringArray(entry.product_ids), ...asStringArray(entry.products)]) {
          if (!defined.has(pid)) undefinedProduct.add(pid);
        }
      }
    }
    for (const entry of asRecordArray(vuln.remediations)) if (untargeted(entry)) untargetedRemediation.add(name);
    for (const entry of asRecordArray(vuln.flags)) if (untargeted(entry)) untargetedFlag.add(name);
  });
  lint.warnTally('CSAF_SCHEMA_BAD_CVE_ID', badCve, (count, list) => `${count} cve value(s) do not follow CVE-YYYY-NNNN: ${list}.`);
  if (!capped) {
    lint.warnTally(
      'CSAF_SCHEMA_UNDEFINED_PRODUCT_ID',
      undefinedProduct,
      (count, list) => `${count} product id(s) referenced but not defined in the product tree (mandatory test 6.1.1): ${list}.`,
    );
  }
  lint.warnTally(
    'CSAF_SCHEMA_UNTARGETED_REMEDIATION',
    untargetedRemediation,
    (count, list) => `${count} remediation(s) name neither product_ids nor group_ids and apply to nobody (mandatory test 6.1.29): ${list}.`,
  );
  lint.warnTally(
    'CSAF_SCHEMA_UNTARGETED_FLAG',
    untargetedFlag,
    (count, list) => `${count} flag(s) name neither product_ids nor group_ids and apply to nobody (mandatory test 6.1.32): ${list}.`,
  );
  return lint.diagnostics;
}

/**
 * Every product id the tree DEFINES (full_product_names, branch products,
 * relationship products), whether or not it resolves to an identifier. This
 * is the definition set 6.1.1 talks about; resolvability is a separate
 * question that CSAF_PRODUCT_UNRESOLVED answers.
 */
function definedProductIds(tree: unknown): Set<string> {
  const defined = new Set<string>();
  forEachProductNode(tree, (node) => {
    const pid = asString(node.product_id);
    if (pid) defined.add(pid);
  });
  return defined;
}

/** Bounded, iterative visit of every full_product_name node in a product tree. */
function forEachProductNode(tree: unknown, visit: (node: Record<string, unknown>) => void): void {
  if (!isRecord(tree)) return;
  for (const fpn of asRecordArray(tree.full_product_names)) visit(fpn);
  const stack = asRecordArray(tree.branches).map((branch) => ({ branch, depth: 0 }));
  while (stack.length > 0) {
    const { branch, depth } = stack.pop()!;
    if (isRecord(branch.product)) visit(branch.product);
    if (depth >= MAX_BRANCH_DEPTH) continue;
    for (const child of asRecordArray(branch.branches)) stack.push({ branch: child, depth: depth + 1 });
  }
  for (const rel of asRecordArray(tree.relationships)) {
    if (isRecord(rel.full_product_name)) visit(rel.full_product_name);
  }
}

/** A product group: its distinct members, as a list in document order and as a set. */
interface ProductGroup {
  members: readonly string[];
  set: ReadonlySet<string>;
}

/** product_groups: group_id -> its distinct members (CSAF 2.0 section 3.2.2.6), resolved once per document. */
function resolveProductGroups(tree: unknown): Map<string, ProductGroup> {
  const groups = new Map<string, ProductGroup>();
  if (!isRecord(tree)) return groups;
  for (const group of asRecordArray(tree.product_groups)) {
    const id = asString(group.group_id);
    if (!id) continue;
    const set = new Set(asStringArray(group.product_ids));
    groups.set(id, { members: [...set], set });
  }
  return groups;
}

/**
 * The product groups of a document as one vulnerability sees them: each
 * group reduced, once, to the members the vulnerability lists, walking the
 * smaller of the two. Flags, remediation texts, remediation lists and
 * threats share the reduction, and its cost counts against the document's
 * bound; past the bound a group reduces to nothing.
 */
class ListedGroups {
  readonly #reduced = new Map<string, readonly string[]>();

  constructor(
    private readonly groups: ReadonlyMap<string, ProductGroup>,
    private readonly listed: ReadonlySet<string>,
    private readonly budget: GroupBudget,
  ) {}

  /** The products of the status buckets of this vulnerability. */
  get listedProducts(): ReadonlySet<string> {
    return this.listed;
  }

  /** The listed members of a group, or undefined for a group the document does not define. */
  members(groupId: string): readonly string[] | undefined {
    const known = this.#reduced.get(groupId);
    if (known) return known;
    const group = this.groups.get(groupId);
    if (!group) return undefined;
    const cost = Math.min(group.members.length, this.listed.size);
    let reduced: readonly string[];
    if (cost > this.budget.left) {
      // Spent: nothing later fits either, whatever its size.
      this.budget.left = 0;
      this.budget.capped = true;
      reduced = [];
    } else {
      this.budget.left -= cost;
      reduced =
        group.members.length <= this.listed.size
          ? group.members.filter((pid) => this.listed.has(pid))
          : [...this.listed].filter((pid) => group.set.has(pid));
    }
    this.#reduced.set(groupId, reduced);
    return reduced;
  }
}

/** What is left of CSAF_GROUP_EXPANSION_MAX for one document. */
interface GroupBudget {
  left: number;
  capped: boolean;
}

/** Remediations by content: two entries with the same content are one remediation with one number. */
interface RemediationIds {
  byContent: Map<string, VexRemediation>;
  byRemediation: Map<VexRemediation, number>;
}

/**
 * Every remediation per product, structured, in document order; an
 * untargeted remediation reaches nobody. Only listed products get a list:
 * nobody reads the others. Groups come reduced to their listed members (see
 * ListedGroups), so a group that lists none costs nothing however often it
 * is named; the listed members are assigned within the budget of the
 * document, and once it is spent, group targets are not applied any more.
 */
function remediationsByProduct(
  node: unknown,
  groups: ListedGroups,
  budget: GroupBudget,
  ids: RemediationIds,
): Map<string, VexRemediation[]> {
  const byProduct = new Map<string, VexRemediation[]>();
  const listed = groups.listedProducts;
  const assign = (pid: string, remediation: VexRemediation): void => {
    if (!listed.has(pid)) return;
    const list = byProduct.get(pid);
    if (list) list.push(remediation);
    else byProduct.set(pid, [remediation]);
  };
  for (const entry of asRecordArray(node)) {
    const category = asString(entry.category);
    if (category === undefined) continue;
    const restart = isRecord(entry.restart_required) ? asString(entry.restart_required.category) : undefined;
    const read: VexRemediation = {
      category,
      ...(asString(entry.details) !== undefined ? { details: asString(entry.details)! } : {}),
      ...(asString(entry.url) !== undefined ? { url: asString(entry.url)! } : {}),
      ...(asString(entry.date) !== undefined ? { date: asString(entry.date)! } : {}),
      ...(restart !== undefined ? { restartRequired: restart } : {}),
    };
    const content = JSON.stringify(read);
    let remediation = ids.byContent.get(content);
    if (!remediation) {
      remediation = read;
      ids.byContent.set(content, remediation);
      ids.byRemediation.set(remediation, ids.byRemediation.size);
    }
    for (const pid of asStringArray(entry.product_ids)) assign(pid, remediation);
    for (const groupId of asStringArray(entry.group_ids)) {
      const members = groups.members(groupId) ?? [];
      if (members.length === 0) continue;
      if (members.length > budget.left) {
        // Spent: nothing later fits either, whatever its size.
        budget.left = 0;
        budget.capped = true;
        continue;
      }
      budget.left -= members.length;
      for (const pid of members) assign(pid, remediation);
    }
  }
  return byProduct;
}

/**
 * product_id → resolved identifiers. Walks full_product_names, the recursive
 * branch tree, and relationships. A relationship's synthetic product resolves
 * to the COMPONENT it installs (product_reference) — that is the package that
 * appears in an SBOM inventory — unless the relationship carries its own
 * identifier.
 */
/** What reading the product tree left out, for the document's diagnostics. */
interface TreeStats {
  hashesCapped: number;
}

function resolveProductTree(tree: unknown, stats: TreeStats): Map<string, ProductIdent> {
  const ids = new Map<string, ProductIdent>();
  if (!isRecord(tree)) return ids;

  for (const fpn of asRecordArray(tree.full_product_names)) register(ids, fpn, stats);
  walkBranches(asRecordArray(tree.branches), ids, stats);

  // Relationships reference products registered above, so resolve them last.
  for (const rel of asRecordArray(tree.relationships)) {
    const fpn = isRecord(rel.full_product_name) ? rel.full_product_name : undefined;
    const pid = fpn ? asString(fpn.product_id) : undefined;
    if (!pid) continue;
    const own = fpn ? identFrom(fpn, stats) : {};
    if (own.purl || own.cpe || own.hashes) {
      ids.set(pid, own);
      continue;
    }
    const componentRef = asString(rel.product_reference);
    const resolved = componentRef ? ids.get(componentRef) : undefined;
    if (resolved) ids.set(pid, resolved);
  }
  return ids;
}

/** Branch trees are walked iteratively with a depth cap: a hostile document must not exhaust the stack. */
const MAX_BRANCH_DEPTH = 64;

/** True when a branch at the cap still has children, i.e. the walks stopped short of the tree. */
function treeCapped(tree: unknown): boolean {
  if (!isRecord(tree)) return false;
  const stack = asRecordArray(tree.branches).map((branch) => ({ branch, depth: 0 }));
  while (stack.length > 0) {
    const { branch, depth } = stack.pop()!;
    const children = asRecordArray(branch.branches);
    if (depth >= MAX_BRANCH_DEPTH) {
      if (children.length > 0) return true;
      continue;
    }
    for (const child of children) stack.push({ branch: child, depth: depth + 1 });
  }
  return false;
}

function walkBranches(
  branches: readonly Record<string, unknown>[],
  ids: Map<string, ProductIdent>,
  stats: TreeStats,
): void {
  const stack = branches.map((branch) => ({ branch, depth: 0 }));
  while (stack.length > 0) {
    const { branch, depth } = stack.pop()!;
    if (isRecord(branch.product)) register(ids, branch.product, stats);
    if (depth >= MAX_BRANCH_DEPTH) continue;
    for (const child of asRecordArray(branch.branches)) stack.push({ branch: child, depth: depth + 1 });
  }
}

function register(ids: Map<string, ProductIdent>, node: Record<string, unknown>, stats: TreeStats): void {
  const pid = asString(node.product_id);
  if (!pid) return;
  const ident = identFrom(node, stats);
  // A later, richer registration wins; a bare id is kept only if unseen.
  if (ident.purl || ident.cpe || ident.hashes || !ids.has(pid)) ids.set(pid, ident);
}

/** purl, CPE and the distinct file hashes of a product, at most CSAF_PRODUCT_HASHES_MAX of them. */
function identFrom(node: Record<string, unknown>, stats: TreeStats): ProductIdent {
  const helper = isRecord(node.product_identification_helper) ? node.product_identification_helper : undefined;
  if (!helper) return {};
  const purl = asString(helper.purl);
  const cpe = asString(helper.cpe);
  const hashes: VexProductHash[] = [];
  const seen = new Set<string>();
  let capped = false;
  for (const entry of asRecordArray(helper.hashes)) {
    for (const hash of asRecordArray(entry.file_hashes)) {
      const algorithm = asString(hash.algorithm);
      const value = asString(hash.value);
      if (!algorithm || !value) continue;
      const key = `${algorithm.toLowerCase()}:${value.toLowerCase()}`;
      if (seen.has(key)) continue;
      if (hashes.length >= CSAF_PRODUCT_HASHES_MAX) {
        capped = true;
        break;
      }
      seen.add(key);
      hashes.push({ algorithm, value });
    }
    if (capped) break;
  }
  if (capped) stats.hashesCapped++;
  return { ...(purl ? { purl } : {}), ...(cpe ? { cpe } : {}), ...(hashes.length > 0 ? { hashes } : {}) };
}

/** CVE preferred, else the first tracking id's text. */
function vulnName(vuln: Record<string, unknown>): string | undefined {
  const cve = asString(vuln.cve);
  if (cve) return cve;
  for (const id of asRecordArray(vuln.ids)) {
    const text = asString(id.text);
    if (text) return text;
  }
  return undefined;
}

/** Every OTHER tracking id becomes an alias (the chosen name excluded). */
function vulnAliases(vuln: Record<string, unknown>, chosen: string): string[] {
  const aliases: string[] = [];
  const cve = asString(vuln.cve);
  if (cve && cve !== chosen) aliases.push(cve);
  for (const id of asRecordArray(vuln.ids)) {
    const text = asString(id.text);
    if (text && text !== chosen && !aliases.includes(text)) aliases.push(text);
  }
  return aliases;
}

/**
 * Collapses a CSAF annotation array (flags, remediations, threats) into
 * product_id -> value. Targets are product_ids plus the members of
 * group_ids. An entry that names neither is a schema violation for flags
 * and remediations (6.1.29, 6.1.32) and reaches nobody; for threats, which
 * may omit both, it describes the vulnerability for every product when
 * `documentWide` is set. An entry naming only an unknown group applies to
 * nobody, never to everybody. First writer wins so the earliest/most
 * specific entry sticks.
 */
function annotationsByProduct(
  node: unknown,
  field: 'label' | 'details',
  groups: ListedGroups,
  documentWide: boolean,
): Map<string, string> {
  const byProduct = new Map<string, string>();
  // First writer wins, so once a group was applied every member has a value
  // and a later entry that names the group again changes nothing: a group
  // is walked once, however many entries name it. Groups come reduced to
  // the products the vulnerability lists, the only ones anybody asks for.
  const applied = new Set<string>();
  let fallback: string | undefined;
  for (const entry of asRecordArray(node)) {
    const value = asString(entry[field]);
    if (value === undefined) continue;
    const productIds = asStringArray(entry.product_ids);
    const groupIds = asStringArray(entry.group_ids);
    for (const pid of productIds) if (!byProduct.has(pid)) byProduct.set(pid, value);
    for (const groupId of groupIds) {
      if (applied.has(groupId)) continue;
      applied.add(groupId);
      for (const pid of groups.members(groupId) ?? []) if (!byProduct.has(pid)) byProduct.set(pid, value);
    }
    // An entry with group_ids is never document-wide, known groups or not.
    if (productIds.length === 0 && groupIds.length === 0 && documentWide && fallback === undefined) fallback = value;
  }
  return new ProductMap(byProduct, fallback);
}

/** A Map whose miss falls back to a document-wide default when one was set. */
class ProductMap extends Map<string, string> {
  constructor(
    entries: Map<string, string>,
    private readonly fallback: string | undefined,
  ) {
    super(entries);
  }
  override get(key: string): string | undefined {
    return super.get(key) ?? this.fallback;
  }
}

/** First description/summary note, else the first note with any text. */
function notesText(node: unknown): string | undefined {
  const notes = asRecordArray(node);
  for (const note of notes) {
    const category = asString(note.category);
    if ((category === 'description' || category === 'summary') && asString(note.text)) {
      return asString(note.text);
    }
  }
  for (const note of notes) {
    const text = asString(note.text);
    if (text) return text;
  }
  return undefined;
}
