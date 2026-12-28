import type { LicenseExpressionOptions } from '../parse/spec-lint';
import type { LicensePolicy, LicensePolicyLevel } from '../profile/model';
import { licenseExpressionError } from '../parse/spec-lint';
import type { LicenseClass, ScanCodeCategory } from '../spec/license-classes';
import { classOfCategory, exceptionCategory, licenseCategory } from '../spec/license-classes';

/**
 * Evaluating an SPDX licence expression against the licence classes
 * (spec/license-classes.ts). The classes come from the ScanCode LicenseDB,
 * whose categories are not legally precise; an expression is combined from
 * them by three rules and nothing else:
 *
 * - OR takes the mildest class of its operands, AND the strictest, in the
 *   order permissive, unclear, limited copyleft, copyleft, restricted;
 * - WITH keeps the class of the licence, with one case apart: an exception
 *   the LicenseDB files as Copyleft Limited limits a copyleft licence to
 *   limited copyleft. No exception makes a licence permissive or lifts a
 *   restriction on use. An exception the list does not know, or an
 *   `AdditionRef-`, may also restrict, so it makes the term unclear at least;
 * - WITH binds tighter than AND, AND tighter than OR.
 *
 * The grammar is the one of parse/spec-lint.ts, SPDX 3 lower-case operators
 * included; a value it rejects is no expression and reads as unclear. The
 * tree is built and folded with explicit stacks, never by recursion, in time
 * linear in the length of the value. Nothing here interprets an obligation
 * or a compatibility.
 */

/** The classes an expression combines; `none` is a missing statement and never part of one. */
export type ExpressionClass = Exclude<LicenseClass, 'none'>;

/** Mildest first: OR picks the lowest rank, AND the highest. */
export const EXPRESSION_CLASS_ORDER: readonly ExpressionClass[] = ['permissive', 'unclear', 'limited-copyleft', 'copyleft', 'restricted'];

const RANK: Readonly<Record<ExpressionClass, number>> = {
  permissive: 0,
  unclear: 1,
  'limited-copyleft': 2,
  copyleft: 3,
  restricted: 4,
};
const UNCLEAR = RANK.unclear;
const LIMITED_COPYLEFT = RANK['limited-copyleft'];
const COPYLEFT = RANK.copyleft;

/** Why a term reads as unclear: a `LicenseRef-`, an identifier not on the SPDX list, or an exception the list does not know. */
export type UnclearTerm = 'ref' | 'unlisted' | 'exception';

export interface DecisiveTerm {
  /** As written: an identifier (`GPL-2.0+`), or an identifier with its exception (`GPL-2.0-only WITH Classpath-exception-2.0`). */
  text: string;
  /** The LicenseDB category the term's class comes from; absent when the list does not know it. */
  category?: ScanCodeCategory;
  unclear?: UnclearTerm;
}

export interface ExpressionVerdict {
  class: LicenseClass;
  /** No statement (missing, blank, NONE, NOASSERTION), text that is no SPDX expression, or an expression. */
  form: 'none' | 'text' | 'expression';
  /** The first DECISIVE_SAMPLE distinct terms that decide the class, in the order the expression names them. */
  decisive: readonly DecisiveTerm[];
  /** How many distinct terms decide it. */
  decisiveCount: number;
  /** The classes of the licence identifiers the expression names (exceptions aside), mildest first. */
  named: readonly ExpressionClass[];
  /** One term is the whole expression (parentheses aside), so the term restates the value. */
  single: boolean;
  /** Every distinct deciding term, as written, past the sample. */
  decidingTerms: readonly string[];
}

/** How many deciding terms a verdict lists; the rest are counted. */
export const DECISIVE_SAMPLE = 8;

/**
 * A leaf names one licence; WITH pairs a term with its exception; AND and OR
 * join two. Children come before their parent. `start` and `end` are the
 * node's place in the expression, parentheses around it included.
 */
export type ExpressionNode = { start: number; end: number } & (
  | { kind: 'id'; text: string }
  | { kind: 'with'; left: number; exception: string }
  | { kind: 'and' | 'or'; left: number; right: number }
);

/** The parsed expression, its nodes in post-order: the root is the last one. */
export interface ExpressionTree {
  nodes: readonly ExpressionNode[];
  /** The expression as parsed (trimmed), for the text of a term over a group. */
  source: string;
}

/** Longest text of a term; a WITH over a long group is cut, its class is not. */
export const TERM_TEXT_MAX = 256;

const ABSENT = new Set(['NONE', 'NOASSERTION']);
const PRECEDENCE = { OR: 1, AND: 2 } as const;

function operator(token: string, options: LicenseExpressionOptions): 'AND' | 'OR' | 'WITH' | undefined {
  const upper = options.spdx3 && token === token.toLowerCase() ? token.toUpperCase() : token;
  return upper === 'AND' || upper === 'OR' || upper === 'WITH' ? upper : undefined;
}

/**
 * The tree of an expression the grammar accepts; undefined for no statement
 * and for anything the grammar rejects. Shunting-yard over the tokens of the
 * lint: each token is read once, each operator reduced once.
 */
export function parseExpressionTree(raw: string, options: LicenseExpressionOptions = {}): ExpressionTree | undefined {
  const expr = raw.trim();
  if (expr === '' || ABSENT.has(expr) || licenseExpressionError(expr, options) !== undefined) return undefined;
  const tokens = tokenize(expr);
  const nodes: ExpressionNode[] = [];
  const operands: number[] = [];
  const pending: ('(' | 'AND' | 'OR')[] = [];
  /** Where each pending parenthesis opened. */
  const opened: number[] = [];
  const reduce = () => {
    const op = pending.pop()!;
    const right = operands.pop()!;
    const left = operands.pop()!;
    nodes.push({ kind: op === 'AND' ? 'and' : 'or', left, right, start: nodes[left]!.start, end: nodes[right]!.end });
    operands.push(nodes.length - 1);
  };
  for (let i = 0; i < tokens.length; i++) {
    const { text: token, start, end } = tokens[i]!;
    if (token === '(') {
      pending.push('(');
      opened.push(start);
      continue;
    }
    if (token === ')') {
      while (pending[pending.length - 1] !== '(') reduce();
      pending.pop();
      // The group now spans its parentheses.
      const group = nodes[operands[operands.length - 1]!]!;
      group.start = opened.pop()!;
      group.end = end;
      continue;
    }
    const op = operator(token, options);
    if (op === 'WITH') {
      // The grammar guarantees an exception operand next. WITH binds tightest,
      // so the term on top of the operand stack is complete.
      const exception = tokens[++i]!;
      const left = operands.pop()!;
      nodes.push({ kind: 'with', left, exception: exception.text, start: nodes[left]!.start, end: exception.end });
      operands.push(nodes.length - 1);
      continue;
    }
    if (op) {
      while (pending.length > 0) {
        const top = pending[pending.length - 1]!;
        if (top === '(' || PRECEDENCE[top] < PRECEDENCE[op]) break;
        reduce();
      }
      pending.push(op);
      continue;
    }
    nodes.push({ kind: 'id', text: token, start, end });
    operands.push(nodes.length - 1);
  }
  while (pending.length > 0) reduce();
  return { nodes, source: expr };
}

const SPACE = /\s/;

/** The tokens of the lint (white space separates, a parenthesis is a token of its own) with their places. One pass. */
function tokenize(expr: string): { text: string; start: number; end: number }[] {
  const out: { text: string; start: number; end: number }[] = [];
  let i = 0;
  while (i < expr.length) {
    const char = expr[i]!;
    if (SPACE.test(char)) {
      i++;
      continue;
    }
    if (char === '(' || char === ')') {
      out.push({ text: char, start: i, end: i + 1 });
      i++;
      continue;
    }
    const start = i;
    while (i < expr.length && expr[i] !== '(' && expr[i] !== ')' && !SPACE.test(expr[i]!)) i++;
    out.push({ text: expr.slice(start, i), start, end: i });
  }
  return out;
}

/** The identifier without the or-later `+`, for lookups; the term keeps it as written. */
export function stripOrLater(id: string): string {
  return id.endsWith('+') ? id.slice(0, -1) : id;
}

const REF = /^(DocumentRef-[^:]+:)?LicenseRef-/;

/** A licence identifier as a term: its category, or why it is unclear. */
function idTerm(text: string): DecisiveTerm {
  if (REF.test(text)) return { text, unclear: 'ref' };
  const category = licenseCategory(stripOrLater(text));
  return category ? { text, category } : { text, unclear: 'unlisted' };
}

function termRank(term: DecisiveTerm): number {
  return term.category ? RANK[classOfCategory(term.category) as ExpressionClass] : UNCLEAR;
}

/**
 * Folds the tree bottom-up: `leaf` values an identifier, `pair` a WITH node
 * from the value of its left operand, AND takes the maximum, OR the minimum.
 * Lower values are milder. Linear: children precede their parent.
 */
export function foldExpressionTree(
  tree: ExpressionTree,
  leaf: (text: string, index: number) => number,
  pair: (node: Extract<ExpressionNode, { kind: 'with' }>, leftValue: number, index: number) => number,
): number[] {
  const values = new Array<number>(tree.nodes.length);
  for (let i = 0; i < tree.nodes.length; i++) {
    const node = tree.nodes[i]!;
    if (node.kind === 'id') values[i] = leaf(node.text, i);
    else if (node.kind === 'with') values[i] = pair(node, values[node.left]!, i);
    else {
      const a = values[node.left]!;
      const b = values[node.right]!;
      values[i] = node.kind === 'and' ? Math.max(a, b) : Math.min(a, b);
    }
  }
  return values;
}

/**
 * The terms that decide the root's value: walking down from the root, an
 * operand of AND or OR decides when its value equals its parent's. A term is
 * an identifier, or an identifier WITH its exception. A WITH over a
 * parenthesised group is a term of its own when it changes the group's
 * value, and hands the decision to the group when it does not. Linear: one
 * pass down, one pass to collect.
 */
export function decidingNodes(tree: ExpressionTree, values: readonly number[]): number[] {
  const n = tree.nodes.length;
  if (n === 0) return [];
  const marked = new Uint8Array(n);
  marked[n - 1] = 1;
  for (let i = n - 1; i >= 0; i--) {
    if (!marked[i]) continue;
    const node = tree.nodes[i]!;
    if (node.kind === 'and' || node.kind === 'or') {
      if (values[node.left] === values[i]) marked[node.left] = 1;
      if (values[node.right] === values[i]) marked[node.right] = 1;
    } else if (node.kind === 'with' && tree.nodes[node.left]!.kind !== 'id' && values[node.left] === values[i]) {
      marked[node.left] = 1;
    }
  }
  const out: number[] = [];
  for (let i = 0; i < n; i++) {
    if (!marked[i]) continue;
    const node = tree.nodes[i]!;
    if (node.kind === 'id') out.push(i);
    else if (node.kind === 'with' && (tree.nodes[node.left]!.kind === 'id' || values[node.left] !== values[i])) out.push(i);
  }
  return out;
}

/**
 * The display text of a deciding node: the identifier, `id WITH exception`,
 * or a group with its exception as the expression writes it, cut at
 * TERM_TEXT_MAX characters.
 */
export function termText(tree: ExpressionTree, index: number): string {
  const node = tree.nodes[index]!;
  if (node.kind === 'id') return node.text;
  if (node.kind === 'with') {
    const left = tree.nodes[node.left]!;
    if (left.kind === 'id') return `${left.text} WITH ${node.exception}`;
    // Read a bounded slice only: WITH over groups nested in groups would
    // otherwise copy the whole expression once per level.
    const raw = tree.source.slice(node.start, Math.min(node.end, node.start + 4 * TERM_TEXT_MAX));
    const text = raw.replace(/\s+/g, ' ');
    const cut = node.end - node.start > raw.length || text.length > TERM_TEXT_MAX;
    return cut ? `${text.slice(0, TERM_TEXT_MAX - 3)}...` : text;
  }
  return '';
}

const NO_STATEMENT: ExpressionVerdict = { class: 'none', form: 'none', decisive: [], decisiveCount: 0, named: [], single: false, decidingTerms: [] };
const NOT_AN_EXPRESSION: ExpressionVerdict = { class: 'unclear', form: 'text', decisive: [], decisiveCount: 0, named: [], single: false, decidingTerms: [] };

/** Whether a value states a licence at all: present, not blank, not NONE or NOASSERTION. */
export function statesLicense(value: string | undefined): value is string {
  if (value === undefined) return false;
  const trimmed = value.trim();
  return trimmed !== '' && !ABSENT.has(trimmed);
}

interface ClassFold {
  values: number[];
  /** Per leaf and WITH node, the term it stands for. */
  terms: (DecisiveTerm | undefined)[];
  /** Ranks of the licence identifiers named, exceptions aside. */
  named: Set<number>;
}

/** The class rank of every node of a tree, and the term behind each leaf and WITH node. */
function foldClasses(tree: ExpressionTree): ClassFold {
  const terms = new Array<DecisiveTerm | undefined>(tree.nodes.length);
  const named = new Set<number>();
  const values = foldExpressionTree(
    tree,
    (text, index) => {
      const term = idTerm(text);
      terms[index] = term;
      const rank = termRank(term);
      named.add(rank);
      return rank;
    },
    (node, leftValue, index) => {
      const left = tree.nodes[node.left]!;
      const category = exceptionCategory(node.exception);
      const leftTerm = left.kind === 'id' ? terms[node.left]! : undefined;
      if (!category) {
        terms[index] = { text: termText(tree, index), unclear: leftTerm?.unclear ?? 'exception' };
        return Math.max(leftValue, UNCLEAR);
      }
      // An exception grants more on top of a licence in one respect. The one
      // case in which that changes the class: an exception the LicenseDB
      // files as Copyleft Limited limits a copyleft licence. Everywhere else
      // the licence keeps its class, so that no exception makes a licence
      // permissive, lifts a restriction on use, or makes a licence the list
      // does not know any clearer.
      const limits = leftValue === COPYLEFT && classOfCategory(category) === 'limited-copyleft';
      const term: DecisiveTerm = { text: termText(tree, index) };
      if (limits) term.category = category;
      else if (leftTerm?.category) term.category = leftTerm.category;
      else if (leftTerm?.unclear) term.unclear = leftTerm.unclear;
      terms[index] = term;
      return limits ? LIMITED_COPYLEFT : leftValue;
    },
  );
  return { values, terms, named };
}

/**
 * The first DECISIVE_SAMPLE distinct terms at the deciding nodes, how many
 * distinct ones there are, every one of them as written, and whether the
 * root itself is the one term.
 */
function sampleTerms(
  tree: ExpressionTree,
  nodes: readonly number[],
  terms: readonly (DecisiveTerm | undefined)[],
): { decisive: DecisiveTerm[]; decisiveCount: number; single: boolean; decidingTerms: string[] } {
  const seen = new Set<string>();
  const decisive: DecisiveTerm[] = [];
  const decidingTerms: string[] = [];
  for (const index of nodes) {
    const term = terms[index]!;
    const key = term.text.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    decidingTerms.push(term.text);
    if (decisive.length < DECISIVE_SAMPLE) decisive.push(term);
  }
  const single = nodes.length === 1 && nodes[0] === tree.nodes.length - 1;
  return { decisive, decisiveCount: seen.size, single, decidingTerms };
}

/** The class of a licence value, the terms that decide it, and the classes it names. */
export function classifyExpression(value: string | undefined, options: LicenseExpressionOptions = {}): ExpressionVerdict {
  if (!statesLicense(value)) return NO_STATEMENT;
  const tree = parseExpressionTree(value, options);
  if (!tree) return NOT_AN_EXPRESSION;
  const { values, terms, named } = foldClasses(tree);
  const root = values[values.length - 1]!;
  return {
    class: EXPRESSION_CLASS_ORDER[root]!,
    form: 'expression',
    ...sampleTerms(tree, decidingNodes(tree, values), terms),
    named: EXPRESSION_CLASS_ORDER.filter((_, rank) => named.has(rank)),
  };
}

/** "names MIT", "names GPL-2.0-only and GPL-3.0-only", "names GPL-2.0-only and 14 more"; empty without terms. */
export function describeDecisive(verdict: Pick<ExpressionVerdict, 'decisive' | 'decisiveCount'>): string {
  const [first, second] = verdict.decisive;
  if (!first) return '';
  if (verdict.decisiveCount === 1) return `names ${first.text}`;
  if (verdict.decisiveCount === 2 && second) return `names ${first.text} and ${second.text}`;
  return `names ${first.text} and ${verdict.decisiveCount - 1} more`;
}

export interface ExpressionClassifier {
  classify(value: string | undefined, options: LicenseExpressionOptions): ExpressionVerdict;
  /** How many expressions were evaluated, not looked up. */
  readonly evaluated: number;
}

/** classifyExpression behind a cache: each expression is evaluated once per dialect. */
export function createExpressionClassifier(): ExpressionClassifier {
  const cache = new Map<string, ExpressionVerdict>();
  let evaluated = 0;
  return {
    classify(value, options) {
      if (!statesLicense(value)) return NO_STATEMENT;
      const key = `${options.spdx3 ? '3' : '2'}\u0000${value.trim()}`;
      let verdict = cache.get(key);
      if (!verdict) {
        evaluated++;
        verdict = classifyExpression(value, options);
        cache.set(key, verdict);
      }
      return verdict;
    },
    get evaluated() {
      return evaluated;
    },
  };
}

/** The union of the terms that decide several statements, one mention each, as sampleTerms lists them. */
function mergeTerms(parts: readonly { decisive: readonly DecisiveTerm[]; decidingTerms: readonly string[] }[]): Pick<ExpressionVerdict, 'decisive' | 'decisiveCount' | 'decidingTerms'> {
  const seen = new Set<string>();
  const decisive: DecisiveTerm[] = [];
  const decidingTerms: string[] = [];
  for (const part of parts) {
    const sample = new Map(part.decisive.map((term) => [term.text, term]));
    for (const text of part.decidingTerms) {
      const key = text.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      decidingTerms.push(text);
      const term = sample.get(text);
      if (term && decisive.length < DECISIVE_SAMPLE) decisive.push(term);
    }
  }
  return { decisive, decisiveCount: seen.size, decidingTerms };
}

/** The rank of one statement among several: what states nothing readable is unclear there, never absent. */
const statementRank = (verdict: ExpressionVerdict): number => (verdict.class === 'none' ? UNCLEAR : RANK[verdict.class]);

/**
 * Several licence statements about one package that all hold, such as the
 * entries of a CycloneDX licence list, which carry no operator. Each is
 * evaluated on its own and the strictest decides, as AND would. Joining
 * their texts first would let one change how the others read: an OR in one
 * entry would split the whole, a free text would make all of it unreadable.
 */
export function combineVerdicts(parts: readonly ExpressionVerdict[]): ExpressionVerdict {
  if (parts.length === 1) return parts[0]!;
  let rank = 0;
  for (const part of parts) rank = Math.max(rank, statementRank(part));
  const deciding = parts.filter((part) => statementRank(part) === rank);
  return {
    class: EXPRESSION_CLASS_ORDER[rank]!,
    form: parts.some((part) => part.form === 'expression') ? 'expression' : 'text',
    ...mergeTerms(deciding),
    named: EXPRESSION_CLASS_ORDER.filter((cls) => parts.some((part) => part.named.includes(cls))),
    single: false,
  };
}

// --- Licence policy (profile schema v8) -------------------------------------

/** What a key of `licensePolicy.licenses` names, normalised for matching: lower case, the or-later `+` stripped. */
export type PolicyKey = { kind: 'license' | 'pair' | 'prefix'; norm: string };

/** Characters a prefix rule needs before its `*`. */
export const POLICY_PREFIX_MIN = 3;

const KEY_ID = /^[A-Za-z0-9.\-+]+$/;
const KEY_REF = /^(DocumentRef-[A-Za-z0-9.-]+:)?LicenseRef-[A-Za-z0-9.-]+$/;
const KEY_EXCEPTION = /^((DocumentRef-[A-Za-z0-9.-]+:)?AdditionRef-[A-Za-z0-9.-]+|[A-Za-z0-9.-]+)$/;
const KEY_PREFIX = /^[A-Za-z0-9.\-:]+$/;
const OPERATOR_WORDS = new Set(['AND', 'OR', 'WITH']);

function isPolicyId(id: string): boolean {
  const upper = id.toUpperCase();
  return (KEY_ID.test(id) || KEY_REF.test(id)) && !ABSENT.has(upper) && !OPERATOR_WORDS.has(upper);
}

/** An identifier as a policy matches it. */
export function policyIdNorm(id: string): string {
  return stripOrLater(id).toLowerCase();
}

/**
 * A key as the policy reads it: an identifier, an identifier WITH an
 * exception, or a prefix ending in `*` after at least three characters.
 * Undefined for anything else. Anchored character classes only, linear.
 */
export function parsePolicyKey(key: string): PolicyKey | undefined {
  const parts = key.trim().split(/\s+/);
  if (parts.length === 3 && parts[1]!.toUpperCase() === 'WITH') {
    const [id, , exception] = parts as [string, string, string];
    if (!isPolicyId(id) || !KEY_EXCEPTION.test(exception)) return undefined;
    return { kind: 'pair', norm: `${policyIdNorm(id)} with ${exception.toLowerCase()}` };
  }
  if (parts.length !== 1) return undefined;
  const single = parts[0]!;
  if (single.endsWith('*')) {
    const body = single.slice(0, -1);
    return body.length >= POLICY_PREFIX_MIN && KEY_PREFIX.test(body) ? { kind: 'prefix', norm: body.toLowerCase() } : undefined;
  }
  return isPolicyId(single) ? { kind: 'license', norm: policyIdNorm(single) } : undefined;
}

/** Where a decision comes from: a rule for the pair, the identifier or a prefix, the class, no rule at all, or an unknown exception held at the level of unclear. */
export type PolicySource = 'pair' | 'license' | 'prefix' | 'class' | 'default' | 'exception';

export interface PolicyDecision {
  level: LicensePolicyLevel;
  source: PolicySource;
  /** The key as the policy writes it; for `class`, `default` and `exception` the class. */
  key: string;
  note?: string;
}

interface PolicyRule {
  key: string;
  level: LicensePolicyLevel;
  note?: string;
}

interface PrefixNode {
  next: Map<string, PrefixNode>;
  rule?: PolicyRule;
}

/** A validated policy in the form the evaluation reads: maps and a prefix trie, own keys only. */
export interface CompiledLicensePolicy {
  readonly classes: ReadonlyMap<LicenseClass, LicensePolicyLevel>;
  readonly licenses: ReadonlyMap<string, PolicyRule>;
  readonly pairs: ReadonlyMap<string, PolicyRule>;
  readonly prefixes: PrefixNode;
}

const LEVELS: readonly LicensePolicyLevel[] = ['allow', 'review', 'deny'];
const LEVEL_RANK: Readonly<Record<LicensePolicyLevel, number>> = { allow: 0, review: 1, deny: 2 };

/** Builds the lookups of a policy validateProfile accepted. Keys it cannot read are skipped (validation refuses them). */
export function compileLicensePolicy(policy: LicensePolicy): CompiledLicensePolicy {
  const classes = new Map<LicenseClass, LicensePolicyLevel>();
  for (const [cls, level] of Object.entries(policy.classes ?? {})) classes.set(cls as LicenseClass, level);
  const licenses = new Map<string, PolicyRule>();
  const pairs = new Map<string, PolicyRule>();
  const prefixes: PrefixNode = { next: new Map() };
  for (const [key, value] of Object.entries(policy.licenses ?? {})) {
    const parsed = parsePolicyKey(key);
    if (!parsed) continue;
    const rule: PolicyRule = typeof value === 'string' ? { key, level: value } : { key, level: value.level, ...(value.note !== undefined && { note: value.note }) };
    if (parsed.kind === 'license') licenses.set(parsed.norm, rule);
    else if (parsed.kind === 'pair') pairs.set(parsed.norm, rule);
    else {
      let node = prefixes;
      for (const char of parsed.norm) {
        let child = node.next.get(char);
        if (!child) {
          child = { next: new Map() };
          node.next.set(char, child);
        }
        node = child;
      }
      node.rule = rule;
    }
  }
  return { classes, licenses, pairs, prefixes };
}

/** The rule of the longest prefix of `norm`; the walk stops where the trie ends, so it never reads past the longest prefix. */
function longestPrefix(trie: PrefixNode, norm: string): PolicyRule | undefined {
  let node: PrefixNode | undefined = trie;
  let best: PolicyRule | undefined;
  for (const char of norm) {
    node = node.next.get(char);
    if (!node) break;
    if (node.rule) best = node.rule;
  }
  return best;
}

function ruleDecision(rule: PolicyRule, source: PolicySource): PolicyDecision {
  return { level: rule.level, source, key: rule.key, ...(rule.note !== undefined && { note: rule.note }) };
}

function classDecision(policy: CompiledLicensePolicy, cls: LicenseClass): PolicyDecision {
  const level = policy.classes.get(cls);
  return level ? { level, source: 'class', key: cls } : { level: 'review', source: 'default', key: cls };
}

/** The rule for an identifier itself: exact, else the longest prefix. */
function identifierDecision(policy: CompiledLicensePolicy, id: string): PolicyDecision | undefined {
  const norm = policyIdNorm(id);
  const exact = policy.licenses.get(norm);
  if (exact) return ruleDecision(exact, 'license');
  const prefix = longestPrefix(policy.prefixes, norm);
  return prefix ? ruleDecision(prefix, 'prefix') : undefined;
}

export interface PolicyVerdict {
  level: LicensePolicyLevel;
  /** The decision of the first deciding term, or of the class for a value that is no expression. */
  decision: PolicyDecision;
  /** The terms whose level decides, as in ExpressionVerdict. */
  decisive: readonly DecisiveTerm[];
  decisiveCount: number;
  single: boolean;
  decidingTerms: readonly string[];
}

/**
 * The level a policy gives a licence value. Per term: the rule for the exact
 * pair, for the identifier, for its longest prefix, the class, else review;
 * an exception the list does not know holds the term at the level of the
 * class unclear at least, unless a rule names exactly that pair. OR takes the
 * best level, AND the worst. A value that states nothing takes the level of
 * the class none, text that is no expression that of unclear.
 */
export function evaluateLicensePolicy(
  value: string | undefined,
  options: LicenseExpressionOptions,
  policy: CompiledLicensePolicy,
): PolicyVerdict {
  const whole = (cls: LicenseClass): PolicyVerdict => {
    const decision = classDecision(policy, cls);
    return { level: decision.level, decision, decisive: [], decisiveCount: 0, single: false, decidingTerms: [] };
  };
  if (!statesLicense(value)) return whole('none');
  const tree = parseExpressionTree(value, options);
  if (!tree) return whole('unclear');

  const classes = foldClasses(tree);
  const floor = LEVEL_RANK[classDecision(policy, 'unclear').level];
  const decisions = new Array<PolicyDecision | undefined>(tree.nodes.length);
  const values = foldExpressionTree(
    tree,
    (text, index) => {
      const decision = identifierDecision(policy, text) ?? classDecision(policy, EXPRESSION_CLASS_ORDER[classes.values[index]!]!);
      decisions[index] = decision;
      return LEVEL_RANK[decision.level];
    },
    (node, leftValue, index) => {
      const left = tree.nodes[node.left]!;
      const known = exceptionCategory(node.exception) !== undefined;
      let decision: PolicyDecision;
      let value: number;
      if (left.kind === 'id') {
        const pair = policy.pairs.get(`${policyIdNorm(left.text)} with ${node.exception.toLowerCase()}`);
        if (pair) {
          decisions[index] = ruleDecision(pair, 'pair');
          return LEVEL_RANK[pair.level];
        }
        decision = identifierDecision(policy, left.text) ?? classDecision(policy, EXPRESSION_CLASS_ORDER[classes.values[index]!]!);
        value = LEVEL_RANK[decision.level];
      } else {
        decision = decisions[node.left] ?? classDecision(policy, EXPRESSION_CLASS_ORDER[classes.values[index]!]!);
        value = leftValue;
      }
      if (!known && floor > value) {
        decision = { level: LEVELS[floor]!, source: 'exception', key: 'unclear' };
        value = floor;
      }
      decisions[index] = decision;
      return value;
    },
  );

  const root = values[values.length - 1]!;
  const deciding = decidingNodes(tree, values);
  return {
    level: LEVELS[root]!,
    decision: decisions[deciding[0]!]!,
    ...sampleTerms(tree, deciding, classes.terms),
  };
}

/** The level of several statements that all hold: the worst one decides, as AND would (see combineVerdicts). */
export function combinePolicyVerdicts(parts: readonly PolicyVerdict[]): PolicyVerdict {
  if (parts.length === 1) return parts[0]!;
  let level: LicensePolicyLevel = 'allow';
  for (const part of parts) if (LEVEL_RANK[part.level] > LEVEL_RANK[level]) level = part.level;
  const deciding = parts.filter((part) => part.level === level);
  return { level, decision: deciding[0]!.decision, ...mergeTerms(deciding), single: false };
}

export interface LicensePolicyEvaluator {
  evaluate(value: string | undefined, options: LicenseExpressionOptions): PolicyVerdict;
  readonly evaluated: number;
}

/** evaluateLicensePolicy for one policy behind a cache: each expression once per dialect. */
export function createLicensePolicyEvaluator(policy: LicensePolicy): LicensePolicyEvaluator {
  const compiled = compileLicensePolicy(policy);
  const cache = new Map<string, PolicyVerdict>();
  let evaluated = 0;
  return {
    evaluate(value, options) {
      const key = `${options.spdx3 ? '3' : '2'}\u0000${statesLicense(value) ? value.trim() : ''}`;
      let verdict = cache.get(key);
      if (!verdict) {
        evaluated++;
        verdict = evaluateLicensePolicy(value, options, compiled);
        cache.set(key, verdict);
      }
      return verdict;
    },
    get evaluated() {
      return evaluated;
    },
  };
}
