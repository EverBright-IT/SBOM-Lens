import type { Diagnostic } from '../model/diagnostics';
import { diag } from '../model/diagnostics';

/**
 * Shared plumbing for the spec lints (SPDX 2.x, SPDX 3.x, CycloneDX), modelled
 * on the OCM one in parse/ocm/validate.ts: hand-rolled checks instead of a
 * schema engine, so the messages are human sentences and the parser stays
 * tolerant. Two rules hold everywhere:
 *
 *   1. Everything is a WARNING. A document never fails its lint; it loads and
 *      the findings sit next to it.
 *   2. Per-item findings aggregate into ONE diagnostic per RULE (count plus
 *      the first three subjects), collected through a bounded `Tally` so the
 *      cost does not grow with the number of offenders.
 *
 * Codes carry the `_SCHEMA_` infix, which is what `isSpecFinding` keys on to
 * tell "your document violates the spec" apart from "the parser had trouble".
 */

/** Codes with this infix are spec findings, not parser notes. */
const SPEC_LINT_INFIX = '_SCHEMA_';

/**
 * Tells a spec finding apart from a parser note by its code.
 *
 * STABILITY CONTRACT. Two things are public surface here, not implementation
 * detail:
 *
 *   1. This function, exported from the core barrel. The viewer splits its
 *      diagnostics rows on it, and the CLI (`sbomlens check`, later `verify`)
 *      is meant to make the same split, so a rename breaks that branch on
 *      rebase rather than at compile time in this repo.
 *   2. The `_SCHEMA_` infix itself. Every lint code carries it: `SPDX2_SCHEMA_*`,
 *      `SPDX3_SCHEMA_*`, `CDX_SCHEMA_*`, `OCM_SCHEMA_*`. New formats must follow
 *      the convention, and no PARSER code may contain the infix, or it would be
 *      mistaken for a spec finding.
 *
 * Individual codes are additive-only in the same sense the check-report
 * envelope is: new codes may appear in a minor release, existing ones do not
 * change meaning. See docs/spec-findings.md.
 */
export function isSpecFinding(code: string): boolean {
  return code.includes(SPEC_LINT_INFIX);
}

/** How many offending subjects a message names before it says "...". */
const SAMPLE_LIMIT = 3;

/**
 * Counts offending subjects while keeping only the first few by name.
 *
 * The naive version collects every subject in an array and prints three of
 * them. On a 50k-package SBOM where a generator omits one field everywhere,
 * that array costs tens of megabytes to produce a single sentence. A tally
 * costs the same whether one package or fifty thousand are affected.
 */
export interface Tally {
  add(subject: string): void;
  readonly count: number;
  /** "a, b, c, ..." — the first three subjects, so a message stays readable. */
  sample(): string;
}

/**
 * `unique` counts DISTINCT subjects, for rules whose finding is about the
 * value rather than the item: five packages with the same unknown relationship
 * type are one problem, not five.
 */
export function createTally(options: { unique?: boolean } = {}): Tally {
  const samples: string[] = [];
  const seen = options.unique ? new Set<string>() : undefined;
  let count = 0;
  return {
    add(subject) {
      if (seen) {
        if (seen.has(subject)) return;
        seen.add(subject);
      }
      count++;
      if (samples.length < SAMPLE_LIMIT) samples.push(subject);
    },
    get count() {
      return count;
    },
    sample() {
      return `${samples.join(', ')}${count > SAMPLE_LIMIT ? ', ...' : ''}`;
    },
  };
}

export interface SpecLint {
  /** Collected findings, in emission order. */
  readonly diagnostics: Diagnostic[];
  /** One finding about the document as a whole. */
  warn(code: string, message: string): void;
  /**
   * One finding about everything a tally counted. Emits nothing when the tally
   * is empty; `render` receives the count and the sample. One tally per RULE,
   * even when several passes feed it, so a rule never produces two rows.
   */
  warnTally(code: string, tally: Tally, render: (count: number, sample: string) => string): void;
}

export function createLint(): SpecLint {
  const diagnostics: Diagnostic[] = [];
  return {
    diagnostics,
    warn(code, message) {
      diagnostics.push(diag('warning', code, message));
    },
    warnTally(code, tally, render) {
      if (tally.count === 0) return;
      diagnostics.push(diag('warning', code, render(tally.count, tally.sample())));
    },
  };
}

/**
 * Hex digest lengths of the hash algorithms SPDX 2.3 (§ 7.10), SPDX 3 and
 * CycloneDX name. Keys are normalised (uppercase, separators stripped), so one
 * table serves `SHA3-256`, `sha3_256`, and `SHA3256` alike. Algorithms with
 * variable output (MD6, BLAKE3) map to `undefined`: the name is legal, the
 * length carries no expectation.
 */
const HEX_LENGTHS: Record<string, number | undefined> = {
  MD2: 32,
  MD4: 32,
  MD5: 32,
  MD6: undefined,
  SHA1: 40,
  SHA224: 56,
  SHA256: 64,
  SHA384: 96,
  SHA512: 128,
  SHA3256: 64,
  SHA3384: 96,
  SHA3512: 128,
  BLAKE2B256: 64,
  BLAKE2B384: 96,
  BLAKE2B512: 128,
  BLAKE3: undefined,
  ADLER32: 8,
};

const HEX = /^[0-9a-fA-F]+$/;

/**
 * Why this (algorithm, value) pair cannot be a digest, or undefined when it is
 * plausible. Unknown algorithm names are reported, since a consumer cannot
 * verify what it cannot name.
 */
export function checksumProblem(algorithm: string, value: string): string | undefined {
  const key = algorithm.trim().toUpperCase().replace(/[-_]/g, '');
  if (!(key in HEX_LENGTHS)) return `unknown algorithm "${algorithm}"`;
  if (!HEX.test(value)) return `"${algorithm}" value is not hexadecimal`;
  const expected = HEX_LENGTHS[key];
  if (expected !== undefined && value.length !== expected) {
    return `"${algorithm}" value is ${value.length} hex chars, expected ${expected}`;
  }
  return undefined;
}

/** An absolute URI carries a scheme; SPDX namespaces additionally forbid a fragment. */
export function isAbsoluteUri(value: string): boolean {
  return /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(value);
}

const LICENSE_LITERALS = new Set(['NONE', 'NOASSERTION']);
const OPERATORS = new Set(['AND', 'OR', 'WITH']);
const LOWERCASE_OPERATORS = new Set(['and', 'or', 'with']);
/** idstring per SPDX Annex D: letters, digits, `.`, `-`; `+` marks "or later". */
const ID_TOKEN = /^[A-Za-z0-9.\-+]+$/;

/**
 * SPDX 3.0.1 widens the 2.3 grammar in two places: operators may be all
 * lower case (`and`, `or`, `with`; 2.3 Annex D.2 requires upper case), and
 * the operand of WITH may be a user-defined `AdditionRef-` reference,
 * optionally prefixed `DocumentRef-x:`.
 */
export interface LicenseExpressionOptions {
  spdx3?: boolean;
}

/**
 * Grammar of an SPDX license expression (Annex D): can the expression be
 * parsed at all (operators, parentheses, LicenseRef shape). Whether an
 * identifier is on the SPDX License List is NOT a spec-lint question — a
 * spec-valid expression may use any idstring — so this stays grammar only.
 * Identifier validity lives in the v4 profile modifier `licenseIds`, backed
 * by the generated id list in spec/spdx-license-ids.ts (ids and deprecation
 * flags, no texts, no obligations). Sorting by licence class is the licence
 * review's job (analysis/license-expression.ts, after the ScanCode LicenseDB
 * or a policy its user loads); it interprets no obligations and no
 * compatibility.
 *
 * Returns a human reason, or undefined when the expression parses.
 */
export function licenseExpressionError(raw: string, options: LicenseExpressionOptions = {}): string | undefined {
  const expr = raw.trim();
  if (expr === '') return 'empty expression';
  if (LICENSE_LITERALS.has(expr)) return undefined;

  const tokens = expr
    .replace(/\(/g, ' ( ')
    .replace(/\)/g, ' ) ')
    .split(/\s+/)
    .filter((t) => t !== '');

  let depth = 0;
  // The expression alternates operands and operators; `expectOperand` tracks
  // which one is due, which catches both "MIT MIT" and a trailing "AND".
  let expectOperand = true;
  let lastWasWith = false;

  for (const token of tokens) {
    if (token === '(') {
      if (!expectOperand) return 'missing operator before "("';
      if (lastWasWith) return 'WITH must be followed by an exception identifier, not "("';
      depth++;
      continue;
    }
    if (token === ')') {
      if (expectOperand) return 'empty or unfinished group before ")"';
      depth--;
      if (depth < 0) return 'unbalanced parentheses';
      continue;
    }
    if (OPERATORS.has(token) || (options.spdx3 && LOWERCASE_OPERATORS.has(token))) {
      if (expectOperand) return `operator "${token}" without a left-hand license`;
      expectOperand = true;
      lastWasWith = token.toUpperCase() === 'WITH';
      continue;
    }
    if (LOWERCASE_OPERATORS.has(token)) {
      return `operators must be uppercase ("${token.toUpperCase()}", not "${token}")`;
    }
    // An operand. The two reference forms carry a `:` and are checked first,
    // since a plain idstring may not contain one.
    if (!expectOperand) return `missing operator before "${token}"`;
    if (options.spdx3 && lastWasWith && /^(DocumentRef-[A-Za-z0-9.-]+:)?AdditionRef-[A-Za-z0-9.-]+$/.test(token)) {
      // SPDX 3: a user-defined addition after WITH.
    } else if (token.startsWith('DocumentRef-')) {
      if (!/^DocumentRef-[A-Za-z0-9.-]+:LicenseRef-[A-Za-z0-9.-]+$/.test(token)) {
        return `"${token}" is not a valid DocumentRef-[idstring]:LicenseRef-[idstring] reference`;
      }
    } else if (token.startsWith('LicenseRef-')) {
      if (!/^LicenseRef-[A-Za-z0-9.-]+$/.test(token)) {
        return `"${token}" is not a valid LicenseRef-[idstring] identifier`;
      }
    } else if (!ID_TOKEN.test(token)) {
      return `"${token}" is not a valid license identifier`;
    } else if (LICENSE_LITERALS.has(token)) {
      // NONE/NOASSERTION stand alone; inside a compound they are meaningless.
      return `"${token}" cannot be combined with other licenses`;
    }
    expectOperand = false;
    lastWasWith = false;
  }

  if (expectOperand) return 'expression ends with an operator';
  if (depth !== 0) return 'unbalanced parentheses';
  return undefined;
}

/**
 * The licence identifiers an expression names: operands other than the
 * exception after WITH, with the "or later" `+` stripped, in order and
 * deduplicated. Empty for NONE/NOASSERTION and for anything the grammar
 * rejects, so callers never validate ids of an expression that is not one.
 * LicenseRef-/DocumentRef- forms are returned verbatim; callers decide
 * whether a reference counts.
 */
export function licenseIdsInExpression(raw: string, options: LicenseExpressionOptions = {}): string[] {
  const expr = raw.trim();
  if (expr === '' || LICENSE_LITERALS.has(expr) || licenseExpressionError(expr, options) !== undefined) return [];
  // A Set keeps the order of first mention; a list searched for every id
  // made an expression with n ids cost n squared comparisons.
  const out = new Set<string>();
  let afterWith = false;
  for (const token of expr.replace(/\(/g, ' ( ').replace(/\)/g, ' ) ').split(/\s+/)) {
    if (token === '' || token === '(' || token === ')') continue;
    // SPDX 3 spells operators all-lower-case as well.
    const operator = options.spdx3 && token === token.toLowerCase() ? token.toUpperCase() : token;
    if (OPERATORS.has(operator)) {
      afterWith = operator === 'WITH';
      continue;
    }
    if (afterWith) {
      afterWith = false; // the exception identifier, not a licence
      continue;
    }
    out.add(token.endsWith('+') ? token.slice(0, -1) : token);
  }
  return [...out];
}
