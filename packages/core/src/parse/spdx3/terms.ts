import { asArray, asRecordArray, asString, isRecord } from '../../util/narrow';

/**
 * Terms that BSI TR-03183-2 v2.1.0, appendix 8.2, prints differently from
 * SPDX 3.0.1. The parser reads each where the reading is unambiguous; the
 * lint (validate.ts) names each, so a document written after the TR's
 * tables loads with its data and says which of its terms other tools may
 * not find. Parser and lint share these helpers so they always agree on
 * what was read.
 */

/** Tables 8 and 9 print `externalIdentifers`, table 11 `externalIdentifiers`; the format's key is `externalIdentifier`. */
export const TR_IDENTIFIER_KEYS = ['externalIdentifiers', 'externalIdentifers'] as const;

/** The key whose identifiers are read: the format's when present, else the first TR spelling present. */
export function identifierKey(node: Record<string, unknown>): string | undefined {
  if (Object.hasOwn(node, 'externalIdentifier')) return 'externalIdentifier';
  return TR_IDENTIFIER_KEYS.find((key) => Object.hasOwn(node, key));
}

export function identifierEntries(node: Record<string, unknown>): Record<string, unknown>[] {
  const key = identifierKey(node);
  return key === undefined ? [] : asRecordArray(node[key]);
}

/** Table 11 prints the identifier type `packageURL`; the format's term is `packageUrl`. */
export function isPackageUrlType(type: string): boolean {
  return type === 'packageUrl' || type === 'packageURL';
}

/**
 * The expression of a licence-expression node. Tables 9, 11 and 12 print
 * the key as `licenseExpression` (and the type as
 * `simpleLicensing_LicenseExpression`); the format's key is
 * `simplelicensing_licenseExpression`. The TR key is read on a node whose
 * type ends in LicenseExpression; a node that carries both keys with
 * different values is unreadable (null), never one of the two by guess.
 */
export function licenseExpressionOf(node: Record<string, unknown>, type: string): string | null | undefined {
  const format = asString(node.simplelicensing_licenseExpression);
  const literal = type.endsWith('LicenseExpression') ? asString(node.licenseExpression) : undefined;
  if (format !== undefined && literal !== undefined && format !== literal) return null;
  return format ?? literal;
}

/** The term of a vocabulary value given as a short term or a full IRI. */
export function termTail(value: string): string {
  return value.slice(Math.max(value.lastIndexOf('/'), value.lastIndexOf('#')) + 1);
}

/**
 * The locators of a node's external references of one type. Table 11
 * prints the type `SourceArtifact` for the format's `sourceArtifact`, so
 * the type compares without case; the locator may be one string or a list.
 */
export function refLocators(node: Record<string, unknown>, type: string, limit = Number.POSITIVE_INFINITY): string[] {
  const out: string[] = [];
  const wanted = type.toLowerCase();
  for (const ref of asArray(node.externalRef)) {
    if (!isRecord(ref)) continue;
    const refType = asString(ref.externalRefType);
    if (refType === undefined || termTail(refType).toLowerCase() !== wanted) continue;
    const locators: unknown[] = typeof ref.locator === 'string' ? [ref.locator] : Array.isArray(ref.locator) ? ref.locator : [];
    for (const locator of locators) {
      if (typeof locator === 'string' && locator !== '') out.push(locator);
      if (out.length >= limit) return out;
    }
  }
  return out;
}

/** A node that states it is source code: primary purpose source, or a sourceArtifact reference (TR-03183-2 table 11). */
export function isSourceArtifactNode(node: Record<string, unknown>): boolean {
  if (asString(node.software_primaryPurpose)?.toLowerCase() === 'source') return true;
  return asRecordArray(node.externalRef).some((ref) => {
    const refType = asString(ref.externalRefType);
    return refType !== undefined && termTail(refType).toLowerCase() === 'sourceartifact';
  });
}

/** Table 11 and 12: the type the TR prints for a source artifact; it is an abstract class in SPDX 3.0.1. */
export const ABSTRACT_ARTIFACT_TYPE = 'software_SoftwareArtifact';

const MARKER_PURPOSE = 'software_additionalpurpose';
const MARKER_TR = 'tr-03183-2';

/**
 * The comment table 9 puts on a distribution artifact whose
 * software_additionalPurpose states the BSI properties: both names on one
 * line, the purposes first, in any case. Searched line by line in one pass:
 * a pattern with `.*` between the two names backtracks quadratically over a
 * long comment that repeats the first.
 */
export function hasTrPurposeMarker(node: Record<string, unknown>): boolean {
  const comment = asString(node.comment);
  if (comment === undefined) return false;
  for (const line of comment.toLowerCase().split(/[\n\r\u2028\u2029]/)) {
    const at = line.indexOf(MARKER_PURPOSE);
    if (at !== -1 && line.includes(MARKER_TR, at + MARKER_PURPOSE.length)) return true;
  }
  return false;
}

/** A licensing profile prefix in another case than the format's (`simpleLicensing_` for `simplelicensing_`). */
export function nonstandardProfilePrefix(type: string): string | undefined {
  const match = /^(simplelicensing|expandedlicensing)_/i.exec(type);
  return match && match[1] !== match[1]!.toLowerCase() ? `${match[1]}_` : undefined;
}
