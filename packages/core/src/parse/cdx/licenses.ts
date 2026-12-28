import { isKnownLicenseId } from '../../spec/spdx-license-ids';
import { licenseExpressionError, licenseIdsInExpression } from '../spec-lint';
import { asArray, asString, isRecord } from '../../util/narrow';

export type LicenseField = 'declared' | 'concluded';

/**
 * The licence entries of a CycloneDX component for one acknowledgement, in
 * order. CycloneDX 1.6 marks an entry as declared or concluded via
 * `acknowledgement`, which sits next to `expression` in the expression form
 * and inside the `license` object in the id/name form
 * (bom-1.6.schema.json); unmarked entries count as declared (the
 * overwhelmingly common case in generator output). An entry that names no
 * identifier, name or expression (only a text or an address, or nothing at
 * all), or has something other than a text there, is listed as undefined: it
 * states something this reader cannot tell a licence from.
 */
export function cdxLicenseEntries(value: unknown, field: LicenseField): (string | undefined)[] {
  const out: (string | undefined)[] = [];
  for (const entry of asArray(value)) {
    if (!isRecord(entry)) {
      if (field === 'declared') out.push(undefined);
      continue;
    }
    const license = isRecord(entry.license) ? entry.license : undefined;
    // Any other word than the two of the schema counts as unmarked: the entry
    // still states a licence.
    const marked = asString(entry.acknowledgement) ?? (license ? asString(license.acknowledgement) : undefined);
    if ((marked === 'concluded' ? 'concluded' : 'declared') !== field) continue;
    const expression = asString(entry.expression);
    const id = license ? asString(license.id) : undefined;
    const name = license ? asString(license.name) : undefined;
    if (expression) out.push(expression);
    if (id) out.push(id);
    // The schema wants an id or a name. Next to an id the name is its title,
    // unless it names another licence of the SPDX list.
    if (name && (!id || namesAnother(name, id))) out.push(name);
    const unread = [entry.expression, license?.id, license?.name].some((part) => part !== undefined && part !== null && typeof part !== 'string');
    if (unread || (!expression && !id && !name)) out.push(undefined);
  }
  return out;
}

function namesAnother(name: string, id: string): boolean {
  return name.toLowerCase() !== id.toLowerCase() && licenseIdsInExpression(name).some(isKnownLicenseId);
}

/**
 * The readable entries as one text. CycloneDX leaves the aggregate semantics
 * of a multi-entry licence list undefined; joining with AND shows every
 * named licence rather than guessing a weaker OR: display, not legal
 * interpretation. An entry that is a choice itself stands in parentheses,
 * so the text says what the entries say. The licence review does not read
 * this text: it evaluates the entries one by one.
 */
export function joinedLicenses(entries: readonly (string | undefined)[]): string | undefined {
  const parts = entries.filter((entry): entry is string => entry !== undefined);
  if (parts.length < 2) return parts[0];
  return parts.map((part) => (/\sOR\s/.test(part) && licenseExpressionError(part) === undefined ? `(${part})` : part)).join(' AND ');
}
