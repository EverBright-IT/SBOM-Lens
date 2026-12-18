import type { Property } from '../../model/document';
import { isRecord } from '../../util/narrow';

/**
 * CycloneDX properties[] (name/value pairs), on a component, in the metadata
 * and at the top level of the BOM: what a generator or a convention states
 * beyond the format's fields (tool facts, BSI and FDA conventions, the
 * sovbom:* facts of a sovereignty BOM). Read verbatim and in order; the
 * schema allows a name more than once, so a repeated name is kept.
 *
 * The schema requires a name and types the value as a string. An entry
 * without a value reads as an empty one (the XML form `<property name="x"/>`
 * reads that way too); an entry without a name, or with a value that is not
 * a string, states nothing readable and is skipped (the lint names it).
 *
 * Bounded three ways, because every kept entry reaches the page: per list,
 * per document, and per string. A name or value longer than its bound is
 * left out, not cut (a cut value would show something the BOM never said).
 * Whatever is left out is counted, so a reader sees "1,024 of 5,000".
 */

export interface PropertyLimits {
  /** Properties kept per list (a component, the metadata, the BOM). */
  perList: number;
  /** Properties kept per document, over all lists. */
  perDocument: number;
  /** Characters of a name; a longer one is not kept. */
  nameMax: number;
  /** Characters of a value; a longer one is not kept. */
  valueMax: number;
}

/** Far above what generators write (syft and trivy: a dozen per component); they bound memory and the copy to the page. */
export const PROPERTY_LIMITS: PropertyLimits = { perList: 1024, perDocument: 1_000_000, nameMax: 256, valueMax: 8192 };

/** What one document may still keep, and whether anything was left out. */
export interface PropertyBudget {
  remaining: number;
  capped: boolean;
}

export function newPropertyBudget(limits: PropertyLimits = PROPERTY_LIMITS): PropertyBudget {
  return { remaining: limits.perDocument, capped: false };
}

export interface PropertiesRead {
  properties?: Property[];
  /** How many readable properties the list states, when more than were kept (which may be none of them). */
  stated?: number;
}

export function readProperties(value: unknown, budget: PropertyBudget, limits: PropertyLimits = PROPERTY_LIMITS): PropertiesRead {
  if (!Array.isArray(value)) return {};
  const kept: Property[] = [];
  let stated = 0;
  for (const entry of value) {
    if (!isRecord(entry)) continue;
    const name = Object.hasOwn(entry, 'name') ? entry.name : undefined;
    const raw = Object.hasOwn(entry, 'value') ? entry.value : undefined;
    if (typeof name !== 'string' || name === '' || (raw !== undefined && typeof raw !== 'string')) continue;
    stated++;
    const text = raw ?? '';
    if (name.length > limits.nameMax || text.length > limits.valueMax || kept.length >= limits.perList || budget.remaining <= 0) {
      budget.capped = true;
      continue;
    }
    kept.push({ name, value: text });
    budget.remaining--;
  }
  return {
    ...(kept.length > 0 ? { properties: kept } : {}),
    ...(stated > kept.length ? { stated } : {}),
  };
}
