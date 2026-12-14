import type { Occurrence } from '../../model/document';
import { asArray, asString, isRecord } from '../../util/narrow';

/**
 * CycloneDX evidence.occurrences (1.5 location, 1.6 line, offset, symbol and
 * additionalContext): where a component was found, a file and line in source
 * code or a URI such as filesystem:///..., container://... or tcp://host:port.
 * Read for every component, kept verbatim, never turned into a link.
 *
 * Bounded three ways, because a source scanner can list thousands of places
 * and every kept entry reaches the page: per component, per document, and per
 * string. A location longer than its bound is left out (cutting it would
 * show a place the BOM never named); an over-long symbol or context is
 * omitted for the same reason. Whatever is left out is counted, so a reader
 * sees "256 of 4,000" and not 256.
 */

export interface OccurrenceLimits {
  /** Occurrences kept per component. */
  perElement: number;
  /** Occurrences kept per document, over all components. */
  perDocument: number;
  /** Characters of a location; a longer one is not kept. */
  locationMax: number;
  /** Characters of a symbol or additional context; a longer one is omitted. */
  textMax: number;
}

/** Far above what a person reads in a detail pane; they bound memory and the copy to the page. */
export const OCCURRENCE_LIMITS: OccurrenceLimits = { perElement: 256, perDocument: 250_000, locationMax: 2048, textMax: 512 };

/** What one document may still keep, and whether anything was left out. */
export interface OccurrenceBudget {
  remaining: number;
  capped: boolean;
}

export function newOccurrenceBudget(limits: OccurrenceLimits = OCCURRENCE_LIMITS): OccurrenceBudget {
  return { remaining: limits.perDocument, capped: false };
}

export interface OccurrencesRead {
  occurrences?: Occurrence[];
  /** How many occurrences with a location the BOM states, when more than were kept. */
  stated?: number;
}

export function readOccurrences(
  evidence: unknown,
  budget: OccurrenceBudget,
  limits: OccurrenceLimits = OCCURRENCE_LIMITS,
): OccurrencesRead {
  if (!isRecord(evidence)) return {};
  const list = Object.hasOwn(evidence, 'occurrences') ? evidence.occurrences : undefined;
  if (!Array.isArray(list)) return {};
  const kept: Occurrence[] = [];
  let stated = 0;
  for (const entry of asArray(list)) {
    if (!isRecord(entry)) continue;
    const location = asString(entry.location);
    // The schema requires a location; without one there is nothing to show
    // (the lint names such an entry).
    if (location === undefined || location === '') continue;
    stated++;
    if (location.length > limits.locationMax || kept.length >= limits.perElement || budget.remaining <= 0) {
      budget.capped = true;
      continue;
    }
    const occurrence: Occurrence = { location };
    const line = nonNegativeInteger(entry.line);
    if (line !== undefined) occurrence.line = line;
    const offset = nonNegativeInteger(entry.offset);
    if (offset !== undefined) occurrence.offset = offset;
    for (const key of ['symbol', 'additionalContext'] as const) {
      const text = asString(entry[key]);
      if (text === undefined || text === '') continue;
      if (text.length > limits.textMax) budget.capped = true;
      else occurrence[key] = text;
    }
    kept.push(occurrence);
    budget.remaining--;
  }
  return {
    ...(kept.length > 0 ? { occurrences: kept } : {}),
    ...(stated > kept.length ? { stated } : {}),
  };
}

/** The schema types line and offset as non-negative integers; XML carries them as text. */
function nonNegativeInteger(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return value;
  if (typeof value === 'string' && /^\d{1,15}$/.test(value)) return Number(value);
  return undefined;
}
