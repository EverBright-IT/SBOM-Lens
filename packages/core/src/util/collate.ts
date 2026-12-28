/**
 * Sorting text a document supplied. Comparing two strings by a locale's
 * rules takes a multiple of their length once they carry long runs of
 * combining marks: the collation looks ahead over the whole run for every
 * mark in it, so a name of some ten thousand marks costs seconds per
 * comparison. No script stacks more than a handful of marks on one letter.
 * A longer run is therefore compared by its first eight marks, and
 * names that differ only behind them keep the order of their code units.
 */

const LONG_MARK_RUN = /(\p{M}{8})\p{M}+/gu;
/** The same without the global flag, which keeps a position between calls. */
const HAS_LONG_MARK_RUN = /\p{M}{9}/u;

/** The form in which a text is compared; the text itself unless it carries a long run of marks. */
export function collatable(text: string): string {
  return HAS_LONG_MARK_RUN.test(text) ? text.replace(LONG_MARK_RUN, '$1') : text;
}

/** A comparator in English collation order with the given options, safe for any text. */
export function collateBy(options?: Intl.CollatorOptions): (a: string, b: string) => number {
  const collator = new Intl.Collator('en', options);
  return (a, b) => collator.compare(collatable(a), collatable(b));
}

const inEnglish = collateBy();

/** A fixed collation, then code units, so equal-looking names keep one stable order on every machine. */
export function compareText(a: string, b: string): number {
  return inEnglish(a, b) || (a < b ? -1 : a > b ? 1 : 0);
}
