/**
 * Assembly nesting is capped so a malformed or hostile BOM cannot overflow
 * the stack. Breadth deliberately is not capped - the SPDX parsers accept
 * arbitrarily many elements too, and the worker keeps parsing off-thread.
 * The parser and the lint stop at the same depth: the lint never walks
 * deeper than what was read.
 */
export const CDX_MAX_NESTING = 64;
