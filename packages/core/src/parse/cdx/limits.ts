/**
 * Assembly nesting is capped so a malformed or hostile BOM cannot overflow
 * the stack. Breadth deliberately is not capped - the SPDX parsers accept
 * arbitrarily many elements too, and the worker keeps parsing off-thread.
 * The parser and the lint stop at the same depth: the lint never walks
 * deeper than what was read.
 */
export const CDX_MAX_NESTING = 64;

/**
 * Entries kept per list inside one cryptoProperties block (cipher suites of
 * a protocol, the algorithms, identifiers, TLS groups and signature schemes
 * of a suite, crypto functions, certification levels, certificate states,
 * related assets). Far above any real asset; every kept entry reaches the
 * detail pane, so past the bound the reader keeps the first ones and says so.
 */
export const CRYPTO_LIST_MAX = 256;
