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

/**
 * Characters of an address country (CycloneDX 1.6+ `address.country`: a
 * country name or a two-letter ISO 3166-1 code). The longest country name is
 * far shorter; a longer value is not copied into a field.
 */
export const COUNTRY_MAX = 128;

/**
 * Organizations read from one manufacturer list (the TR-03183-2 shape, where
 * the format has one object): the first ones name the creator, with their
 * countries; the rest is not copied into a field.
 */
export const ENTITIES_PER_LIST = 16;

/**
 * OmniBOR ids, and SWHIDs, kept per component. A component has one per file
 * tree and hash algorithm; the detail pane shows each on a row of its own.
 */
export const CONTENT_IDS_PER_LIST = 64;
