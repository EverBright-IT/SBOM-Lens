/**
 * Bounds for artifact statements (SbomElement.artifacts), far above any
 * real document: one element rarely has more than a couple of distribution
 * forms, and 64 hashes per artifact matches the bound CSAF products have.
 * Past either bound the parser keeps what it read and says so.
 */
export const ARTIFACTS_PER_ELEMENT = 16;
export const HASHES_PER_ARTIFACT = 64;
/** Locations (URIs) and purposes per artifact; real artifacts state one or two. */
export const LOCATORS_PER_ARTIFACT = 16;
export const PURPOSES_PER_ARTIFACT = 16;
/** No digest is longer: a longer value is not read as an artifact hash. */
export const HASH_VALUE_MAX = 1024;
