import { asString, isRecord } from '../../util/narrow';

/**
 * Reading the digest a descriptor declares for an artifact. The digest is
 * part of the signed descriptor, so it may decide how the delivered bytes
 * are checked; the access, which no signature covers, may not.
 */

/**
 * The markers the ocm CLIs write in place of a digest for an artifact that
 * has none by design (the current CLI accepts them since 0.24.0): such an
 * artifact declares no digest, and no verdict is due.
 */
const NO_DIGEST_MARKERS = new Set(['NO-DIGEST', 'EXCLUDE-FROM-SIGNATURE']);

type DeclaredFields = { value?: unknown; hashAlgorithm?: unknown; normalisationAlgorithm?: unknown };

/** Whether a declared digest is a marker for "no digest by design". */
export function declaresNoDigest(declared: DeclaredFields | undefined): boolean {
  if (!declared || typeof declared !== 'object') return false;
  return [declared.value, declared.hashAlgorithm, declared.normalisationAlgorithm].some(
    (field) => typeof field === 'string' && NO_DIGEST_MARKERS.has(field),
  );
}

/** Whether a declared digest is one to check: a value, and no marker for "no digest by design". */
export function declaresDigest(declared: Record<string, unknown> | undefined): declared is Record<string, unknown> {
  return isRecord(declared) && !!asString(declared.value) && !declaresNoDigest(declared);
}

/** Whether a declared digest is computed over the artifact an OCI blob stores, not over the blob's bytes. */
export function isOciArtifactDigest(declared: Record<string, unknown> | undefined): declared is Record<string, unknown> {
  return declaresDigest(declared) && asString(declared.normalisationAlgorithm) === 'ociArtifactDigest/v1';
}
