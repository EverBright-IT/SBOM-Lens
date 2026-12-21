import type { AcceptanceSignatureEntry, SignatureResult } from '@sbomlens/core/ocm';
import { SIGNATURES_MAX, describeSignatures, ocmCvId, referenceDigestChecker, signatureVerifier } from '@sbomlens/core/ocm';
import { loadTrustedKeys } from './trustedKeys';
import { useAppStore } from './store';

/**
 * One verification run over every signed component version: pinned keys
 * first (the first key that validates a signature vouches for it, by
 * label), then an optionally pasted key for whatever is still open. A
 * non-matching key never paints red on its own — "invalid" only surfaces
 * when SOME key was tried and the best outcome for that signature is a
 * cryptographic failure, which the entry's reason explains.
 *
 * A signature covers the component versions its descriptor references only
 * through the reference digests it records. It is called valid only when
 * those digests match what this delivery carries, all the way down: a
 * swapped component version below a signed one turns the verdict invalid,
 * one that cannot be compared turns it unverifiable.
 *
 * A component version is normalised once for all keys, and only its first
 * SIGNATURES_MAX signatures are checked and listed; the rest is one line
 * that says so. A signature no key can make checkable (OpenPGP, Sigstore,
 * an unsupported normalisation) says why, instead of asking for a key.
 */
export async function runVerification(manualPem?: string): Promise<void> {
  const { delivery, actions } = useAppStore.getState();
  if (!delivery) return;
  const keys = loadTrustedKeys();
  const entries: AcceptanceSignatureEntry[] = [];

  // Duplicates included: a reference that could mean two different
  // descriptors is not one the signature vouches for.
  const delivered = new Map<string, Record<string, unknown>[]>();
  for (const cv of delivery.bundle.componentVersions) {
    const id = ocmCvId(cv.name, cv.version);
    delivered.set(id, [...(delivered.get(id) ?? []), cv.raw]);
  }
  const checkReferences = referenceDigestChecker(
    (componentName, version) => delivered.get(ocmCvId(componentName, version)) ?? [],
  );

  for (const cv of delivery.bundle.componentVersions) {
    const signatureCount = cv.signatures?.length ?? 0;
    if (signatureCount === 0) continue;

    const verify = signatureVerifier(cv.raw);
    const described = describeSignatures(cv.raw);
    const perKey: { label: string; results: SignatureResult[] }[] = [];
    for (const key of keys) {
      try {
        perKey.push({ label: key.label, results: await verify(key.pem) });
      } catch {
        // An unimportable pinned key is skipped; pin-time validation catches most.
      }
    }
    let manual: SignatureResult[] | null = null;
    if (manualPem && manualPem.trim().length > 0) {
      try {
        manual = await verify(manualPem);
      } catch {
        manual = null;
      }
    }

    const covered = async (entry: AcceptanceSignatureEntry): Promise<AcceptanceSignatureEntry> => {
      if (entry.verdict !== 'valid') return entry;
      const references = await checkReferences(cv.raw);
      if (references.verdict === 'match') return entry;
      return {
        ...entry,
        verdict: references.verdict === 'mismatch' ? 'invalid' : 'unverifiable',
        reason: references.reason,
      };
    };

    const listed = Math.min(signatureCount, SIGNATURES_MAX);
    for (let i = 0; i < listed; i++) {
      const name = cv.signatures![i]!.name ?? `signature ${i + 1}`;
      const note = described[i]?.note ? { note: described[i]!.note } : {};
      const blocked = described[i]?.reason;
      if (blocked) {
        entries.push({ cvId: cv.id, name, verdict: 'unverifiable', reason: blocked, ...note });
        continue;
      }
      const pinnedValid = perKey
        .map((k) => ({ label: k.label, result: k.results[i] }))
        .find((k) => k.result?.verdict === 'valid');
      if (pinnedValid) {
        entries.push(await covered({ cvId: cv.id, name, verdict: 'valid', keyLabel: pinnedValid.label, ...note }));
        continue;
      }
      if (manual?.[i]) {
        const r = manual[i]!;
        entries.push(
          await covered({ cvId: cv.id, name, verdict: r.verdict, reason: r.reason, keyLabel: 'pasted key', ...note }),
        );
        continue;
      }
      entries.push({
        cvId: cv.id,
        name,
        verdict: 'unverifiable',
        reason:
          keys.length > 0 ? 'no pinned key matches this signature' : 'no key available (pin or paste one)',
        ...note,
      });
    }
    if (signatureCount > listed) {
      entries.push({
        cvId: cv.id,
        name: `${signatureCount - listed} more signature(s)`,
        verdict: 'unverifiable',
        reason: `not checked: more than ${SIGNATURES_MAX} signatures on one component version`,
      });
    }
  }

  // Bound to the delivery it ran on: WebCrypto takes its time, and another
  // delivery may be open by now.
  actions.setVerification({ at: new Date().toISOString(), entries }, delivery.extracted);
}
