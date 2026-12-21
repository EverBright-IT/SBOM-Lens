import { ocmCvId } from '../model/ocm-bundle';
import { asArray, asString, isRecord } from '../util/narrow';
import { hashHex } from '../util/sha1';
import { NormalizationError, normalizeDescriptor, SUPPORTED_NORMALISATIONS, unsupportedNormalisation } from './normalize';
import type { CertificateInfo } from './pem';
import { KeyImportError, certificateInfo, parsePemSignature, spkiFromPem } from './pem';

/**
 * Client-side OCM signature verification. No server, no trust store: given a
 * component descriptor and a public key (PEM or certificate), recompute the
 * normalised digest and check the RSA signature over it with
 * `crypto.subtle`. Verified end to end against the `ocm` CLI, including the
 * critical salt-length detail below.
 *
 * Read-only and honest by construction: any gap (unknown normalisation or
 * signature algorithm, a non-canonicalisable descriptor, a key we cannot
 * import) yields `unverifiable` with a reason — never a false `valid` or a
 * false `invalid`.
 */

export type SignatureVerdict = 'valid' | 'invalid' | 'unverifiable';

export interface SignatureResult {
  name: string;
  verdict: SignatureVerdict;
  reason?: string;
  /** Whether the recorded digest matched our recomputed one. */
  digestMatch?: boolean;
  /**
   * What the signature carries besides the signature itself, shown but not
   * checked: the certificate of a PEM signature, an RFC 3161 time stamp.
   */
  note?: string;
}

type HashName = 'SHA-256' | 'SHA-512';
type RsaAlgorithm = 'RSASSA-PSS' | 'RSASSA-PKCS1-v1_5';

const RSA_PSS_MEDIA = 'application/vnd.ocm.signature.rsa.pss';
const RSA_PKCS1_MEDIA = 'application/vnd.ocm.signature.rsa';
const PEM_MEDIA = 'application/x-pem-file';
const OPENPGP_MEDIA = 'application/vnd.ocm.signature.gpg';

const OPENPGP_REASON =
  "an OpenPGP (GPG) signature: OCM Lens does not check these; the ocm CLI does, with the signer's public GPG key";
const SIGSTORE_REASON =
  'a Sigstore signature: checking one needs the Sigstore certificate authority and transparency log, which an offline check cannot reach';

export interface SignatureNode {
  name?: string;
  digest?: { hashAlgorithm?: string; normalisationAlgorithm?: string; value?: string };
  signature?: { algorithm?: string; value?: string; mediaType?: string };
  /** An RFC 3161 time stamp over the signature, as the ocm CLI records one. */
  timestamp?: { time?: string; value?: string };
}

/**
 * Signatures checked on one descriptor. The number is the descriptor's
 * choice and each costs an RSA check where the user is waiting; a real
 * descriptor carries a handful. The rest is reported as not checked.
 */
export const SIGNATURES_MAX = 32;

/**
 * What one descriptor's signatures share: the normalised bytes per
 * normalisation and their digest per hash. Normalising walks the whole
 * descriptor, so it happens once here, not once per signature and key.
 */
interface DescriptorWork {
  normalized: Map<string, Uint8Array | NormalizationError>;
  digests: Map<string, Promise<string>>;
}

/** The key of one verification, imported once per algorithm and hash. */
type KeyWork = Map<string, Promise<CryptoKey | KeyFailure>>;

interface KeyFailure {
  reason: string;
}

const newDescriptorWork = (): DescriptorWork => ({ normalized: new Map(), digests: new Map() });

/**
 * Verify one signature of a descriptor against a public key.
 * `rootDescriptor` is the full `{ meta?, component }` node as parsed.
 */
export async function verifySignature(
  rootDescriptor: Record<string, unknown>,
  signature: SignatureNode,
  publicKeyPem: string,
): Promise<SignatureResult> {
  return verifyOne(rootDescriptor, signature, publicKeyPem, newDescriptorWork(), new Map());
}

/** A signature as read without a key: checkable, or the reason it is not. */
type SignatureRead =
  | {
      checkable: true;
      algorithm: RsaAlgorithm;
      signature: Uint8Array;
      normalisation: string;
      hash: HashName;
      recordedDigest: string;
      note?: string;
    }
  | { checkable: false; reason: string; note?: string };

/**
 * Everything about a signature that needs no key: its form (hex or PEM RSA,
 * OpenPGP, Sigstore), its normalisation and hash, and what it carries
 * besides (a certificate, a time stamp). A signature OCM Lens cannot check
 * says why here, whatever key is pinned or pasted.
 */
function readSignature(node: SignatureNode): SignatureRead {
  const sig = node.signature ?? {};
  const media = sig.mediaType?.toLowerCase() ?? '';
  const declared = sig.algorithm ?? '';
  let note = timestampNote(node.timestamp);
  const refuse = (reason: string): SignatureRead => ({ checkable: false, reason, ...(note ? { note } : {}) });

  if (media === OPENPGP_MEDIA || /^(gpg|pgp|openpgp)$/i.test(declared)) return refuse(OPENPGP_REASON);
  if (media.includes('sigstore') || /sigstore/i.test(declared)) return refuse(SIGSTORE_REASON);

  let algorithm: RsaAlgorithm | null;
  let signature: Uint8Array | null;
  if (media === PEM_MEDIA) {
    let pem;
    try {
      pem = parsePemSignature(sig.value ?? '');
    } catch {
      return refuse('the signature value is not a valid PEM signature block');
    }
    const named = declared ? rsaAlgorithm(declared, '') : null;
    const header = pem.algorithm ? rsaAlgorithm(pem.algorithm, '') : null;
    if (declared && pem.algorithm && named !== header) {
      return refuse('the signature algorithm in the PEM block differs from the one the descriptor names');
    }
    algorithm = named ?? header;
    if (!algorithm) return refuse(`unsupported signature algorithm "${declared || pem.algorithm || 'none'}"`);
    signature = pem.signature;
    note = joinNotes(certificateNote(pem.certificates), note);
  } else {
    algorithm = rsaAlgorithm(declared, media);
    if (!algorithm) return refuse(`unsupported signature algorithm "${declared || sig.mediaType || 'none'}"`);
    if (!sig.value) return refuse('signature or digest missing');
    signature = hexToBytes(sig.value);
    if (!signature) return refuse('signature value is not valid hex');
  }

  const digest = node.digest ?? {};
  const normalisation = digest.normalisationAlgorithm ?? '';
  const hash = hashName(digest.hashAlgorithm);
  const recordedDigest = digest.value?.toLowerCase();
  if (!SUPPORTED_NORMALISATIONS.includes(normalisation)) return refuse(unsupportedNormalisation(normalisation));
  if (!hash) return refuse(`unsupported hash "${digest.hashAlgorithm ?? 'none'}"`);
  if (!recordedDigest) return refuse('signature or digest missing');
  return { checkable: true, algorithm, signature, normalisation, hash, recordedDigest, ...(note ? { note } : {}) };
}

/** A PEM signature's certificates, named for the reader; the chain is not checked. */
function certificateNote(certificates: Uint8Array[]): string | undefined {
  if (certificates.length === 0) return undefined;
  const info: CertificateInfo = certificateInfo(certificates[0]!);
  const parts = [
    `PEM signature with certificate ${info.subject ? `"${info.subject}"` : '(no subject read)'}`,
    ...(info.issuer ? [`issued by "${info.issuer}"`] : []),
  ];
  const validity = info.notBefore && info.notAfter ? `, valid ${info.notBefore} to ${info.notAfter}` : '';
  const more = certificates.length > 1 ? ` and ${certificates.length - 1} more certificate(s)` : '';
  return `${parts.join(' ')}${validity}${more}; the certificates and their chain are not checked`;
}

/** An RFC 3161 time stamp, named with its time if that reads as one; the token is not checked. */
function timestampNote(timestamp: SignatureNode['timestamp']): string | undefined {
  if (!timestamp || (!timestamp.time && !timestamp.value)) return undefined;
  const time = typeof timestamp.time === 'string' && /^\d{4}-\d{2}-\d{2}T[0-9:.]+(Z|[+-]\d{2}:\d{2})?$/.test(timestamp.time)
    ? ` ${timestamp.time}`
    : '';
  return `RFC 3161 time stamp${time} from a time-stamping authority; the time stamp is not checked`;
}

function joinNotes(...notes: (string | undefined)[]): string | undefined {
  const present = notes.filter((note): note is string => !!note);
  return present.length > 0 ? present.join('; ') : undefined;
}

async function verifyOne(
  rootDescriptor: Record<string, unknown>,
  signature: SignatureNode,
  publicKeyPem: string,
  work: DescriptorWork,
  keys: KeyWork,
): Promise<SignatureResult> {
  const name = signature.name ?? 'signature';
  const read = readSignature(signature);
  if (!read.checkable) return unverifiable(name, read.reason, read.note);
  const { normalisation, hash, recordedDigest, algorithm, note } = read;
  const withNote = <T extends SignatureResult>(result: T): T => (note ? { ...result, note } : result);

  // 1) Recompute the normalised digest — proves the recorded digest matches
  //    the descriptor we are actually looking at.
  let normalized = work.normalized.get(normalisation);
  if (normalized === undefined) {
    try {
      normalized = normalizeDescriptor(rootDescriptor, normalisation);
    } catch (error) {
      if (!(error instanceof NormalizationError)) throw error;
      normalized = error;
    }
    work.normalized.set(normalisation, normalized);
  }
  if (normalized instanceof NormalizationError) return unverifiable(name, normalized.message, note);
  const bytes = normalized;
  const digestKey = `${normalisation} ${hash}`;
  let digest$ = work.digests.get(digestKey);
  if (!digest$) {
    digest$ = hashHex(hash, bytes);
    work.digests.set(digestKey, digest$);
  }
  const digestMatch = (await digest$) === stripPrefix(recordedDigest);

  // 2) Import the key and check the RSA signature over the normalised bytes.
  const keyKey = `${algorithm} ${hash}`;
  let key$ = keys.get(keyKey);
  if (!key$) {
    key$ = importVerifyKey(publicKeyPem, algorithm, hash);
    keys.set(keyKey, key$);
  }
  const key = await key$;
  if ('reason' in key) return unverifiable(name, key.reason, note);

  const ok = await verifyRsa(algorithm, key, read.signature, bytes, hash);
  if (ok) return withNote({ name, verdict: 'valid', digestMatch });
  // A cryptographically failing signature is `invalid`; but if the digest
  // itself did not match, the more precise story is "descriptor changed".
  return withNote({
    name,
    verdict: 'invalid',
    digestMatch,
    reason: digestMatch ? 'signature does not verify against this key' : 'descriptor does not match the signed digest',
  });
}

async function importVerifyKey(
  publicKeyPem: string,
  algorithm: 'RSASSA-PSS' | 'RSASSA-PKCS1-v1_5',
  hash: HashName,
): Promise<CryptoKey | KeyFailure> {
  try {
    const spki = spkiFromPem(publicKeyPem);
    return await crypto.subtle.importKey(
      'spki',
      spki as unknown as ArrayBuffer,
      algorithm === 'RSASSA-PSS' ? { name: 'RSA-PSS', hash } : { name: 'RSASSA-PKCS1-v1_5', hash },
      false,
      ['verify'],
    );
  } catch (error) {
    return { reason: error instanceof KeyImportError ? error.message : 'could not import public key' };
  }
}

async function verifyRsa(
  algorithm: 'RSASSA-PSS' | 'RSASSA-PKCS1-v1_5',
  key: CryptoKey,
  sig: Uint8Array,
  message: Uint8Array,
  hash: HashName,
): Promise<boolean> {
  const data = message as unknown as ArrayBuffer;
  const signature = sig as unknown as ArrayBuffer;
  if (algorithm === 'RSASSA-PKCS1-v1_5') {
    return crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, signature, data);
  }
  // RSASSA-PSS: WebCrypto needs an explicit salt length, and the ocm CLI
  // signs with the MAXIMUM salt (RSA_PSS_SALTLEN_MAX), not the hash length.
  // Verified against the CLI: only maxSalt succeeds. Try maxSalt first, then
  // the hash-length convention other signers use — a valid PSS signature
  // cannot be forged for either, so accepting whichever verifies is sound.
  const hashLen = hash === 'SHA-512' ? 64 : 32;
  const modulusLength = (key.algorithm as unknown as { modulusLength: number }).modulusLength;
  const maxSalt = modulusLength / 8 - hashLen - 2;
  for (const saltLength of new Set([maxSalt, hashLen])) {
    if (saltLength < 0 || saltLength > maxSalt) continue;
    try {
      if (await crypto.subtle.verify({ name: 'RSA-PSS', saltLength }, key, signature, data)) return true;
    } catch {
      // A malformed signature/salt combination is "not verified with this
      // salt", not a crash — keep trying the other convention.
    }
  }
  return false;
}

function rsaAlgorithm(algorithm: string, mediaType: string): RsaAlgorithm | null {
  const algo = algorithm.toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (mediaType === RSA_PSS_MEDIA || algo === 'RSASSAPSS') return 'RSASSA-PSS';
  if (mediaType === RSA_PKCS1_MEDIA || algo === 'RSASSAPKCS1V15' || algo === 'RSA') return 'RSASSA-PKCS1-v1_5';
  return null;
}

function hashName(algorithm: string | undefined): HashName | null {
  const normalized = (algorithm ?? '').toUpperCase().replace(/-/g, '');
  if (normalized === 'SHA256') return 'SHA-256';
  if (normalized === 'SHA512') return 'SHA-512';
  return null;
}

function stripPrefix(value: string): string {
  return value.replace(/^sha\d+:/, '');
}

function unverifiable(name: string, reason: string, note?: string): SignatureResult {
  return { name, verdict: 'unverifiable', reason, ...(note ? { note } : {}) };
}

function hexToBytes(hex: string): Uint8Array | null {
  const clean = hex.trim().toLowerCase().replace(/^0x/, '');
  if (clean.length % 2 !== 0 || /[^0-9a-f]/.test(clean)) return null;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * Verify every signature on a raw descriptor root against one public key.
 * The OCM Lens 2.0 bundle model keeps the parsed root verbatim (`OcmCv.raw`),
 * so this is the direct path: no document model in between.
 *
 * A verdict covers this descriptor alone. What it references is covered only
 * through the reference digests it records: see `referenceDigestChecker`.
 */
export async function verifyRawSignatures(
  rootDescriptor: Record<string, unknown>,
  publicKeyPem: string,
): Promise<SignatureResult[]> {
  return signatureVerifier(rootDescriptor)(publicKeyPem);
}

/**
 * The same check for several keys in turn (pinned keys, then a pasted one):
 * the returned function verifies every signature of the descriptor against
 * one key, and all calls share the normalised descriptor. One result per
 * signature, in order; past SIGNATURES_MAX the rest is `unverifiable`.
 */
export function signatureVerifier(
  rootDescriptor: Record<string, unknown>,
): (publicKeyPem: string) => Promise<SignatureResult[]> {
  const signatures = signatureNodes(rootDescriptor);
  const work = newDescriptorWork();
  return (publicKeyPem) => verifyAll(rootDescriptor, signatures, publicKeyPem, work);
}

function signatureNodes(rootDescriptor: Record<string, unknown>): SignatureNode[] {
  const nodes = Array.isArray(rootDescriptor.signatures) ? rootDescriptor.signatures.filter(isRecord) : [];
  return nodes.map((node) => ({
    name: typeof node.name === 'string' ? node.name : undefined,
    digest: isRecord(node.digest) ? (node.digest as SignatureNode['digest']) : undefined,
    signature: isRecord(node.signature) ? (node.signature as SignatureNode['signature']) : undefined,
    timestamp: isRecord(node.timestamp)
      ? { time: asString(node.timestamp.time), value: asString(node.timestamp.value) }
      : undefined,
  }));
}

/** One descriptor's signature, as read without a key. */
export interface SignatureDescription {
  name: string;
  /** Why no key can make this signature checkable for OCM Lens. */
  reason?: string;
  /** What it carries besides the signature, shown but not checked. */
  note?: string;
}

/**
 * The first SIGNATURES_MAX signatures of a descriptor as read without a
 * key: whether OCM Lens can check them at all (an OpenPGP or Sigstore
 * signature, an unsupported normalisation, a value that does not decode
 * cannot be, whatever key is tried), and what each carries besides.
 */
export function describeSignatures(rootDescriptor: Record<string, unknown>): SignatureDescription[] {
  return signatureNodes(rootDescriptor)
    .slice(0, SIGNATURES_MAX)
    .map((node) => {
      const read = readSignature(node);
      return {
        name: node.name ?? 'signature',
        ...(read.checkable ? {} : { reason: read.reason }),
        ...(read.note ? { note: read.note } : {}),
      };
    });
}

async function verifyAll(
  rootDescriptor: Record<string, unknown>,
  signatures: SignatureNode[],
  publicKeyPem: string,
  work: DescriptorWork,
): Promise<SignatureResult[]> {
  const keys: KeyWork = new Map();
  const checked = await Promise.all(
    signatures
      .slice(0, SIGNATURES_MAX)
      .map((signature) => verifyOne(rootDescriptor, signature, publicKeyPem, work, keys)),
  );
  const rest = signatures
    .slice(SIGNATURES_MAX)
    .map((signature) => unverifiable(signature.name ?? 'signature', SIGNATURES_SKIPPED));
  return [...checked, ...rest];
}

const SIGNATURES_SKIPPED = `not checked: more than ${SIGNATURES_MAX} signatures on one descriptor`;

/**
 * What a descriptor's reference digests say about the component versions
 * delivered below it. A signature covers those digests, not the referenced
 * descriptors, so it vouches for the closure only where they hold:
 * - `match`: every referenced component version, transitively, is the one
 *   whose digest its referrer records.
 * - `mismatch`: a delivered component version is not the referenced one.
 * - `unchecked`: a reference could not be compared (not delivered, no
 *   digest recorded, unsupported algorithm).
 * `reason` names the first reference that is not a match.
 */
export interface ReferenceCheck {
  verdict: 'match' | 'mismatch' | 'unchecked';
  reason?: string;
}

/**
 * Every descriptor root a delivery carries for one component version. More
 * than one means the delivery is ambiguous there: all of them have to match.
 */
export type ReferenceResolver = (
  componentName: string,
  version: string,
) => Record<string, unknown>[];

/**
 * Check reference digests against the component versions a delivery really
 * carries: recompute the normalised digest of each referenced descriptor,
 * compare it with the one its referrer records, and follow the references of
 * every component version that matched. Without this a signed root says
 * nothing about a referenced component version that was swapped afterwards.
 *
 * The returned check keeps what it computed per descriptor, so one checker
 * serves a whole verification run. Same honesty rule as for signatures: a
 * gap is `unchecked`, never a false `match` or a false `mismatch`.
 */
export function referenceDigestChecker(
  resolve: ReferenceResolver,
): (rootDescriptor: Record<string, unknown>) => Promise<ReferenceCheck> {
  type Descriptor = Record<string, unknown>;
  const digests = new Map<Descriptor, Map<string, Promise<string>>>();
  const done = new Map<Descriptor, ReferenceCheck>();

  // Normalising is the expensive step: once per descriptor and algorithm pair.
  const digestOf = (target: Descriptor, normalisation: string, hash: HashName): Promise<string> => {
    const perTarget = digests.get(target) ?? new Map<string, Promise<string>>();
    digests.set(target, perTarget);
    const key = `${normalisation} ${hash}`;
    const digest =
      perTarget.get(key) ?? (async () => hashHex(hash, normalizeDescriptor(target, normalisation)))();
    perTarget.set(key, digest);
    return digest;
  };

  /** One reference against what the delivery carries for it: the target on a match. */
  const compare = async (reference: unknown): Promise<ReferenceCheck | { target: Descriptor }> => {
    const node = isRecord(reference) ? reference : {};
    const componentName = asString(node.componentName);
    const version = asString(node.version);
    if (!componentName || !version) return uncheckedReference('a component reference is malformed');
    const id = ocmCvId(componentName, version);
    const digest = isRecord(node.digest) ? node.digest : {};
    const normalisation = asString(digest.normalisationAlgorithm) ?? '';
    const hash = hashName(asString(digest.hashAlgorithm));
    const recorded = asString(digest.value)?.toLowerCase();
    if (!recorded) return uncheckedReference(`no digest is recorded for the referenced ${id}`);
    if (!hash || !SUPPORTED_NORMALISATIONS.includes(normalisation)) {
      return uncheckedReference(`the digest recorded for the referenced ${id} uses an unsupported algorithm`);
    }
    const targets = resolve(componentName, version);
    if (targets.length === 0) return uncheckedReference(`the referenced ${id} is not in this delivery`);
    // Every copy the delivery carries is compared: a copy that cannot be
    // compared never hides another one that provably differs.
    let gap: ReferenceCheck | undefined;
    for (const target of targets) {
      let actual: string;
      try {
        actual = await digestOf(target, normalisation, hash);
      } catch (error) {
        const detail = error instanceof NormalizationError ? `: ${error.message}` : '';
        gap ??= uncheckedReference(`the referenced ${id} cannot be normalised${detail}`);
        continue;
      }
      if (actual === stripPrefix(recorded)) continue;
      // A descriptor stored without its artifact digests cannot reproduce the
      // form that was signed: that is a gap, not proof of a swap.
      if (!carriesDigests(target)) {
        gap ??= uncheckedReference(`the referenced ${id} records no digests for its own artifacts`);
        continue;
      }
      return {
        verdict: 'mismatch',
        reason: `the referenced ${id} in this delivery does not match its recorded digest`,
      };
    }
    if (gap) return gap;
    // Equal digests mean equal references below: following one target is enough.
    return { target: targets[0]! };
  };

  const walk = async (descriptor: Descriptor, path: Set<Descriptor>): Promise<ReferenceCheck> => {
    const known = done.get(descriptor);
    if (known) return known;
    const component = isRecord(descriptor.component) ? descriptor.component : {};
    let result: ReferenceCheck = { verdict: 'match' };
    path.add(descriptor);
    for (const reference of asArray(component.componentReferences)) {
      const outcome = await compare(reference);
      // Only a component version that IS the referenced one extends the
      // closure. A chain of matching digests cannot loop; the guard keeps a
      // delivery that claims otherwise from running forever.
      const check = !('target' in outcome)
        ? outcome
        : path.has(outcome.target)
          ? uncheckedReference('component references form a cycle')
          : await walk(outcome.target, path);
      if (check.verdict === 'mismatch' || result.verdict === 'match') result = check;
      if (result.verdict === 'mismatch') break;
    }
    path.delete(descriptor);
    done.set(descriptor, result);
    return result;
  };

  return (rootDescriptor) => walk(rootDescriptor, new Set());
}

function uncheckedReference(reason: string): ReferenceCheck {
  return { verdict: 'unchecked', reason };
}

/** Whether a descriptor records a digest for each of its resources and references. */
function carriesDigests(rootDescriptor: Record<string, unknown>): boolean {
  const component = isRecord(rootDescriptor.component) ? rootDescriptor.component : {};
  return [...asArray(component.resources), ...asArray(component.componentReferences)].every(
    (entry) => isRecord(entry) && isRecord(entry.digest),
  );
}
