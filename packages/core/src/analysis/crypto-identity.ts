import type { CryptoElementExt } from '../model/crypto';
import { canonicalCurve, resolveCryptoFamily } from '../spec/cdx-crypto-registry';

/**
 * Which algorithm a cryptographic asset is. CycloneDX 1.7 states it
 * (algorithmFamily); a 1.6 CBOM cannot, and the generators that still write
 * 1.6 name the algorithm only through its OID and its component name. This
 * reads both, under rules strict enough that a wrong answer stays rarer than
 * no answer:
 *
 *   1. A stated algorithmFamily is taken as it is (source "stated").
 *   2. An OID counts only as a whole string found in the table below, one
 *      registration cited per entry; nothing is read off an OID arc, so the
 *      MGF1 OID under PKCS #1 does not become RSA.
 *   3. A name counts only when the whole name (at most 64 characters, any
 *      case) is one of the forms below: a registry family name, or a
 *      spelling of RSA, EC, ECDH, ECDSA, AES, SHA-1, SHA-2, SHA-3, HMAC,
 *      ML-KEM, ML-DSA, SLH-DSA, EdDSA or X25519/X448. "SHA512withRSA" or
 *      "X25519MLKEM768" are no such form and say nothing.
 *   4. When both the OID and the name identify, they must agree. A key type
 *      (RSA, EC) agrees with the families that use that key, and the more
 *      specific one is reported: an EC public-key OID next to the name ECDSA
 *      reads as ECDSA.
 *   5. A stated primitive other than other and unknown must be one the
 *      CycloneDX Cryptography Registry lists for the class; otherwise
 *      nothing is identified.
 *
 * Parameter sets, curves and modes are never read off a name or an OID: the
 * profiles read them from their fields. The class is either a registry
 * family or one of two key types the registry has no family for: RSA
 * (rsaEncryption) and EC (id-ecPublicKey).
 */

export type IdentitySource = 'stated' | 'oid' | 'name' | 'oid and name';

export type AlgorithmIdentity =
  | { identified: true; family: string; source: IdentitySource }
  | { identified: false; reason: string };

export interface RegisteredOid {
  /** The class the OID identifies. */
  family: string;
  /** The OID's registered name. */
  registered: string;
  /** Where it is registered. */
  source: string;
}

/**
 * OIDs and the class each identifies, checked one by one against the OID
 * repository (registered names as listed there, 2026-12-08). The AES arc
 * node itself is listed because source scanners state it for AES in general.
 */
const OID_ROWS: ReadonlyArray<readonly [oid: string, family: string, registered: string, source: string]> = [
  ['1.2.840.113549.1.1.1', 'RSA', 'rsaEncryption', 'RFC 8017'],
  ['1.2.840.113549.1.1.7', 'RSAES-OAEP', 'id-RSAES-OAEP', 'RFC 8017'],
  ['1.2.840.113549.1.1.10', 'RSASSA-PSS', 'id-RSASSA-PSS', 'RFC 8017'],
  ['1.2.840.113549.1.1.4', 'RSASSA-PKCS1', 'md5WithRSAEncryption', 'RFC 8017'],
  ['1.2.840.113549.1.1.5', 'RSASSA-PKCS1', 'sha1WithRSAEncryption', 'RFC 8017'],
  ['1.2.840.113549.1.1.11', 'RSASSA-PKCS1', 'sha256WithRSAEncryption', 'RFC 8017'],
  ['1.2.840.113549.1.1.12', 'RSASSA-PKCS1', 'sha384WithRSAEncryption', 'RFC 8017'],
  ['1.2.840.113549.1.1.13', 'RSASSA-PKCS1', 'sha512WithRSAEncryption', 'RFC 8017'],
  ['1.2.840.113549.1.1.14', 'RSASSA-PKCS1', 'sha224WithRSAEncryption', 'RFC 8017'],
  ['1.2.840.113549.1.1.15', 'RSASSA-PKCS1', 'sha512-224WithRSAEncryption', 'RFC 8017'],
  ['1.2.840.113549.1.1.16', 'RSASSA-PKCS1', 'sha512-256WithRSAEncryption', 'RFC 8017'],
  ['2.16.840.1.101.3.4.3.13', 'RSASSA-PKCS1', 'id-rsassa-pkcs1-v1-5-with-sha3-224', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.3.14', 'RSASSA-PKCS1', 'id-rsassa-pkcs1-v1-5-with-sha3-256', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.3.15', 'RSASSA-PKCS1', 'id-rsassa-pkcs1-v1-5-with-sha3-384', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.3.16', 'RSASSA-PKCS1', 'id-rsassa-pkcs1-v1-5-with-sha3-512', 'NIST CSOR'],
  ['1.2.840.10040.4.1', 'DSA', 'id-dsa', 'RFC 3279'],
  ['1.2.840.10040.4.3', 'DSA', 'id-dsa-with-sha1', 'RFC 3279'],
  ['2.16.840.1.101.3.4.3.1', 'DSA', 'id-dsa-with-sha224', 'RFC 5758'],
  ['2.16.840.1.101.3.4.3.2', 'DSA', 'id-dsa-with-sha256', 'RFC 5758'],
  ['1.2.840.10046.2.1', 'FFDH', 'dhpublicnumber', 'RFC 3279'],
  ['1.2.840.113549.1.3.1', 'FFDH', 'dhKeyAgreement', 'PKCS #3'],
  ['1.2.840.10045.2.1', 'EC', 'id-ecPublicKey', 'RFC 5480'],
  ['1.3.132.1.12', 'ECDH', 'id-ecDH', 'RFC 5480'],
  ['1.2.840.10045.4.1', 'ECDSA', 'ecdsa-with-SHA1', 'RFC 3279'],
  ['1.2.840.10045.4.3.1', 'ECDSA', 'ecdsa-with-SHA224', 'RFC 5758'],
  ['1.2.840.10045.4.3.2', 'ECDSA', 'ecdsa-with-SHA256', 'RFC 5758'],
  ['1.2.840.10045.4.3.3', 'ECDSA', 'ecdsa-with-SHA384', 'RFC 5758'],
  ['1.2.840.10045.4.3.4', 'ECDSA', 'ecdsa-with-SHA512', 'RFC 5758'],
  ['1.3.101.110', 'ECDH', 'id-X25519', 'RFC 8410'],
  ['1.3.101.111', 'ECDH', 'id-X448', 'RFC 8410'],
  ['1.3.101.112', 'EdDSA', 'id-Ed25519', 'RFC 8410'],
  ['1.3.101.113', 'EdDSA', 'id-Ed448', 'RFC 8410'],
  ['2.16.840.1.101.3.4.1', 'AES', 'aes', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.1', 'AES', 'id-aes128-ECB', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.2', 'AES', 'id-aes128-CBC', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.3', 'AES', 'id-aes128-OFB', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.4', 'AES', 'id-aes128-CFB', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.5', 'AES', 'id-aes128-wrap', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.6', 'AES', 'id-aes128-GCM', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.7', 'AES', 'id-aes128-CCM', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.8', 'AES', 'id-aes128-wrap-pad', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.21', 'AES', 'id-aes192-ECB', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.22', 'AES', 'id-aes192-CBC', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.23', 'AES', 'id-aes192-OFB', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.24', 'AES', 'id-aes192-CFB', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.25', 'AES', 'id-aes192-wrap', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.26', 'AES', 'id-aes192-GCM', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.27', 'AES', 'id-aes192-CCM', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.28', 'AES', 'id-aes192-wrap-pad', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.41', 'AES', 'id-aes256-ECB', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.42', 'AES', 'id-aes256-CBC', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.43', 'AES', 'id-aes256-OFB', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.44', 'AES', 'id-aes256-CFB', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.45', 'AES', 'id-aes256-wrap', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.46', 'AES', 'id-aes256-GCM', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.47', 'AES', 'id-aes256-CCM', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.1.48', 'AES', 'id-aes256-wrap-pad', 'NIST CSOR'],
  ['1.3.14.3.2.26', 'SHA-1', 'id-sha1', 'OIW'],
  ['2.16.840.1.101.3.4.2.1', 'SHA-2', 'id-sha256', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.2.2', 'SHA-2', 'id-sha384', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.2.3', 'SHA-2', 'id-sha512', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.2.4', 'SHA-2', 'id-sha224', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.2.5', 'SHA-2', 'id-sha512-224', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.2.6', 'SHA-2', 'id-sha512-256', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.2.7', 'SHA-3', 'id-sha3-224', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.2.8', 'SHA-3', 'id-sha3-256', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.2.9', 'SHA-3', 'id-sha3-384', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.2.10', 'SHA-3', 'id-sha3-512', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.2.11', 'SHA-3', 'id-shake128', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.2.12', 'SHA-3', 'id-shake256', 'NIST CSOR'],
  ['1.2.840.113549.2.5', 'MD5', 'id-md5', 'RFC 1321'],
  ['1.2.840.113549.2.7', 'HMAC', 'id-hmacWithSHA1', 'RFC 8018'],
  ['1.2.840.113549.2.8', 'HMAC', 'id-hmacWithSHA224', 'RFC 8018'],
  ['1.2.840.113549.2.9', 'HMAC', 'id-hmacWithSHA256', 'RFC 8018'],
  ['1.2.840.113549.2.10', 'HMAC', 'id-hmacWithSHA384', 'RFC 8018'],
  ['1.2.840.113549.2.11', 'HMAC', 'id-hmacWithSHA512', 'RFC 8018'],
  ['2.16.840.1.101.3.4.2.13', 'HMAC', 'id-hmacWithSHA3-224', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.2.14', 'HMAC', 'id-hmacWithSHA3-256', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.2.15', 'HMAC', 'id-hmacWithSHA3-384', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.2.16', 'HMAC', 'id-hmacWithSHA3-512', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.4.1', 'ML-KEM', 'id-alg-ml-kem-512', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.4.2', 'ML-KEM', 'id-alg-ml-kem-768', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.4.3', 'ML-KEM', 'id-alg-ml-kem-1024', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.3.17', 'ML-DSA', 'id-ml-dsa-44', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.3.18', 'ML-DSA', 'id-ml-dsa-65', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.3.19', 'ML-DSA', 'id-ml-dsa-87', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.3.20', 'SLH-DSA', 'id-slh-dsa-sha2-128s', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.3.21', 'SLH-DSA', 'id-slh-dsa-sha2-128f', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.3.22', 'SLH-DSA', 'id-slh-dsa-sha2-192s', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.3.23', 'SLH-DSA', 'id-slh-dsa-sha2-192f', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.3.24', 'SLH-DSA', 'id-slh-dsa-sha2-256s', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.3.25', 'SLH-DSA', 'id-slh-dsa-sha2-256f', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.3.26', 'SLH-DSA', 'id-slh-dsa-shake-128s', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.3.27', 'SLH-DSA', 'id-slh-dsa-shake-128f', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.3.28', 'SLH-DSA', 'id-slh-dsa-shake-192s', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.3.29', 'SLH-DSA', 'id-slh-dsa-shake-192f', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.3.30', 'SLH-DSA', 'id-slh-dsa-shake-256s', 'NIST CSOR'],
  ['2.16.840.1.101.3.4.3.31', 'SLH-DSA', 'id-slh-dsa-shake-256f', 'NIST CSOR'],
];

export const ALGORITHM_OIDS: ReadonlyMap<string, RegisteredOid> = new Map(
  OID_ROWS.map(([oid, family, registered, source]) => [oid, { family, registered, source }]),
);

/** The registry families that use a key type; a key type agrees with each. */
const KEY_TYPE_FAMILIES: Readonly<Record<string, readonly string[]>> = {
  RSA: ['RSASSA-PKCS1', 'RSASSA-PSS', 'RSAES-PKCS1', 'RSAES-OAEP', 'RSA-X931'],
  EC: ['ECDSA', 'ECDH', 'ECIES'],
};

const NAME_MAX = 64;
const UNREADABLE = 'neither the OID nor the name is one this version reads';

/** The whole-name forms, upper-cased; each yields a class. Bounded, no nested repetition. */
const NAME_FORMS: ReadonlyArray<readonly [form: RegExp, family: string]> = [
  [/^RSA(?:-?\d{3,5})?$/, 'RSA'],
  [/^RSA-PSS(?:-\d{3,5})?$/, 'RSASSA-PSS'],
  [/^RSA-OAEP(?:-\d{3,5})?$/, 'RSAES-OAEP'],
  // As the registry patterns: a tag or IV length only after a mode.
  [/^AES(?:-?(?:128|192|256))?(?:-(?:ECB|CBC|CFB(?:1|8|64|128)?|OFB|CTR|XTS|CTS|GCM|CCM|KW|KWP)(?:-(?:PKCS5|PKCS7|NOPADDING|NONE|ISO10126))?(?:-\d{1,4}){0,2})?$/, 'AES'],
  [/^SHA[-_]?1$/, 'SHA-1'],
  [/^SHA(?:[-_]?|2[-_]?)(?:224|256|384|512)$/, 'SHA-2'],
  [/^SHA[-_]?512\/(?:224|256)$/, 'SHA-2'],
  [/^SHA3[-_]?(?:224|256|384|512)$/, 'SHA-3'],
  [/^SHAKE[-_]?(?:128|256)$/, 'SHA-3'],
  [/^ML[-_]?KEM[-_]?(?:512|768|1024)$/, 'ML-KEM'],
  [/^ML[-_]?DSA[-_]?(?:44|65|87)$/, 'ML-DSA'],
  [/^SLH[-_]?DSA[-_](?:SHA2|SHAKE)[-_](?:128|192|256)[SF]$/, 'SLH-DSA'],
  [/^ED(?:25519|448)(?:PH|CTX)?$/, 'EdDSA'],
  [/^X(?:25519|448)$/, 'ECDH'],
];

/** EC, ECDH and ECDSA, alone or with a curve the registry knows by that spelling. */
const EC_FORM = /^(EC|ECDH|ECDSA)(?:-(.{1,48}))?$/;
const HMAC_FORM = /^HMAC[-_]?(.{1,40})$/;
const HASH_CLASSES = new Set(['SHA-1', 'SHA-2', 'SHA-3', 'MD5']);

/** The class an asset of type algorithm is, or why it is not identified; undefined for other asset types. */
export function identifyAlgorithm(name: string, crypto: CryptoElementExt): AlgorithmIdentity | undefined {
  if (crypto.assetType?.toLowerCase() !== 'algorithm') return undefined;
  const stated = crypto.algorithm?.family;
  if (stated !== undefined && stated !== '') return { identified: true, family: stated, source: 'stated' };

  const byOid = crypto.oid !== undefined ? ALGORITHM_OIDS.get(crypto.oid)?.family : undefined;
  const byName = classFromName(name);
  let family: string;
  let source: IdentitySource;
  if (byOid !== undefined && byName !== undefined) {
    const agreed = agree(byOid, byName);
    if (agreed === undefined) return { identified: false, reason: `the OID reads as ${byOid}, the name as ${byName}` };
    family = agreed;
    source = 'oid and name';
  } else if (byOid !== undefined) {
    family = byOid;
    source = 'oid';
  } else if (byName !== undefined) {
    family = byName;
    source = 'name';
  } else {
    return { identified: false, reason: UNREADABLE };
  }

  const primitive = crypto.algorithm?.primitive?.toLowerCase();
  if (primitive !== undefined && primitive !== '' && primitive !== 'other' && primitive !== 'unknown') {
    const allowed = primitivesOf(family);
    if (allowed !== undefined && !allowed.has(primitive)) {
      return { identified: false, reason: `the stated primitive ${primitive} is not one the registry lists for ${family}` };
    }
  }
  return { identified: true, family, source };
}

/** The class a whole name spells, or undefined. */
function classFromName(name: string): string | undefined {
  if (name.length === 0 || name.length > NAME_MAX) return undefined;
  const family = resolveCryptoFamily(name)?.family;
  if (family !== undefined) return family;
  const upper = name.toUpperCase();
  for (const [form, cls] of NAME_FORMS) if (form.test(upper)) return cls;
  const ec = EC_FORM.exec(upper);
  if (ec) return ec[2] === undefined || canonicalCurve(name.slice(ec[1]!.length + 1)) !== undefined ? ec[1]! : undefined;
  const hmac = HMAC_FORM.exec(upper);
  if (hmac) {
    const hash = classFromName(name.slice(name.length - hmac[1]!.length));
    return hash !== undefined && HASH_CLASSES.has(hash) ? 'HMAC' : undefined;
  }
  return undefined;
}

/** The agreed class of two readings, or undefined when they disagree. */
function agree(a: string, b: string): string | undefined {
  if (a.toLowerCase() === b.toLowerCase()) return a;
  if (KEY_TYPE_FAMILIES[a]?.includes(b)) return b;
  if (KEY_TYPE_FAMILIES[b]?.includes(a)) return a;
  return undefined;
}

/** The primitives the registry lists for a class; for a key type, those of the families that use it. */
function primitivesOf(family: string): ReadonlySet<string> | undefined {
  const members = KEY_TYPE_FAMILIES[family] ?? [family];
  const primitives = new Set<string>();
  for (const member of members) for (const primitive of resolveCryptoFamily(member)?.primitives ?? []) primitives.add(primitive);
  return primitives.size > 0 ? primitives : undefined;
}
