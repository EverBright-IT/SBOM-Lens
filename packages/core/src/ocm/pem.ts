/**
 * Public-key intake for OCM signature verification: PEM decoding plus a
 * minimal DER walk to extract the SubjectPublicKeyInfo from an X.509
 * certificate. No ASN.1 dependency — just enough to feed
 * `crypto.subtle.importKey('spki', …)`.
 */

export class KeyImportError extends Error {}

export type PemBlock = { label: string; der: Uint8Array };

/** A PEM block with the RFC 1421 headers it may open with ("Name: value" lines, then a blank line). */
type PemBlockWithHeaders = PemBlock & { headers: Map<string, string> };

/** Every PEM block in a text, headers included. */
function readPemBlocks(text: string): PemBlockWithHeaders[] {
  const blocks: PemBlockWithHeaders[] = [];
  const re = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(text)) !== null) {
    const lines = match[2]!.split(/\r?\n/);
    const headers = new Map<string, string>();
    let line = 0;
    while (line < lines.length && lines[line]!.trim() === '') line++;
    // Base64 has no colon, so a colon marks the header lines.
    if (line < lines.length && lines[line]!.includes(':')) {
      for (; line < lines.length && lines[line]!.trim() !== ''; line++) {
        const colon = lines[line]!.indexOf(':');
        if (colon <= 0) throw new KeyImportError('malformed PEM header');
        headers.set(lines[line]!.slice(0, colon).trim(), lines[line]!.slice(colon + 1).trim());
      }
    }
    blocks.push({ label: match[1]!.trim(), headers, der: base64ToBytes(lines.slice(line).join('').replace(/\s+/g, '')) });
  }
  return blocks;
}

/** Decode every PEM block in a text (a key, a cert, or a chain). */
export function decodePem(text: string): PemBlock[] {
  const blocks = readPemBlocks(text).map(({ label, der }) => ({ label, der }));
  if (blocks.length === 0) throw new KeyImportError('no PEM block found');
  return blocks;
}

/**
 * A signature the ocm CLI wrote with signatureEncodingPolicy PEM: a
 * SIGNATURE block whose "Signature Algorithm" header names the algorithm,
 * followed by the signer's certificate and any intermediates.
 */
export interface PemSignature {
  /** The algorithm the block's header names, verbatim. */
  algorithm?: string;
  signature: Uint8Array;
  /** DER of every certificate in the value, leaf first. */
  certificates: Uint8Array[];
}

export function parsePemSignature(text: string): PemSignature {
  const blocks = readPemBlocks(text);
  const signature = blocks.find((block) => block.label === 'SIGNATURE');
  if (!signature || signature.der.byteLength === 0) throw new KeyImportError('no SIGNATURE block found');
  const algorithm = signature.headers.get('Signature Algorithm');
  return {
    ...(algorithm ? { algorithm } : {}),
    signature: signature.der,
    certificates: blocks.filter((block) => block.label === 'CERTIFICATE').map((block) => block.der),
  };
}

/** What a certificate says about itself, for display: nothing in it is checked. */
export interface CertificateInfo {
  /** Common name of the subject, else its organisation. */
  subject?: string;
  issuer?: string;
  /** Validity as calendar dates (YYYY-MM-DD). */
  notBefore?: string;
  notAfter?: string;
}

/**
 * Subject, issuer and validity of an X.509 certificate, read with the same
 * minimal DER walk as the key. A certificate that does not read gives an
 * empty answer, never an error: it only ever annotates a verdict.
 */
export function certificateInfo(der: Uint8Array): CertificateInfo {
  try {
    const cert = readTlv(der, 0);
    if (cert.tag !== 0x30) return {};
    const tbs = children(der, cert)[0];
    if (!tbs || tbs.tag !== 0x30) return {};
    const fields = children(der, tbs);
    // tbsCertificate: [0] version (optional), serial, signature, issuer, validity, subject, ...
    const first = fields[0]?.tag === 0xa0 ? 1 : 0;
    const issuer = fields[first + 2];
    const validity = fields[first + 3];
    const subject = fields[first + 4];
    const info: CertificateInfo = {};
    const subjectName = subject ? nameOf(der, subject) : undefined;
    const issuerName = issuer ? nameOf(der, issuer) : undefined;
    if (subjectName) info.subject = subjectName;
    if (issuerName) info.issuer = issuerName;
    if (validity?.tag === 0x30) {
      const [from, to] = children(der, validity);
      const notBefore = from ? timeOf(der, from) : undefined;
      const notAfter = to ? timeOf(der, to) : undefined;
      if (notBefore) info.notBefore = notBefore;
      if (notAfter) info.notAfter = notAfter;
    }
    return info;
  } catch {
    return {};
  }
}

const OID_COMMON_NAME = '550403';
const OID_ORGANIZATION = '55040a';

/** The common name of an X.501 Name, else its organisation. */
function nameOf(der: Uint8Array, name: Tlv): string | undefined {
  if (name.tag !== 0x30) return undefined;
  const values = new Map<string, string>();
  for (const rdn of children(der, name)) {
    if (rdn.tag !== 0x31) continue;
    for (const attribute of children(der, rdn)) {
      if (attribute.tag !== 0x30) continue;
      const [oid, value] = children(der, attribute);
      if (!oid || oid.tag !== 0x06 || !value) continue;
      const key = [...der.subarray(oid.contentStart, oid.contentEnd)].map((b) => b.toString(16).padStart(2, '0')).join('');
      if (!values.has(key)) values.set(key, stringOf(der, value));
    }
  }
  // A certificate is delivery data: control characters never reach a line of text.
  const raw = values.get(OID_COMMON_NAME) ?? values.get(OID_ORGANIZATION) ?? '';
  const text = [...raw].map((ch) => (ch.charCodeAt(0) < 0x20 || ch.charCodeAt(0) === 0x7f ? ' ' : ch)).join('').trim();
  return text ? text.slice(0, 200) : undefined;
}

function stringOf(der: Uint8Array, value: Tlv): string {
  const bytes = der.subarray(value.contentStart, value.contentEnd);
  if (value.tag === 0x1e) {
    // BMPString: UTF-16BE.
    let text = '';
    for (let i = 0; i + 1 < bytes.length; i += 2) text += String.fromCharCode((bytes[i]! << 8) | bytes[i + 1]!);
    return text;
  }
  return new TextDecoder().decode(bytes);
}

/** UTCTime or GeneralizedTime as a calendar date. */
function timeOf(der: Uint8Array, time: Tlv): string | undefined {
  const text = new TextDecoder().decode(der.subarray(time.contentStart, time.contentEnd));
  if (time.tag === 0x17) {
    const utc = /^(\d{2})(\d{2})(\d{2})/.exec(text);
    if (!utc) return undefined;
    const year = Number(utc[1]);
    return `${year < 50 ? 2000 + year : 1900 + year}-${utc[2]}-${utc[3]}`;
  }
  if (time.tag === 0x18) {
    const generalized = /^(\d{4})(\d{2})(\d{2})/.exec(text);
    return generalized ? `${generalized[1]}-${generalized[2]}-${generalized[3]}` : undefined;
  }
  return undefined;
}

/**
 * Resolve a PEM text to the SPKI DER bytes to import as a public key:
 * - `PUBLIC KEY` is already SPKI.
 * - `CERTIFICATE` — extract its SPKI (the chain is NOT validated; the leaf's
 *   key is used as-is, which the UI states plainly).
 * - `RSA PUBLIC KEY` is bare PKCS#1; wrap it in an rsaEncryption SPKI header.
 */
export function spkiFromPem(text: string): Uint8Array {
  const [block] = decodePem(text);
  switch (block!.label) {
    case 'PUBLIC KEY':
      return block!.der;
    case 'CERTIFICATE':
      return spkiFromCertificate(block!.der);
    case 'RSA PUBLIC KEY':
      return wrapPkcs1(block!.der);
    default:
      throw new KeyImportError(`unsupported PEM block "${block!.label}"`);
  }
}

// --- minimal DER ------------------------------------------------------------

interface Tlv {
  tag: number;
  /** Offset of the tag byte. */
  start: number;
  contentStart: number;
  contentEnd: number;
  /** Offset just past the value (start of the next TLV). */
  end: number;
}

/** Read one DER TLV header at `offset`. */
function readTlv(der: Uint8Array, offset: number): Tlv {
  if (offset < 0 || offset + 2 > der.length) throw new KeyImportError('truncated DER');
  const tag = der[offset]!;
  let pos = offset + 1;
  let len = der[pos]!;
  pos += 1;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new KeyImportError('unsupported DER length');
    if (pos + n > der.length) throw new KeyImportError('truncated DER length');
    // Multiply, not shift: a 4-byte length overflows the signed 32-bit range
    // that `<<` works in, which would make `len` negative and point `end`
    // back before `pos` — an endless walk in `children`.
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + der[pos++]!;
  }
  const end = pos + len;
  if (end > der.length) throw new KeyImportError('DER length exceeds input');
  return { tag, start: offset, contentStart: pos, contentEnd: end, end };
}

function children(der: Uint8Array, seq: Tlv): Tlv[] {
  const out: Tlv[] = [];
  let pos = seq.contentStart;
  while (pos < seq.contentEnd) {
    const tlv = readTlv(der, pos);
    // Every TLV is at least a tag and a length byte, so `end` always moves
    // past `pos`. Guard it anyway: a loop that does not advance must not spin.
    if (tlv.end <= pos) throw new KeyImportError('DER element does not advance');
    out.push(tlv);
    pos = tlv.end;
  }
  return out;
}

/**
 * X.509 Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
 * signatureValue }. tbsCertificate ::= SEQUENCE { [0] version?, serial,
 * signature, issuer, validity, subject, subjectPublicKeyInfo, … }. The SPKI
 * is the first inner SEQUENCE shaped `SEQUENCE(AlgorithmIdentifier,
 * BIT STRING)`, returned including its own header (that is what SPKI import
 * expects).
 */
function spkiFromCertificate(der: Uint8Array): Uint8Array {
  const cert = readTlv(der, 0);
  if (cert.tag !== 0x30) throw new KeyImportError('certificate is not a SEQUENCE');
  const tbs = children(der, cert)[0];
  if (!tbs || tbs.tag !== 0x30) throw new KeyImportError('malformed tbsCertificate');
  for (const field of children(der, tbs)) {
    if (field.tag !== 0x30) continue;
    const parts = children(der, field);
    if (parts.length === 2 && parts[0]!.tag === 0x30 && parts[1]!.tag === 0x03) {
      return der.slice(field.start, field.end);
    }
  }
  throw new KeyImportError('no SubjectPublicKeyInfo found in certificate');
}

/** RSAPublicKey (PKCS#1) → SPKI by prefixing the rsaEncryption header. */
function wrapPkcs1(pkcs1: Uint8Array): Uint8Array {
  // SPKI = SEQUENCE { AlgorithmIdentifier(rsaEncryption, NULL), BIT STRING(pkcs1) }
  const algId = new Uint8Array([
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
  ]);
  const bitString = concat(new Uint8Array([0x03]), derLength(pkcs1.length + 1), new Uint8Array([0x00]), pkcs1);
  const body = concat(algId, bitString);
  return concat(new Uint8Array([0x30]), derLength(body.length), body);
}

function derLength(len: number): Uint8Array {
  if (len < 0x80) return new Uint8Array([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

function base64ToBytes(b64: string): Uint8Array {
  let bin: string;
  try {
    bin = atob(b64);
  } catch {
    throw new KeyImportError('PEM block is not valid base64');
  }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
