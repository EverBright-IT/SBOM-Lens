import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { detect } from '../parse/detect';
import { certificateInfo, decodePem, parsePemSignature } from './pem';
import { describeSignatures, verifyRawSignatures, type SignatureNode } from './verify';

/**
 * The signature forms the ocm CLI writes besides a hex RSA value. A PEM
 * signature (signatureEncodingPolicy: PEM) and a signature with an RFC 3161
 * time stamp are in the CLI corpus (fixtures/ocm/normalisation, see its
 * README); OpenPGP and Sigstore signatures are named, never checked.
 */

type Descriptor = Record<string, unknown> & { signatures: (SignatureNode & Record<string, unknown>)[] };

const base = new URL('../../fixtures/ocm/normalisation/', import.meta.url);
const publicKey = readFileSync(new URL('../../fixtures/ocm/keys/test-rsa.pub.pem', import.meta.url), 'utf8');

function load(dir: string): Descriptor {
  const detection = detect(readFileSync(new URL(`${dir}/root.json`, base), 'utf8'));
  if (detection.format !== 'ocm-cd') throw new Error(`${dir} is not a component descriptor`);
  return detection.parsed as Descriptor;
}

/** The descriptor with its one signature replaced. */
function withSignature(root: Descriptor, signature: Record<string, unknown>): Descriptor {
  return { ...root, signatures: [{ ...root.signatures[0]!, ...signature }] };
}

async function otherKey(): Promise<string> {
  const pair = await crypto.subtle.generateKey(
    { name: 'RSA-PSS', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  );
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  return `-----BEGIN PUBLIC KEY-----\n${btoa(String.fromCharCode(...spki))}\n-----END PUBLIC KEY-----\n`;
}

describe('PEM signatures (signatureEncodingPolicy: PEM)', () => {
  const root = load('pem-v4alpha3');
  const pem = String(root.signatures[0]!.signature!.value);

  it('reads the signature block, its algorithm header and the certificates after it', () => {
    const parsed = parsePemSignature(pem);
    expect(parsed.algorithm).toBe('RSASSA-PSS');
    expect(parsed.signature.byteLength).toBe(256); // the 2048-bit test key
    expect(parsed.certificates).toHaveLength(1);
    expect(certificateInfo(parsed.certificates[0]!)).toMatchObject({
      subject: 'ACME Test Signer',
      issuer: 'ACME Test Root',
      notBefore: '2026-12-11',
      notAfter: '2036-12-08',
    });
  });

  it('verifies with the pinned or pasted key, and with the leaf certificate pasted as the key', async () => {
    const [result] = await verifyRawSignatures(root, publicKey);
    expect(result).toMatchObject({ name: 'acme-pem', verdict: 'valid' });
    expect(result!.note).toContain('certificate "ACME Test Signer" issued by "ACME Test Root"');
    expect(result!.note).toContain('not checked');

    const leaf = pem.slice(pem.indexOf('-----BEGIN CERTIFICATE-----'));
    expect(await verifyRawSignatures(root, leaf)).toMatchObject([{ verdict: 'valid' }]);
  });

  it('never takes the embedded certificate as the key: another key does not verify', async () => {
    expect(await verifyRawSignatures(root, await otherKey())).toMatchObject([
      { verdict: 'invalid', reason: 'signature does not verify against this key' },
    ]);
  });

  it('refuses a block whose algorithm header differs from the descriptor', async () => {
    const changed = withSignature(root, { signature: { ...root.signatures[0]!.signature, algorithm: 'RSASSA-PKCS1-V1_5' } });
    const [result] = await verifyRawSignatures(changed, publicKey);
    expect(result).toMatchObject({ verdict: 'unverifiable' });
    expect(result!.reason).toContain('differs');
  });

  it('names a value that is no PEM signature', async () => {
    for (const value of [
      '-----BEGIN SIGNATURE-----\nSignature Algorithm: RSASSA-PSS\n\n!!not base64!!\n-----END SIGNATURE-----\n',
      pem.slice(pem.indexOf('-----BEGIN CERTIFICATE-----')),
      'deadbeef',
    ]) {
      const broken = withSignature(root, { signature: { ...root.signatures[0]!.signature, value } });
      const [result] = await verifyRawSignatures(broken, publicKey);
      expect(result).toMatchObject({ verdict: 'unverifiable' });
      expect(result!.reason).toContain('PEM');
    }
  });

  it('still decodes key blocks without headers as before', () => {
    expect(decodePem(publicKey).map((block) => block.label)).toEqual(['PUBLIC KEY']);
  });
});

describe('RFC 3161 time stamps', () => {
  it('verifies the signature and names the time stamp, which it does not check', async () => {
    const [result] = await verifyRawSignatures(load('tsa-v4alpha3'), publicKey);
    expect(result).toMatchObject({ name: 'acme-test', verdict: 'valid' });
    expect(result!.note).toContain('time stamp 2026-12-11T20:23:36Z');
    expect(result!.note).toContain('not checked');
  });
});

describe('signatures OCM Lens names but does not check', () => {
  const root = load('v4alpha3');
  const cases: [string, Record<string, unknown>, string][] = [
    [
      'OpenPGP',
      { algorithm: 'GPG', mediaType: 'application/vnd.ocm.signature.gpg', value: '-----BEGIN PGP SIGNATURE-----\n\nwsE\n-----END PGP SIGNATURE-----' },
      'OpenPGP',
    ],
    [
      'Sigstore',
      { algorithm: 'sigstore', mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json', value: '{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}' },
      'Sigstore',
    ],
    ['unknown', { algorithm: 'ed25519', mediaType: 'application/vnd.ocm.signature.ed25519', value: 'ab' }, 'unsupported signature algorithm "ed25519"'],
  ];

  for (const [label, signature, reason] of cases) {
    it(`${label}: unverifiable with its own reason, with or without a key`, async () => {
      const descriptor = withSignature(root, { signature });
      const [result] = await verifyRawSignatures(descriptor, publicKey);
      expect(result).toMatchObject({ verdict: 'unverifiable' });
      expect(result!.reason).toContain(reason);
      expect(describeSignatures(descriptor)).toMatchObject([{ reason: expect.stringContaining(reason) }]);
    });
  }

  it('reads a checkable signature without a key: no reason', () => {
    expect(describeSignatures(root)).toEqual([{ name: 'acme-test' }]);
    expect(describeSignatures(load('pem-v4alpha3'))[0]).toMatchObject({ name: 'acme-pem', note: expect.stringContaining('ACME Test Signer') });
  });
});
