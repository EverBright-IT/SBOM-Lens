import { describe, expect, it } from 'vitest';
import type { CryptoElementExt } from '../model/crypto';
import { loadFixture, loadedFromText } from '../test-fixtures';
import { ALGORITHM_OIDS, identifyAlgorithm } from './crypto-identity';

/**
 * Which algorithm an asset is, when a 1.6 CBOM has no algorithmFamily: read
 * off a registered OID and off the whole name, never guessed. Two witnesses
 * must agree, a stated primitive must fit, and everything else stays
 * unidentified with a reason.
 */

const alg = (algorithm: NonNullable<CryptoElementExt['algorithm']> = {}, oid?: string): CryptoElementExt => ({
  assetType: 'algorithm',
  algorithm,
  ...(oid !== undefined ? { oid } : {}),
});

describe('identifyAlgorithm', () => {
  it('takes a stated family as it is', () => {
    expect(identifyAlgorithm('anything', alg({ family: 'AES', primitive: 'kem' }))).toEqual({ identified: true, family: 'AES', source: 'stated' });
  });

  it('answers only for algorithm assets', () => {
    expect(identifyAlgorithm('cert', { assetType: 'certificate' })).toBeUndefined();
    expect(identifyAlgorithm('key@1', { assetType: 'related-crypto-material' })).toBeUndefined();
    expect(identifyAlgorithm('TLS', { assetType: 'protocol' })).toBeUndefined();
  });

  it('reads the class off a registered OID alone', () => {
    expect(identifyAlgorithm('key-pair-1', alg({}, '1.2.840.113549.1.1.1'))).toEqual({ identified: true, family: 'RSA', source: 'oid' });
    expect(identifyAlgorithm('SHA256withRSA', alg({ primitive: 'signature' }, '1.2.840.113549.1.1.11'))).toEqual({
      identified: true,
      family: 'RSASSA-PKCS1',
      source: 'oid',
    });
  });

  it.each([
    ['RSA', 'RSA'],
    ['RSA-2048', 'RSA'],
    ['RSA-PSS', 'RSASSA-PSS'],
    ['RSA-OAEP', 'RSAES-OAEP'],
    ['RSASSA-PSS', 'RSASSA-PSS'],
    ['EC', 'EC'],
    ['EC-secp256r1', 'EC'],
    ['ECDH', 'ECDH'],
    ['ECDH-secp384r1', 'ECDH'],
    ['ECDSA-P-256', 'ECDSA'],
    ['ecdsa', 'ECDSA'],
    ['DSA', 'DSA'],
    ['EdDSA', 'EdDSA'],
    ['Ed25519', 'EdDSA'],
    ['Ed448', 'EdDSA'],
    ['X25519', 'ECDH'],
    ['X448', 'ECDH'],
    ['AES', 'AES'],
    ['AES128', 'AES'],
    ['AES128-GCM', 'AES'],
    ['AES128-CBC-PKCS5', 'AES'],
    ['AES-256-GCM', 'AES'],
    ['AES-128-GCM-128-12', 'AES'],
    ['SHA1', 'SHA-1'],
    ['SHA-1', 'SHA-1'],
    ['SHA256', 'SHA-2'],
    ['sha2-384', 'SHA-2'],
    ['SHA-512/256', 'SHA-2'],
    ['SHA3-256', 'SHA-3'],
    ['sha3_384', 'SHA-3'],
    ['SHAKE256', 'SHA-3'],
    ['MD5', 'MD5'],
    ['HMAC-SHA256', 'HMAC'],
    ['HmacSHA512', 'HMAC'],
    ['ML-KEM-768', 'ML-KEM'],
    ['mlkem768', 'ML-KEM'],
    ['ML-DSA-65', 'ML-DSA'],
    ['MLDSA87', 'ML-DSA'],
    ['SLH-DSA-SHAKE-256f', 'SLH-DSA'],
  ])('reads %s by its whole name as %s', (name, family) => {
    expect(identifyAlgorithm(name, alg())).toEqual({ identified: true, family, source: 'name' });
  });

  it.each([
    'MGF1',
    'RAW',
    'HMACSHA2',
    'ConcatenationKDF',
    'SHA512withRSA',
    'PBKDF2WithHmacSHA256',
    'DES-EDE3-CBC',
    'X25519MLKEM768',
    'Kyber768',
    'AES-512',
    'SHA-160',
    'EC-notacurve',
    'PRIVATE KEY',
    `AES${'-128'.repeat(16)}`,
  ])('leaves %s unidentified: the name is not one of the forms read whole', (name) => {
    const result = identifyAlgorithm(name, alg());
    expect(result).toEqual({ identified: false, reason: 'neither the OID nor the name is one this version reads' });
  });

  it('reads registry family names in any case, so a plain word that is one counts (and the primitive can still refuse it)', () => {
    expect(identifyAlgorithm('Opaque', alg())).toEqual({ identified: true, family: 'OPAQUE', source: 'name' });
    expect(identifyAlgorithm('Seed', alg({ primitive: 'drbg' }))?.identified).toBe(false);
  });

  it('does not read MGF1 through the PKCS #1 arc, or a curve OID as an algorithm', () => {
    expect(identifyAlgorithm('MGF1', alg({ primitive: 'other' }, '1.2.840.113549.1.1.8'))?.identified).toBe(false);
    expect(identifyAlgorithm('P-256', alg({ primitive: 'key-agree' }, '1.2.840.10045.3.1.7'))?.identified).toBe(false);
  });

  it('identifies nothing when the OID and the name disagree', () => {
    // A documented example gives ML-KEM-1024 the OID of aes256-wrap-pad.
    expect(identifyAlgorithm('ML-KEM-1024', alg({ primitive: 'kem' }, '2.16.840.1.101.3.4.1.48'))).toEqual({
      identified: false,
      reason: 'the OID reads as AES, the name as ML-KEM',
    });
    expect(identifyAlgorithm('ECDH', alg({}, '1.3.101.112'))?.identified).toBe(false);
  });

  it('lets a key type agree with the families that use it, and reports the specific one', () => {
    expect(identifyAlgorithm('ECDSA', alg({ primitive: 'signature' }, '1.2.840.10045.2.1'))).toEqual({
      identified: true,
      family: 'ECDSA',
      source: 'oid and name',
    });
    expect(identifyAlgorithm('RSA-2048', alg({ primitive: 'signature' }, '1.2.840.113549.1.1.11'))).toEqual({
      identified: true,
      family: 'RSASSA-PKCS1',
      source: 'oid and name',
    });
    expect(identifyAlgorithm('EC-secp256r1', alg({ primitive: 'pke' }, '1.2.840.10045.2.1'))).toEqual({
      identified: true,
      family: 'EC',
      source: 'oid and name',
    });
  });

  it('refuses a class whose registry primitives exclude the stated primitive', () => {
    expect(identifyAlgorithm('ML-DSA-65', alg({ primitive: 'ae' }, '2.16.840.1.101.3.4.3.18'))).toEqual({
      identified: false,
      reason: 'the stated primitive ae is not one the registry lists for ML-DSA',
    });
    expect(identifyAlgorithm('RSA-2048', alg({ primitive: 'hash' }))?.identified).toBe(false);
    expect(identifyAlgorithm('AES', alg({ primitive: 'other' }))?.identified).toBe(true);
    expect(identifyAlgorithm('AES', alg({ primitive: 'unknown' }))?.identified).toBe(true);
    expect(identifyAlgorithm('AES', alg({ primitive: 'Block-Cipher' }))?.identified).toBe(true);
  });

  it('cites one registration for every OID it reads', () => {
    expect(ALGORITHM_OIDS.size).toBe(98);
    for (const [oid, entry] of ALGORITHM_OIDS) {
      expect(oid).toMatch(/^[0-2](\.\d+)+$/);
      expect(entry.registered).not.toBe('');
      expect(['RFC 8017', 'RFC 3279', 'RFC 5758', 'RFC 5480', 'RFC 8410', 'RFC 8018', 'RFC 1321', 'PKCS #3', 'OIW', 'NIST CSOR']).toContain(entry.source);
    }
  });

  it('identifies what a source scanner names on a 1.6 CBOM, and leaves the rest', () => {
    const loaded = loadedFromText('cbomkit-style.cbom.json', loadFixture('cdx/cbomkit-style.cbom.json'));
    const results = loaded.document.elements
      .filter((e) => e.crypto?.assetType === 'algorithm')
      .map((e) => [e.name, identifyAlgorithm(e.name, e.crypto!)] as const);
    const identified = Object.fromEntries(results.filter(([, r]) => r?.identified).map(([name, r]) => [name, r?.identified ? `${r.family} (${r.source})` : '']));
    expect(identified).toEqual({
      AES: 'AES (oid and name)',
      'AES128-GCM': 'AES (oid and name)',
      'AES128-CBC-PKCS5': 'AES (oid and name)',
      'RSA-2048': 'RSA (oid and name)',
      'RSASSA-PSS': 'RSASSA-PSS (oid and name)',
      'EC-secp256r1': 'EC (oid and name)',
      'EC-secp384r1': 'EC (oid and name)',
      ECDH: 'ECDH (oid and name)',
      Ed25519: 'EdDSA (oid and name)',
      SHA256: 'SHA-2 (oid and name)',
      SHA1: 'SHA-1 (oid and name)',
      'HMAC-SHA256': 'HMAC (oid and name)',
    });
    expect(results.filter(([, r]) => !r?.identified).map(([name]) => name)).toEqual(['MGF1', 'RAW', 'HMACSHA2']);
  });
});
