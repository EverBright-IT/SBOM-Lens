import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import * as normalize from './normalize';
import { SIGNATURES_MAX, signatureVerifier, verifyRawSignatures, type SignatureNode } from './verify';

/**
 * What a descriptor with many signatures costs. The number of signatures is
 * the descriptor's choice, and verification runs where the user is waiting:
 * the descriptor is normalised once per normalisation, the key imported once
 * per algorithm, and past a fixed number of signatures the rest is reported
 * as not checked.
 */

vi.mock('./normalize', async (original) => {
  const actual = await original<typeof import('./normalize')>();
  return { ...actual, normalizeDescriptor: vi.fn(actual.normalizeDescriptor) };
});

function fixture(name: string): string {
  return readFileSync(new URL(`../../fixtures/ocm/${name}`, import.meta.url), 'utf8');
}

const descriptor = JSON.parse(fixture('signed-descriptor.json')) as {
  component: Record<string, unknown>;
  signatures: SignatureNode[];
};
const publicKey = fixture('keys/test-rsa.pub.pem');
const signature = descriptor.signatures[0]!;
const signedBy = (count: number) => ({
  component: descriptor.component,
  signatures: Array.from({ length: count }, (_, i) => ({ ...signature, name: `signature-${i}` })),
});

afterEach(() => {
  vi.mocked(normalize.normalizeDescriptor).mockClear();
  vi.restoreAllMocks();
});

describe('many signatures on one descriptor', () => {
  it('normalises the descriptor once and imports the key once', async () => {
    const importKey = vi.spyOn(crypto.subtle, 'importKey');
    const results = await verifyRawSignatures(signedBy(SIGNATURES_MAX), publicKey);
    expect(results).toHaveLength(SIGNATURES_MAX);
    expect(results.every((r) => r.verdict === 'valid' && r.digestMatch === true)).toBe(true);
    expect(normalize.normalizeDescriptor).toHaveBeenCalledTimes(1);
    expect(importKey).toHaveBeenCalledTimes(1);
  });

  it('checks a fixed number and reports the rest as not checked, in order', async () => {
    const results = await verifyRawSignatures(signedBy(SIGNATURES_MAX + 500), publicKey);
    expect(results).toHaveLength(SIGNATURES_MAX + 500);
    expect(results.slice(0, SIGNATURES_MAX).every((r) => r.verdict === 'valid')).toBe(true);
    const rest = results.slice(SIGNATURES_MAX);
    expect(rest.every((r) => r.verdict === 'unverifiable')).toBe(true);
    expect(rest[0]).toMatchObject({ name: `signature-${SIGNATURES_MAX}` });
    expect(rest[0]!.reason).toContain(String(SIGNATURES_MAX));
    expect(normalize.normalizeDescriptor).toHaveBeenCalledTimes(1);
  });

  it('normalises once per normalisation, whatever the number of keys tried', async () => {
    const root = {
      component: descriptor.component,
      signatures: [
        signature,
        { ...signature, name: 'older-form', digest: { ...signature.digest, normalisationAlgorithm: 'jsonNormalisation/v3' } },
        signature,
      ],
    };
    const verify = signatureVerifier(root);
    const first = await verify(publicKey);
    const second = await verify(publicKey);
    // Both normal forms give the same bytes for this descriptor, so both verify.
    expect(first.map((r) => r.verdict)).toEqual(['valid', 'valid', 'valid']);
    expect(second).toEqual(first);
    expect(normalize.normalizeDescriptor).toHaveBeenCalledTimes(2);
  });

  it('gives the same verdicts as before for a key that cannot be read', async () => {
    const results = await verifyRawSignatures(signedBy(3), 'not a key');
    expect(results.map((r) => r.verdict)).toEqual(['unverifiable', 'unverifiable', 'unverifiable']);
    expect(results[0]!.reason).toBeTruthy();
  });
});
