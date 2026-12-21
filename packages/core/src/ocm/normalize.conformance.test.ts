import { existsSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { detect } from '../parse/detect';
import { hashHex } from '../util/sha1';
import { normalizeDescriptor } from './normalize';
import { referenceDigestChecker, verifyRawSignatures } from './verify';

/**
 * Descriptors signed by the ocm CLIs themselves (fixtures/ocm/normalisation,
 * see its README): one per normalisation algorithm, each carrying the
 * shapes on which the algorithms differ. A signature the CLI made and
 * verified must recompute to the digest it recorded, verify with the test
 * key, and so must every reference digest it pinned.
 */

type Descriptor = Record<string, unknown> & {
  component: Record<string, unknown>;
  signatures?: { digest: { hashAlgorithm: string; normalisationAlgorithm: string; value: string } }[];
};

const base = new URL('../../fixtures/ocm/normalisation/', import.meta.url);
const publicKey = readFileSync(new URL('../../fixtures/ocm/keys/test-rsa.pub.pem', import.meta.url), 'utf8');

function load(dir: string, name: string): Descriptor | undefined {
  for (const ext of ['json', 'yaml']) {
    const url = new URL(`${dir}/${name}.${ext}`, base);
    if (!existsSync(url)) continue;
    const detection = detect(readFileSync(url, 'utf8'));
    if (detection.format !== 'ocm-cd') throw new Error(`${dir}/${name}.${ext} is not a component descriptor`);
    return detection.parsed as Descriptor;
  }
  return undefined;
}

const COMPUTED = [
  'v4alpha1',
  'v4alpha2',
  'v4alpha3',
  'none-v4alpha1',
  'none-v4alpha2',
  'none-v4alpha3',
  'null-v4alpha1',
  'null-v4alpha2',
  'null-v4alpha3',
  'cli021-v4alpha1',
  'legacy-v3',
  'legacy-v2',
  'pem-v4alpha3',
  'tsa-v4alpha3',
];

describe('normalisation conformance with the ocm CLIs', () => {
  for (const dir of COMPUTED) {
    it(`${dir}: recomputes the digest the CLI signed and verifies`, async () => {
      const root = load(dir, 'root')!;
      const digest = root.signatures![0]!.digest;
      const bytes = normalizeDescriptor(root, digest.normalisationAlgorithm);
      expect(await hashHex('SHA-256', bytes)).toBe(digest.value);
      expect(await verifyRawSignatures(root, publicKey)).toMatchObject([{ verdict: 'valid' }]);
    });
  }

  for (const dir of ['v4alpha1', 'v4alpha2', 'v4alpha3', 'cli021-v4alpha1', 'legacy-v3', 'legacy-v2', 'pem-v4alpha3', 'tsa-v4alpha3']) {
    it(`${dir}: the reference digest the CLI pinned matches the delivered child`, async () => {
      const root = load(dir, 'root')!;
      const child = load(dir, 'child')!;
      const resolve = (componentName: string, version: string) =>
        child.component.name === componentName && child.component.version === version ? [child] : [];
      expect(await referenceDigestChecker(resolve)(root)).toEqual({ verdict: 'match' });
    });
  }

  it('legacy-v1: names the legacy algorithm instead of guessing a verdict', async () => {
    const root = load('legacy-v1', 'root')!;
    const [result] = await verifyRawSignatures(root, publicKey);
    expect(result).toMatchObject({ verdict: 'unverifiable' });
    expect(result!.reason).toContain('jsonNormalisation/v1');
  });
});
