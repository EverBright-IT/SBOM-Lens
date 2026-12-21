import { readFileSync } from 'node:fs';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { SIGNATURES_MAX, bundleFromDescriptors } from '@sbomlens/core/ocm';
import { useAppStore } from './store';
import { runVerification } from './verifyRun';

/**
 * A signed root vouches for the component versions it references only
 * through the reference digests in its descriptor. The descriptors here are
 * what the real `ocm` CLI (v0.54.0) wrote: a root signed with the committed
 * test key, the child it references, and a child of the same name and
 * version with other content that `ocm transfer --overwrite` put in its
 * place afterwards, no key involved. `ocm verify` rejects the root over the
 * swapped delivery ("calculated reference digest ... mismatches existing
 * digest"); the Verify view must not call it valid either.
 */

const prefs = vi.hoisted(() => new Map<string, string>());

vi.mock('../host', () => ({
  host: {
    readPref: (key: string) => prefs.get(key) ?? null,
    persistPref: (key: string, value: string) => void prefs.set(key, value),
  },
}));

function fixture(name: string): string {
  return readFileSync(
    new URL(`../../../../packages/core/fixtures/ocm/${name}`, import.meta.url),
    'utf8',
  );
}

const publicKey = fixture('keys/test-rsa.pub.pem');

/** Open the descriptors as one delivery and run the Verify view's check. */
async function verify(descriptors: string[], pastedKey?: string) {
  const { bundle } = await bundleFromDescriptors(
    'delivery',
    descriptors.map((name) => ({ fileName: name, text: fixture(`reference-digest/${name}`) })),
  );
  useAppStore.setState({
    delivery: {
      bundle: bundle!,
      extracted: [],
      sbomAnalyses: {},
      sbomPackages: {},
      vexSources: [],
      diagnostics: [],
    },
    verification: null,
  });
  await runVerification(pastedKey);
  return useAppStore.getState().verification!.entries;
}

beforeEach(() => {
  prefs.clear();
});

describe('runVerification over a signed root and what it references', () => {
  it('calls the signature valid while the referenced component version is the signed one', async () => {
    expect(await verify(['root.yaml', 'child.yaml'], publicKey)).toEqual([
      { cvId: 'example.org/root@1.0.0', name: 'reference-test', verdict: 'valid', keyLabel: 'pasted key' },
    ]);
  });

  it('calls it invalid once the referenced component version was swapped', async () => {
    const entries = await verify(['root.yaml', 'child-swapped.yaml'], publicKey);
    expect(entries).toHaveLength(1);
    expect(entries[0]).toMatchObject({
      cvId: 'example.org/root@1.0.0',
      verdict: 'invalid',
      keyLabel: 'pasted key',
    });
    expect(entries[0]!.reason).toContain('example.org/child@1.0.0');
  });

  it('judges a pinned key the same way and names it', async () => {
    prefs.set('ocmlens.trustedKeys', JSON.stringify([{ label: 'release', pem: publicKey }]));
    expect(await verify(['root.yaml', 'child.yaml'])).toMatchObject([
      { verdict: 'valid', keyLabel: 'release' },
    ]);
    expect(await verify(['root.yaml', 'child-swapped.yaml'])).toMatchObject([
      { verdict: 'invalid', keyLabel: 'release' },
    ]);
  });

  it('does not call it valid when the swapped one is delivered next to the signed one', async () => {
    for (const order of [
      ['root.yaml', 'child.yaml', 'child-swapped.yaml'],
      ['root.yaml', 'child-swapped.yaml', 'child.yaml'],
    ]) {
      expect(await verify(order, publicKey)).toMatchObject([{ verdict: 'invalid' }]);
    }
  });

  it('is unverifiable, not valid, when the referenced component version is not delivered', async () => {
    const entries = await verify(['root.yaml'], publicKey);
    expect(entries).toMatchObject([{ verdict: 'unverifiable', keyLabel: 'pasted key' }]);
    expect(entries[0]!.reason).toContain('not in this delivery');
  });
});

describe('a component version with more signatures than are checked', () => {
  it('lists the checked ones and one line for the rest', async () => {
    const signed = JSON.parse(fixture('signed-descriptor.json')) as {
      component: Record<string, unknown>;
      signatures: Record<string, unknown>[];
    };
    const extra = 500;
    const text = JSON.stringify({
      ...signed,
      signatures: Array.from({ length: SIGNATURES_MAX + extra }, (_, i) => ({ ...signed.signatures[0], name: `s${i}` })),
    });
    const { bundle } = await bundleFromDescriptors('delivery', [{ fileName: 'signed.json', text }]);
    useAppStore.setState({
      delivery: { bundle: bundle!, extracted: [], sbomAnalyses: {}, sbomPackages: {}, vexSources: [], diagnostics: [] },
      verification: null,
    });
    await runVerification(publicKey);
    const entries = useAppStore.getState().verification!.entries;
    expect(entries).toHaveLength(SIGNATURES_MAX + 1);
    expect(entries.slice(0, SIGNATURES_MAX).every((e) => e.verdict === 'valid')).toBe(true);
    const rest = entries[SIGNATURES_MAX]!;
    expect(rest.verdict).toBe('unverifiable');
    expect(rest.name).toContain(String(extra));
    expect(rest.reason).toContain(String(SIGNATURES_MAX));
  });
});


describe('signatures no key can make checkable', () => {
  /** The PEM-signed corpus root, its signature turned into the given form. */
  async function verifyForm(signature: Record<string, unknown> | undefined, pastedKey?: string) {
    const root = JSON.parse(fixture('normalisation/pem-v4alpha3/root.json')) as { signatures: Record<string, unknown>[] };
    if (signature) root.signatures = [{ ...root.signatures[0], signature }];
    const { bundle } = await bundleFromDescriptors('delivery', [
      { fileName: 'root.json', text: JSON.stringify(root) },
      { fileName: 'child.json', text: fixture('normalisation/pem-v4alpha3/child.json') },
    ]);
    useAppStore.setState({
      delivery: { bundle: bundle!, extracted: [], sbomAnalyses: {}, sbomPackages: {}, vexSources: [], diagnostics: [] },
      verification: null,
    });
    await runVerification(pastedKey);
    return useAppStore.getState().verification!.entries;
  }

  const gpg = { algorithm: 'GPG', mediaType: 'application/vnd.ocm.signature.gpg', value: '-----BEGIN PGP SIGNATURE-----\n\nwsE\n-----END PGP SIGNATURE-----' };

  it('names an OpenPGP signature instead of asking for a key', async () => {
    const [entry] = await verifyForm(gpg);
    expect(entry).toMatchObject({ verdict: 'unverifiable' });
    expect(entry!.reason).toContain('OpenPGP');
  });

  it('names it with a pinned key that does not fit, and with a pasted one', async () => {
    prefs.set('ocmlens.trustedKeys', JSON.stringify([{ label: 'release', pem: publicKey }]));
    expect((await verifyForm(gpg))[0]!.reason).toContain('OpenPGP');
    expect((await verifyForm(gpg, publicKey))[0]!.reason).toContain('OpenPGP');
  });

  it('verifies a PEM signature with the key and carries its certificate as a note', async () => {
    expect(await verifyForm(undefined, publicKey)).toMatchObject([
      { verdict: 'valid', keyLabel: 'pasted key', note: expect.stringContaining('"ACME Test Signer"') },
    ]);
  });
});
