import { readFileSync } from 'node:fs';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { bundleFromDescriptors } from '@sbomlens/core/ocm';
import type { OcmArtifact, OcmBundle } from '@sbomlens/core/ocm';
import { openBlob, runDigestChecks } from './ingest';
import { useAppStore } from './store';
import { runVerification } from './verifyRun';

/**
 * Work started for one delivery finishes while another is open: a deferred
 * digest check, a signature run. Its result belongs to the delivery it was
 * started for and must never land on the one shown now.
 */

type Held = { kind: string; id: number; fileName?: string };

const { requests, fakeWorker, answers } = vi.hoisted(() => {
  const requests: Held[] = [];
  /** Bundles the fake worker answers per file name; digest results per request. */
  const answers = {
    bundles: new Map<string, unknown>(),
    digests: [] as { cvId: string; role: 'resource' | 'source'; index: number; verdict: string }[],
  };
  const fakeWorker = {
    onmessage: null as ((event: MessageEvent) => void) | null,
    postMessage(message: Held) {
      requests.push(message);
      if (message.kind === 'bundle') {
        queueMicrotask(() =>
          fakeWorker.onmessage?.({
            data: {
              kind: 'bundle',
              id: message.id,
              bundle: answers.bundles.get(message.fileName!),
              extracted: [],
              diagnostics: [],
            },
          } as MessageEvent),
        );
      }
      // 'digests' requests are held until the test answers them.
    },
    terminate() {},
  };
  return { requests, fakeWorker, answers };
});

const prefs = vi.hoisted(() => new Map<string, string>());
vi.mock('../host', () => ({
  host: {
    createWorker: () => fakeWorker,
    readPref: (key: string) => prefs.get(key) ?? null,
    persistPref: (key: string, value: string) => void prefs.set(key, value),
  },
}));

function answerDigests(): void {
  const request = requests.find((r) => r.kind === 'digests');
  if (!request) throw new Error('no digest check was started');
  fakeWorker.onmessage?.({ data: { kind: 'digests', id: request.id, results: answers.digests } } as MessageEvent);
}

/** A bundle with one component version and one stored resource in the given digest state. */
function bundle(fileName: string, digestCheck: 'pending' | 'mismatch'): OcmBundle {
  const resource = {
    role: 'resource',
    name: 'image',
    transport: 'transported',
    access: { type: 'localBlob', raw: { type: 'localBlob', localReference: 'sha256:aa' } },
    blob: { size: 10, kind: 'binary', digestCheck },
    raw: { name: 'image', digest: { hashAlgorithm: 'SHA-256', normalisationAlgorithm: 'genericBlobDigest/v1', value: 'aa' } },
  } as unknown as OcmArtifact;
  return {
    fileName,
    layout: 'ctf',
    compressed: false,
    archiveSize: 10,
    componentVersions: [{ id: 'acme.org/app@1.0.0', name: 'acme.org/app', version: '1.0.0', resources: [resource], sources: [], references: [] }],
    roots: ['acme.org/app@1.0.0'],
    shared: [],
    completeness: {},
    blobs: [],
    dedupSavedBytes: 0,
    issues: [],
  } as unknown as OcmBundle;
}

const verdict = () => useAppStore.getState().delivery!.bundle.componentVersions[0]!.resources[0]!.blob!.digestCheck;
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

beforeEach(() => {
  requests.length = 0;
  answers.bundles.clear();
  answers.digests = [];
  prefs.clear();
  useAppStore.setState({ delivery: null, loading: null, loadError: null, verification: null });
});

describe('a deferred digest check that finishes after another delivery was opened', () => {
  it('leaves the delivery shown now alone, its mismatch included', async () => {
    answers.bundles.set('A.ctf', bundle('A.ctf', 'pending'));
    answers.bundles.set('B.ctf', bundle('B.ctf', 'mismatch'));
    answers.digests = [{ cvId: 'acme.org/app@1.0.0', role: 'resource', index: 0, verdict: 'match' }];

    await openBlob('A.ctf', new Blob(['a']));
    expect(verdict()).toBe('pending');
    const check = runDigestChecks();
    await settle();
    await openBlob('B.ctf', new Blob(['b']));
    expect(verdict()).toBe('mismatch');

    answerDigests();
    await check;
    expect(useAppStore.getState().delivery!.bundle.fileName).toBe('B.ctf');
    expect(verdict()).toBe('mismatch');
  });

  it('still applies to the delivery it was started for', async () => {
    answers.bundles.set('A.ctf', bundle('A.ctf', 'pending'));
    answers.digests = [{ cvId: 'acme.org/app@1.0.0', role: 'resource', index: 0, verdict: 'match' }];
    await openBlob('A.ctf', new Blob(['a']));
    const check = runDigestChecks();
    await settle();
    answerDigests();
    expect(await check).toBe(true);
    expect(verdict()).toBe('match');
    expect(useAppStore.getState().delivery!.bundle.digestsDeferred).toBeUndefined();
  });

  it('replaces only a pending verdict, never a result already there', async () => {
    answers.bundles.set('A.ctf', bundle('A.ctf', 'pending'));
    answers.digests = [{ cvId: 'acme.org/app@1.0.0', role: 'resource', index: 0, verdict: 'match' }];
    await openBlob('A.ctf', new Blob(['a']));
    const check = runDigestChecks();
    await settle();
    // Something else judged the artifact in the meantime.
    const { delivery } = useAppStore.getState();
    const cv = delivery!.bundle.componentVersions[0]!;
    const judged = { ...cv.resources[0]!, blob: { ...cv.resources[0]!.blob!, digestCheck: 'mismatch' as const } };
    useAppStore.setState({
      delivery: { ...delivery!, bundle: { ...delivery!.bundle, componentVersions: [{ ...cv, resources: [judged] }] } },
    });
    answerDigests();
    await check;
    expect(verdict()).toBe('mismatch');
  });
});

describe('a signature run that finishes after another delivery was opened', () => {
  const fixture = (name: string) =>
    readFileSync(new URL(`../../../../packages/core/fixtures/ocm/${name}`, import.meta.url), 'utf8');

  it('records nothing for the delivery shown now', async () => {
    const signed = await bundleFromDescriptors('A', [{ fileName: 'signed.json', text: fixture('signed-descriptor.json') }]);
    const delivered = (b: OcmBundle) => ({
      bundle: b,
      extracted: [],
      sbomAnalyses: {},
      sbomPackages: {},
      vexSources: [],
      diagnostics: [],
    });
    useAppStore.setState({ delivery: delivered(signed.bundle!), verification: null });
    const runFor = runVerification(fixture('keys/test-rsa.pub.pem'));

    // While WebCrypto works, another delivery is opened.
    const other = await bundleFromDescriptors('B', [{ fileName: 'signed.json', text: fixture('signed-descriptor.json') }]);
    useAppStore.getState().actions.loadSucceeded(delivered(other.bundle!), null);
    await runFor;
    expect(useAppStore.getState().delivery!.bundle.fileName).toBe('B');
    expect(useAppStore.getState().verification).toBeNull();
  });

  it('records its result for the delivery it ran on', async () => {
    const signed = await bundleFromDescriptors('A', [{ fileName: 'signed.json', text: fixture('signed-descriptor.json') }]);
    useAppStore.setState({
      delivery: { bundle: signed.bundle!, extracted: [], sbomAnalyses: {}, sbomPackages: {}, vexSources: [], diagnostics: [] },
      verification: null,
    });
    await runVerification(fixture('keys/test-rsa.pub.pem'));
    expect(useAppStore.getState().verification?.entries.map((e) => e.verdict)).toEqual(['valid']);
  });
});
