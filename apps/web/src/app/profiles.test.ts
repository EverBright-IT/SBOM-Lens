import { PROFILE_SCHEMA_V1, PROFILE_SCHEMA_V8, parseDocument, sha1Hex } from '@sbomlens/core';
import { loadFixture } from '@sbomlens/core/test-fixtures';
import { beforeEach, describe, expect, it } from 'vitest';
import type { HostAdapter } from '../host/adapter';
import { setHost } from '../host/adapter';
import type { ParseJobRequest, ParseJobResponse } from '../worker/protocol';
import { fetchAllReferences } from './autofetch';
import { loadCatalogSource } from './catalog';
import { ingestBuffers, ingestPush, ingestUrl } from './ingest';
import {
  importProfileText,
  initProfiles,
  licensePolicyProfiles,
  qualityProfiles,
  removableLicensePolicy,
  removeProfile,
  resolveLicensePolicy,
  setActiveLicensePolicy,
  setActiveProfile,
} from './profiles';
import { useAppStore } from './store';

/** Same fake worker as ingest.url.test.ts — real core parser, no thread. */
class FakeWorker {
  static jobs = 0;
  onmessage: ((event: { data: ParseJobResponse }) => void) | null = null;
  onerror: ((event: unknown) => void) | null = null;
  postMessage(request: ParseJobRequest): void {
    FakeWorker.jobs++;
    void (async () => {
      const sha1 = await sha1Hex(request.buffer!);
      const text = new TextDecoder().decode(request.buffer!);
      const { document, diagnostics } = parseDocument({
        fileName: request.fileName,
        text,
        sha1,
        byteSize: request.buffer!.byteLength,
      });
      this.onmessage?.({
        data: {
          id: request.id,
          ok: true,
          kind: 'document',
          fileName: request.fileName,
          sha1,
          byteSize: request.buffer!.byteLength,
          text,
          document,
          diagnostics,
        },
      });
    })();
  }
  terminate(): void {}
}

const prefs = new Map<string, string>();
let fetchBytes: ArrayBuffer | null = null;

const fakeHost: HostAdapter = {
  kind: 'web',
  caps: { catalog: false },
  async fetchDocument() {
    return fetchBytes ? { ok: true, bytes: fetchBytes } : { ok: false };
  },
  readPref: (key) => prefs.get(key) ?? null,
  persistPref: (key, value) => void prefs.set(key, value),
  secretGet: async () => null,
  secretSet: async () => {},
  exportFile: () => {},
  openExternal: () => {},
  createWorker: () => new FakeWorker() as unknown as Worker,
  onIngestMessage: () => {},
};

const PROFILE = {
  schema: PROFILE_SCHEMA_V1,
  name: 'ACME Baseline',
  checks: [{ type: 'package-coverage', field: 'version', threshold: 95 }],
};

const bytes = (value: unknown): ArrayBuffer =>
  new TextEncoder().encode(typeof value === 'string' ? value : JSON.stringify(value))
    .buffer as ArrayBuffer;

/** No profile in the store, none active, and no pref written at all. */
function expectNoProfile(): void {
  const state = useAppStore.getState();
  expect(state.profiles).toEqual([]);
  expect(state.activeProfileId).toBeNull();
  expect([...prefs.keys()]).toEqual([]);
}

describe('profile import through ingest', () => {
  beforeEach(() => {
    setHost(fakeHost);
    prefs.clear();
    fetchBytes = null;
    FakeWorker.jobs = 0;
    useAppStore.getState().actions.clearAll();
    useAppStore.getState().actions.setProfiles([]);
    useAppStore.getState().actions.setActiveProfileId(null);
  });

  it('sifts a profile out of a mixed batch: store gains it, worker never sees it', async () => {
    const added = await ingestBuffers([
      { fileName: 'profile.json', buffer: bytes(PROFILE) },
      { fileName: 'minimal.spdx', buffer: bytes(loadFixture('minimal.spdx')) },
    ]);
    const state = useAppStore.getState();
    expect(added).toHaveLength(1);
    expect(state.ws.documents.size).toBe(1);
    expect(state.profiles).toHaveLength(1);
    expect(state.profiles[0]!.profile.name).toBe('ACME Baseline');
    // It came along with an SBOM: used for this session, and nothing is stored.
    expect(state.activeProfileId).toBe('opened:ACME Baseline');
    expect([...prefs.keys()]).toEqual([]);
    expect(state.failures).toHaveLength(0);
    expect(state.parsing.active).toBe(0);
    expect(FakeWorker.jobs).toBe(1); // only the SPDX file reached the worker
  });

  it('records failures for invalid profiles without dispatching to the worker', async () => {
    const invalid = { schema: PROFILE_SCHEMA_V1, name: 'Bad', checks: [{ type: 'nope' }] };
    await ingestBuffers([{ fileName: 'bad-profile.json', buffer: bytes(invalid) }]);
    const state = useAppStore.getState();
    expect(state.profiles).toHaveLength(0);
    expect(state.failures).toHaveLength(1);
    expect(state.failures[0]!.diagnostics[0]!.code).toBe('PROFILE_INVALID');
    expect(FakeWorker.jobs).toBe(0);
  });

  it('lets SPDX JSON that merely mentions the marker parse as a document', async () => {
    const spdx = JSON.parse(loadFixture('minimal.spdx.json')) as Record<string, unknown>;
    spdx.comment = 'see "sbomlens-profile/v1" docs';
    const added = await ingestBuffers([{ fileName: 'doc.spdx.json', buffer: bytes(spdx) }]);
    expect(added).toHaveLength(1);
    expect(useAppStore.getState().profiles).toHaveLength(0);
  });

  it('imports a profile fetched by URL when the caller says the user asked for it', async () => {
    // The From-URL dialog: the user submits the address themselves.
    fetchBytes = bytes(PROFILE);
    const result = await ingestUrl('https://example.org/profile.json', { importProfiles: true });
    expect(result).toEqual({ ok: true });
    expect(useAppStore.getState().profiles).toHaveLength(1);
  });

  it('refuses a fetched profile otherwise: nothing stored, nothing activated', async () => {
    fetchBytes = bytes(PROFILE);
    const result = await ingestUrl('https://example.org/profile.json');
    expect(result.ok).toBe(false);
    expect(result.message).toContain('compliance profile');
    expectNoProfile();
  });

  it('refuses a profile answered for a catalog source', async () => {
    fetchBytes = bytes(PROFILE);
    await loadCatalogSource({ label: 'Third party', urls: ['https://example.org/sbom.spdx.json'] });
    expectNoProfile();
  });

  it('refuses a profile answered for a referenced document', async () => {
    // root.spdx references https://artifacts.example.org/webstack/webstack.spdx.
    const root = bytes(loadFixture('cascade/root.spdx'));
    await ingestBuffers([{ fileName: 'root.spdx', buffer: root }]);
    fetchBytes = bytes(PROFILE);
    const summary = await fetchAllReferences();
    expect(summary?.fetched).toBe(0);
    expect(summary?.failed).toHaveLength(1);
    expectNoProfile();
  });

  it('persists imports, restores them, and falls back to NTIA on removal', async () => {
    await ingestBuffers([{ fileName: 'profile.json', buffer: bytes(PROFILE) }]);
    expect(prefs.get('sbomlens.profiles')).toContain('ACME Baseline');
    expect(prefs.get('sbomlens.activeProfile')).toBe('user:ACME Baseline');

    // Fresh session: store cleared, prefs survive.
    useAppStore.getState().actions.setProfiles([]);
    useAppStore.getState().actions.setActiveProfileId(null);
    initProfiles();
    let state = useAppStore.getState();
    expect(state.profiles).toHaveLength(1);
    expect(state.activeProfileId).toBe('user:ACME Baseline');

    removeProfile('user:ACME Baseline');
    state = useAppStore.getState();
    expect(state.profiles).toHaveLength(0);
    expect(state.activeProfileId).toBeNull();
    expect(prefs.get('sbomlens.profiles')).toBe('[]');
  });

  it('drops corrupt persisted prefs silently', () => {
    prefs.set('sbomlens.profiles', '{not json');
    initProfiles();
    expect(useAppStore.getState().profiles).toHaveLength(0);
  });

  it('re-importing the same name replaces instead of duplicating', async () => {
    await ingestBuffers([{ fileName: 'a.json', buffer: bytes(PROFILE) }]);
    const changed = { ...PROFILE, checks: [{ type: 'relationships' }] };
    await ingestBuffers([{ fileName: 'b.json', buffer: bytes(changed) }]);
    const state = useAppStore.getState();
    expect(state.profiles).toHaveLength(1);
    expect(state.profiles[0]!.profile.checks[0]!.type).toBe('relationships');
  });
});

const POLICY = {
  schema: PROFILE_SCHEMA_V8,
  name: 'ACME licence policy',
  licensePolicy: { classes: { copyleft: 'deny' }, licenses: { 'MPL-2.0': { level: 'allow', note: 'Cleared' } } },
};

describe('licence policies', () => {
  beforeEach(() => {
    setHost(fakeHost);
    prefs.clear();
    useAppStore.getState().actions.clearAll();
    useAppStore.getState().actions.setProfiles([]);
    useAppStore.getState().actions.setActiveProfileId(null);
    useAppStore.getState().actions.setActiveLicensePolicyId(null);
  });

  it('makes a profile with a policy the active licence policy, and leaves the quality profile alone', async () => {
    await ingestBuffers([{ fileName: 'policy.json', buffer: bytes(POLICY) }]);
    const state = useAppStore.getState();
    expect(state.profiles).toHaveLength(1);
    expect(state.activeLicensePolicyId).toBe('user:ACME licence policy');
    expect(state.activeProfileId).toBeNull();
    expect(prefs.get('sbomlens.licensePolicy')).toBe('user:ACME licence policy');
    expect(prefs.get('sbomlens.activeProfile')).toBeUndefined();
    expect(qualityProfiles(state.profiles)).toEqual([]);
    expect(licensePolicyProfiles(state.profiles).map((p) => p.id)).toEqual(['user:ACME licence policy']);
  });

  it('makes a profile with checks and a policy both', async () => {
    await ingestBuffers([{ fileName: 'both.json', buffer: bytes({ ...POLICY, checks: PROFILE.checks }) }]);
    const state = useAppStore.getState();
    expect(state.activeProfileId).toBe('user:ACME licence policy');
    expect(state.activeLicensePolicyId).toBe('user:ACME licence policy');
  });

  it('never activates a catalog policy by itself', () => {
    importProfileText('catalog policy', JSON.stringify(POLICY), 'catalog');
    const state = useAppStore.getState();
    expect(state.profiles).toHaveLength(1);
    expect(state.activeLicensePolicyId).toBeNull();
    expect(state.activeProfileId).toBeNull();
  });

  it('restores the choice, a starter list included, and falls back to the classes on removal', async () => {
    await ingestBuffers([{ fileName: 'policy.json', buffer: bytes(POLICY) }]);
    useAppStore.getState().actions.setProfiles([]);
    useAppStore.getState().actions.setActiveLicensePolicyId(null);
    initProfiles();
    expect(useAppStore.getState().activeLicensePolicyId).toBe('user:ACME licence policy');

    removeProfile('user:ACME licence policy');
    expect(useAppStore.getState().activeLicensePolicyId).toBeNull();
    expect(prefs.get('sbomlens.licensePolicy')).toBe('classes');

    setActiveLicensePolicy('starter:hosted');
    useAppStore.getState().actions.setActiveLicensePolicyId(null);
    initProfiles();
    expect(useAppStore.getState().activeLicensePolicyId).toBe('starter:hosted');

    prefs.set('sbomlens.licensePolicy', 'starter:nonsense');
    initProfiles();
    expect(useAppStore.getState().activeLicensePolicyId).toBeNull();
  });

  it('resolves the choice into what the review reads', async () => {
    expect(resolveLicensePolicy(null, [])).toBeUndefined();
    expect(resolveLicensePolicy('starter:shipped', [])).toMatchObject({
      name: 'Starter list: shipped software',
      origin: 'starter',
      detail: 'Starter list for software you ship. A starting point to edit, not legal advice.',
    });
    await ingestBuffers([{ fileName: 'policy.json', buffer: bytes(POLICY) }]);
    const { profiles } = useAppStore.getState();
    expect(resolveLicensePolicy('user:ACME licence policy', profiles)).toMatchObject({ name: 'ACME licence policy', origin: 'own' });
    importProfileText('catalog policy', JSON.stringify({ ...POLICY, name: 'Rolled out' }), 'catalog');
    expect(resolveLicensePolicy('catalog:Rolled out', useAppStore.getState().profiles)).toMatchObject({ origin: 'catalog' });
    // A choice that names a profile without a policy, or none that is loaded, reads as the classes only.
    expect(resolveLicensePolicy('user:missing', profiles)).toBeUndefined();
  });

  it('offers removal next to the licence select only for a profile without checks', async () => {
    await ingestBuffers([{ fileName: 'policy.json', buffer: bytes(POLICY) }]);
    await ingestBuffers([{ fileName: 'both.json', buffer: bytes({ ...POLICY, name: 'Both', checks: PROFILE.checks }) }]);
    importProfileText('catalog policy', JSON.stringify({ ...POLICY, name: 'Rolled out' }), 'catalog');
    const { profiles } = useAppStore.getState();
    expect(removableLicensePolicy('user:ACME licence policy', profiles)).toBe('user:ACME licence policy');
    expect(removableLicensePolicy('catalog:Rolled out', profiles)).toBe('catalog:Rolled out');
    // A profile with checks is a quality profile too; it is removed in the quality section, where it is listed.
    expect(removableLicensePolicy('user:Both', profiles)).toBeNull();
    expect(removableLicensePolicy('starter:shipped', profiles)).toBeNull();
    expect(removableLicensePolicy(null, profiles)).toBeNull();
  });

  it('drops the quality choice when a profile with checks is replaced by one with a policy only', async () => {
    await ingestBuffers([{ fileName: 'a.json', buffer: bytes({ ...PROFILE, name: 'ACME licence policy' }) }]);
    expect(useAppStore.getState().activeProfileId).toBe('user:ACME licence policy');
    await ingestBuffers([{ fileName: 'b.json', buffer: bytes(POLICY) }]);
    const state = useAppStore.getState();
    expect(state.profiles).toHaveLength(1);
    expect(state.activeProfileId).toBeNull();
    expect(state.activeLicensePolicyId).toBe('user:ACME licence policy');
  });
});

describe('a profile that comes along with other files', () => {
  const POLICY = (level: 'allow' | 'deny') => ({
    schema: PROFILE_SCHEMA_V8,
    name: 'ACME licences',
    licensePolicy: { classes: { permissive: 'allow', copyleft: level } },
  });
  const sbom = () => ({ fileName: 'minimal.spdx', buffer: bytes(loadFixture('minimal.spdx')) });
  const storedNames = () => (JSON.parse(prefs.get('sbomlens.profiles') ?? '[]') as { name: string }[]).map((p) => p.name);

  beforeEach(() => {
    setHost(fakeHost);
    prefs.clear();
    fetchBytes = null;
    const { actions } = useAppStore.getState();
    actions.clearAll();
    actions.setProfiles([]);
    actions.setActiveProfileId(null);
    actions.setActiveLicensePolicyId(null);
  });

  it('never replaces the policy of the same name its user loaded, nor the choice of it', async () => {
    await ingestBuffers([{ fileName: 'mine.json', buffer: bytes(POLICY('deny')) }]);
    const before = new Map(prefs);
    await ingestBuffers([{ fileName: 'theirs.json', buffer: bytes(POLICY('allow')) }, sbom()]);
    const state = useAppStore.getState();
    expect(state.activeLicensePolicyId).toBe('user:ACME licences');
    expect(resolveLicensePolicy(state.activeLicensePolicyId, state.profiles)?.policy.classes?.copyleft).toBe('deny');
    expect(new Map(prefs)).toEqual(before);
    // Both are offered, and what is theirs says so.
    expect(licensePolicyProfiles(state.profiles).map((p) => p.id)).toEqual(['user:ACME licences', 'opened:ACME licences']);
    expect(resolveLicensePolicy('opened:ACME licences', state.profiles)).toMatchObject({ origin: 'opened' });
  });

  it('is used for the session when nothing else was chosen, and is gone at the next start', async () => {
    await ingestBuffers([{ fileName: 'theirs.json', buffer: bytes(POLICY('allow')) }, sbom()]);
    expect(useAppStore.getState().activeLicensePolicyId).toBe('opened:ACME licences');
    expect([...prefs.keys()]).toEqual([]);
    initProfiles();
    expect(useAppStore.getState().profiles).toEqual([]);
    expect(useAppStore.getState().activeLicensePolicyId).toBeNull();
  });

  it('is what VS Code sends from the workspace, alone or not', async () => {
    await ingestPush([{ fileName: 'profile.json', buffer: bytes(POLICY('allow')) }]);
    expect(useAppStore.getState().profiles.map((p) => p.origin)).toEqual(['opened']);
    expect([...prefs.keys()]).toEqual([]);
  });

  it('stores no choice of it, made by hand or not', async () => {
    await ingestBuffers([{ fileName: 'theirs.json', buffer: bytes({ ...POLICY('allow'), checks: PROFILE.checks }) }, sbom()]);
    setActiveLicensePolicy('opened:ACME licences');
    setActiveProfile('opened:ACME licences');
    expect([...prefs.keys()]).toEqual([]);
  });

  it('is still an import when its user chooses the file itself, edited and loaded again', async () => {
    await ingestBuffers([{ fileName: 'mine.json', buffer: bytes(POLICY('allow')) }]);
    await ingestBuffers([{ fileName: 'mine.json', buffer: bytes(POLICY('deny')) }]);
    const state = useAppStore.getState();
    expect(state.profiles).toHaveLength(1);
    expect(resolveLicensePolicy(state.activeLicensePolicyId, state.profiles)).toMatchObject({ origin: 'own', policy: { classes: { copyleft: 'deny' } } });
    expect(storedNames()).toEqual(['ACME licences']);
  });
});

describe('two tabs and one list of profiles', () => {
  const named = (name: string) => ({ ...PROFILE, name });
  const stored = () => (JSON.parse(prefs.get('sbomlens.profiles') ?? '[]') as { name: string }[]).map((p) => p.name);

  beforeEach(() => {
    setHost(fakeHost);
    prefs.clear();
    const { actions } = useAppStore.getState();
    actions.clearAll();
    actions.setProfiles([]);
    actions.setActiveProfileId(null);
    actions.setActiveLicensePolicyId(null);
  });

  it('adds to what is stored now, not to what this tab read at its start', () => {
    initProfiles();
    prefs.set('sbomlens.profiles', JSON.stringify([named('from the other tab')]));
    importProfileText('here.json', JSON.stringify(named('from here')), 'imported');
    expect(stored()).toEqual(['from the other tab', 'from here']);
  });

  it('does not bring back what the other tab removed', () => {
    prefs.set('sbomlens.profiles', JSON.stringify([named('a'), named('b')]));
    initProfiles();
    prefs.set('sbomlens.profiles', JSON.stringify([named('b')]));
    importProfileText('c.json', JSON.stringify(named('c')), 'imported');
    expect(stored()).toEqual(['b', 'c']);
    prefs.set('sbomlens.profiles', JSON.stringify([named('b'), named('c'), named('d')]));
    removeProfile('user:b');
    expect(stored()).toEqual(['c', 'd']);
  });

  it('writes nothing for a profile of the catalog', () => {
    initProfiles();
    prefs.set('sbomlens.profiles', JSON.stringify([named('from the other tab')]));
    importProfileText('catalog', JSON.stringify(named('offered')), 'catalog');
    expect(stored()).toEqual(['from the other tab']);
  });
});
