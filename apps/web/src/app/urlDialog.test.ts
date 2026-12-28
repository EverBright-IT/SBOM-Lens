import { PROFILE_SCHEMA_V8 } from '@sbomlens/core';
import { beforeEach, describe, expect, it } from 'vitest';
import type { FetchDocumentResult, HostAdapter } from '../host/adapter';
import { setHost } from '../host/adapter';
import { readRecentSources } from './recentSources';
import { useAppStore } from './store';
import { rememberToken, tokenForUrl } from './tokens';
import { NO_AUTH, originOf, storedAuth, submitAddress } from './urlDialog';

/**
 * The From URL dialog without its markup: whose token goes where, what
 * giving up means, and whose word imports a profile.
 */

const prefs = new Map<string, string>();
const secrets = new Map<string, string>();
let sent: { url: string; headers: Record<string, string> }[] = [];
let answer: (url: string) => Promise<FetchDocumentResult>;

const fakeHost: HostAdapter = {
  kind: 'web',
  caps: { catalog: false },
  fetchDocument: (url, headers = {}) => {
    sent.push({ url, headers });
    return answer(url);
  },
  readPref: (key) => prefs.get(key) ?? null,
  persistPref: (key, value) => void prefs.set(key, value),
  secretGet: async (key) => secrets.get(key) ?? null,
  secretSet: async (key, value) => void (value === null ? secrets.delete(key) : secrets.set(key, value)),
  exportFile: () => {},
  openExternal: () => {},
  createWorker: () => {
    throw new Error('no document is parsed here');
  },
  onIngestMessage: () => {},
};

const HOME = 'https://gitlab.example/a.spdx.json';
const OTHER = 'https://other.example/b.spdx.json';
const policy = { schema: PROFILE_SCHEMA_V8, name: 'ACME licences', licensePolicy: { classes: { copyleft: 'allow' } } };
const bytes = (value: unknown) => new TextEncoder().encode(JSON.stringify(value)).buffer as ArrayBuffer;
const live = () => ({ signal: new AbortController().signal });
const refuse = async (): Promise<FetchDocumentResult> => ({ ok: false, status: 404, statusText: 'Not Found' });

beforeEach(() => {
  setHost(fakeHost);
  prefs.clear();
  secrets.clear();
  sent = [];
  answer = refuse;
  const { actions } = useAppStore.getState();
  actions.clearAll();
  actions.setProfiles([]);
  actions.setActiveProfileId(null);
  actions.setActiveLicensePolicyId(null);
});

describe('whose token goes where', () => {
  it('fills in the token of the origin in the field, and no other', async () => {
    await rememberToken(HOME, { scheme: 'private-token', value: 'dummy' });
    expect(await storedAuth(HOME)).toEqual({ scheme: 'private-token', token: 'dummy', typed: false });
    expect(await storedAuth(originOf(HOME)!)).toMatchObject({ token: 'dummy' });
    for (const address of [OTHER, 'http://gitlab.example/a', 'https://gitlab.example:8443/a', 'https://gitlab.exampl', 'not an address', '']) {
      expect(await storedAuth(address), address).toEqual(NO_AUTH);
    }
  });

  it('sends a filled-in token to its own origin only, whatever the fields still show', async () => {
    await rememberToken(HOME, { scheme: 'private-token', value: 'dummy' });
    const shown = await storedAuth(HOME);
    await submitAddress(HOME, shown, live());
    await submitAddress(OTHER, shown, live());
    expect(sent).toEqual([
      { url: HOME, headers: { 'PRIVATE-TOKEN': 'dummy' } },
      { url: OTHER, headers: {} },
    ]);
    expect(await tokenForUrl(OTHER)).toBeUndefined();
    expect(await tokenForUrl(HOME)).toEqual({ scheme: 'private-token', value: 'dummy' });
  });

  it('stores a typed token for the address it is sent with, and forgets one on a chosen None', async () => {
    await submitAddress(OTHER, { scheme: 'bearer', token: 'typed', typed: true }, live());
    expect(sent.at(-1)).toEqual({ url: OTHER, headers: { Authorization: 'Bearer typed' } });
    await submitAddress(OTHER, { scheme: 'none', token: '', typed: true }, live());
    expect(sent.at(-1)).toEqual({ url: OTHER, headers: {} });
    expect(await tokenForUrl(OTHER)).toBeUndefined();
  });

  it('keeps the stored token when nobody touched the fields', async () => {
    await rememberToken(HOME, { scheme: 'bearer', value: 'dummy' });
    await submitAddress(HOME, NO_AUTH, live());
    expect(sent.at(-1)!.headers).toEqual({ Authorization: 'Bearer dummy' });
    expect(await tokenForUrl(HOME)).toEqual({ scheme: 'bearer', value: 'dummy' });
  });
});

describe('giving a load up', () => {
  it('drops an answer that arrives afterwards: no import, no choice, no address', async () => {
    let release!: (r: FetchDocumentResult) => void;
    answer = () => new Promise((resolve) => (release = resolve));
    const controller = new AbortController();
    const loading = submitAddress(OTHER, NO_AUTH, { signal: controller.signal });
    await new Promise((resolve) => setTimeout(resolve, 0));
    controller.abort();
    release({ ok: true, bytes: bytes(policy) });
    expect((await loading).ok).toBe(false);
    expect(useAppStore.getState().profiles).toEqual([]);
    expect(useAppStore.getState().activeLicensePolicyId).toBeNull();
    expect(readRecentSources().addresses).toEqual([]);
    expect(useAppStore.getState().parsing.active).toBe(0);
  });
});

describe('whose word imports a profile', () => {
  beforeEach(() => {
    answer = async () => ({ ok: true, bytes: bytes(policy) });
  });

  it('imports it from an address its reader sent', async () => {
    expect((await submitAddress(OTHER, NO_AUTH, live())).ok).toBe(true);
    expect(useAppStore.getState().activeLicensePolicyId).toBe('user:ACME licences');
  });

  it('does not import from the origin a link named, but does once another one is typed', async () => {
    const linkAddress = 'https://link.example/doc';
    for (const address of [linkAddress, 'https://link.example/other']) {
      expect((await submitAddress(address, NO_AUTH, { ...live(), linkAddress })).ok, address).toBe(false);
    }
    expect(useAppStore.getState().profiles).toEqual([]);
    expect((await submitAddress(OTHER, NO_AUTH, { ...live(), linkAddress })).ok).toBe(true);
  });

  it('does not import from the list, where the server may answer differently than last time, and says how to', async () => {
    const result = await submitAddress(OTHER, NO_AUTH, { ...live(), picked: true });
    expect(result).toMatchObject({ ok: false, message: 'This address answers with a compliance profile. Fetch imports it.' });
    expect(useAppStore.getState().profiles).toEqual([]);
  });
});
