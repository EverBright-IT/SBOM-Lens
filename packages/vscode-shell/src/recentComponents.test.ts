import { beforeEach, describe, expect, it } from 'vitest';
import { MAX_RECENT_COMPONENTS, recentComponentStore } from './recentComponents';

/**
 * The components last opened from a registry: names only, and a list that is
 * really gone once an entry is removed or the setting is off.
 */

const state = new Map<string, unknown>();
let enabled: boolean;
const store = recentComponentStore(
  {
    get: (key) => state.get(key),
    update: (key, value) => {
      if (value === undefined) state.delete(key);
      else state.set(key, value);
      return Promise.resolve();
    },
  },
  () => enabled,
);
const names = () => store.list().map((entry) => `${entry.registry} ${entry.component}`);

beforeEach(() => {
  state.clear();
  enabled = true;
});

describe('what is remembered', () => {
  it('keeps the newest first, each pair once, and no more than its limit', async () => {
    for (let i = 0; i < MAX_RECENT_COMPONENTS + 2; i++) await store.remember('ghcr.io/acme/ocm', `acme.org/app-${i}`);
    expect(names()).toHaveLength(MAX_RECENT_COMPONENTS);
    expect(names()[0]).toBe('ghcr.io/acme/ocm acme.org/app-6');

    await store.remember('ghcr.io/acme/ocm', 'acme.org/app-3');
    await store.remember('quay.io/acme', 'acme.org/app-3');
    expect(names().slice(0, 2)).toEqual(['quay.io/acme acme.org/app-3', 'ghcr.io/acme/ocm acme.org/app-3']);
    expect(new Set(names()).size).toBe(MAX_RECENT_COMPONENTS);
  });

  it('writes one registry one way', async () => {
    for (const registry of ['ghcr.io/acme/ocm', 'GHCR.io/acme/ocm/', 'oci://ghcr.io/acme/ocm', ' https://ghcr.io/acme/ocm// ']) {
      await store.remember(registry, ' acme.org/app ');
    }
    expect(names()).toEqual(['ghcr.io/acme/ocm acme.org/app']);
    await store.remember('localhost:5001', 'acme.org/app');
    expect(names()[0]).toBe('localhost:5001 acme.org/app');
  });

  it('keeps nothing that is more than a host, a path and a name', async () => {
    for (const registry of [
      'user:token@ghcr.io/acme',
      'token@ghcr.io',
      'https://user:token@ghcr.io/acme',
      'ghcr.io/acme?token=abc',
      'ghcr.io/acme#part',
      'http://ghcr.io/acme',
      'ghcr.io/../acme',
      'ghcr.io/$(gear)',
      'ghcr.io/a b',
      '',
      `ghcr.io/${'a'.repeat(600)}`,
    ]) {
      await store.remember(registry, 'acme.org/app');
    }
    for (const component of ['', 'acme.org/app?x=1', 'acme.org/app@1.0', 'acme.org/$(gear)', '../app', `acme.org/${'a'.repeat(600)}`]) {
      await store.remember('ghcr.io/acme', component);
    }
    expect(state.size).toBe(0);
  });

  it('checks a stored list again before it offers it', () => {
    const good = { registry: 'ghcr.io/acme', component: 'acme.org/app' };
    for (const stored of ['text', 7, {}, null]) {
      state.set('registry.recentComponents', stored);
      expect(store.list()).toEqual([]);
    }
    state.set('registry.recentComponents', [null, 'x', { registry: 'u:p@ghcr.io', component: 'acme.org/app' }, good, good, { registry: 'ghcr.io' }]);
    expect(store.list()).toEqual([good]);
  });
});

describe('what is forgotten', () => {
  it('drops a single entry', async () => {
    await store.remember('ghcr.io/acme', 'acme.org/a');
    await store.remember('ghcr.io/acme', 'acme.org/b');
    await store.forget({ registry: 'ghcr.io/acme', component: 'acme.org/b' });
    expect(names()).toEqual(['ghcr.io/acme acme.org/a']);
    await store.forget({ registry: 'ghcr.io/acme', component: 'acme.org/a' });
    expect(state.size).toBe(0);
  });

  it('offers and stores nothing while the setting is off, and drops what was stored', async () => {
    await store.remember('ghcr.io/acme', 'acme.org/a');
    enabled = false;
    expect(store.list()).toEqual([]);
    await store.applySetting();
    expect(state.size).toBe(0);
    await store.remember('ghcr.io/acme', 'acme.org/b');
    expect(state.size).toBe(0);

    enabled = true;
    await store.applySetting();
    expect(store.list()).toEqual([]);
  });

  it('touches the stored list only when the setting is off', async () => {
    await store.remember('ghcr.io/acme', 'acme.org/a');
    await store.applySetting();
    expect(names()).toEqual(['ghcr.io/acme acme.org/a']);
  });
});

it('stays out of the namespace whose values are written into the webview page', async () => {
  await store.remember('ghcr.io/acme', 'acme.org/a');
  expect([...state.keys()].some((key) => key.startsWith('ocmlens.'))).toBe(false);
});
