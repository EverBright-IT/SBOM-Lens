import { readFileSync } from 'node:fs';
import type { HostToWebviewMessage, WebviewToHostMessage } from '@sbomlens/vscode-shell/protocol';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { addTrustedKey, loadTrustedKeys, removeTrustedKey } from './trustedKeys';

/**
 * Pinned keys in VS Code. A page VS Code loads again, after its tab was
 * hidden, comes from the same HTML and so starts with the keys of the first
 * open; the extension sends the stored ones ahead of any file.
 */

const STORE = 'ocmlens.trustedKeys';
const page = vi.hoisted(() => {
  const target = new EventTarget();
  Object.assign(globalThis, { window: target });
  return { target, sent: [] as WebviewToHostMessage[] };
});

vi.mock('../host', async () => {
  const { createVscodeHost } = await import('../host/vscode');
  return { host: createVscodeHost({ postMessage: (m) => void page.sent.push(m) }) };
});

const pem = readFileSync(
  new URL('../../../../packages/core/fixtures/ocm/keys/test-rsa.pub.pem', import.meta.url),
  'utf8',
);
const stored = (...labels: string[]) => JSON.stringify(labels.map((label) => ({ label, pem })));
const extensionSays = (data: HostToWebviewMessage) =>
  page.target.dispatchEvent(Object.assign(new Event('message'), { data }));
const labels = () => loadTrustedKeys().map((k) => k.label);
const lastStored = () => {
  const last = page.sent.filter((m) => m.type === 'persistPref').at(-1);
  return (JSON.parse(last!.value) as { label: string }[]).map((k) => k.label);
};

beforeEach(() => {
  page.sent.length = 0;
  extensionSays({ type: 'prefs', prefs: { [STORE]: '[]' }, complete: true });
});

describe('pinned keys in VS Code', () => {
  it('are the stored ones once the page was loaded again', () => {
    expect(labels()).toEqual([]);
    extensionSays({ type: 'prefs', prefs: { [STORE]: stored('ecme') }, complete: true });
    expect(labels()).toEqual(['ecme']);
  });

  it('keep a key pinned in the meantime when the next one is pinned', () => {
    extensionSays({ type: 'prefs', prefs: { [STORE]: stored('ecme') }, complete: true });
    expect(addTrustedKey('acme', pem)).toEqual({ ok: true });
    expect(lastStored()).toEqual(['ecme', 'acme']);
  });

  it('keep what another tab pinned when this one removes a key', () => {
    addTrustedKey('ecme', pem);
    extensionSays({ type: 'prefs', prefs: { [STORE]: stored('ecme', 'from another tab') } });
    removeTrustedKey('ecme');
    expect(lastStored()).toEqual(['from another tab']);
  });
});
