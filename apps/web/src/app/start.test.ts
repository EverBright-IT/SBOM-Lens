import { PROFILE_SCHEMA_V8 } from '@sbomlens/core';
import { PREFS_GLOBAL, type HostToWebviewMessage, type WebviewToHostMessage } from '@sbomlens/vscode-shell/protocol';
import { beforeEach, describe, expect, it } from 'vitest';
import { setHost } from '../host/adapter';
import { createVscodeHost } from '../host/vscodeHost';
import { startApp } from './start';
import { useAppStore } from './store';

const PROFILES = 'sbomlens.profiles';
const policy = (name: string) => ({
  schema: PROFILE_SCHEMA_V8,
  name,
  licensePolicy: { classes: { permissive: 'allow' } },
});

/**
 * The page VS Code loads again when a hidden tab is shown: same HTML, so the
 * preferences in it are those of the first open.
 */
describe('the start of the VS Code page', () => {
  let page: EventTarget;
  let sent: WebviewToHostMessage[];
  let renders: number;
  const tell = (data: HostToWebviewMessage) => page.dispatchEvent(Object.assign(new Event('message'), { data }));

  beforeEach(() => {
    page = new EventTarget();
    sent = [];
    renders = 0;
    Object.assign(globalThis, { window: page, [PREFS_GLOBAL]: {} });
    useAppStore.getState().actions.clearAll();
    useAppStore.getState().actions.setProfiles([]);
    setHost(createVscodeHost({ postMessage: (m) => void sent.push(m) }));
    startApp(() => renders++);
  });

  it('asks for the stored preferences and waits for them', () => {
    expect(sent).toEqual([{ type: 'ready' }]);
    expect(renders).toBe(0);
    tell({ type: 'prefs', prefs: { [PROFILES]: JSON.stringify([policy('Mine')]) }, complete: true });
    expect(renders).toBe(1);
    expect(useAppStore.getState().profiles.map((p) => p.profile.name)).toEqual(['Mine']);
  });

  it('keeps an imported profile, and what is stored, when the workspace brings one of its own', async () => {
    tell({ type: 'prefs', prefs: { [PROFILES]: JSON.stringify([policy('Mine')]) }, complete: true });
    const bytes = new TextEncoder().encode(JSON.stringify(policy('Workspace')));
    tell({ type: 'ingestFiles', files: [{ fileName: 'profile.json', bytes }] });
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(useAppStore.getState().profiles.map((p) => p.id)).toEqual(['user:Mine', 'opened:Workspace']);
    // The workspace's profile holds for this page; what is stored stays as it is.
    expect(sent.filter((m) => m.type === 'persistPref')).toEqual([]);
  });

  it('does not start on what another tab changed', () => {
    tell({ type: 'prefs', prefs: { 'sbomlens.theme': 'dark' } });
    expect(renders).toBe(0);
  });
});
