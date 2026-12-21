import { beforeEach, describe, expect, it, vi } from 'vitest';
import type * as vscodeTypes from 'vscode';
import { activateLens } from './shell';
import type { LensShellConfig } from './shell';

/**
 * The shell against a stand-in for the `vscode` module: one shared panel is
 * reused for every multi-document surface, and reuse must replace what the
 * panel serves, never add to it.
 */

const fake = vi.hoisted(() => {
  class Uri {
    constructor(readonly path: string) {}
    static file(path: string) {
      return new Uri(path);
    }
    static parse(value: string) {
      return new Uri(value);
    }
    static joinPath(base: Uri, ...segments: string[]) {
      return new Uri([base.path.replace(/\/$/, ''), ...segments].join('/'));
    }
    toString() {
      return `fake://${this.path}`;
    }
  }

  type Listener = (message: unknown) => void;
  const makePanel = (title: string) => {
    const listeners = new Set<Listener>();
    const onDispose: (() => void)[] = [];
    const posted: { type: string; files?: { fileName: string }[]; prefs?: Record<string, string>; complete?: true }[] = [];
    return {
      title,
      reveal() {},
      onDidDispose(callback: () => void) {
        onDispose.push(callback);
        return { dispose() {} };
      },
      webview: {
        options: {},
        html: '',
        cspSource: 'fake-csp',
        asWebviewUri: (uri: Uri) => uri,
        postMessage(message: { type: string }) {
          posted.push(message);
          return Promise.resolve(true);
        },
        onDidReceiveMessage(listener: Listener, _thisArg?: unknown, disposables?: { dispose(): void }[]) {
          listeners.add(listener);
          const disposable = { dispose: () => void listeners.delete(listener) };
          disposables?.push(disposable);
          return disposable;
        },
      },
      // Handles for the test.
      receive(message: unknown) {
        for (const listener of [...listeners]) listener(message);
      },
      listenerCount: () => listeners.size,
      posted,
      close() {
        for (const callback of onDispose) callback();
      },
    };
  };

  const state = {
    panels: [] as ReturnType<typeof makePanel>[],
    workspaceFolders: undefined as { uri: Uri }[] | undefined,
    /** Answers `fs.stat`; a test may swap it to hold a read open. */
    stat: (() => Promise.reject(new Error('no such file'))) as (uri: Uri) => Promise<{ size: number }>,
    saveDialogs: [] as { defaultUri: Uri }[],
    /** When set, reading the page the webview shows fails once. */
    failPageRead: false,
    /** Files a custom editor can open, by path. */
    files: new Map<string, Uint8Array>(),
    editorProvider: undefined as { resolveCustomEditor(document: unknown, panel: unknown): Promise<void> } | undefined,
  };

  const vscode = {
    Uri,
    ViewColumn: { Active: 1 },
    ProgressLocation: { Notification: 15 },
    RelativePattern: class {},
    window: {
      createWebviewPanel(_viewType: string, title: string) {
        const panel = makePanel(title);
        state.panels.push(panel);
        return panel;
      },
      withProgress: (_options: unknown, task: () => Promise<void>) => task(),
      showInformationMessage: () => Promise.resolve(undefined),
      showSaveDialog(options: { defaultUri: Uri }) {
        state.saveDialogs.push(options);
        return Promise.resolve(undefined);
      },
      registerCustomEditorProvider(_viewType: string, provider: NonNullable<typeof state.editorProvider>) {
        state.editorProvider = provider;
        return { dispose() {} };
      },
      tabGroups: { activeTabGroup: { activeTab: undefined } },
      activeTextEditor: undefined,
    },
    workspace: {
      get workspaceFolders() {
        return state.workspaceFolders;
      },
      fs: {
        stat: (uri: Uri) => state.stat(uri),
        readFile: (uri: Uri) => {
          if (uri.path.endsWith('/index.html') && state.failPageRead) {
            state.failPageRead = false;
            return Promise.reject(new Error('page unreadable'));
          }
          if (uri.path.endsWith('/index.html'))
            return Promise.resolve(new TextEncoder().encode('<html><head></head><body></body></html>'));
          const bytes = state.files.get(uri.path);
          return bytes ? Promise.resolve(bytes) : Promise.reject(new Error('no such file'));
        },
        writeFile: () => Promise.resolve(),
      },
      findFiles: () => Promise.resolve([]),
    },
    commands: {
      registerCommand: () => ({ dispose() {} }),
      executeCommand: () => Promise.resolve(undefined),
    },
    env: { openExternal: () => Promise.resolve(true) },
  };
  return { vscode, state, Uri, makePanel };
});

vi.mock('vscode', () => fake.vscode);

const config: LensShellConfig = {
  viewType: 'lens.viewer',
  commandPrefix: 'lens',
  displayName: 'Lens',
  fileGlob: '**/*.spdx.json',
  filesNoun: 'files',
  prefPrefix: 'lens.',
  defaultFileName: 'document',
};

function extensionContext(): vscodeTypes.ExtensionContext {
  return {
    subscriptions: [],
    extensionUri: fake.Uri.file('/extension'),
    globalState: { keys: () => [], get: () => undefined, update: () => Promise.resolve() },
    secrets: {
      get: () => Promise.resolve(undefined),
      store: () => Promise.resolve(),
      delete: () => Promise.resolve(),
    },
  } as unknown as vscodeTypes.ExtensionContext;
}

const file = (fileName: string) => ({ fileName, bytes: new Uint8Array([1, 2, 3]) });
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
const ingested = (panel: (typeof fake.state.panels)[number]) =>
  panel.posted.filter((m) => m.type === 'ingestFiles').map((m) => m.files!.map((f) => f.fileName));

beforeEach(() => {
  fake.state.panels.length = 0;
  fake.state.workspaceFolders = undefined;
  fake.state.stat = () => Promise.reject(new Error('no such file'));
  fake.state.saveDialogs.length = 0;
  fake.state.failPageRead = false;
  fake.state.files.clear();
});

describe('the shared panel, reused', () => {
  it('answers the next ready once, with the files of the last open only', async () => {
    const api = activateLens(extensionContext(), config);
    await api.openFiles([file('old.ctf')], 'Lens: old');
    await api.openFiles([file('new.ctf')], 'Lens: new');
    expect(fake.state.panels).toHaveLength(1);
    const panel = fake.state.panels[0]!;
    expect(panel.listenerCount()).toBe(1);

    panel.receive({ type: 'ready' });
    await settle();
    expect(ingested(panel)).toEqual([['new.ctf']]);
  });

  it('drops what an earlier open was still reading when the panel moved on', async () => {
    // With a profile directory the ready handler waits for the workspace
    // before it pushes: hold that read open across the second open.
    const release: (() => void)[] = [];
    fake.state.workspaceFolders = [{ uri: fake.Uri.file('/workspace') }];
    fake.state.stat = () =>
      new Promise((_resolve, reject) => release.push(() => reject(new Error('no profile here'))));
    const api = activateLens(extensionContext(), { ...config, profileDir: '.lens' });

    await api.openFiles([file('old.ctf')], 'Lens: old');
    const panel = fake.state.panels[0]!;
    panel.receive({ type: 'ready' });
    await settle();
    await api.openFiles([file('new.ctf')], 'Lens: new');
    for (const done of release.splice(0)) done();
    await settle();
    expect(ingested(panel)).toEqual([]);

    panel.receive({ type: 'ready' });
    await settle();
    for (const done of release.splice(0)) done();
    await settle();
    expect(ingested(panel)).toEqual([['new.ctf']]);
  });

  it('keeps serving what it shows when the next open fails before it replaces the page', async () => {
    const api = activateLens(extensionContext(), config);
    await api.openFiles([file('shown.ctf')], 'Lens: shown');
    const panel = fake.state.panels[0]!;
    const shownPage = panel.webview.html;

    fake.state.failPageRead = true;
    await expect(api.openFiles([file('lost.ctf')], 'Lens: lost')).rejects.toThrow('page unreadable');
    expect(panel.webview.html).toBe(shownPage);
    expect(panel.listenerCount()).toBe(1);

    panel.receive({ type: 'ready' });
    await settle();
    expect(ingested(panel)).toEqual([['shown.ctf']]);
  });

  it('does not touch a panel that was closed while an open was still reading', async () => {
    const release: (() => void)[] = [];
    fake.state.workspaceFolders = [{ uri: fake.Uri.file('/workspace') }];
    fake.state.stat = () =>
      new Promise((_resolve, reject) => release.push(() => reject(new Error('no profile here'))));
    const api = activateLens(extensionContext(), { ...config, profileDir: '.lens' });
    await api.openFiles([file('a.ctf')], 'Lens: a');
    const panel = fake.state.panels[0]!;
    panel.receive({ type: 'ready' });
    await settle();
    panel.close();
    for (const done of release.splice(0)) done();
    await settle();
    expect(ingested(panel)).toEqual([]);
  });

  it('keeps no listener of a closed panel and none in the extension subscriptions', async () => {
    const context = extensionContext();
    const api = activateLens(context, config);
    const registered = context.subscriptions.length;
    await api.openFiles([file('a.ctf')], 'Lens: a');
    await api.openFiles([file('b.ctf')], 'Lens: b');
    expect(context.subscriptions).toHaveLength(registered);

    const panel = fake.state.panels[0]!;
    panel.close();
    expect(panel.listenerCount()).toBe(0);
    await api.openFiles([file('c.ctf')], 'Lens: c');
    expect(fake.state.panels).toHaveLength(2);
    expect(fake.state.panels[1]!.listenerCount()).toBe(1);
  });
});

describe('the save dialog', () => {
  async function suggestedPath(fileName: string, message: 'exportFile' | 'exportBytes' = 'exportFile') {
    fake.state.workspaceFolders = [{ uri: fake.Uri.file('/workspace') }];
    const api = activateLens(extensionContext(), config);
    await api.openFiles([file('a.ctf')], 'Lens: a');
    const panel = fake.state.panels[0]!;
    panel.receive(
      message === 'exportFile'
        ? { type: 'exportFile', fileName, text: 'x' }
        : { type: 'exportBytes', fileName, bytes: new Uint8Array([1]) },
    );
    await settle();
    expect(fake.state.saveDialogs).toHaveLength(1);
    return fake.state.saveDialogs[0]!.defaultUri.path;
  }

  it.each([
    ['../../.bashrc', '/workspace/bashrc'],
    ['.vscode/settings.json', '/workspace/settings.json'],
    ['..\\..\\AppData\\run.cmd', '/workspace/run.cmd'],
    ['report.md', '/workspace/report.md'],
  ])('suggests %s inside the workspace folder, as a plain file name', async (fileName, expected) => {
    expect(await suggestedPath(fileName)).toBe(expected);
  });

  it('does the same for binary exports and falls back when nothing is left of the name', async () => {
    expect(await suggestedPath('../..', 'exportBytes')).toBe('/workspace/document');
  });
});


describe('stored preferences', () => {
  /** A context whose state outlives the pages, as the editor's does. */
  function contextWithState(stored: Map<string, string>) {
    const context = extensionContext();
    return {
      ...context,
      globalState: {
        keys: () => [...stored.keys()],
        get: (key: string) => stored.get(key),
        update: (key: string, value: string) => {
          stored.set(key, value);
          return Promise.resolve();
        },
      },
    } as unknown as vscodeTypes.ExtensionContext;
  }
  const prefsSent = (panel: (typeof fake.state.panels)[number]) =>
    panel.posted.filter((m) => m.type === 'prefs').map((m) => m.prefs);

  async function openEditor(path: string) {
    fake.state.files.set(path, new Uint8Array([1]));
    fake.state.stat = () => Promise.resolve({ size: 1 });
    const panel = fake.makePanel(path);
    await fake.state.editorProvider!.resolveCustomEditor({ uri: fake.Uri.file(path) }, panel);
    return panel;
  }

  it('reach a page that loads again as they are now, before its files', async () => {
    // VS Code drops a hidden page and loads it again from the same HTML, with
    // the preferences of the first open written into it.
    const stored = new Map([['lens.list', 'old'], ['other.secret', 'x']]);
    const api = activateLens(contextWithState(stored), config);
    await api.openFiles([file('a.spdx.json')], 'Lens: a');
    const panel = fake.state.panels[0]!;
    panel.receive({ type: 'ready' });
    await settle();
    panel.receive({ type: 'persistPref', key: 'lens.list', value: 'cleared' });
    await settle();

    panel.posted.length = 0;
    panel.receive({ type: 'ready' });
    await settle();
    expect(prefsSent(panel)).toEqual([{ 'lens.list': 'cleared' }]);
    expect(panel.posted.map((m) => m.type)).toEqual(['prefs', 'ingestFiles']);
    expect(panel.posted[0]!.complete).toBe(true);
  });

  it('reach every other open page when one changes them', async () => {
    const stored = new Map([['lens.list', 'old']]);
    const api = activateLens(contextWithState(stored), config);
    await api.openFiles([file('a.spdx.json')], 'Lens: a');
    const shared = fake.state.panels[0]!;
    const editor = await openEditor('/workspace/b.spdx.json');
    const closed = await openEditor('/workspace/c.spdx.json');
    closed.close();

    shared.receive({ type: 'persistPref', key: 'lens.list', value: 'cleared' });
    await settle();
    expect(stored.get('lens.list')).toBe('cleared');
    expect(prefsSent(editor)).toEqual([{ 'lens.list': 'cleared' }]);
    expect(editor.posted.some((m) => m.complete)).toBe(false);
    expect(prefsSent(shared)).toEqual([]);
    expect(prefsSent(closed)).toEqual([]);
  });

  it('stay inside their own namespace', async () => {
    const stored = new Map<string, string>();
    const api = activateLens(contextWithState(stored), config);
    await api.openFiles([file('a.spdx.json')], 'Lens: a');
    const editor = await openEditor('/workspace/b.spdx.json');
    fake.state.panels[0]!.receive({ type: 'persistPref', key: 'other.key', value: 'x' });
    await settle();
    expect(prefsSent(editor)).toEqual([]);
  });
});
