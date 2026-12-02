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
    const posted: { type: string; files?: { fileName: string }[] }[] = [];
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
      registerCustomEditorProvider: () => ({ dispose() {} }),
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
          return uri.path.endsWith('/index.html')
            ? Promise.resolve(new TextEncoder().encode('<html><head></head><body></body></html>'))
            : Promise.reject(new Error('no such file'));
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
  return { vscode, state, Uri };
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

