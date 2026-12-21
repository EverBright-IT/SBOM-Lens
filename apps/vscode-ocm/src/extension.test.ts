import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type * as vscodeTypes from 'vscode';
import { activate } from './extension';

/**
 * "Open component version from registry..." against a stand-in for the
 * `vscode` module: which questions it asks, and what it offers from before.
 */

const fake = vi.hoisted(() => {
  interface Item {
    label: string;
    description?: string;
    buttons?: unknown[];
  }
  class Uri {
    constructor(readonly path: string) {}
    static file = (path: string) => new Uri(path);
    static parse = (value: string) => new Uri(value);
    static joinPath = (base: Uri, ...segments: string[]) => new Uri([base.path, ...segments].join('/'));
  }
  const state = {
    stored: new Map<string, unknown>(),
    settings: new Map<string, unknown>(),
    commands: new Map<string, () => unknown>(),
    onConfiguration: [] as ((event: { affectsConfiguration(key: string): boolean }) => void)[],
    /** Answers to the input boxes, in order; a missing one dismisses the box. */
    answers: [] as string[],
    asked: [] as string[],
    errors: [] as string[],
    /** What the list of components used before showed, each time it was filled. */
    offered: [] as Item[][],
    /** Acts on an open list; without one it is dismissed. */
    onList: undefined as ((list: QuickPick) => void | Promise<void>) | undefined,
  };
  class QuickPick {
    title = '';
    placeholder = '';
    matchOnDescription = false;
    selectedItems: Item[] = [];
    private shown: Item[] = [];
    private accept: () => void = () => {};
    private hidden: () => void = () => {};
    private button: (event: { item: Item }) => unknown = () => {};
    get items() {
      return this.shown;
    }
    set items(items: Item[]) {
      this.shown = items;
      state.offered.push(items);
    }
    onDidAccept = (callback: () => void) => ((this.accept = callback), { dispose() {} });
    onDidHide = (callback: () => void) => ((this.hidden = callback), { dispose() {} });
    onDidTriggerItemButton = (callback: (event: { item: Item }) => unknown) => ((this.button = callback), { dispose() {} });
    show() {
      void (async () => {
        await state.onList?.(this);
        this.hide();
      })();
    }
    hide() {
      this.hidden();
      this.hidden = () => {};
    }
    dispose() {}
    // Handles for the test.
    pick(label: string) {
      this.selectedItems = this.shown.filter((item) => item.label === label);
      this.accept();
    }
    async remove(label: string) {
      await this.button({ item: this.shown.find((item) => item.label === label)! });
    }
  }
  const vscode = {
    Uri,
    ThemeIcon: class {
      constructor(readonly id: string) {}
    },
    ViewColumn: { Active: 1 },
    ProgressLocation: { Notification: 15 },
    FileType: { File: 1 },
    window: {
      createQuickPick: () => new QuickPick(),
      // The version list: dismissed, which ends the command.
      showQuickPick: () => Promise.resolve(undefined),
      showInputBox(options: { title: string }) {
        state.asked.push(options.title);
        return Promise.resolve(state.answers.shift());
      },
      withProgress: (_options: unknown, task: () => Promise<unknown>) => task(),
      showErrorMessage(message: string) {
        state.errors.push(message);
        return Promise.resolve(undefined);
      },
      showInformationMessage: () => Promise.resolve(undefined),
      registerUriHandler: () => ({ dispose() {} }),
      registerCustomEditorProvider: () => ({ dispose() {} }),
    },
    workspace: {
      getConfiguration: (section: string) => ({
        get: (key: string, fallback?: unknown) => state.settings.get(`${section}.${key}`) ?? fallback,
      }),
      onDidChangeConfiguration(callback: (typeof state.onConfiguration)[number]) {
        state.onConfiguration.push(callback);
        return { dispose() {} };
      },
    },
    commands: {
      registerCommand(id: string, run: () => unknown) {
        state.commands.set(id, run);
        return { dispose() {} };
      },
    },
  };
  return { vscode, state };
});

vi.mock('vscode', () => fake.vscode);

const { state } = fake;
const requested: string[] = [];
const realFetch = globalThis.fetch;
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

function start(): void {
  activate({
    subscriptions: [],
    globalState: {
      keys: () => [...state.stored.keys()],
      get: (key: string) => state.stored.get(key),
      update(key: string, value: unknown) {
        if (value === undefined) state.stored.delete(key);
        else state.stored.set(key, value);
        return Promise.resolve();
      },
    },
    secrets: { get: () => Promise.resolve(undefined) },
  } as unknown as vscodeTypes.ExtensionContext);
}

async function run(answers: string[] = [], onList?: typeof state.onList): Promise<void> {
  state.answers = answers;
  state.asked = [];
  state.offered = [];
  state.onList = onList;
  requested.length = 0;
  state.commands.get('ocmlens.openFromRegistry')!();
  for (let i = 0; i < 8; i++) await settle();
}

const setting = (key: string, value: unknown) => {
  state.settings.set(key, value);
  for (const callback of state.onConfiguration) callback({ affectsConfiguration: (asked) => asked === key });
};

const REGISTRY = 'ghcr.io/acme/ocm';
const TAGS = (component: string) => `https://ghcr.io/v2/acme/ocm/component-descriptors/${component}/tags/list`;
const OTHER = 'Other component...';

beforeEach(() => {
  state.stored.clear();
  state.settings.clear();
  state.onConfiguration.length = 0;
  state.errors.length = 0;
  globalThis.fetch = ((url: string) => {
    requested.push(String(url));
    return Promise.resolve(
      String(url).includes('/gone/')
        ? new Response('{}', { status: 404 })
        : new Response(JSON.stringify({ tags: ['1.0.0', '1.1.0'] }), { status: 200 }),
    );
  }) as typeof fetch;
  start();
});
afterEach(() => {
  globalThis.fetch = realFetch;
});

describe('Open component version from registry', () => {
  it('asks for both the first time and offers the pair the next time', async () => {
    await run([REGISTRY, 'acme.org/app']);
    expect(state.offered).toEqual([]);
    expect(state.asked).toEqual(['OCM registry', 'Component name']);
    expect(requested).toEqual([TAGS('acme.org/app')]);

    await run([], (list) => list.pick('acme.org/app'));
    expect(state.offered[0]!.map((item) => [item.label, item.description])).toEqual([
      ['acme.org/app', REGISTRY],
      [OTHER, undefined],
    ]);
    expect(state.asked).toEqual([]);
    expect(requested).toEqual([TAGS('acme.org/app')]);
  });

  it('leads from the list to the questions of before', async () => {
    await run([REGISTRY, 'acme.org/app']);
    await run([REGISTRY, 'acme.org/db'], (list) => list.pick(OTHER));
    expect(state.asked).toEqual(['OCM registry', 'Component name']);
    expect(requested).toEqual([TAGS('acme.org/db')]);

    await run();
    expect(state.offered[0]!.map((item) => item.label)).toEqual(['acme.org/db', 'acme.org/app', OTHER]);
  });

  it('does nothing more when the list is dismissed', async () => {
    await run([REGISTRY, 'acme.org/app']);
    await run([REGISTRY, 'acme.org/db']);
    expect(state.offered).toHaveLength(1);
    expect(state.asked).toEqual([]);
    expect(requested).toEqual([]);
  });

  it('remembers no component whose versions could not be listed', async () => {
    await run([REGISTRY, 'acme.org/gone/app']);
    expect(state.errors).toHaveLength(1);
    expect(state.stored.size).toBe(0);
  });

  it('removes an entry from the list while the list stays open', async () => {
    await run([REGISTRY, 'acme.org/app']);
    await run([REGISTRY, 'acme.org/db'], (list) => list.pick(OTHER));
    await run([], (list) => list.remove('acme.org/db'));
    expect(state.offered.map((items) => items.map((item) => item.label))).toEqual([
      ['acme.org/db', 'acme.org/app', OTHER],
      ['acme.org/app', OTHER],
    ]);
    expect(JSON.stringify([...state.stored.values()])).not.toContain('acme.org/db');
    // The entries can be removed, the way to the questions cannot.
    expect(state.offered[0]!.map((item) => item.buttons?.length ?? 0)).toEqual([1, 1, 0]);
  });

  it('offers and keeps nothing once the setting is off', async () => {
    await run([REGISTRY, 'acme.org/app']);
    expect(state.stored.size).toBe(1);
    setting('ocmlens.rememberComponents', false);
    await settle();
    expect(state.stored.size).toBe(0);

    await run([REGISTRY, 'acme.org/app']);
    expect(state.offered).toEqual([]);
    expect(state.asked).toEqual(['OCM registry', 'Component name']);
    expect(state.stored.size).toBe(0);
  });

  it('drops a list whose setting was turned off while the extension did not run', async () => {
    await run([REGISTRY, 'acme.org/app']);
    expect(state.stored.size).toBe(1);
    state.settings.set('ocmlens.rememberComponents', false);
    start();
    await settle();
    expect(state.stored.size).toBe(0);
  });
});
