/**
 * The components last opened from a registry, so that looking at the next
 * version of one takes a pick instead of typing both names again. Names only:
 * credentials stay in the editor's secret storage, per host. The list lives
 * in the extension's own state and is never synced by this code.
 */

export interface RecentComponent {
  registry: string;
  component: string;
}

/** The part of VS Code's `Memento` the list needs. */
export interface StateStore {
  get(key: string): unknown;
  update(key: string, value: unknown): PromiseLike<void>;
}

export interface RecentComponentStore {
  /** Newest first; empty while the setting is off. */
  list(): RecentComponent[];
  remember(registry: string, component: string): Promise<void>;
  forget(entry: RecentComponent): Promise<void>;
  /** Drops what is stored once the setting is off. */
  applySetting(): Promise<void>;
}

export const MAX_RECENT_COMPONENTS = 5;

/**
 * Outside the `ocmlens.` namespace on purpose: the shell writes every string
 * value in there into the webview's page, which has no use for this list.
 */
const KEY = 'registry.recentComponents';
const NAME_MAX = 512;
const SEGMENTS = '(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*';
/** A host, its port and a path: no scheme, no user information, no query. */
const REGISTRY = new RegExp(`^[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?${SEGMENTS}$`);
const COMPONENT = new RegExp(`^[A-Za-z0-9][A-Za-z0-9.-]*${SEGMENTS}$`);

export function recentComponentStore(state: StateStore, isEnabled: () => boolean): RecentComponentStore {
  const list = (): RecentComponent[] => {
    const stored = isEnabled() ? state.get(KEY) : undefined;
    const entries: RecentComponent[] = [];
    for (const raw of Array.isArray(stored) ? (stored as unknown[]) : []) {
      const { registry, component } = (raw ?? {}) as Partial<Record<keyof RecentComponent, unknown>>;
      const entry = keepable(registry, component);
      if (entry && !entries.some((other) => same(other, entry))) entries.push(entry);
      if (entries.length === MAX_RECENT_COMPONENTS) break;
    }
    return entries;
  };
  const write = async (entries: RecentComponent[]) => {
    await state.update(KEY, entries.length > 0 ? entries : undefined);
  };
  return {
    list,
    async remember(registry, component) {
      const entry = isEnabled() ? keepable(registry, component) : undefined;
      if (!entry) return;
      await write([entry, ...list().filter((other) => !same(other, entry))].slice(0, MAX_RECENT_COMPONENTS));
    },
    async forget(entry) {
      await write(list().filter((other) => !same(other, entry)));
    },
    async applySetting() {
      if (!isEnabled() && state.get(KEY) !== undefined) await state.update(KEY, undefined);
    },
  };
}

/** A pair in the one form it is kept in, or undefined when it is more than names. */
function keepable(registry: unknown, component: unknown): RecentComponent | undefined {
  if (typeof registry !== 'string' || typeof component !== 'string') return undefined;
  // The same forms the registry client accepts (`repoFor`).
  const address = registry.trim().replace(/^(?:oci|https):\/\//i, '').replace(/\/+$/, '');
  const name = component.trim();
  if (address.length > NAME_MAX || name.length > NAME_MAX) return undefined;
  if (!REGISTRY.test(address) || !COMPONENT.test(name)) return undefined;
  const slash = address.indexOf('/');
  const host = slash === -1 ? address : address.slice(0, slash);
  return { registry: host.toLowerCase() + address.slice(host.length), component: name };
}

function same(a: RecentComponent, b: RecentComponent): boolean {
  return a.registry === b.registry && a.component === b.component;
}
