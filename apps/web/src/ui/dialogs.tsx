import { useEffect, useRef, useState } from 'react';
import { BRAND, IS_VSCODE } from '../app/brand';
import {
  clearRecentSources,
  MAX_RECENT_SOURCES,
  readRecentSources,
  setRecentSourcesEnabled,
  type RecentSources,
} from '../app/recentSources';
import { useAppStore } from '../app/store';
import { NO_AUTH, originOf, storedAuth, submitAddress, type DialogAuth } from '../app/urlDialog';
import { CloseIcon } from './icons';

export function useDialog(open: boolean, onClose: () => void) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) dialog.showModal();
    if (!open && dialog.open) dialog.close();
  }, [open]);
  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    const handler = () => onClose();
    dialog.addEventListener('close', handler);
    return () => dialog.removeEventListener('close', handler);
  }, [onClose]);
  return ref;
}

export const dialogClass =
  'm-auto w-[32rem] max-w-[calc(100vw-2rem)] rounded-lg border border-slate-200 bg-white p-0 text-slate-900 shadow-xl backdrop:bg-slate-950/30 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100';

/** The host of an address, or the address when it is none. */
function hostOf(address: string): string {
  return URL.canParse(address) ? new URL(address).host : address;
}

export function UrlDialog() {
  const open = useAppStore((s) => s.urlDialogOpen);
  const prefill = useAppStore((s) => s.urlDialogPrefill);
  const fromLink = useAppStore((s) => s.urlDialogFromLink);
  const actions = useAppStore((s) => s.actions);
  const ref = useDialog(open, actions.closeUrlDialog);
  const urlInputRef = useRef<HTMLInputElement>(null);

  const [url, setUrl] = useState('');
  const [auth, setAuth] = useState<DialogAuth>(NO_AUTH);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [recent, setRecent] = useState<RecentSources>({ enabled: true, addresses: [] });
  /** The load this dialog waits for; closing the dialog gives it up. */
  const running = useRef<AbortController | null>(null);
  const origin = originOf(url);

  useEffect(() => {
    if (!open) return;
    setUrl(prefill);
    setError(null);
    setBusy(false);
    setRecent(readRecentSources());
    setAuth(NO_AUTH);
    // showModal focuses the first control, the close button. An address a
    // link put here is not entered by a stray Enter, so it stays there.
    if (!fromLink) urlInputRef.current?.focus();
    return () => {
      running.current?.abort();
      running.current = null;
    };
  }, [open, prefill, fromLink]);

  // The fields show what is stored for the origin of the address, until its
  // reader enters something; another origin starts over.
  useEffect(() => {
    if (!open) return;
    let stale = false;
    setAuth(NO_AUTH);
    if (origin === undefined) return;
    void storedAuth(origin).then((stored) => {
      if (!stale) setAuth((current) => (current.typed ? current : stored));
    });
    return () => {
      stale = true;
    };
  }, [open, origin]);

  const load = async (address: string, withAuth: DialogAuth, picked = false) => {
    running.current?.abort();
    const controller = new AbortController();
    running.current = controller;
    setBusy(true);
    setError(null);
    const result = await submitAddress(address, withAuth, { signal: controller.signal, picked, ...(fromLink && { linkAddress: prefill }) });
    // Given up: the dialog is closed, or already waits for something else.
    if (controller.signal.aborted) return;
    running.current = null;
    setBusy(false);
    if (result.ok) actions.closeUrlDialog();
    else setError(result.message ?? 'Failed.');
  };

  /** An entry of the list loads with what is stored for its own origin. */
  const reload = (address: string) => {
    setUrl(address);
    void load(address, NO_AUTH, true);
  };

  const changeRecent = (change: () => void) => {
    change();
    setRecent(readRecentSources());
  };

  return (
    <dialog ref={ref} className={dialogClass}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void load(url, auth);
        }}
        className="p-5"
      >
        <DialogHeader title="Open from URL" onClose={actions.closeUrlDialog} />
        {fromLink && (
          <p className="mt-3 rounded border border-amber-200 bg-amber-50 p-2 text-xs text-amber-800 dark:border-amber-900 dark:bg-amber-950/40 dark:text-amber-200">
            A link opened this dialog: <span className="font-medium break-all">{hostOf(prefill)}</span> asks for an access token. Enter one only if you know this address.
          </p>
        )}
        <label className="mt-3 block text-xs text-slate-500 dark:text-slate-400">
          {BRAND.urlDialogLabel}
          <input
            ref={urlInputRef}
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://gitlab.example.com/api/v4/projects/.../release.spdx"
            spellCheck={false}
            className="mt-1 w-full rounded border border-slate-300 bg-transparent px-2 py-1.5 font-mono text-xs outline-none focus:border-accent-400 dark:border-slate-600"
          />
        </label>

        {recent.addresses.length > 0 && (
          <div className="mt-3 text-xs text-slate-500 dark:text-slate-400">
            <div className="flex items-baseline justify-between">
              <span id="recent-sources">Recently loaded</span>
              <button
                type="button"
                onClick={() => changeRecent(clearRecentSources)}
                className="text-accent-700 hover:underline dark:text-accent-400"
              >
                Clear list
              </button>
            </div>
            <ul
              aria-labelledby="recent-sources"
              className="mt-1 max-h-44 divide-y divide-slate-100 overflow-y-auto rounded border border-slate-200 dark:divide-slate-800 dark:border-slate-700"
            >
              {recent.addresses.map((address) => (
                <li key={address}>
                  <button
                    type="button"
                    disabled={busy}
                    title={address}
                    onClick={() => reload(address)}
                    className="block w-full px-2 py-1 text-left font-mono text-[11px] text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:text-slate-300 dark:hover:bg-slate-800"
                  >
                    {/* The end tells two versions of one file apart (`?ref=`), so it has room. */}
                    <span className="line-clamp-5 break-all">{address}</span>
                  </button>
                </li>
              ))}
            </ul>
          </div>
        )}

        <div className="mt-3 grid grid-cols-[10rem_1fr] gap-2">
          <label className="block text-xs text-slate-500 dark:text-slate-400">
            Authentication
            <select
              value={auth.scheme}
              onChange={(e) => setAuth({ scheme: e.target.value as DialogAuth['scheme'], token: auth.token, typed: true })}
              className="mt-1 w-full rounded border border-slate-300 bg-transparent px-1.5 py-1.5 text-xs outline-none focus:border-accent-400 dark:border-slate-600 dark:bg-slate-900"
            >
              <option value="none">None (public)</option>
              <option value="private-token">GitLab PRIVATE-TOKEN</option>
              <option value="bearer">Bearer token</option>
            </select>
          </label>
          <label className="block text-xs text-slate-500 dark:text-slate-400">
            Token (use a read-only scope; {IS_VSCODE ? "kept in the editor's secret storage" : "kept in this tab's session only"})
            <input
              value={auth.token}
              onChange={(e) => setAuth({ scheme: auth.scheme, token: e.target.value, typed: true })}
              disabled={auth.scheme === 'none'}
              type="password"
              autoComplete="off"
              className="mt-1 w-full rounded border border-slate-300 bg-transparent px-2 py-1.5 font-mono text-xs outline-none focus:border-accent-400 disabled:opacity-40 dark:border-slate-600"
            />
          </label>
        </div>

        {error && (
          <p className="mt-3 rounded border border-amber-200 bg-amber-50 p-2 text-xs text-amber-800 dark:border-amber-900 dark:bg-amber-950/40 dark:text-amber-200">
            {error}
          </p>
        )}

        <p className="mt-3 text-[11px] leading-relaxed text-slate-400">
          The server must allow cross-origin requests (CORS). If the fetch is blocked, download the
          file and drop it into the window instead. Nothing you load ever leaves your machine.
        </p>

        <label className="mt-3 flex items-start gap-2 text-xs text-slate-500 dark:text-slate-400">
          <input
            type="checkbox"
            checked={recent.enabled}
            onChange={(e) => changeRecent(() => setRecentSourcesEnabled(e.target.checked))}
            className="mt-0.5 accent-accent-600"
          />
          <span>
            Remember the last {MAX_RECENT_SOURCES} addresses that loaded, on this device only.
            Addresses with parameters that may be secret are left out.
          </span>
        </label>

        <div className="mt-4 flex justify-end gap-2">
          <button
            type="button"
            onClick={actions.closeUrlDialog}
            className="rounded border border-slate-200 px-3 py-1.5 text-xs dark:border-slate-700"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={busy || url.trim() === ''}
            className="rounded bg-accent-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-accent-700 disabled:opacity-50"
          >
            {busy ? 'Fetching...' : 'Fetch'}
          </button>
        </div>
      </form>
    </dialog>
  );
}

const SHORTCUTS: [string, string][] = [
  ['/', 'Focus search'],
  ['Up / Down', 'Move selection in the tree / results'],
  ['Right', 'Expand node · first child'],
  ['Left', 'Collapse node · parent'],
  ['*', 'Expand entire subtree (also: Shift+click a chevron)'],
  ['Enter', 'Toggle node / open search result'],
  ['Esc', 'Clear search, close panels'],
  ['?', 'This help'],
];

export function HelpDialog() {
  const open = useAppStore((s) => s.helpOpen);
  const actions = useAppStore((s) => s.actions);
  const ref = useDialog(open, () => actions.setHelpOpen(false));

  return (
    <dialog ref={ref} className={dialogClass}>
      <div className="p-5">
        <DialogHeader title="Keyboard shortcuts" onClose={() => actions.setHelpOpen(false)} />
        <table className="mt-3 w-full text-[13px]">
          <tbody>
            {SHORTCUTS.map(([key, description]) => (
              <tr key={key} className="border-t border-slate-100 first:border-t-0 dark:border-slate-800">
                <td className="w-24 py-1.5">
                  <kbd className="rounded border border-slate-200 px-1.5 py-0.5 font-mono text-[11px] text-slate-500 dark:border-slate-700 dark:text-slate-400">
                    {key}
                  </kbd>
                </td>
                <td className="py-1.5 text-slate-600 dark:text-slate-300">{description}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="mt-4 text-[11px] text-slate-400">
          {BRAND.name} · {BRAND.tagline}. Files are parsed locally in your browser and never
          uploaded.
        </p>
      </div>
    </dialog>
  );
}

function DialogHeader({ title, onClose }: { title: string; onClose: () => void }) {
  return (
    <div className="flex items-center justify-between">
      <h2 className="text-sm font-semibold">{title}</h2>
      <button
        type="button"
        onClick={onClose}
        className="rounded p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
      >
        <CloseIcon />
      </button>
    </div>
  );
}
