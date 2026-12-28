import { host } from '../host/adapter';
import { pref } from './brand';
import { ingestUrl, type UrlIngestOptions, type UrlIngestResult } from './ingest';

/**
 * The addresses the From URL dialog loaded last, so that checking the same
 * source again takes a click. Addresses only, never a document and never a
 * token, kept through the host's prefs: localStorage in the browser, the
 * editor's state in VS Code. An address that can carry access data is not
 * kept at all; a cleared or switched-off list holds nothing.
 */

const KEY = pref('recentSources');
export const MAX_RECENT_SOURCES = 10;
const MAX_ADDRESS_LENGTH = 2048;

/**
 * Query parameters that name a version, a job or a way to deliver (GitLab's
 * raw and artifact links). Every other parameter may be a secret: signed
 * download links, `private_token`, `sig` and their kin carry it in the query.
 */
const HARMLESS_PARAMS: ReadonlySet<string> = new Set(['ref', 'ref_type', 'job', 'inline']);

export interface RecentSources {
  enabled: boolean;
  /** Newest first. */
  addresses: string[];
}

/**
 * The form in which an address may be kept, or undefined when it may not. A
 * secret that is part of the path itself (a share link) cannot be told from
 * any other path; the list can be cleared and switched off for that.
 */
export function rememberableAddress(address: string): string | undefined {
  let url: URL;
  try {
    url = new URL(address.trim());
  } catch {
    return undefined;
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return undefined;
  if (url.username !== '' || url.password !== '') return undefined;
  if (carriesMoreThanAPath(url.pathname)) return undefined;
  for (const [name, value] of url.searchParams) {
    // A second parameter hides in the value where `;` separates them, too.
    if (!HARMLESS_PARAMS.has(name) || /[;&=]/.test(value)) return undefined;
  }
  url.hash = '';
  return url.href.length <= MAX_ADDRESS_LENGTH ? url.href : undefined;
}

/**
 * Whether a path holds more than names: a session after `;` as Java servers
 * write it (`/app.spdx;jsessionid=...`), or a whole address with a query or
 * user of its own, as relays take it (`/https%3A%2F%2Fhost%2Fa%3Ftoken%3D...`).
 * Both can be escaped, more than once, so the path is read as it unfolds.
 */
function carriesMoreThanAPath(path: string): boolean {
  let text = path;
  for (let round = 0; round < 5; round++) {
    if (/[;?&=#]|:\/|\/\/[^/]*@/.test(text)) return true;
    const next = text.replace(/%([0-9a-f]{2})/gi, (_, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)));
    if (next === text) return false;
    text = next;
  }
  return true; // escaped over and over: no address anyone types
}

export function readRecentSources(): RecentSources {
  const raw = host().readPref(KEY);
  if (raw === null) return { enabled: true, addresses: [] };
  // Stale or hand-edited: what does not say "enabled" counts as switched off,
  // and every entry passes the rule again.
  const stored = parseRecord(raw);
  if (stored?.enabled !== true) return { enabled: false, addresses: [] };
  const kept = new Set<string>();
  for (const entry of Array.isArray(stored.addresses) ? (stored.addresses as unknown[]) : []) {
    const address = typeof entry === 'string' ? rememberableAddress(entry) : undefined;
    if (address !== undefined) kept.add(address);
    if (kept.size === MAX_RECENT_SOURCES) break;
  }
  return { enabled: true, addresses: [...kept] };
}

export function rememberSource(address: string): void {
  const { enabled, addresses } = readRecentSources();
  const kept = enabled ? rememberableAddress(address) : undefined;
  if (kept === undefined) return;
  write({
    enabled: true,
    addresses: [kept, ...addresses.filter((a) => a !== kept)].slice(0, MAX_RECENT_SOURCES),
  });
}

export function clearRecentSources(): void {
  if (readRecentSources().enabled) write({ enabled: true, addresses: [] });
}

/** Switching the list off drops what it holds. */
export function setRecentSourcesEnabled(enabled: boolean): void {
  write({ enabled, addresses: enabled ? readRecentSources().addresses : [] });
}

/**
 * Loads an address from the dialog and keeps it once it loaded. Submitting
 * the dialog is the user's own act, so a compliance profile may be imported,
 * unless a link named the address or the list did (`importProfiles`). A load
 * given up on leaves no trace. Deep links, the catalog and reference fetches
 * call `ingestUrl` themselves and never reach the list.
 */
export async function openFromDialog(address: string, options: Pick<UrlIngestOptions, 'signal' | 'importProfiles'> = {}): Promise<UrlIngestResult> {
  const result = await ingestUrl(address, { importProfiles: true, ...options });
  if (result.ok && !options.signal?.aborted) rememberSource(address);
  return result;
}

function write(value: RecentSources): void {
  host().persistPref(KEY, JSON.stringify(value));
}

function parseRecord(raw: string): Record<string, unknown> | undefined {
  try {
    const value: unknown = JSON.parse(raw);
    return typeof value === 'object' && value !== null ? (value as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}
