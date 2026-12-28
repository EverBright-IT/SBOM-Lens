import { openFromDialog } from './recentSources';
import type { UrlIngestResult } from './ingest';
import { rememberToken, tokenForUrl, type TokenScheme } from './tokens';

/**
 * What the From URL dialog knows about the access token of the address in
 * it. A token belongs to one origin. One the dialog filled in from the store
 * leaves with the address it was stored for: whoever types another address
 * over it sends that one its own token, or none.
 */
export interface DialogAuth {
  scheme: TokenScheme | 'none';
  token: string;
  /** The reader chose or typed it. Otherwise it is what the store holds for the origin, or nothing. */
  typed: boolean;
}

export const NO_AUTH: DialogAuth = { scheme: 'none', token: '', typed: false };

/** Scheme, host and port of an address that can carry a token; undefined for anything else. */
export function originOf(address: string): string | undefined {
  try {
    const url = new URL(address.trim());
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.origin : undefined;
  } catch {
    return undefined;
  }
}

/** The fields for an address the reader did not enter a token for: what is stored for its origin. */
export async function storedAuth(address: string): Promise<DialogAuth> {
  const stored = await tokenForUrl(address.trim());
  return stored ? { scheme: stored.scheme, token: stored.value, typed: false } : NO_AUTH;
}

export interface SubmitOptions {
  signal: AbortSignal;
  /** The address a link put into the dialog, when one did. */
  linkAddress?: string;
  /** The address was picked from the list of recent ones. */
  picked?: boolean;
}

/**
 * Loads the address in the dialog. A typed token is stored for its origin
 * first, a typed "None" forgets the stored one; fields nobody touched change
 * nothing in the store. A compliance profile replaces the stored one of its
 * name, so it is imported only when the reader sent the address with Fetch:
 * not at the origin a link named, and not from the list, where a server may
 * answer with something else than it did the last time.
 */
export async function submitAddress(address: string, auth: DialogAuth, { signal, linkAddress, picked }: SubmitOptions): Promise<UrlIngestResult> {
  const target = address.trim();
  if (auth.typed) await rememberToken(target, auth.scheme === 'none' || auth.token === '' ? null : { scheme: auth.scheme, value: auth.token });
  const linked = linkAddress !== undefined && originOf(target) === originOf(linkAddress);
  const result = await openFromDialog(target, { signal, importProfiles: !linked && !picked });
  if (result.profileRefused && !linked) return { ...result, message: 'This address answers with a compliance profile. Fetch imports it.' };
  return result;
}
