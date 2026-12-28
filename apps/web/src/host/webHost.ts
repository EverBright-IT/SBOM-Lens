import type { HostAdapter } from './adapter';
import { MAX_DOCUMENT_BYTES } from './adapter';

/** How long a server may take to start its answer. The body may take as long as it needs. */
const ANSWER_TIMEOUT_MS = 60_000;

/** The body up to `max` bytes, counted as they arrive; undefined past that. Rejects when the connection breaks. */
export async function readBody(response: Response, max: number): Promise<ArrayBuffer | undefined> {
  if (!response.body) return new ArrayBuffer(0);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      void reader.cancel().catch(() => {});
      return undefined;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, at);
    at += chunk.byteLength;
  }
  return bytes.buffer;
}

/**
 * The browser host: plain fetch, localStorage prefs, sessionStorage secrets
 * (die with the tab by design), anchor-click downloads, module workers.
 */
export const webHost: HostAdapter = {
  kind: 'web',
  caps: { catalog: true },

  async fetchDocument(url, headers = {}, signal) {
    let response: Response;
    const waiting = new AbortController();
    const giveUp = () => waiting.abort();
    const timer = setTimeout(giveUp, ANSWER_TIMEOUT_MS);
    signal?.addEventListener('abort', giveUp);
    if (signal?.aborted) giveUp();
    try {
      // Never follow a redirect: the browser would repeat the request against
      // whatever address the answer names, custom headers such as
      // PRIVATE-TOKEN included (only Authorization is dropped cross-origin).
      response = await fetch(url, { headers, redirect: 'error', signal: waiting.signal });
    } catch {
      return { ok: false };
    } finally {
      clearTimeout(timer);
    }
    if (!response.ok) {
      return { ok: false, status: response.status, statusText: response.statusText };
    }
    try {
      const bytes = await readBody(response, MAX_DOCUMENT_BYTES);
      return bytes ? { ok: true, bytes } : { ok: false, tooLarge: true };
    } catch {
      // The connection dropped while the body arrived.
      return { ok: false, interrupted: true };
    }
  },

  readPref(key) {
    try {
      return localStorage.getItem(key);
    } catch {
      return null;
    }
  },
  persistPref(key, value) {
    try {
      localStorage.setItem(key, value);
    } catch {
      // Quota/privacy-mode errors — prefs are a convenience.
    }
  },

  async secretGet(key) {
    try {
      return sessionStorage.getItem(key);
    } catch {
      return null;
    }
  },
  async secretSet(key, value) {
    try {
      if (value === null) sessionStorage.removeItem(key);
      else sessionStorage.setItem(key, value);
    } catch {
      // Tokens are a convenience, not a requirement.
    }
  },

  exportFile(fileName, mime, text) {
    const url = URL.createObjectURL(new Blob([text], { type: mime }));
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = fileName;
    anchor.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },

  openExternal(url) {
    window.open(url, '_blank', 'noopener');
  },

  createWorker() {
    // The literal new URL(...) keeps the worker visible to the bundler.
    return new Worker(new URL('../worker/parse.worker.ts', import.meta.url), { type: 'module' });
  },

  onIngestMessage() {
    // The browser has no host-initiated pushes; files arrive via drop/picker.
  },
};
