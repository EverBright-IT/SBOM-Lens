/**
 * The seam between the app and whatever hosts it (browser today, a VS Code
 * webview later). Everything environment-specific — network, storage,
 * secrets, workers, file export — goes through this interface so the app
 * code stays host-agnostic.
 */

export type FetchDocumentResult =
  | { ok: true; bytes: ArrayBuffer }
  /**
   * `interrupted`: the server answered, but the body broke off on its way.
   * `tooLarge`: the body went past MAX_DOCUMENT_BYTES and was not read on.
   */
  | { ok: false; status?: number; statusText?: string; interrupted?: true; tooLarge?: true };

/** The most a fetched document may have, unpacked: a small compressed answer can unpack to gigabytes. The extension host has the same limit. */
export const MAX_DOCUMENT_BYTES = 256 * 1024 * 1024;

export type IngestPush =
  | { fileName: string; buffer: ArrayBuffer }
  /** Blob-backed push: disk-backed storage, streamed by the worker. */
  | { fileName: string; blob: Blob };

/** Side-channel intent riding a host push (see HostToWebviewMessage). */
export interface IngestPushOptions {
  /** Open the Diff view over this push: two documents, A then B. */
  compare?: boolean;
}

export interface HostAdapter {
  kind: 'web' | 'vscode';
  caps: {
    /** Whether the deployment may ship a sbomlens.catalog.json. */
    catalog: boolean;
  };

  /**
   * Fetch a document's bytes. `ok: false` without a status means the request
   * never reached a server (network error, CORS); with a status it is the
   * HTTP error. Message texts are the caller's job.
   *
   * `headers` may carry a token stored for the host of `url`, and the answer
   * of that host must not decide where else the token goes. The browser host
   * therefore refuses redirects altogether (fetch cannot follow them by hand
   * there): a redirect is an `ok: false` without a status. The extension
   * host follows https redirects itself and sends `headers` only to the
   * origin of `url`.
   *
   * `signal` gives the request up; what the server still sends is dropped.
   */
  fetchDocument(url: string, headers?: Record<string, string>, signal?: AbortSignal): Promise<FetchDocumentResult>;

  /** Small, non-sensitive UI preferences (sidebar width, minimap state). */
  readPref(key: string): string | null;
  persistPref(key: string, value: string): void;
  /**
   * Calls back once when `readPref` answers with what is stored. Absent where
   * it always does: the VS Code page starts from the preferences in its HTML,
   * which can be older.
   */
  onPrefsCurrent?(callback: () => void): void;

  /** Secrets (access tokens). Never stored in prefs. */
  secretGet(key: string): Promise<string | null>;
  secretSet(key: string, value: string | null): Promise<void>;

  /** Hand a generated file (CSV/JSON export) to the user. */
  exportFile(fileName: string, mime: string, text: string): void;

  /** Open a URL outside the app. */
  openExternal(url: string): void;

  /** Create the parse worker (the web host owns the bundler-visible URL). */
  createWorker(): Worker;

  /** Host-initiated document pushes (e.g. "open with SBOM Lens" in an editor). */
  onIngestMessage(callback: (files: IngestPush[], opts?: IngestPushOptions) => void): void;
}

let current: HostAdapter | null = null;

/** Set once in the entrypoint, before anything renders or fetches. */
export function setHost(adapter: HostAdapter): void {
  current = adapter;
}

export function host(): HostAdapter {
  if (!current) throw new Error('HostAdapter not initialized: call setHost() first.');
  return current;
}
