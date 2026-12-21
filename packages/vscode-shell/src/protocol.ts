/**
 * Message protocol between the extension shell and the Lens webviews (SBOM
 * Lens in apps/web, OCM Lens 2.x in apps/ocm-lens). The shell owns the
 * contract; webviews import it through the `./protocol` subpath export. This
 * module has no imports and touches no VS Code API, so webview bundles can
 * depend on it.
 */

export interface PushedFile {
  fileName: string;
  /** Uint8Array survives the webview structured clone in both directions. */
  bytes: Uint8Array;
}

/** webview → extension */
export type WebviewToHostMessage =
  | { type: 'ready' }
  | { type: 'fetchUrl'; id: number; url: string; headers: Record<string, string> }
  | { type: 'secretGet'; id: number; key: string }
  | { type: 'secretSet'; key: string; value: string | null }
  | { type: 'persistPref'; key: string; value: string }
  | { type: 'exportFile'; fileName: string; mime: string; text: string }
  /** Binary-safe save (OCM Lens 2.0: artifact blobs, reports). Webviews cannot download. */
  | { type: 'exportBytes'; fileName: string; bytes: Uint8Array }
  | { type: 'openExternal'; url: string };

/** extension → webview */
export type HostToWebviewMessage =
  /**
   * `compare` asks the webview to open the Diff view over the push: exactly
   * two documents expected, first = base (A), second = candidate (B).
   */
  | { type: 'ingestFiles'; files: PushedFile[]; compare?: boolean }
  /**
   * Large files ride as webview-resource URIs instead of bytes: the webview
   * fetches them into disk-backed Blobs and the worker streams via slice(),
   * so a multi-GB delivery never exists as one buffer on either side.
   */
  | { type: 'ingestUris'; files: { fileName: string; uri: string }[] }
  | {
      type: 'fetchResult';
      id: number;
      ok: boolean;
      status?: number;
      statusText?: string;
      bytes?: Uint8Array;
    }
  | { type: 'secretValue'; id: number; value: string | null }
  /**
   * Stored preferences as they are now: all of them (`complete`) when a page
   * reports ready, the changed one when another open page wrote it. A page
   * starts with the snapshot in its HTML, which is as old as the HTML: VS Code
   * loads a hidden page again from the same one.
   */
  | { type: 'prefs'; prefs: Record<string, string>; complete?: true };

/** Injected by buildWebviewHtml so sync pref reads work before any message. */
export const PREFS_GLOBAL = '__SBOMLENS_PREFS__';
