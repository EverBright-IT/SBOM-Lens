import type { DeliveredFile, DocumentId, LoadedDocument, VexDocument } from '@sbomlens/core';
import {
  MAX_CSAF_BYTES,
  MAX_VEX_BYTES,
  buildIndexes,
  checkDelivery,
  deliveryAlgorithms,
  parseCsaf,
  parseOpenVex,
  sniffCsaf,
  sniffProfile,
  sniffVex,
} from '@sbomlens/core';
import { MAX_DOCUMENT_BYTES, host, type FetchDocumentResult } from '../host/adapter';
import type { ParseJobRequest, ParseJobResponse } from '../worker/protocol';
import { VEX_CAPPED_NOTE, useAppStore } from './store';
import { importProfileText, withinProfileSizeCap } from './profiles';
import { authHeaders, tokenForUrl } from './tokens';

/**
 * Files and URLs → parse worker → workspace. One worker, jobs queued FIFO;
 * only index building (single-digit ms) happens on the UI thread.
 */

let worker: Worker | null = null;
let nextJobId = 1;
const pending = new Map<number, { resolve: (r: ParseJobResponse) => void }>();

function getWorker(): Worker {
  if (worker) return worker;
  worker = host().createWorker();
  worker.onmessage = (event: MessageEvent<ParseJobResponse>) => {
    const job = pending.get(event.data.id);
    pending.delete(event.data.id);
    job?.resolve(event.data);
  };
  worker.onerror = () => {
    // Worker died: fail everything in flight and start fresh next time.
    for (const [id, job] of pending) {
      job.resolve({ id, ok: false, fileName: '(unknown)', error: 'Parse worker crashed.' });
    }
    pending.clear();
    worker?.terminate();
    worker = null;
  };
  return worker;
}

function parseInWorker(fileName: string, payload: ArrayBuffer | Blob): Promise<ParseJobResponse> {
  return new Promise((resolve) => {
    const id = nextJobId++;
    pending.set(id, { resolve });
    // A Blob is a handle, not bytes: it clones structurally (cheap) while
    // the worker reads it from disk-backed storage via slice(). Buffers
    // keep transferring as before.
    const request: ParseJobRequest =
      payload instanceof Blob ? { id, fileName, blob: payload } : { id, fileName, buffer: payload };
    getWorker().postMessage(request, payload instanceof Blob ? [] : [payload]);
  });
}

/**
 * Hash one delivered file off-thread for the acceptance check. The bytes go
 * to the worker and only the digests come back — a delivery's contents never
 * reach the UI thread, exactly like a parse job.
 */
function hashInWorker(fileName: string, buffer: ArrayBuffer, algorithms: string[]): Promise<ParseJobResponse> {
  return new Promise((resolve) => {
    const id = nextJobId++;
    pending.set(id, { resolve });
    getWorker().postMessage({ id, fileName, buffer, hashAlgorithms: algorithms } satisfies ParseJobRequest, [
      buffer,
    ]);
  });
}

/** Parse one entry off-thread; report failures; no workspace mutation yet. */
async function parseEntry(fileName: string, payload: ArrayBuffer | Blob): Promise<LoadedDocument[]> {
  const { actions } = useAppStore.getState();
  const response = await parseInWorker(fileName, payload);
  actions.parsingDone();

  if (!response.ok) {
    actions.recordFailure({
      fileName: response.fileName,
      diagnostics: [{ severity: 'error', code: 'PARSE_CRASH', message: response.error }],
    });
    actions.toast(`${response.fileName}: ${response.error}`, 'error');
    return [];
  }

  // Hash jobs never travel this path (they resolve through hashInWorker); the
  // guard narrows the union so the document branch stays type-safe.
  if (response.kind !== 'document') return [];

  if (!response.document) {
    actions.recordFailure({ fileName: response.fileName, diagnostics: response.diagnostics });
    const reason = response.diagnostics[0]?.message ?? 'Unrecognized format.';
    actions.toast(`${response.fileName}: ${reason}`, 'error');
    return [];
  }

  return [
    {
      document: response.document,
      indexes: buildIndexes(response.document),
      source: {
        fileName: response.fileName,
        byteSize: response.byteSize,
        sha1: response.sha1,
        text: response.text,
      },
    },
  ];
}

/**
 * Content-sniff for compliance profiles and OpenVEX documents BEFORE the
 * worker: this is the one funnel all byte paths share (file picker/drop via
 * ingestFiles, the VS Code push channel, and — via its own call —
 * ingestUrl), so overlays import the same way everywhere. Consumed entries
 * never reach the parse worker or the parsing counters.
 *
 * Cost discipline: profiles decode at most 64 KB, and a VEX candidate is
 * pre-screened with a raw byte scan for the openvex.dev marker (UTF-8
 * makes the ASCII substring byte-stable), so ordinary SBOM drops are never
 * text-decoded on the UI thread just to be ruled out.
 */
function siftOverlays(entries: ReadonlyArray<IngestEntry>, overlays: VexDocument[], pushed: boolean): IngestEntry[] {
  const sboms: IngestEntry[] = [];
  const profiles: { fileName: string; text: string }[] = [];
  for (const entry of entries) {
    if ('buffer' in entry && entry.buffer.byteLength <= MAX_OVERLAY_BYTES) {
      const smallEnoughForProfile = withinProfileSizeCap(entry.buffer.byteLength);
      const vexCandidate = hasVexMarker(entry.buffer);
      const csafCandidate = hasCsafMarker(entry.buffer);
      if (smallEnoughForProfile || vexCandidate || csafCandidate) {
        const text = new TextDecoder().decode(entry.buffer);
        if (smallEnoughForProfile) {
          const sniff = sniffProfile(text);
          if (sniff.isProfile) {
            profiles.push({ fileName: entry.fileName, text });
            continue;
          }
        }
        if (vexCandidate) {
          const vexSniff = sniffVex(text);
          if (vexSniff.isVex) {
            const doc = parseOverlay(entry.fileName, vexSniff.raw, 'VEX');
            if (doc) overlays.push(doc);
            continue;
          }
        }
        if (csafCandidate) {
          const csafSniff = sniffCsaf(text);
          if (csafSniff.isCsaf) {
            const doc = parseOverlay(entry.fileName, csafSniff.raw, 'CSAF');
            if (doc) overlays.push(doc);
            continue;
          }
        }
      }
    }
    sboms.push(entry);
  }
  // Choosing a profile file is its user's act: it is stored and becomes the
  // one in use. One that lies among other files, or that VS Code sends along
  // from the workspace, came with them: nobody chose it.
  const chosen = !pushed && profiles.length === entries.length;
  for (const { fileName, text } of profiles) importProfileText(fileName, text, chosen ? 'imported' : 'opened');
  return sboms;
}

/** The overlay pre-filter accepts anything up to the largest overlay cap. */
const MAX_OVERLAY_BYTES = Math.max(MAX_VEX_BYTES, MAX_CSAF_BYTES);

const VEX_MARKER = new TextEncoder().encode('openvex.dev');
const CSAF_MARKER = new TextEncoder().encode('csaf_version');

/** OpenVEX prescreen: raw byte scan, cheap enough to run on every drop. */
function hasVexMarker(buffer: ArrayBuffer): boolean {
  return bufferContains(buffer, VEX_MARKER);
}

/** CSAF prescreen: the mandatory `csaf_version` key, byte-scanned. */
function hasCsafMarker(buffer: ArrayBuffer): boolean {
  return bufferContains(buffer, CSAF_MARKER);
}

/** Boyer-Moore-free substring scan over raw bytes — no decode needed. */
function bufferContains(buffer: ArrayBuffer, marker: Uint8Array): boolean {
  const bytes = new Uint8Array(buffer);
  const first = marker[0]!;
  let from = 0;
  while (true) {
    const i = bytes.indexOf(first, from);
    if (i === -1 || i + marker.length > bytes.length) return false;
    let match = true;
    for (let j = 1; j < marker.length; j++) {
      if (bytes[i + j] !== marker[j]) {
        match = false;
        break;
      }
    }
    if (match) return true;
    from = i + 1;
  }
}

type OverlayFormat = 'VEX' | 'CSAF';

/**
 * Parse one overlay document. Its findings are recorded as diagnostics of a
 * file that DID load; a reader that throws on hostile input costs that one
 * file, not the drop.
 */
function parseOverlay(fileName: string, raw: unknown, format: OverlayFormat): VexDocument | null {
  const { actions } = useAppStore.getState();
  try {
    const doc = format === 'CSAF' ? parseCsaf(fileName, raw) : parseOpenVex(fileName, raw);
    if (doc.diagnostics.length > 0) {
      actions.recordFailure({ fileName, diagnostics: doc.diagnostics, loaded: true });
    }
    return doc;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    actions.recordFailure({
      fileName,
      diagnostics: [{ severity: 'error', code: `${format}_PARSE_FAILED`, message }],
    });
    actions.toast(`${fileName}: could not read the ${format} document (${message})`, 'error');
    return null;
  }
}

/** Commit overlays as ONE batch: one overlay recompute, one summary toast. */
function commitOverlays(docs: readonly VexDocument[]): void {
  if (docs.length === 0) return;
  const { actions } = useAppStore.getState();
  const { matched, committed } = actions.addVexDocuments(docs);
  const statements = docs.reduce((n, d) => n + d.statements.length, 0);
  const label =
    docs.length === 1
      ? `${docs[0]!.format === 'csaf' ? 'CSAF' : 'VEX'} loaded`
      : `${committed} advisory document${committed === 1 ? '' : 's'} loaded`;
  // Two files with one id (same tracking id, or no id and the same file name)
  // displace each other; the toast says so instead of counting both.
  const displaced = docs.length - committed;
  const note = displaced > 0 ? `, ${displaced} replaced by a later file with the same id` : '';
  // A capped overlay leaves packages without findings that statements may
  // apply to; the summary must not read as the whole picture.
  const capped = useAppStore.getState().vex.capped ? `. ${VEX_CAPPED_NOTE}` : '';
  actions.toast(
    `${label}: ${statements} statement${statements === 1 ? '' : 's'}, ${matched} package${matched === 1 ? '' : 's'} matched${note}${capped}`,
    matched > 0 && capped === '' ? 'success' : 'info',
  );
}

function commitFetchedOverlay(url: string, raw: unknown, format: OverlayFormat): UrlIngestResult {
  const doc = parseOverlay(url, raw, format);
  if (!doc) return { ok: false, message: `The fetched file did not parse as ${format}.` };
  commitOverlays([doc]);
  return { ok: true };
}

/**
 * Parses all entries in the worker, then commits them as ONE workspace
 * change — loading a 70-file cascade folder is a single resolution recompute
 * and a single render wave instead of 70.
 */
export type IngestEntry =
  | { fileName: string; buffer: ArrayBuffer }
  | { fileName: string; blob: Blob };

/** `pushed`: the host sent the files (VS Code), so not every one of them was picked by its user. */
export async function ingestBuffers(entries: ReadonlyArray<IngestEntry>, pushed = false): Promise<DocumentId[]> {
  const overlays: VexDocument[] = [];
  const sbomEntries = siftOverlays(entries, overlays, pushed);
  let added: DocumentId[] = [];
  if (sbomEntries.length > 0) {
    const { actions } = useAppStore.getState();
    actions.parsingBegin(sbomEntries.length);
    const parsed = await Promise.all(
      sbomEntries.map((e) => parseEntry(e.fileName, 'buffer' in e ? e.buffer : e.blob)),
    );
    const loaded = parsed.flat();
    const result = actions.addLoadedBatch(loaded);
    added = result.added;
    if (result.duplicates > 0) {
      actions.toast(
        `${result.duplicates} file${result.duplicates === 1 ? ' was' : 's were'} already loaded (same content)`,
        'info',
      );
    }
  }
  // After the SBOMs, so the summary counts matches against what just loaded.
  commitOverlays(overlays);
  return added;
}

/**
 * Host pushes (VS Code "open with", registry fetches) land here. `compare`
 * opens the Diff view over the push: two documents, A = base, B = candidate.
 * If a side was already loaded its id cannot be recovered from the push
 * (duplicates are suppressed), so the view still opens with sides untouched
 * and the user picks.
 */
export async function ingestPush(
  files: ReadonlyArray<IngestEntry>,
  opts?: { compare?: boolean },
): Promise<void> {
  const added = await ingestBuffers(files, true);
  if (!opts?.compare) return;
  const { actions } = useAppStore.getState();
  if (added.length === 2) actions.setDiffSides(added[0]!, added[1]!);
  actions.setView('diff');
}

const ACCEPTED_FILE = /\.(spdx|json|jsonld|yaml|yml|xml|rdf)$/i;
const SKIP_HINT = 'not .spdx/.json/.yaml/.xml';

export async function ingestFiles(files: ReadonlyArray<File>): Promise<DocumentId[]> {
  const accepted = files.filter((f) => ACCEPTED_FILE.test(f.name));
  const skipped = files.length - accepted.length;
  if (skipped > 0) {
    useAppStore
      .getState()
      .actions.toast(`Skipped ${skipped} file${skipped === 1 ? '' : 's'} (${SKIP_HINT})`, 'info');
  }
  const entries = await Promise.all(
    accepted.map(async (f): Promise<IngestEntry> => ({ fileName: f.name, buffer: await f.arrayBuffer() })),
  );
  return ingestBuffers(entries);
}

/**
 * Delivery acceptance: hash the delivered files and compare them, path by
 * path, against the file checksums in the loaded SBOM(s). Files arrive from a
 * folder or file picker; their webkitRelativePath (when a folder was chosen)
 * carries a leading root segment that is stripped so paths line up with the
 * SBOM's relative file names. The report lands in the store overlay.
 */
export async function checkDeliveredFiles(files: ReadonlyArray<File>): Promise<void> {
  const { actions } = useAppStore.getState();
  if (files.length === 0) return;
  const ws = useAppStore.getState().ws;
  const algorithms = deliveryAlgorithms(ws);
  if (algorithms.length === 0) {
    actions.toast('No file checksums in the loaded SBOM to check a delivery against.', 'info');
    return;
  }

  const paths = deliveredPaths(files);
  actions.parsingBegin(files.length);
  const delivered: DeliveredFile[] = [];
  for (let i = 0; i < files.length; i++) {
    const file = files[i]!;
    const response = await hashInWorker(file.name, await file.arrayBuffer(), algorithms);
    actions.parsingDone();
    if (response.ok && response.kind === 'digest') {
      delivered.push({ path: paths[i]!, size: file.size, digests: response.digests });
    }
  }

  const report = checkDelivery(ws, delivered);
  actions.setAcceptanceReport(report);
  const { match, mismatch, missing, extra } = report.summary;
  const problems = mismatch + missing;
  actions.toast(
    `Delivery checked: ${match} matched, ${mismatch} mismatched, ${missing} missing, ${extra} extra`,
    problems > 0 ? 'error' : 'success',
  );
}

/**
 * Relative paths for a delivered file set. A folder pick fills
 * webkitRelativePath as "<root>/a/b"; the shared root segment is dropped so
 * the paths match the SBOM's relative file names. A plain file pick has no
 * relative path, so the bare name is used.
 */
function deliveredPaths(files: ReadonlyArray<File>): string[] {
  const raw = files.map((f) => f.webkitRelativePath || f.name);
  const firstSegments = new Set(raw.map((p) => p.split('/')[0]));
  const shareOneRoot = firstSegments.size === 1 && raw.some((p) => p.includes('/'));
  return shareOneRoot ? raw.map((p) => p.slice(p.indexOf('/') + 1)) : raw;
}

/** Recursively collects files from a drop that may contain directories. */
export async function ingestDataTransfer(dataTransfer: DataTransfer): Promise<void> {
  const files: File[] = [];
  const entries: FileSystemEntry[] = [];
  for (const item of dataTransfer.items) {
    const entry = item.webkitGetAsEntry?.();
    if (entry) entries.push(entry);
    else {
      const file = item.getAsFile();
      if (file) files.push(file);
    }
  }
  for (const entry of entries) {
    await collectEntry(entry, files, 0);
  }
  await ingestFiles(files);
}

function collectEntry(entry: FileSystemEntry, out: File[], depth: number): Promise<void> {
  if (depth > 10) return Promise.resolve();
  if (entry.isFile) {
    return new Promise((resolve) => {
      (entry as FileSystemFileEntry).file((file) => {
        out.push(file);
        resolve();
      }, () => resolve());
    });
  }
  if (entry.isDirectory) {
    const reader = (entry as FileSystemDirectoryEntry).createReader();
    return new Promise((resolve) => {
      const readBatch = () => {
        reader.readEntries(async (batch) => {
          if (batch.length === 0) {
            resolve();
            return;
          }
          for (const child of batch) await collectEntry(child, out, depth + 1);
          readBatch(); // readEntries returns at most ~100 entries per call
        }, () => resolve());
      };
      readBatch();
    });
  }
  return Promise.resolve();
}

export interface UrlIngestResult {
  ok: boolean;
  message?: string;
  documentId?: DocumentId;
  /** HTTP status when the server answered; absent on network/CORS failures. */
  status?: number;
  /** The answer was a compliance profile, and the caller may not import one. */
  profileRefused?: true;
}

export interface UrlIngestOptions {
  /**
   * Whether a stored access token for the host may be attached. Deep links
   * (`?url=`) pass false: a link someone else sent must not spend the
   * recipient's credentials. The dialog, where the user types the URL
   * themselves, keeps the default.
   */
  useStoredToken?: boolean;
  /**
   * Whether a fetched compliance profile may be imported. An import persists
   * the profile and makes it the active one, so it has to be the user's own
   * act: only the From-URL dialog, where they submit the address themselves,
   * passes true. Deep links, catalog sources and reference fetches open
   * documents; a profile answered there is refused and nothing is stored.
   */
  importProfiles?: boolean;
  /**
   * Gives the load up. An answer that arrives afterwards is dropped before
   * anything is read from it: nothing is opened, imported or stored.
   */
  signal?: AbortSignal;
}

const GIVEN_UP: UrlIngestResult = { ok: false, message: 'Cancelled.' };

/**
 * The address a request for `url` goes to: an absolute URL in its parsed form,
 * anything else as written (catalog entries are relative to the page). The
 * page's fetch resolves against the page, where `https:host/x` (its own
 * scheme, no `//`) is a relative path, while the token lookup and the
 * deep-link check parse without a base and read `host`. Sending the parsed
 * form keeps the request on the host the token was looked up for.
 */
function requestTarget(url: string): string {
  try {
    return new URL(url).href;
  } catch {
    return url;
  }
}

export async function ingestUrl(url: string, options: UrlIngestOptions = {}): Promise<UrlIngestResult> {
  const { actions } = useAppStore.getState();
  const target = requestTarget(url);
  const token = options.useStoredToken === false ? undefined : await tokenForUrl(target);
  // The status bar says that a download is running, which can take a while.
  actions.parsingBegin(1);
  let result: FetchDocumentResult;
  try {
    result = await host().fetchDocument(target, authHeaders(token), options.signal);
  } catch {
    result = { ok: false, interrupted: true };
  } finally {
    actions.parsingDone();
  }
  if (options.signal?.aborted) return GIVEN_UP;
  if (!result.ok) {
    if (result.tooLarge) {
      return { ok: false, message: `The file is larger than ${MAX_DOCUMENT_BYTES / 1024 / 1024} MB and was not loaded. Download it and drop it here instead.` };
    }
    if (result.interrupted) {
      return {
        ok: false,
        message:
          'The download broke off before the whole file arrived. Try again, or download the file ' +
          'and drop it here instead.',
      };
    }
    if (result.status === undefined) {
      return {
        ok: false,
        message:
          'Could not fetch: the server likely blocks cross-origin requests (CORS), redirects to ' +
          'another address, or is unreachable. ' +
          'Download the file and drop it here instead.',
      };
    }
    const hint =
      result.status === 401 || result.status === 403
        ? ' The server requires authentication. Add an access token for this host.'
        : '';
    return {
      ok: false,
      status: result.status,
      message: `Server answered ${result.status} ${result.statusText ?? ''}`.trimEnd() + `.${hint}`,
    };
  }
  const buffer = result.bytes;
  if (buffer.byteLength <= MAX_OVERLAY_BYTES) {
    const text = new TextDecoder().decode(buffer);
    if (withinProfileSizeCap(buffer.byteLength)) {
      const sniff = sniffProfile(text);
      if (sniff.isProfile) {
        if (options.importProfiles !== true) {
          return {
            ok: false,
            profileRefused: true,
            message:
              'The fetched file is a compliance profile and was not imported. ' +
              'To import it yourself, use "From URL" in the Open menu or drop the file here.',
          };
        }
        const imported = importProfileText(url, text, 'imported');
        return imported.ok
          ? { ok: true }
          : { ok: false, message: 'The fetched file is an invalid compliance profile.' };
      }
    }
    const vexSniff = sniffVex(text);
    if (vexSniff.isVex) return commitFetchedOverlay(url, vexSniff.raw, 'VEX');
    const csafSniff = sniffCsaf(text);
    if (csafSniff.isCsaf) return commitFetchedOverlay(url, csafSniff.raw, 'CSAF');
  }
  const pathName = (() => {
    try {
      return new URL(url, globalThis.location?.href).pathname;
    } catch {
      return url;
    }
  })();
  // What a server writes behind `;` (a session) is no part of the file's name, which exports repeat.
  const segment = pathName.split('/').pop()?.replace(/(?:;|%3b).*$/i, '') || 'document.spdx';
  const fileName = (() => {
    try {
      return decodeURIComponent(segment);
    } catch {
      return segment; // a `%` that is no escape belongs to the name
    }
  })();
  actions.parsingBegin(1);
  const loaded = await parseEntry(fileName, buffer);
  if (options.signal?.aborted) return GIVEN_UP;
  if (loaded.length === 0) {
    return { ok: false, message: 'The fetched file did not read as an SBOM; the diagnostics say why.' };
  }
  const { added } = useAppStore.getState().actions.addLoadedBatch(loaded);
  // Duplicate content: hand back the already-loaded document's id.
  const documentId =
    added[0] ?? useAppStore.getState().ws.bySha1.get(loaded[0]!.source.sha1) ?? loaded[0]!.document.id;
  return { ok: true, documentId };
}
