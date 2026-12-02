import type { Diagnostic } from '@sbomlens/core';
import { MAX_CSAF_BYTES, MAX_VEX_BYTES } from '@sbomlens/core';
import type { OcmBundle, SbomAnalysis } from '@sbomlens/core/ocm';
import { SBOM_ANALYSIS_BUDGET_DEFAULT, vexResources } from '@sbomlens/core/ocm';
import type { HostPushFile } from '../host';
import { host } from '../host';
import type {
  BundleWalkOptions,
  DigestCheckRequest,
  SbomAnalysisItem,
  VexReadItem,
  VexReadResult,
  WorkerRequest,
  WorkerResponse,
} from '../worker/protocol';
import type { ArtifactRef, LoadedDelivery, SourceRef, VexEntry } from './store';
import { useAppStore } from './store';

/** File → worker → store. One worker, jobs correlated by id. */

let worker: Worker | null = null;
let nextId = 1;
interface Pending {
  resolve: (response: WorkerResponse) => void;
  onProgress?: (done: number, total: number) => void;
}
const pending = new Map<number, Pending>();

function getWorker(): Worker {
  if (worker) return worker;
  worker = host.createWorker();
  worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
    const entry = pending.get(event.data.id);
    if (!entry) return;
    if (event.data.kind === 'digests-progress' || event.data.kind === 'sbom-progress') {
      entry.onProgress?.(event.data.done, event.data.total);
      return; // not final — keep the correlation alive
    }
    pending.delete(event.data.id);
    entry.resolve(event.data);
  };
  // A worker that dies (an SBOM too big for memory, a crash) must not leave
  // the UI waiting: every pending job resolves with an error, and the next
  // job starts a fresh worker.
  worker.onerror = (event: ErrorEvent) => {
    event.preventDefault();
    failPending(event.message || 'the background worker stopped');
  };
  return worker;
}

function failPending(message: string): void {
  for (const [id, entry] of pending) entry.resolve({ kind: 'error', id, message });
  pending.clear();
  worker?.terminate();
  worker = null;
}

/** Omit that distributes over the request union (plain Omit collapses it). */
type RequestInput = WorkerRequest extends infer T ? (T extends WorkerRequest ? Omit<T, 'id'> : never) : never;

function run(
  request: RequestInput,
  transfer?: Transferable[],
  onProgress?: (done: number, total: number) => void,
): Promise<WorkerResponse> {
  return new Promise((resolve) => {
    const id = nextId++;
    pending.set(id, { resolve, ...(onProgress ? { onProgress } : {}) });
    getWorker().postMessage({ ...request, id } as WorkerRequest, transfer ?? []);
  });
}

/**
 * Re-acquire the delivery bytes for a follow-up worker job. Pass the source
 * read together with the delivery the job is for: by the time a URL fetch
 * returns, another delivery may be open.
 */
async function jobSource(
  sourceRef: SourceRef | null = useAppStore.getState().sourceRef,
): Promise<{ blob?: Blob; buffer?: ArrayBuffer } | null> {
  if (!sourceRef) return null;
  if (sourceRef.kind === 'blob') return { blob: sourceRef.blob };
  const fetched = await fetch(sourceRef.url);
  if (!fetched.ok) return null;
  return { buffer: await fetched.arrayBuffer() };
}

/**
 * Counts the deliveries opened. The one opened last is the one shown: an
 * answer that arrives for an earlier open is dropped, whichever job the
 * worker finishes first.
 */
let loadRun = 0;

function beginLoad(fileName: string): number {
  useAppStore.getState().actions.loadStarted(fileName);
  return ++loadRun;
}

/**
 * `extra` carries findings from before the worker (files the host could not
 * read). The delivery shows at once; its SBOMs are analysed right after, as
 * their own job, so the dashboard never waits for SBOM parsing.
 */
async function commit(
  run: number,
  fileName: string,
  response: WorkerResponse,
  sourceRef: SourceRef | null,
  extra: Diagnostic[] = [],
  sbomBudget = SBOM_ANALYSIS_BUDGET_DEFAULT,
): Promise<void> {
  if (run !== loadRun) return;
  const { actions } = useAppStore.getState();
  if (response.kind === 'error') {
    actions.loadFailed(fileName, [
      ...extra,
      { severity: 'error', code: 'WORKER_FAILED', message: `Reading this delivery stopped: ${response.message}` },
    ]);
    return;
  }
  if (response.kind !== 'bundle') return;
  const diagnostics = [...extra, ...response.diagnostics];
  if (response.bundle) {
    actions.loadSucceeded(
      {
        bundle: response.bundle,
        extracted: response.extracted,
        sbomAnalyses: {},
        sbomPackages: {},
        vexSources: deliveryVexSources(response.bundle),
        diagnostics,
      },
      sourceRef,
    );
    void analyseOnLoad(sbomBudget);
  } else {
    actions.loadFailed(fileName, diagnostics);
  }
}

async function openBlobWith(
  fileName: string,
  blob: Blob,
  options: BundleWalkOptions | undefined,
  extra: Diagnostic[],
): Promise<void> {
  const load = beginLoad(fileName);
  // The worker streams archives from the Blob via slice() (disk-backed for
  // picked files and large pushed files alike).
  const { sbomBudget, ...walk } = options ?? {};
  await commit(
    load,
    fileName,
    await run({ kind: 'bundle', fileName, blob, ...(options ? { options: walk } : {}) }),
    { kind: 'blob', blob },
    extra,
    sbomBudget,
  );
}

/** Open one delivery (CTF/component archive/.tgz or a bare descriptor). */
export async function openBlob(fileName: string, blob: Blob, options?: BundleWalkOptions): Promise<void> {
  await openBlobWith(fileName, blob, options, []);
}

/** Open a file the user picked or dropped. */
export async function openFile(file: File, options?: BundleWalkOptions): Promise<void> {
  await openBlob(file.name, file, options);
}

/**
 * Files pushed by the host (VS Code: custom editor, folder, workspace scan,
 * registry, deep link). One file opens as itself; several descriptors become
 * ONE bundle; with archives among them, the first archive opens - OCM Lens
 * shows one delivery at a time, and the worker says so.
 */
export async function openHostPush(files: HostPushFile[]): Promise<void> {
  if (files.length === 0) return;
  const readable = files.filter((f): f is Extract<HostPushFile, { blob: Blob }> => f.blob !== undefined);
  const unreadable: Diagnostic[] = files.flatMap((f) =>
    f.error === undefined
      ? []
      : [
          {
            severity: 'error' as const,
            code: 'HOST_FILE_UNREADABLE',
            message: `VS Code could not hand ${f.fileName} to OCM Lens (${f.error}). Check that the file still exists and is readable, then open it again.`,
          },
        ],
  );
  if (readable.length === 0) {
    loadRun++; // nothing to wait for, and an earlier open must not answer over this
    useAppStore
      .getState()
      .actions.loadFailed(files.length === 1 ? files[0]!.fileName : `${files.length} files`, unreadable);
    return;
  }
  if (readable.length === 1) {
    await openBlobWith(readable[0]!.fileName, readable[0]!.blob, undefined, unreadable);
    return;
  }
  const label = `${readable.length} files`;
  const load = beginLoad(label);
  const response = await run({ kind: 'open-many', files: readable });
  const source =
    response.kind === 'bundle' && response.sourceIndex !== undefined ? readable[response.sourceIndex] : undefined;
  await commit(load, label, response, source ? { kind: 'blob', blob: source.blob } : null, unreadable);
}

/** Open a delivery served next to the app (demo, or the `?open=` dev hook). */
export async function openFromUrl(url: string, options?: BundleWalkOptions): Promise<void> {
  const fileName = url.split('/').pop() ?? url;
  const load = beginLoad(fileName);
  try {
    const response = await fetch(url);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const buffer = await response.arrayBuffer();
    const { sbomBudget, ...walk } = options ?? {};
    await commit(
      load,
      fileName,
      await run({ kind: 'bundle', fileName, buffer, ...(options ? { options: walk } : {}) }, [buffer]),
      { kind: 'url', url },
      [],
      sbomBudget,
    );
  } catch (error) {
    if (load !== loadRun) return;
    useAppStore.getState().actions.loadFailed(fileName, [
      { severity: 'error', code: 'URL_UNAVAILABLE', message: `Could not load ${url}: ${String(error)}` },
    ]);
  }
}

export const DEMO_FILE = 'ecme-delivery.ctf.tar';

/** The bundled demo delivery — one click to a populated dashboard. */
export async function openDemo(): Promise<void> {
  await openFromUrl(`examples/${DEMO_FILE}`);
}

export const SBOM_DEMO_FILE = 'ecme-sbom-delivery.ctf.tar';

/** The SBOM evidence demo: every binding level, an external SBOM and a gap. */
export async function openSbomDemo(): Promise<void> {
  await openFromUrl(`examples/${SBOM_DEMO_FILE}`);
  if (useAppStore.getState().delivery) useAppStore.getState().actions.setView('sboms');
}

/**
 * Pull one blob back out of the opened delivery (download-on-demand). The
 * viewer never holds blob bytes; the archive is re-read from its source.
 * With the resource's declared digest, only bytes that match it come back.
 */
export async function extractBlob(
  localReference: string,
  declared?: Record<string, unknown>,
): Promise<{ bytes: Uint8Array } | { reason: string }> {
  const { delivery } = useAppStore.getState();
  const source = await jobSource();
  if (!source || !delivery) return { reason: 'the delivery is no longer open' };
  const response = await run(
    { kind: 'extract', fileName: delivery.bundle.fileName, localReference, ...(declared ? { declared } : {}), ...source },
    source.buffer ? [source.buffer] : [],
  );
  if (response.kind === 'extract' && response.bytes) return { bytes: response.bytes };
  return { reason: response.kind === 'extract' && response.reason ? response.reason : 'the blob could not be read back from the archive' };
}

/** The digest node a resource declares, when it declares one. */
export function declaredDigest(raw: Record<string, unknown>): Record<string, unknown> | undefined {
  const declared = raw.digest;
  return typeof declared === 'object' && declared !== null && !Array.isArray(declared)
    ? (declared as Record<string, unknown>)
    : undefined;
}

/**
 * Run the deferred digest checks — all pending ones, or an explicit subset.
 * Verdicts land in the store; progress feeds the caller's UI.
 */
export async function runDigestChecks(
  targets?: ArtifactRef[],
  onProgress?: (done: number, total: number) => void,
): Promise<boolean> {
  // The delivery and its bytes are read together, and the results go back
  // to that delivery only: another may be open by the time they arrive.
  const { delivery, sourceRef, actions } = useAppStore.getState();
  if (!delivery) return false;
  const wanted =
    targets &&
    new Set(targets.map((t) => `${t.cvId}\u0000${t.role}\u0000${t.index}`));
  const checks: DigestCheckRequest[] = [];
  for (const cv of delivery.bundle.componentVersions) {
    const collect = (role: 'resource' | 'source', artifacts: typeof cv.resources) => {
      artifacts.forEach((artifact, index) => {
        if (artifact.blob?.digestCheck !== 'pending') return;
        if (wanted && !wanted.has(`${cv.id}\u0000${role}\u0000${index}`)) return;
        const access = artifact.access?.raw ?? {};
        const localReference =
          typeof access.localReference === 'string'
            ? access.localReference
            : typeof access.filename === 'string'
              ? access.filename
              : null;
        const declared = artifact.raw.digest;
        if (!localReference || typeof declared !== 'object' || declared === null) return;
        checks.push({
          cvId: cv.id,
          role,
          index,
          localReference,
          declared: declared as Record<string, unknown>,
        });
      });
    };
    collect('resource', cv.resources);
    collect('source', cv.sources);
  }
  if (checks.length === 0) return true;

  const source = await jobSource(sourceRef);
  if (!source) return false;
  const response = await run(
    { kind: 'digests', fileName: delivery.bundle.fileName, checks, ...source },
    source.buffer ? [source.buffer] : [],
    onProgress,
  );
  if (response.kind !== 'digests') return false;
  actions.applyDigestResults(response.results, delivery.extracted);
  return true;
}

/** Each extracted SBOM once, in bundle order. */
function sbomItems(delivery: LoadedDelivery): SbomAnalysisItem[] {
  const items: SbomAnalysisItem[] = [];
  const seen = new Set<string>();
  for (const cv of delivery.bundle.componentVersions) {
    for (const artifact of cv.resources) {
      const sbom = artifact.sbom;
      const entry = sbom ? delivery.extracted[sbom.extractedIndex] : undefined;
      if (!sbom || !entry || seen.has(sbom.sha1)) continue;
      seen.add(sbom.sha1);
      items.push({ sha1: sbom.sha1, fileName: sbom.fileName, bytes: entry.bytes });
    }
  }
  return items;
}

/** The latest analysis run; an older run's progress never overwrites it. */
let sbomRunId = 0;

/**
 * Analyse SBOMs in the worker. The store keeps the bytes for downloads, so
 * copies go over; summaries come back and land only in the delivery they
 * were started for.
 */
async function analyse(items: SbomAnalysisItem[], delivery: LoadedDelivery): Promise<boolean> {
  const { actions } = useAppStore.getState();
  const id = ++sbomRunId;
  actions.setSbomError(null);
  actions.setSbomRun({ done: 0, total: items.length });
  try {
    const copies = items.map((item) => ({ ...item, bytes: item.bytes.slice() }));
    const response = await run(
      { kind: 'sbom-analyze', items: copies },
      copies.map((item) => item.bytes.buffer as ArrayBuffer),
      (done, total) => {
        if (id === sbomRunId) actions.setSbomRun({ done, total });
      },
    );
    if (response.kind !== 'sbom-analyze') {
      if (id === sbomRunId) {
        actions.setSbomError(response.kind === 'error' ? response.message : 'the analysis did not finish');
      }
      return false;
    }
    actions.applySbomAnalyses(response.analyses, delivery.extracted);
    return true;
  } finally {
    if (id === sbomRunId) actions.setSbomRun(null);
  }
}

/**
 * Right after opening: analyse SBOMs in bundle order until the budget is
 * spent; the rest is marked deferred and waits for "Analyse now".
 */
async function analyseOnLoad(budget: number): Promise<void> {
  const { delivery, actions } = useAppStore.getState();
  if (!delivery) return;
  const now: SbomAnalysisItem[] = [];
  const later: Record<string, SbomAnalysis> = {};
  let remaining = budget;
  for (const item of sbomItems(delivery)) {
    if (item.bytes.byteLength <= remaining) {
      remaining -= item.bytes.byteLength;
      now.push(item);
    } else {
      later[item.sha1] = { state: 'deferred', size: item.bytes.byteLength };
    }
  }
  if (Object.keys(later).length > 0) actions.applySbomAnalyses(later, delivery.extracted);
  if (now.length > 0) await analyse(now, delivery);
}

/** "Analyse now": every SBOM not analysed yet (past the budget, or after a failed run). */
export async function runSbomAnalysis(): Promise<boolean> {
  const { delivery } = useAppStore.getState();
  if (!delivery) return false;
  const pending = sbomItems(delivery).filter((item) => {
    const state = delivery.sbomAnalyses[item.sha1]?.state;
    return state === undefined || state === 'deferred';
  });
  if (pending.length === 0) return true;
  return analyse(pending, delivery);
}

/** One package-list read at a time; a later request waits and then reads what is still missing. */
let packageQueue: Promise<unknown> = Promise.resolve();

/**
 * Read the package lists of every analysed SBOM that has none yet (the
 * Packages view and the report call this; SBOMs analysed later, through
 * "Analyse now", are read on the next call). Lists land only in the
 * delivery they were read for.
 */
export function loadSbomPackages(): Promise<boolean> {
  const next = packageQueue.then(readMissingPackages);
  packageQueue = next.catch(() => undefined);
  return next;
}

async function readMissingPackages(): Promise<boolean> {
  const { delivery, actions } = useAppStore.getState();
  if (!delivery) return false;
  const items = sbomItems(delivery).filter(
    (item) => delivery.sbomAnalyses[item.sha1]?.state === 'analyzed' && !(item.sha1 in delivery.sbomPackages),
  );
  if (items.length === 0) return true;
  actions.setPackageError(null);
  actions.setPackageRun({ done: 0, total: items.length });
  try {
    const copies = items.map((item) => ({ ...item, bytes: item.bytes.slice() }));
    const response = await run(
      { kind: 'sbom-packages', items: copies },
      copies.map((item) => item.bytes.buffer as ArrayBuffer),
      (done, total) => {
        if (useAppStore.getState().delivery?.extracted === delivery.extracted) actions.setPackageRun({ done, total });
      },
    );
    if (response.kind !== 'sbom-packages') {
      if (useAppStore.getState().delivery?.extracted === delivery.extracted) {
        actions.setPackageError(response.kind === 'error' ? response.message : 'reading the packages did not finish');
      }
      return false;
    }
    actions.applySbomPackages(response.lists, delivery.extracted);
    return true;
  } finally {
    if (useAppStore.getState().delivery?.extracted === delivery.extracted) actions.setPackageRun(null);
  }
}

/**
 * The VEX and CSAF documents the delivery holds or declares: stored ones
 * wait to be read, external ones are named and never fetched (offline only).
 */
function deliveryVexSources(bundle: OcmBundle): VexEntry[] {
  return vexResources(bundle).map((resource) => ({
    key: `res:${resource.ref.cvId}#${resource.ref.index}`,
    origin: { kind: 'resource', ref: resource.ref },
    name: resource.name,
    state: resource.presence === 'local' ? 'pending' : 'external',
    ...(resource.byContent ? { byContent: true } : {}),
  }));
}

/** One VEX read at a time, like the package lists. */
let vexQueue: Promise<unknown> = Promise.resolve();

/**
 * Read the delivery's VEX and CSAF documents that are still pending (the
 * Packages view and the report call this). Results land only in the
 * delivery they were read for.
 */
export function loadVexSources(): Promise<boolean> {
  const next = vexQueue.then(readPendingVex);
  vexQueue = next.catch(() => undefined);
  return next;
}

async function readPendingVex(): Promise<boolean> {
  const { delivery } = useAppStore.getState();
  if (!delivery) return false;
  const pending = delivery.vexSources.filter((entry) => entry.state === 'pending');
  if (pending.length === 0) return true;
  const items: VexReadItem[] = [];
  const oversized: Record<string, VexReadResult> = {};
  for (const entry of pending) {
    if (entry.origin.kind !== 'resource') continue;
    const { cvId, index } = entry.origin.ref;
    const artifact = delivery.bundle.componentVersions.find((cv) => cv.id === cvId)?.resources[index];
    const access = artifact?.access?.raw ?? {};
    const localReference =
      typeof access.localReference === 'string'
        ? access.localReference
        : typeof access.filename === 'string'
          ? access.filename
          : undefined;
    if (!localReference) continue;
    // Never extracted: no VEX or CSAF document is this large, and a blob
    // only typed or marked as one could be anything.
    if ((artifact?.blob?.size ?? 0) > VEX_DOCUMENT_MAX) oversized[entry.key] = { reason: TOO_LARGE };
    else {
      const declared = artifact ? declaredDigest(artifact.raw) : undefined;
      items.push({ key: entry.key, fileName: entry.name, localReference, ...(declared ? { declared } : {}) });
    }
  }
  if (Object.keys(oversized).length > 0) {
    useAppStore.getState().actions.applyVexResults(oversized, delivery.extracted);
  }
  if (items.length === 0) return true;
  const source = await jobSource();
  return readVex(items, delivery, source ?? {});
}

/** The largest VEX or CSAF document the core reads (after decompression). */
const VEX_DOCUMENT_MAX = Math.max(MAX_VEX_BYTES, MAX_CSAF_BYTES);
const TOO_LARGE = `larger than ${VEX_DOCUMENT_MAX / (1024 * 1024)} MB, not read`;

let addedFiles = 0;

/**
 * Add VEX or CSAF files the reader dropped or picked to the open delivery.
 * They are listed at once and read in turn with the delivery's own
 * documents, so a report asked for meanwhile waits for them. Files that are
 * neither, or cannot be read, stay listed as unreadable, with the reason.
 */
export function addVexFiles(files: readonly File[]): Promise<boolean> {
  const { delivery, actions } = useAppStore.getState();
  if (!delivery || files.length === 0) return Promise.resolve(false);
  const entries: VexEntry[] = files.map((file) => ({
    key: `file:${++addedFiles}`,
    origin: { kind: 'file', fileName: file.name },
    name: file.name,
    state: 'pending',
  }));
  actions.addVexEntries(entries, delivery.extracted);
  const next = vexQueue.then(() => readAddedFiles(files, entries, delivery));
  vexQueue = next.catch(() => undefined);
  return next;
}

async function readAddedFiles(
  files: readonly File[],
  entries: readonly VexEntry[],
  delivery: LoadedDelivery,
): Promise<boolean> {
  const items: VexReadItem[] = [];
  const unreadable: Record<string, VexReadResult> = {};
  for (const [i, file] of files.entries()) {
    const key = entries[i]!.key;
    if (file.size > VEX_DOCUMENT_MAX) {
      unreadable[key] = { reason: TOO_LARGE };
      continue;
    }
    try {
      items.push({ key, fileName: file.name, bytes: new Uint8Array(await file.arrayBuffer()) });
    } catch (e) {
      unreadable[key] = { reason: `the file could not be read (${e instanceof Error ? e.message : String(e)})` };
    }
  }
  if (Object.keys(unreadable).length > 0) {
    useAppStore.getState().actions.applyVexResults(unreadable, delivery.extracted);
  }
  return readVex(items, delivery, {});
}

async function readVex(
  items: VexReadItem[],
  delivery: LoadedDelivery,
  source: { blob?: Blob; buffer?: ArrayBuffer },
): Promise<boolean> {
  const { actions } = useAppStore.getState();
  const current = () => useAppStore.getState().delivery?.extracted === delivery.extracted;
  if (items.length === 0) return true;
  actions.setVexError(null);
  actions.setVexLoading(true);
  try {
    const transfer = [
      ...items.flatMap((item) => ('bytes' in item ? [item.bytes.buffer as ArrayBuffer] : [])),
      ...(source.buffer ? [source.buffer] : []),
    ];
    const response = await run({ kind: 'vex-read', items, ...source }, transfer);
    if (response.kind !== 'vex-read') {
      const message = response.kind === 'error' ? response.message : 'reading the documents did not finish';
      // An added file was handed over and cannot be read twice: it says why
      // instead of waiting. The delivery's own documents stay pending and
      // are read again on the next request.
      const files: Record<string, VexReadResult> = {};
      for (const item of items) if ('bytes' in item) files[item.key] = { reason: message };
      actions.applyVexResults(files, delivery.extracted);
      if (current()) actions.setVexError(message);
      return false;
    }
    actions.applyVexResults(response.results, delivery.extracted);
    return true;
  } finally {
    if (current()) actions.setVexLoading(false);
  }
}

/** VEX and CSAF are JSON documents of a few MB at most, named by a marker near the top. */
const VEX_FILE_MAX = 8 * 1024 * 1024;

/** Whether a dropped file is a VEX or CSAF document rather than a delivery. */
export async function isVexFile(file: File): Promise<boolean> {
  if (file.size > VEX_FILE_MAX) return false;
  try {
    const head = await file.slice(0, 64 * 1024).text();
    return head.trimStart().startsWith('{') && (head.includes('openvex.dev') || head.includes('csaf_version'));
  } catch {
    // Unreadable: opening it as a delivery says why.
    return false;
  }
}
