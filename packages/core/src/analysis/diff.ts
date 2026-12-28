import type { DocumentId } from '../model/ids';
import { compareText } from '../util/collate';
import { markdownText } from '../util/markdown';
import type { WorkspaceState } from '../workspace/workspace';
import { workspaceLinks } from '../workspace/workspace';
import type { VersionOccurrence } from './conflicts';
import { NO_VERSION, byVersion, packageKey } from './conflicts';

/**
 * Compares two cascades (a document plus everything reachable through its
 * resolved external references) package by package — the "what changed
 * between release 1.1 and 1.2" question, across document boundaries.
 */

export interface DiffSide {
  versions: string[];
  /** Normalized checksum fingerprints (`ALGO:hex`), sorted; may be empty. */
  digests: string[];
  occurrences: VersionOccurrence[];
}

export interface DiffEntry {
  key: string;
  name: string;
  side: DiffSide;
}

export type DiffReason = 'version' | 'digest';

export interface DiffChange {
  key: string;
  name: string;
  a: DiffSide;
  b: DiffSide;
  /**
   * Why this entry counts as changed. 'digest' alone is the interesting
   * delivery case: same version, different bytes (rebuild, repack, or
   * tampering). Digests are only compared when BOTH sides carry at least
   * one checksum — a side without checksums yields no digest verdict.
   */
  reasons: DiffReason[];
}

export interface CascadeDiff {
  added: DiffEntry[];
  removed: DiffEntry[];
  changed: DiffChange[];
  unchanged: number;
  aDocCount: number;
  bDocCount: number;
}

/**
 * The document plus every document reachable via resolved refs (cycle-safe).
 * Docs in `exclude` are never entered — used by removal planning to ask
 * "what remains reachable once these documents are gone".
 */
export function reachableDocs(
  ws: WorkspaceState,
  root: DocumentId,
  exclude?: ReadonlySet<DocumentId>,
): DocumentId[] {
  return reachableFrom(ws, [root], exclude);
}

/**
 * Every document reachable from any of the starting documents, each once, in
 * the order one search from all of them finds it. Asking for many starts
 * costs one walk of the documents and their references, not one per start.
 */
export function reachableFrom(
  ws: WorkspaceState,
  starts: Iterable<DocumentId>,
  exclude?: ReadonlySet<DocumentId>,
): DocumentId[] {
  const { byOwner } = workspaceLinks(ws);
  const visited = new Set<DocumentId>();
  const queue: DocumentId[] = [...starts];
  // A queue read by index: shift() moves every remaining entry.
  for (let head = 0; head < queue.length; head++) {
    const docId = queue[head]!;
    if (visited.has(docId) || !ws.documents.has(docId) || exclude?.has(docId)) continue;
    visited.add(docId);
    for (const link of byOwner.get(docId) ?? []) {
      if (!visited.has(link.targetDocId)) queue.push(link.targetDocId);
    }
  }
  return [...visited];
}

interface SideEntry {
  name: string;
  versions: Set<string>;
  digests: Set<string>;
  occurrences: VersionOccurrence[];
}

function collectSide(ws: WorkspaceState, docIds: readonly DocumentId[]): Map<string, SideEntry> {
  const entries = new Map<string, SideEntry>();
  for (const docId of docIds) {
    const loaded = ws.documents.get(docId);
    if (!loaded) continue;
    for (const element of loaded.document.elements) {
      if (element.kind !== 'package') continue;
      const key = packageKey(element);
      let entry = entries.get(key);
      if (!entry) {
        entry = { name: element.name, versions: new Set(), digests: new Set(), occurrences: [] };
        entries.set(key, entry);
      }
      entry.versions.add(element.version ?? NO_VERSION);
      for (const checksum of element.checksums ?? []) {
        entry.digests.add(`${checksum.algorithm.toUpperCase()}:${checksum.value.toLowerCase()}`);
      }
      entry.occurrences.push({ element, docId, docName: loaded.document.name });
    }
  }
  return entries;
}

export function diffCascades(ws: WorkspaceState, aRoot: DocumentId, bRoot: DocumentId): CascadeDiff {
  const aDocs = reachableDocs(ws, aRoot);
  const bDocs = reachableDocs(ws, bRoot);
  const a = collectSide(ws, aDocs);
  const b = collectSide(ws, bDocs);

  const added: DiffEntry[] = [];
  const removed: DiffEntry[] = [];
  const changed: DiffChange[] = [];
  let unchanged = 0;

  for (const [key, entry] of b) {
    if (!a.has(key)) added.push({ key, name: entry.name, side: toSide(entry) });
  }
  for (const [key, entry] of a) {
    const other = b.get(key);
    if (!other) {
      removed.push({ key, name: entry.name, side: toSide(entry) });
      continue;
    }
    const reasons: DiffReason[] = [];
    if (!sameSet(entry.versions, other.versions)) reasons.push('version');
    // Same version but different bytes is the delivery-grade signal; only
    // judged when both sides actually carry checksums.
    if (entry.digests.size > 0 && other.digests.size > 0 && !sameSet(entry.digests, other.digests)) {
      reasons.push('digest');
    }
    if (reasons.length > 0) {
      changed.push({ key, name: entry.name, a: toSide(entry), b: toSide(other), reasons });
    } else {
      unchanged++;
    }
  }

  const byName = (x: { name: string }, y: { name: string }) => compareText(x.name, y.name);
  added.sort(byName);
  removed.sort(byName);
  changed.sort(byName);
  return { added, removed, changed, unchanged, aDocCount: aDocs.length, bDocCount: bDocs.length };
}

function toSide(entry: SideEntry): DiffSide {
  return {
    versions: [...entry.versions].sort(byVersion),
    digests: [...entry.digests].sort(),
    occurrences: entry.occurrences,
  };
}

function sameSet(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
  if (a.size !== b.size) return false;
  for (const v of a) if (!b.has(v)) return false;
  return true;
}

/** Human-readable summary, e.g. for release notes. Names and versions are the documents' words: markdownText. */
export function diffToMarkdown(diff: CascadeDiff, aName: string, bName: string): string {
  const lines = [
    `## SBOM diff: ${markdownText(aName)} to ${markdownText(bName)}`,
    '',
    `${diff.added.length} added · ${diff.removed.length} removed · ${diff.changed.length} changed · ${diff.unchanged} unchanged`,
    '',
  ];
  const versions = (side: { versions: readonly string[] }) => markdownText(side.versions.join(' / '));
  const section = (title: string, entries: readonly DiffEntry[]) => {
    if (entries.length === 0) return;
    lines.push(`### ${title} (${entries.length})`, '');
    for (const entry of entries) lines.push(`- **${markdownText(entry.name)}** ${versions(entry.side)}`);
    lines.push('');
  };
  section('Added', diff.added);
  section('Removed', diff.removed);
  if (diff.changed.length > 0) {
    lines.push(`### Changed (${diff.changed.length})`, '');
    for (const change of diff.changed) {
      const digestOnly = !change.reasons.includes('version');
      lines.push(
        digestOnly
          ? `- **${markdownText(change.name)}** ${versions(change.a)} (content changed, same version)`
          : `- **${markdownText(change.name)}** ${versions(change.a)} to ${versions(change.b)}${change.reasons.includes('digest') ? ' (content changed)' : ''}`,
      );
    }
    lines.push('');
  }
  return lines.join('\n');
}
