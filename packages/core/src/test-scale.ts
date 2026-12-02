import { loadedFromText } from './test-fixtures';
import type { LoadedDocument, WorkspaceState } from './workspace/workspace';
import { addDocuments, emptyWorkspace } from './workspace/workspace';

/**
 * Test support for the scale tests: synthetic SPDX documents of a chosen
 * size, and counters that make "how often was this walked" an assertion
 * instead of a stopwatch reading. Imported by tests only.
 */

const NAMESPACE = 'https://example.org/spdxdocs/';

export interface SyntheticDoc {
  name: string;
  /** Package ids; each becomes `SPDXRef-<id>`. */
  packages: readonly string[];
  /** ExternalDocumentRefs as [docRef, name of the target document]. */
  refs?: readonly (readonly [docRef: string, target: string])[];
  /** Further tag-value lines, relationships as a rule. */
  lines?: readonly string[];
}

/** A tag-value SPDX 2.3 document; a ref resolves to its target by namespace. */
export function syntheticDoc(doc: SyntheticDoc): LoadedDocument {
  const out = [
    'SPDXVersion: SPDX-2.3',
    'DataLicense: CC0-1.0',
    'SPDXID: SPDXRef-DOCUMENT',
    `DocumentName: ${doc.name}`,
    `DocumentNamespace: ${NAMESPACE}${doc.name}`,
  ];
  for (const [docRef, target] of doc.refs ?? []) {
    out.push(`ExternalDocumentRef: ${docRef} ${NAMESPACE}${target} SHA1:${'0'.repeat(40)}`);
  }
  out.push('Creator: Tool: scale-test', 'Created: 2026-01-01T00:00:00Z');
  for (const id of doc.packages) {
    out.push(`PackageName: ${id}`, `SPDXID: SPDXRef-${id}`, 'PackageDownloadLocation: NOASSERTION');
  }
  if (doc.lines) out.push(...doc.lines);
  return loadedFromText(`${doc.name}.spdx`, `${out.join('\n')}\n`);
}

export function workspaceOf(...docs: LoadedDocument[]): WorkspaceState {
  return addDocuments(emptyWorkspace, docs).workspace;
}

export const ids = (prefix: string, count: number): string[] =>
  Array.from({ length: count }, (_, i) => `${prefix}${i}`);

/** A Map that counts how often it is walked from start (not how far). */
export class CountingMap<K, V> extends Map<K, V> {
  walks = 0;
  override [Symbol.iterator](): MapIterator<[K, V]> {
    this.walks++;
    return super[Symbol.iterator]();
  }
  override entries(): MapIterator<[K, V]> {
    this.walks++;
    return super.entries();
  }
  override values(): MapIterator<V> {
    this.walks++;
    return super.values();
  }
  override keys(): MapIterator<K> {
    this.walks++;
    return super.keys();
  }
  override forEach(callback: (value: V, key: K, map: Map<K, V>) => void, thisArg?: unknown): void {
    this.walks++;
    super.forEach(callback, thisArg);
  }
}

/** The same workspace with its resolutions behind a walk counter. */
export function countResolutionWalks(ws: WorkspaceState): { ws: WorkspaceState; counter: CountingMap<string, unknown> } {
  const counter = new CountingMap(ws.resolutions);
  return { ws: { ...ws, resolutions: counter }, counter };
}

/** Counts how often a document's element list is read (every scan starts with one read). */
export function countElementReads(loaded: LoadedDocument): { reads: number } {
  const elements = loaded.document.elements;
  const counter = { reads: 0 };
  Object.defineProperty(loaded.document, 'elements', {
    configurable: true,
    get() {
      counter.reads++;
      return elements;
    },
  });
  return counter;
}

/** An array that counts how often it is iterated with for-of or spread. */
export class CountingArray<T> extends Array<T> {
  walks = 0;
  static override get [Symbol.species](): ArrayConstructor {
    return Array;
  }
  override [Symbol.iterator](): ArrayIterator<T> {
    this.walks++;
    return super[Symbol.iterator]();
  }
  static of_<T>(items: readonly T[]): CountingArray<T> {
    const out = new CountingArray<T>();
    for (let i = 0; i < items.length; i++) out.push(items[i]!);
    return out;
  }
}

/** Wall time of one call in milliseconds. */
export function timed<T>(run: () => T): { ms: number; value: T } {
  const start = performance.now();
  const value = run();
  return { ms: performance.now() - start, value };
}
