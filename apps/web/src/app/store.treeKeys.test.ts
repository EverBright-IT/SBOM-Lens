import type { LoadedDocument } from '@sbomlens/core';
import { PATH_SEP, buildIndexes, getChildren, nodeKey, parseDocument, rootNodes, targetFromNodeKey } from '@sbomlens/core';
import { beforeEach, describe, expect, it } from 'vitest';
import { useAppStore } from './store';

/**
 * Tree keys are short tokens the core hands out per document. The store
 * prunes the paths of a removed document and lets its keys go, so a long
 * session does not keep a token for every node it ever showed.
 */

function loaded(name: string): LoadedDocument {
  const text = [
    'SPDXVersion: SPDX-2.3',
    'DataLicense: CC0-1.0',
    'SPDXID: SPDXRef-DOCUMENT',
    `DocumentName: ${name}`,
    `DocumentNamespace: https://example.org/spdxdocs/${name}`,
    'Creator: Tool: test',
    'Created: 2026-01-01T00:00:00Z',
    'PackageName: app',
    'SPDXID: SPDXRef-app',
    'PackageDownloadLocation: NOASSERTION',
    'Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-app',
    '',
  ].join('\n');
  const { document } = parseDocument({ fileName: `${name}.spdx`, text, sha1: name.padEnd(40, '0'), byteSize: text.length });
  if (!document) throw new Error('fixture did not parse');
  return { document, indexes: buildIndexes(document), source: { fileName: `${name}.spdx`, byteSize: text.length, sha1: name.padEnd(40, '0'), text } };
}

describe('tree keys follow the documents of the workspace', () => {
  beforeEach(() => useAppStore.getState().actions.clearAll());

  it('forgets the keys of a removed document and keeps the others', () => {
    const { actions } = useAppStore.getState();
    const [a, b] = [loaded('a'), loaded('b')];
    actions.addLoadedBatch([a, b]);
    const ws = useAppStore.getState().ws;
    const [rootA, rootB] = rootNodes(ws);
    const appA = getChildren(ws, rootA!)[0]!;
    actions.expandPaths([rootA!.path, rootB!.path, appA.path]);

    actions.removeDocs([a.document.id]);
    expect([...useAppStore.getState().expanded]).toEqual([rootB!.path]);
    expect(targetFromNodeKey(rootA!.path)).toBeNull();
    expect(targetFromNodeKey(appA.path.split(PATH_SEP)[1]!)).toBeNull();
    expect(targetFromNodeKey(rootB!.path)).toEqual({ kind: 'document', docId: b.document.id });

    // The same document again: new keys, so nothing stale can match.
    actions.addLoadedBatch([a]);
    expect(nodeKey({ kind: 'document', docId: a.document.id })).not.toBe(rootA!.path);
  });

  it('forgets every key when the workspace is cleared', () => {
    const { actions } = useAppStore.getState();
    const a = loaded('a');
    actions.addLoadedBatch([a]);
    const key = rootNodes(useAppStore.getState().ws)[0]!.path;
    actions.clearAll();
    expect(targetFromNodeKey(key)).toBeNull();
  });
});
