import { describe, expect, it } from 'vitest';
import { CountingArray, countElementReads, countResolutionWalks, ids, syntheticDoc, timed, workspaceOf } from '../test-scale';
import { makeElementId } from '../model/ids';
import type { WorkspaceState } from '../workspace/workspace';
import type { TreeNode } from './derive';
import type { NodeTarget } from './derive';
import {
  PATH_SEP,
  collectElementSubtree,
  collectSubtreePaths,
  flattenVisible,
  forgetTreeKeys,
  getChildren,
  nodeKey,
  pruneExpandedPaths,
  rootNodes,
  targetFromNodeKey,
} from './derive';
import { revealPath } from './reveal';

/**
 * The tree is derived on the UI thread, per expanded node. These tests hold
 * the cost of one derivation to the size of its answer: a document's roots,
 * its place in the workspace and a splice of another document are worked out
 * once, not once per child or per edge.
 */

/** The element node of a document's only package-level root. */
function soleRoot(ws: WorkspaceState, docName: string): TreeNode {
  const docNode = rootNodes(ws).find((n) => n.target.kind === 'document' && n.target.docId.endsWith(docName))!;
  return getChildren(ws, docNode)[0]!;
}

/** A parent whose one package reaches a child document through `refs` references. */
function parentOf(childName: string, refs: number, target = 'SPDXRef-DOCUMENT') {
  return syntheticDoc({
    name: 'parent',
    packages: ['Parent'],
    refs: ids('DocumentRef-c', refs).map((docRef) => [docRef, childName] as const),
    lines: [
      'Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-Parent',
      ...ids('DocumentRef-c', refs).map((docRef) => `Relationship: SPDXRef-Parent CONTAINS ${docRef}:${target}`),
    ],
  });
}

describe('children of a node: the cost is the answer, not answer times references', () => {
  it('works out roots and child documents once, however many children and references there are', () => {
    const child = syntheticDoc({ name: 'child', packages: ids('P', 300) }); // no DESCRIBES: every package is a root
    const plain = workspaceOf(child, parentOf('child', 40));
    const parentNode = soleRoot(plain, 'parent');

    const { ws, counter: resolutions } = countResolutionWalks(plain);
    const elements = countElementReads(child);
    const children = getChildren(ws, parentNode);

    expect(children).toHaveLength(300);
    expect(new Set(children.map((n) => n.path)).size).toBe(300);
    // One walk to know which documents are children, one scan for the roots.
    expect(resolutions.walks).toBeLessThanOrEqual(2);
    expect(elements.reads).toBeLessThanOrEqual(2);
  });

  it('splices another document in once, not once per reference', () => {
    const child = syntheticDoc({
      name: 'child',
      packages: ids('P', 50),
      lines: ids('P', 50).map((id) => `Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-${id}`),
    });
    const describes = CountingArray.of_(child.document.describes);
    child.document.describes = describes;
    const ws = workspaceOf(child, parentOf('child', 40));
    const parentNode = soleRoot(ws, 'parent');

    describes.walks = 0;
    const children = getChildren(ws, parentNode);
    expect(children.map((n) => n.edgeType)).toEqual(Array(50).fill('CONTAINS'));
    expect(describes.walks).toBe(1);
  });

  it('opens a parent with 5000 references into a child of 20,000 rootless packages at once', () => {
    const child = syntheticDoc({ name: 'child', packages: ids('P', 20_000) });
    const ws = workspaceOf(child, parentOf('child', 5000));
    const parentNode = soleRoot(ws, 'parent');
    const { ms, value: children } = timed(() => getChildren(ws, parentNode));
    expect(children).toHaveLength(20_000);
    expect(ms).toBeLessThan(2000);
    // And the 20,000 roots of the child, opened as a document of its own.
    const alone = workspaceOf(child);
    const second = timed(() => getChildren(alone, rootNodes(alone)[0]!));
    expect(second.value).toHaveLength(20_000);
    expect(second.ms).toBeLessThan(2000);
  });
});

describe('expand all: the cap counts rows, not expanded parents', () => {
  /** `parents` packages under one top package, each reaching the same document of `roots` roots. */
  function fanOut(parents: number, roots: number) {
    const big = syntheticDoc({ name: 'big', packages: ids('R', roots) });
    const hub = syntheticDoc({
      name: 'hub',
      packages: ['Top', ...ids('M', parents)],
      refs: [['DocumentRef-big', 'big']],
      lines: [
        'Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-Top',
        ...ids('M', parents).flatMap((id) => [
          `Relationship: SPDXRef-Top CONTAINS SPDXRef-${id}`,
          `Relationship: SPDXRef-${id} CONTAINS DocumentRef-big:SPDXRef-DOCUMENT`,
        ]),
      ],
    });
    const ws = workspaceOf(big, hub);
    const docNode = rootNodes(ws)[0]!;
    return { ws, docNode, top: getChildren(ws, docNode)[0]! };
  }

  it('stops at about 20,000 rows and says so: 100 parents of 1000 rows each', () => {
    const { ws, docNode, top } = fanOut(100, 1000);
    const { paths, capped } = collectSubtreePaths(ws, top);
    expect(capped).toBe(true);
    // The top package (100 rows) and twenty of its parents (1000 rows each).
    expect(paths).toHaveLength(21);
    const rows = flattenVisible(ws, new Set([docNode.path, ...paths]));
    expect(rows.length).toBeLessThanOrEqual(2 + 100 + 20_000);
  });

  it('expands a subtree below the cap in full and does not call it capped', () => {
    const { ws, docNode, top } = fanOut(10, 100);
    const { paths, capped } = collectSubtreePaths(ws, top);
    expect(capped).toBe(false);
    expect(paths).toHaveLength(11);
    expect(flattenVisible(ws, new Set([docNode.path, ...paths]))).toHaveLength(2 + 10 + 10 * 100);
  });

  it('keeps the cap on expanded parents', () => {
    const { ws, top } = fanOut(10, 100);
    expect(collectSubtreePaths(ws, top, 3)).toMatchObject({ capped: true, paths: { length: 3 } });
  });
});

describe('subtree of an element: every element is queued once', () => {
  const describing = (name: string, count: number) =>
    syntheticDoc({
      name,
      packages: ids('P', count),
      lines: ids('P', count).map((id) => `Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-${id}`),
    });

  it('reaches the 2000 roots of a document behind 2000 references by walking them once', () => {
    const child = describing('child', 2000);
    const describes = CountingArray.of_(child.document.describes);
    child.document.describes = describes;
    const parent = parentOf('child', 2000);
    const ws = workspaceOf(child, parent);

    describes.walks = 0;
    const { ids: found, capped } = collectElementSubtree(ws, makeElementId(parent.document.id, 'SPDXRef-Parent'));
    expect(found.size).toBe(2001);
    expect(capped).toBe(false);
    expect(describes.walks).toBe(1);
  });

  it('holds 5000 references into 20,000 roots without queueing a hundred million ids', () => {
    const child = describing('child', 20_000);
    const parent = parentOf('child', 5000);
    const ws = workspaceOf(child, parent);
    const { ms, value } = timed(() => collectElementSubtree(ws, makeElementId(parent.document.id, 'SPDXRef-Parent')));
    expect(value.ids.size).toBe(20_001);
    expect(value.capped).toBe(false);
    expect(ms).toBeLessThan(2000);
  });

  it('still stops at the cap and says so', () => {
    const child = describing('child', 500);
    const parent = parentOf('child', 3);
    const ws = workspaceOf(child, parent);
    const { ids: found, capped } = collectElementSubtree(ws, makeElementId(parent.document.id, 'SPDXRef-Parent'), 100);
    expect(found.size).toBe(100);
    expect(capped).toBe(true);
    expect(found.has(makeElementId(parent.document.id, 'SPDXRef-Parent'))).toBe(true);
  });
});

describe('tree paths: one short key per node, however long the ids', () => {
  /** A chain of `depth` packages with ids of `idLength` characters, `leaves` more under the last one. */
  function deepChain(depth: number, idLength: number, leaves: number) {
    const long = 'x'.repeat(idLength);
    const chain = ids(`${long}-L`, depth);
    const leafIds = ids(`${long}-leaf`, leaves);
    const doc = syntheticDoc({
      name: 'deep',
      packages: [...chain, ...leafIds],
      lines: [
        `Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-${chain[0]}`,
        ...chain.slice(1).map((id, i) => `Relationship: SPDXRef-${chain[i]} CONTAINS SPDXRef-${id}`),
        ...leafIds.map((id) => `Relationship: SPDXRef-${chain[depth - 1]} CONTAINS SPDXRef-${id}`),
      ],
    });
    const ws = workspaceOf(doc);
    let node = rootNodes(ws)[0]!;
    for (let level = 0; level < depth; level++) node = getChildren(ws, node)[0]!;
    return { ws, deepest: node };
  }

  it('keeps every key short and a row at depth 41 under a kilobyte, with ids of 2000 characters', () => {
    const { ws, deepest } = deepChain(40, 2000, 2000);
    const keys = deepest.path.split(PATH_SEP);
    expect(keys).toHaveLength(41);
    expect(Math.max(...keys.map((key) => key.length))).toBeLessThanOrEqual(16);

    const leaves = getChildren(ws, deepest);
    expect(leaves).toHaveLength(2000);
    // What 2000 rows hold as paths: 42 short keys each, not 42 ids each.
    const pathCharacters = leaves.reduce((sum, leaf) => sum + leaf.path.length, 0);
    expect(pathCharacters).toBeLessThanOrEqual(2000 * 1000);
    // Reveal builds the same path from the leaf upwards.
    const leaf = leaves[1999]!;
    expect(leaf.target.kind).toBe('element');
    if (leaf.target.kind === 'element') expect(revealPath(ws, leaf.target.elementId)?.path).toBe(leaf.path);
  });

  it('gives a node one key, which names its target again and never holds the separator', () => {
    const doc = syntheticDoc({ name: 'keys', packages: ['A'] });
    const docId = doc.document.id;
    const elementId = makeElementId(docId, `SPDXRef-with${PATH_SEP}separator#and-fragment`);
    const targets: NodeTarget[] = [
      { kind: 'document', docId },
      { kind: 'extraRefs', docId },
      { kind: 'element', elementId },
      { kind: 'cycle', elementId },
      { kind: 'placeholder', owningDocId: docId, docRef: 'DocumentRef-x y', spdxId: null },
    ];
    const keys = targets.map((target) => nodeKey(target));
    expect(new Set(keys).size).toBe(5);
    expect(targets.map((target) => nodeKey(target))).toEqual(keys);
    expect(keys.map((key) => targetFromNodeKey(key))).toEqual(targets);
    for (const key of keys) {
      expect(key).not.toContain(PATH_SEP);
      expect(key.length).toBeLessThanOrEqual(16);
    }
    // The element a placeholder pointed at was never part of its key.
    expect(nodeKey({ kind: 'placeholder', owningDocId: docId, docRef: 'DocumentRef-x y', spdxId: 'SPDXRef-Z' })).toBe(keys[4]);
    expect(targetFromNodeKey('e')).toBeNull();
    expect(targetFromNodeKey('zzzz')).toBeNull();
  });

  it('forgets the keys of a document that left, and never hands one out again', () => {
    const gone = syntheticDoc({ name: 'gone', packages: ['A'] }).document.id;
    const stays = syntheticDoc({ name: 'stays', packages: ['A'] }).document.id;
    const goneTarget: NodeTarget = { kind: 'element', elementId: makeElementId(gone, 'SPDXRef-A') };
    const staysTarget: NodeTarget = { kind: 'document', docId: stays };
    const goneKey = nodeKey(goneTarget);
    const staysKey = nodeKey(staysTarget);
    const expanded = new Set([staysKey, [staysKey, goneKey].join(PATH_SEP)]);

    expect([...pruneExpandedPaths(expanded, new Set([gone]))]).toEqual([staysKey]);
    forgetTreeKeys([gone]);
    expect(targetFromNodeKey(goneKey)).toBeNull();
    expect(targetFromNodeKey(staysKey)).toEqual(staysTarget);
    expect(nodeKey(goneTarget)).not.toBe(goneKey);
    // A path with a forgotten key is stale, whichever document is removed next.
    expect([...pruneExpandedPaths(expanded, new Set(['urn:other' as never]))]).toEqual([staysKey]);
  });
});
