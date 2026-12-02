import { describe, expect, it } from 'vitest';
import { emptyFacets } from '../graph/search';
import { makeElementId } from '../model/ids';
import { CountingArray, countResolutionWalks, ids, syntheticDoc, timed, workspaceOf } from '../test-scale';
import type { LoadedDocument, WorkspaceState } from '../workspace/workspace';
import { PATH_SEP, flattenVisible } from './derive';
import { filterTree } from './filter';
import { revealPath } from './reveal';

/**
 * Reveal climbs from an element to a workspace root, and the tree filter
 * reveals up to 500 hits per search, on the UI thread. Who points at a
 * document and through which relationship is looked up, not searched for in
 * every resolution and every external edge at each step.
 */

/** `roots` documents that each reference one hub, which references `leaves` documents. */
function hub(roots: number, leaves: number): { ws: WorkspaceState; hubDoc: LoadedDocument } {
  const leafNames = ids('leaf', leaves);
  const hubDoc = syntheticDoc({
    name: 'hub',
    packages: ['H'],
    refs: leafNames.map((name, i) => [`DocumentRef-l${i}`, name] as const),
    lines: [
      'Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-H',
      ...leafNames.map((_, i) => `Relationship: SPDXRef-H CONTAINS DocumentRef-l${i}:SPDXRef-DOCUMENT`),
    ],
  });
  const ws = workspaceOf(
    ...leafNames.map((name) =>
      syntheticDoc({ name, packages: ['Leafpkg'], lines: ['Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-Leafpkg'] }),
    ),
    hubDoc,
    ...ids('root', roots).map((name) =>
      syntheticDoc({
        name,
        packages: ['R'],
        refs: [['DocumentRef-hub', 'hub']],
        lines: [
          'Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-R',
          'Relationship: SPDXRef-R CONTAINS DocumentRef-hub:SPDXRef-DOCUMENT',
        ],
      }),
    ),
  );
  return { ws, hubDoc };
}

const docId = (ws: WorkspaceState, name: string) => ws.order.find((id) => id.endsWith(`/${name}`))!;

describe('reveal: every step is a lookup', () => {
  it('climbs through a hub without walking the resolutions or the external edges per step', () => {
    const { ws: plain, hubDoc } = hub(50, 50);
    const edges = CountingArray.of_(hubDoc.indexes.externalEdges);
    (hubDoc.indexes as { externalEdges: unknown }).externalEdges = edges;
    const { ws, counter } = countResolutionWalks(plain);

    const leafElement = makeElementId(docId(plain, 'leaf49'), 'SPDXRef-Leafpkg');
    const first = revealPath(ws, leafElement)!;
    // root document, R, H, the leaf package
    expect(first.path.split(PATH_SEP)).toHaveLength(4);
    expect(first.expand).toHaveLength(3);
    for (let i = 0; i < 49; i++) revealPath(ws, makeElementId(docId(plain, `leaf${i}`), 'SPDXRef-Leafpkg'));

    // Fifty reveals: the resolutions once, the hub's external edges once.
    expect(counter.walks).toBeLessThanOrEqual(2);
    expect(edges.walks).toBeLessThanOrEqual(1);
    // The path is one the tree has.
    const rows = flattenVisible(plain, new Set(first.expand));
    expect(rows.some((row) => row.path === first.path)).toBe(true);
  });

  it('finds the one reference that leads to a package among 3000 references into its document', () => {
    // One package reaches each of 3000 packages of another document by a
    // reference of its own: only that reference leads to that package.
    const target = syntheticDoc({ name: 'target', packages: ids('P', 3000) });
    const owner = syntheticDoc({
      name: 'owner',
      packages: ['Top'],
      refs: ids('DocumentRef-t', 3000).map((docRef) => [docRef, 'target'] as const),
      lines: [
        'Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-Top',
        ...ids('DocumentRef-t', 3000).map((docRef, i) => `Relationship: SPDXRef-Top CONTAINS ${docRef}:SPDXRef-P${i}`),
      ],
    });
    const ws = workspaceOf(target, owner);

    const last = revealPath(ws, makeElementId(target.document.id, 'SPDXRef-P2999'))!;
    const rows = flattenVisible(ws, new Set(last.expand));
    expect(rows).toHaveLength(2 + 3000);
    expect(rows.at(-1)!.path).toBe(last.path);

    // 327 packages match "P29": each is revealed on its own.
    const { ms, value } = timed(() => filterTree(ws, 'P29', emptyFacets));
    expect(value.shown).toBe(327);
    expect(value.rows).toHaveLength(2 + 327);
    expect(ms).toBeLessThan(3000);
  });

  it('filters a hub of 3000 roots and 3000 leaves at once', () => {
    const { ws } = hub(3000, 3000);
    const { ms, value } = timed(() => filterTree(ws, 'Leafpkg', emptyFacets));
    expect(value.total).toBe(3000);
    expect(value.shown).toBe(500);
    expect(ms).toBeLessThan(3000);
  });
});
