import { describe, expect, it } from 'vitest';
import { reachableDocs } from '../analysis/diff';
import { documentGraph } from '../graph/documentGraph';
import type { DocumentId } from '../model/ids';
import { countResolutionWalks, ids, syntheticDoc, timed, workspaceOf } from '../test-scale';
import { removalPlan } from './removalPlan';
import type { WorkspaceState } from './workspace';
import { workspaceRoots } from './workspace';

/**
 * Who references whom is read off the resolutions once per workspace
 * snapshot. The map, the reachable set of a document and the removal plan
 * walk documents and their references, not the resolutions per document.
 */

/** `roots` documents that each reference one hub, which references `leaves` documents. */
function hub(roots: number, leaves: number): WorkspaceState {
  const leafNames = ids('leaf', leaves);
  const docs = [
    ...leafNames.map((name) => syntheticDoc({ name, packages: ['L'] })),
    syntheticDoc({
      name: 'hub',
      packages: ['H'],
      refs: leafNames.map((name, i) => [`DocumentRef-l${i}`, name] as const),
      lines: leafNames.map((_, i) => `Relationship: SPDXRef-H CONTAINS DocumentRef-l${i}:SPDXRef-DOCUMENT`),
    }),
    ...ids('root', roots).map((name) =>
      syntheticDoc({
        name,
        packages: ['R'],
        refs: [['DocumentRef-hub', 'hub']],
        lines: ['Relationship: SPDXRef-R CONTAINS DocumentRef-hub:SPDXRef-DOCUMENT'],
      }),
    ),
  ];
  return workspaceOf(...docs);
}

const docId = (ws: WorkspaceState, name: string) => ws.order.find((id) => id.endsWith(`/${name}`))!;

describe('document links: the resolutions are walked once per snapshot', () => {
  it('draws the map, finds what a document reaches and plans a removal in at most two walks each', () => {
    const plain = hub(50, 50);

    const forGraph = countResolutionWalks(plain);
    const graph = documentGraph(forGraph.ws);
    expect(graph.nodes).toHaveLength(101);
    expect(graph.edges).toHaveLength(100);
    expect(graph.levelCount).toBe(3);
    expect(forGraph.counter.walks).toBeLessThanOrEqual(2);

    const forReach = countResolutionWalks(plain);
    expect(reachableDocs(forReach.ws, docId(plain, 'root0'))).toHaveLength(52);
    expect(forReach.counter.walks).toBeLessThanOrEqual(2);

    const forPlan = countResolutionWalks(plain);
    const plan = removalPlan(forPlan.ws, new Set([docId(plain, 'root0')]));
    expect(plan).toEqual({ requested: [docId(plain, 'root0')], orphaned: [] });
    expect(forPlan.counter.walks).toBeLessThanOrEqual(2);
  });

  it('plans removals in a hub of 1000 roots and 1000 leaves at once', () => {
    const ws = hub(1000, 1000);
    expect(workspaceRoots(ws)).toHaveLength(1000);

    // One root of many: the hub and its leaves stay anchored by the others.
    const one = timed(() => removalPlan(ws, new Set([docId(ws, 'root0')])));
    expect(one.value.orphaned).toEqual([]);
    expect(one.ms).toBeLessThan(2000);

    // Every root: the hub and all leaves are dragged along, in workspace order.
    const everyRoot = new Set<DocumentId>(ws.order.filter((id) => /\/root\d+$/.test(id)));
    const all = timed(() => removalPlan(ws, everyRoot));
    expect(all.value.requested).toHaveLength(1000);
    expect(all.value.orphaned).toHaveLength(1001);
    expect(all.value.orphaned.at(-1)).toBe(docId(ws, 'hub'));
    expect(all.ms).toBeLessThan(2000);

    const graph = timed(() => documentGraph(ws));
    expect(graph.value.edges).toHaveLength(2000);
    expect(graph.ms).toBeLessThan(2000);
  });
});
