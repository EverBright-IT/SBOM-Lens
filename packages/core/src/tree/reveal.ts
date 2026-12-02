import type { DocumentId, ElementId } from '../model/ids';
import { makeElementId, splitElementId } from '../model/ids';
import type { LoadedDocument, WorkspaceState } from '../workspace/workspace';
import { childDocumentIds, workspaceLinks } from '../workspace/workspace';
import {
  CHILD_EDGE_RULES,
  PATH_SEP,
  docRootSpdxIds,
  informationalRefs,
  nodeKey,
} from './derive';

/**
 * Reveal runs on the UI thread, and the tree filter reveals up to 500 hits
 * per search. Each step of the climb is therefore a lookup: who points at a
 * document comes from the links of the snapshot, and what a document says
 * about its own roots, its informational refs and the relationships that
 * leave it is worked out once per loaded document.
 */

const rootSets = new WeakMap<LoadedDocument, ReadonlySet<string>>();

function isRootOf(loaded: LoadedDocument, spdxId: string): boolean {
  let roots = rootSets.get(loaded);
  if (!roots) {
    roots = new Set(docRootSpdxIds(loaded));
    rootSets.set(loaded, roots);
  }
  return roots.has(spdxId);
}

const informationalDocRefs = new WeakMap<LoadedDocument, ReadonlySet<string>>();

function hasInformationalRef(loaded: LoadedDocument, docRef: string): boolean {
  let refs = informationalDocRefs.get(loaded);
  if (!refs) {
    refs = new Set(informationalRefs(loaded).map((ref) => ref.docRef));
    informationalDocRefs.set(loaded, refs);
  }
  return refs.has(docRef);
}

/** A relationship of a document that crosses into another one from a local element. */
interface Crossing {
  /** Position of its rule in CHILD_EDGE_RULES: the order the climb tries them in. */
  rule: number;
  localSpdxId: string;
  /** The element named on the far side; null for a bare document reference. */
  endSpdxId: string | null;
}

const crossingsByDocument = new WeakMap<LoadedDocument, ReadonlyMap<string, readonly Crossing[]>>();
const RULE_BY_TYPE = new Map(CHILD_EDGE_RULES.map((rule, index) => [rule.type, { rule, index }]));

/** docRef -> the crossings through it, by rule and then in relationship order. */
function crossingsOf(owner: LoadedDocument): ReadonlyMap<string, readonly Crossing[]> {
  let byDocRef = crossingsByDocument.get(owner);
  if (!byDocRef) {
    const built = new Map<string, Crossing[]>();
    for (const edge of owner.indexes.externalEdges) {
      const found = RULE_BY_TYPE.get(edge.type);
      if (!found) continue;
      const end = found.rule.direction === 'forward' ? edge.to : edge.from;
      const localEnd = found.rule.direction === 'forward' ? edge.from : edge.to;
      if (end.kind !== 'external' || localEnd.kind !== 'local') continue;
      const crossing: Crossing = { rule: found.index, localSpdxId: localEnd.spdxId, endSpdxId: end.spdxId };
      const list = built.get(end.docRef);
      if (list) list.push(crossing);
      else built.set(end.docRef, [crossing]);
    }
    // Stable: within one rule the relationships keep their order.
    for (const list of built.values()) list.sort((a, b) => a.rule - b.rule);
    byDocRef = built;
    crossingsByDocument.set(owner, built);
  }
  return byDocRef;
}

export interface RevealTarget {
  /** Full tree path of the element. */
  path: string;
  /** Ancestor paths that must be expanded for the element to be visible. */
  expand: string[];
}

/**
 * Climbs from an element up to a workspace root, producing one concrete tree
 * path (elements can appear at several places; any one suffices for reveal).
 * Returns null when the element is unreachable from the roots — the caller
 * falls back to showing details without tree navigation.
 */
export function revealPath(ws: WorkspaceState, elementId: ElementId): RevealTarget | null {
  const keys = climbElement(ws, elementId, new Set());
  if (!keys) return null;
  const expand: string[] = [];
  for (let i = 1; i < keys.length; i++) {
    expand.push(keys.slice(0, i).join(PATH_SEP));
  }
  return { path: keys.join(PATH_SEP), expand };
}

function climbElement(
  ws: WorkspaceState,
  elementId: ElementId,
  visited: Set<string>,
): string[] | null {
  const key = nodeKey({ kind: 'element', elementId });
  if (visited.has(key) || visited.size > 128) return null;
  visited.add(key);

  const { documentId, spdxId } = splitElementId(elementId);
  const loaded = ws.documents.get(documentId);
  if (!loaded) return null;

  // Parent inside the same document via a child-edge rule.
  for (const rule of CHILD_EDGE_RULES) {
    const edges =
      rule.direction === 'forward'
        ? loaded.indexes.incoming.get(spdxId)
        : loaded.indexes.outgoing.get(spdxId);
    if (!edges) continue;
    for (const edge of edges) {
      if (edge.type !== rule.type || edge.type === 'DESCRIBES') continue;
      const parentEnd = rule.direction === 'forward' ? edge.from : edge.to;
      if (parentEnd.kind !== 'local' || parentEnd.spdxId === spdxId) continue;
      if (!loaded.indexes.elementBySpdxId.has(parentEnd.spdxId)) continue;
      const up = climbElement(ws, makeElementId(documentId, parentEnd.spdxId), visited);
      if (up) return [...up, key];
    }
  }

  // Root element of its document → continue at the document boundary.
  if (isRootOf(loaded, spdxId)) {
    const container = climbDocument(ws, documentId, spdxId, visited);
    if (container) return [...container, key];
  }
  return null;
}

/**
 * Path of the container under which a given document's root elements appear:
 * the document node itself for workspace roots and informational-ref targets,
 * or the referencing element for structural (collapsed/element-hop) refs.
 */
function climbDocument(
  ws: WorkspaceState,
  docId: DocumentId,
  rootSpdxId: string,
  visited: Set<string>,
): string[] | null {
  const target = ws.documents.get(docId);
  for (const { ownerId, docRef } of workspaceLinks(ws).byTarget.get(docId) ?? []) {
    if (ownerId === docId) continue;
    const owner = ws.documents.get(ownerId);
    if (!owner) continue;

    // Structural ref: the local elements whose relationship crosses into us.
    for (const crossing of crossingsOf(owner).get(docRef) ?? []) {
      // Direct element hops only reveal the referenced element's subtree.
      const isCollapse =
        crossing.endSpdxId === null ||
        crossing.endSpdxId === target?.document.spdxId ||
        !target?.indexes.elementBySpdxId.has(crossing.endSpdxId);
      if (!isCollapse && crossing.endSpdxId !== rootSpdxId) continue;
      const parentPath = climbElement(ws, makeElementId(ownerId, crossing.localSpdxId), visited);
      if (parentPath) return parentPath;
    }

    // Informational ref: document node under the owner's "external documents" group.
    if (hasInformationalRef(owner, docRef)) {
      const ownerRoot = docRootSpdxIds(owner)[0];
      const groupKey = nodeKey({ kind: 'extraRefs', docId: ownerId });
      const docKey = nodeKey({ kind: 'document', docId });
      const ownerIsRoot = climbDocumentNodePath(ws, ownerId);
      if (ownerIsRoot) return [...ownerIsRoot, groupKey, docKey];
      if (ownerRoot) {
        const viaRoot = climbElement(ws, makeElementId(ownerId, ownerRoot), visited);
        if (viaRoot) return [...viaRoot, groupKey, docKey];
      }
    }
  }

  return climbDocumentNodePath(ws, docId);
}

/** Path of a document rendered as its own node (workspace root), else null. */
function climbDocumentNodePath(ws: WorkspaceState, docId: DocumentId): string[] | null {
  // A child document has no root-level node.
  if (childDocumentIds(ws).has(docId)) return null;
  return ws.documents.has(docId) ? [nodeKey({ kind: 'document', docId })] : null;
}
