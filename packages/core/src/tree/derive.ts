import type { ElementRef, ExternalDocumentRef } from '../model/document';
import type { DocumentId, ElementId } from '../model/ids';
import { makeElementId, splitElementId } from '../model/ids';
import { refKey } from '../workspace/resolve';
import type { LoadedDocument, WorkspaceState } from '../workspace/workspace';
import { childDocumentIds, workspaceRoots } from '../workspace/workspace';

/**
 * Lazy tree derivation over the cross-document graph. Nothing is materialized:
 * children are computed per expanded node from the adjacency indexes, so a
 * late-arriving document simply changes what the next derivation returns.
 */

export const PATH_SEP = '\u0001';

export type NodeTarget =
  | { kind: 'document'; docId: DocumentId }
  | { kind: 'element'; elementId: ElementId }
  | { kind: 'placeholder'; owningDocId: DocumentId; docRef: string; spdxId: string | null }
  | { kind: 'extraRefs'; docId: DocumentId }
  | { kind: 'cycle'; elementId: ElementId };

export interface TreeNode {
  /** PATH_SEP-joined node keys from root — identity for expansion/selection. */
  path: string;
  depth: number;
  target: NodeTarget;
  /** Relationship type that produced this node (undefined for roots). */
  edgeType?: string;
  hasChildren: boolean;
}

/** Which relationship types define tree parenthood, and in which direction. */
export const CHILD_EDGE_RULES: ReadonlyArray<{
  type: string;
  direction: 'forward' | 'reverse';
  /** DESCRIBED_BY only cascades outward (pkg → child document), never locally. */
  externalOnly?: boolean;
}> = [
  { type: 'DESCRIBES', direction: 'forward' },
  { type: 'CONTAINS', direction: 'forward' },
  { type: 'CONTAINED_BY', direction: 'reverse' },
  { type: 'DEPENDS_ON', direction: 'forward' },
  { type: 'DEPENDENCY_OF', direction: 'reverse' },
  { type: 'DESCRIBED_BY', direction: 'forward', externalOnly: true },
];

const MAX_DEPTH = 64;

/**
 * Node keys. A path names every node from the root and every row holds its
 * path, so with the ids spelled out a row at depth d cost d ids, and an id is
 * as long as the author of a document makes it. Each node therefore gets a
 * short token: one per (document, element or ref), handed out on first use
 * and kept until the document leaves the workspace (forgetTreeKeys). A token
 * is never handed out twice, so a path that outlives its document matches
 * nothing instead of something else.
 */
interface DocumentKeys {
  self?: string;
  /** spdxId -> token, shared by the element node and its cycle marker. */
  elements: Map<string, string>;
  /** docRef -> token of the placeholder for it. */
  refs: Map<string, string>;
}

interface KeyMeaning {
  docId: DocumentId;
  kind: 'self' | 'element' | 'ref';
  /** The spdxId or docRef; empty for the document itself. */
  name: string;
}

const keysByDocument = new Map<DocumentId, DocumentKeys>();
const meaningByToken = new Map<string, KeyMeaning>();
let tokensIssued = 0;

function issue(meaning: KeyMeaning): string {
  const token = (tokensIssued++).toString(36);
  meaningByToken.set(token, meaning);
  return token;
}

function documentKeys(docId: DocumentId): DocumentKeys {
  let keys = keysByDocument.get(docId);
  if (!keys) {
    keys = { elements: new Map(), refs: new Map() };
    keysByDocument.set(docId, keys);
  }
  return keys;
}

function selfToken(docId: DocumentId): string {
  const keys = documentKeys(docId);
  return (keys.self ??= issue({ docId, kind: 'self', name: '' }));
}

function elementToken(docId: DocumentId, spdxId: string): string {
  const { elements } = documentKeys(docId);
  let token = elements.get(spdxId);
  if (token === undefined) {
    token = issue({ docId, kind: 'element', name: spdxId });
    elements.set(spdxId, token);
  }
  return token;
}

function refToken(docId: DocumentId, docRef: string): string {
  const { refs } = documentKeys(docId);
  let token = refs.get(docRef);
  if (token === undefined) {
    token = issue({ docId, kind: 'ref', name: docRef });
    refs.set(docRef, token);
  }
  return token;
}

/** The key of a node within its parent: a kind letter and a short token, never the id itself. */
export function nodeKey(target: NodeTarget): string {
  switch (target.kind) {
    case 'document':
      return `d${selfToken(target.docId)}`;
    case 'element': {
      const { documentId, spdxId } = splitElementId(target.elementId);
      return `e${elementToken(documentId, spdxId)}`;
    }
    case 'placeholder':
      return `p${refToken(target.owningDocId, target.docRef)}`;
    case 'extraRefs':
      return `x${selfToken(target.docId)}`;
    case 'cycle': {
      const { documentId, spdxId } = splitElementId(target.elementId);
      return `c${elementToken(documentId, spdxId)}`;
    }
  }
}

/**
 * The target a node key stands for, or null for a key whose document has
 * left (breadcrumbs rebuild their steps from a path this way). A placeholder
 * comes back without the element it pointed at: the key never held it.
 */
export function targetFromNodeKey(key: string): NodeTarget | null {
  const meaning = meaningByToken.get(key.slice(1));
  if (!meaning) return null;
  const { docId, kind, name } = meaning;
  switch (key[0]) {
    case 'd':
      return kind === 'self' ? { kind: 'document', docId } : null;
    case 'x':
      return kind === 'self' ? { kind: 'extraRefs', docId } : null;
    case 'e':
      return kind === 'element' ? { kind: 'element', elementId: makeElementId(docId, name) } : null;
    case 'c':
      return kind === 'element' ? { kind: 'cycle', elementId: makeElementId(docId, name) } : null;
    case 'p':
      return kind === 'ref' ? { kind: 'placeholder', owningDocId: docId, docRef: name, spdxId: null } : null;
    default:
      return null;
  }
}

/**
 * Drops the keys of documents that left the workspace. Call it after their
 * paths are pruned: the keys of a document that comes back are new ones.
 */
export function forgetTreeKeys(docIds: Iterable<DocumentId>): void {
  for (const docId of docIds) {
    const keys = keysByDocument.get(docId);
    if (!keys) continue;
    if (keys.self !== undefined) meaningByToken.delete(keys.self);
    for (const token of keys.elements.values()) meaningByToken.delete(token);
    for (const token of keys.refs.values()) meaningByToken.delete(token);
    keysByDocument.delete(docId);
  }
}

export function rootNodes(ws: WorkspaceState): TreeNode[] {
  return workspaceRoots(ws).map((docId) => {
    const target: NodeTarget = { kind: 'document', docId };
    return {
      path: nodeKey(target),
      depth: 0,
      target,
      hasChildren: documentHasChildren(ws, docId),
    };
  });
}

export function getChildren(ws: WorkspaceState, parent: TreeNode): TreeNode[] {
  if (parent.depth >= MAX_DEPTH) return [];
  const ancestors = new Set(parent.path.split(PATH_SEP));
  switch (parent.target.kind) {
    case 'document':
      return documentChildren(ws, parent, parent.target.docId, ancestors);
    case 'element':
      return elementChildren(ws, parent, parent.target.elementId, ancestors);
    case 'extraRefs':
      return extraRefsChildren(ws, parent, parent.target.docId, ancestors);
    case 'placeholder':
    case 'cycle':
      return [];
  }
}

/** Flattens the visible tree (roots + expanded descendants) for virtualization. */
export function flattenVisible(ws: WorkspaceState, expanded: ReadonlySet<string>): TreeNode[] {
  const rows: TreeNode[] = [];
  const stack = rootNodes(ws).reverse();
  while (stack.length > 0) {
    const node = stack.pop()!;
    rows.push(node);
    if (node.hasChildren && expanded.has(node.path)) {
      const children = getChildren(ws, node);
      for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]!);
    }
  }
  return rows;
}

// -- children per node kind ---------------------------------------------------

function documentChildren(
  ws: WorkspaceState,
  parent: TreeNode,
  docId: DocumentId,
  ancestors: Set<string>,
): TreeNode[] {
  const loaded = ws.documents.get(docId);
  if (!loaded) return [];
  const children = childList(parent);
  for (const spdxId of docRootSpdxIds(loaded)) {
    appendElementNode(ws, children, ancestors, docId, spdxId, 'DESCRIBES');
  }
  appendExtraRefsGroup(ws, children, docId);
  return children.nodes;
}

function elementChildren(
  ws: WorkspaceState,
  parent: TreeNode,
  elementId: ElementId,
  ancestors: Set<string>,
): TreeNode[] {
  const { documentId, spdxId } = splitElementId(elementId);
  const loaded = ws.documents.get(documentId);
  if (!loaded) return [];

  const children = childList(parent);
  // A document is spliced in once: a second reference to it, whatever its
  // type, names the same nodes again, and the first one keeps its place.
  const spliced = new Set<DocumentId>();
  for (const rule of CHILD_EDGE_RULES) {
    const edges =
      rule.direction === 'forward'
        ? loaded.indexes.outgoing.get(spdxId)
        : loaded.indexes.incoming.get(spdxId);
    if (!edges) continue;
    for (const edge of edges) {
      if (edge.type !== rule.type) continue;
      const end: ElementRef = rule.direction === 'forward' ? edge.to : edge.from;
      if (end.kind === 'special') continue;
      if (rule.externalOnly && end.kind !== 'external') continue;

      if (end.kind === 'local') {
        if (loaded.indexes.elementBySpdxId.has(end.spdxId) && end.spdxId !== spdxId) {
          appendElementNode(ws, children, ancestors, documentId, end.spdxId, edge.type);
        }
        continue;
      }

      // Cross-document hop.
      const resolution = ws.resolutions.get(refKey(documentId, end.docRef));
      if (!resolution || resolution.status === 'unresolved') {
        appendNode(
          children,
          { kind: 'placeholder', owningDocId: documentId, docRef: end.docRef, spdxId: end.spdxId },
          edge.type,
          () => false,
        );
        continue;
      }
      const target = ws.documents.get(resolution.targetDocId);
      if (!target) continue;
      const targetDocId = target.document.id;
      if (
        end.spdxId !== null &&
        end.spdxId !== target.document.spdxId &&
        target.indexes.elementBySpdxId.has(end.spdxId)
      ) {
        // Direct element reference into the other document.
        appendElementNode(ws, children, ancestors, targetDocId, end.spdxId, edge.type);
      } else if (!spliced.has(targetDocId)) {
        // DocumentRef-X:SPDXRef-DOCUMENT (or dangling element): collapse the
        // document boundary — splice its roots so the cascade reads
        // release → component → leaf without artificial document rows.
        spliced.add(targetDocId);
        for (const rootId of docRootSpdxIds(target)) {
          appendElementNode(ws, children, ancestors, targetDocId, rootId, edge.type);
        }
      }
    }
  }

  // A describes-root of a child document represents that document in the
  // tree; its document-level informational refs surface here.
  if (isChildDocument(ws, documentId) && docRootSpdxIds(loaded)[0] === spdxId) {
    appendExtraRefsGroup(ws, children, documentId);
  }

  return children.nodes;
}

function extraRefsChildren(
  ws: WorkspaceState,
  parent: TreeNode,
  docId: DocumentId,
  ancestors: Set<string>,
): TreeNode[] {
  const loaded = ws.documents.get(docId);
  if (!loaded) return [];
  const children = childList(parent);
  for (const ref of informationalRefs(loaded)) {
    const resolution = ws.resolutions.get(refKey(docId, ref.docRef));
    if (resolution?.status === 'resolved' && ws.documents.has(resolution.targetDocId)) {
      const targetDocId = resolution.targetDocId;
      const target: NodeTarget = { kind: 'document', docId: targetDocId };
      if (ancestors.has(nodeKey(target))) continue;
      appendNode(children, target, 'EXTERNAL_DOCUMENT', () => documentHasChildren(ws, targetDocId));
    } else {
      appendNode(
        children,
        { kind: 'placeholder', owningDocId: docId, docRef: ref.docRef, spdxId: null },
        'EXTERNAL_DOCUMENT',
        () => false,
      );
    }
  }
  return children.nodes;
}

// -- shared helpers -------------------------------------------------------------

/** The children of one node, in order, each key once. */
interface ChildList {
  parent: TreeNode;
  nodes: TreeNode[];
  keys: Set<string>;
}

function childList(parent: TreeNode): ChildList {
  return { parent, nodes: [], keys: new Set() };
}

/**
 * Appends a child unless one with the same key is there already: the first
 * one keeps its place and its edge type, and a repeated one costs a lookup,
 * not the work of finding out whether it has children.
 */
function appendNode(
  list: ChildList,
  target: NodeTarget,
  edgeType: string | undefined,
  hasChildren: () => boolean,
  key = nodeKey(target),
): void {
  if (list.keys.has(key)) return;
  list.keys.add(key);
  list.nodes.push({
    path: `${list.parent.path}${PATH_SEP}${key}`,
    depth: list.parent.depth + 1,
    target,
    edgeType,
    hasChildren: hasChildren(),
  });
}

function appendElementNode(
  ws: WorkspaceState,
  list: ChildList,
  ancestors: Set<string>,
  docId: DocumentId,
  spdxId: string,
  edgeType: string,
): void {
  const token = elementToken(docId, spdxId);
  const key = `e${token}`;
  if (list.keys.has(key)) return;
  const elementId = makeElementId(docId, spdxId);
  if (ancestors.has(key)) {
    appendNode(list, { kind: 'cycle', elementId }, edgeType, () => false, `c${token}`);
    return;
  }
  appendNode(list, { kind: 'element', elementId }, edgeType, () => elementHasChildren(ws, docId, spdxId), key);
}

function appendExtraRefsGroup(ws: WorkspaceState, list: ChildList, docId: DocumentId): void {
  const loaded = ws.documents.get(docId);
  if (loaded && informationalRefs(loaded).length > 0) {
    appendNode(list, { kind: 'extraRefs', docId }, undefined, () => true);
  }
}

const fallbackRoots = new WeakMap<LoadedDocument, readonly string[]>();

/**
 * Root elements of one document: DESCRIBES targets, falling back to packages
 * nothing points at, falling back to the first package. The fallback scans
 * every element, so it is worked out once per loaded document: the tree asks
 * for the roots with every row it derives.
 */
export function docRootSpdxIds(loaded: LoadedDocument): readonly string[] {
  if (loaded.document.describes.length > 0) return loaded.document.describes;
  let roots = fallbackRoots.get(loaded);
  if (!roots) {
    roots = rootsWithoutDescribes(loaded);
    fallbackRoots.set(loaded, roots);
  }
  return roots;
}

function rootsWithoutDescribes(loaded: LoadedDocument): string[] {
  const candidates = loaded.document.elements.filter((el) => {
    if (el.kind !== 'package') return false;
    const incoming = loaded.indexes.incoming.get(el.spdxId) ?? [];
    if (incoming.some((e) => e.type === 'CONTAINS' || e.type === 'DEPENDS_ON')) return false;
    const outgoing = loaded.indexes.outgoing.get(el.spdxId) ?? [];
    if (outgoing.some((e) => e.type === 'DEPENDENCY_OF' || e.type === 'CONTAINED_BY')) return false;
    return true;
  });
  if (candidates.length > 0) return candidates.map((el) => el.spdxId);

  const firstPackage = loaded.document.elements.find((el) => el.kind === 'package');
  return firstPackage ? [firstPackage.spdxId] : [];
}

const informationalByDocument = new WeakMap<LoadedDocument, readonly ExternalDocumentRef[]>();

/** Refs no relationship consumes — scan reports, license attestations, etc. Worked out once per loaded document. */
export function informationalRefs(loaded: LoadedDocument): readonly ExternalDocumentRef[] {
  let refs = informationalByDocument.get(loaded);
  if (!refs) {
    refs = loaded.document.externalDocumentRefs.filter(
      (ref) => !loaded.indexes.structuralDocRefs.has(ref.docRef),
    );
    informationalByDocument.set(loaded, refs);
  }
  return refs;
}

/** Rows "expand all" may add before it stops: what the expansion shows, not how many parents it opens. */
export const SUBTREE_ROW_CAP = 20_000;

/**
 * Recursively collects the expansion paths of a node's entire subtree —
 * "show me everything under CMP", across document boundaries. Capped so a
 * 50k-package cascade cannot freeze the UI: by the parents it opens and by
 * the rows they add, because a few thousand parents that each reach into one
 * large document would otherwise add millions of rows.
 */
export function collectSubtreePaths(
  ws: WorkspaceState,
  root: TreeNode,
  cap = 2000,
  rowCap = SUBTREE_ROW_CAP,
): { paths: string[]; capped: boolean } {
  const paths: string[] = [];
  const stack: TreeNode[] = [root];
  let rows = 0;
  let capped = false;
  while (stack.length > 0) {
    const node = stack.pop()!;
    if (!node.hasChildren) continue;
    if (paths.length >= cap || rows >= rowCap) {
      capped = true;
      break;
    }
    paths.push(node.path);
    const children = getChildren(ws, node);
    rows += children.length;
    for (const child of children) stack.push(child);
  }
  return { paths, capped };
}

/**
 * Collects the element ids of an element's entire subtree — everything a
 * component transitively contains/depends on, across resolved document
 * boundaries (sub-SBOM roots are spliced in exactly like the tree renders
 * them). Unresolved references contribute nothing. The start element is
 * included. Capped so a pathological graph cannot freeze the UI: an element
 * is counted when it is found and queued once, and a document is spliced in
 * once, so neither the queue nor the work can outgrow the cap.
 */
export function collectElementSubtree(
  ws: WorkspaceState,
  start: ElementId,
  cap = 50000,
): { ids: Set<ElementId>; capped: boolean } {
  const ids = new Set<ElementId>([start]);
  const stack: ElementId[] = [start];
  // Documents whose roots are all in `ids` already: a second splice adds nothing.
  const spliced = new Set<DocumentId>();
  let capped = false;
  const found = (id: ElementId): void => {
    if (ids.has(id)) return;
    if (ids.size >= cap) {
      capped = true;
      return;
    }
    ids.add(id);
    stack.push(id);
  };
  while (stack.length > 0 && !capped) {
    const id = stack.pop()!;
    const { documentId, spdxId } = splitElementId(id);
    const loaded = ws.documents.get(documentId);
    if (!loaded) continue;
    for (const rule of CHILD_EDGE_RULES) {
      const edges =
        rule.direction === 'forward'
          ? loaded.indexes.outgoing.get(spdxId)
          : loaded.indexes.incoming.get(spdxId);
      if (!edges) continue;
      for (const edge of edges) {
        if (capped) break;
        if (edge.type !== rule.type) continue;
        const end: ElementRef = rule.direction === 'forward' ? edge.to : edge.from;
        if (end.kind === 'special') continue;
        if (rule.externalOnly && end.kind !== 'external') continue;

        if (end.kind === 'local') {
          if (loaded.indexes.elementBySpdxId.has(end.spdxId) && end.spdxId !== spdxId) {
            found(makeElementId(documentId, end.spdxId));
          }
          continue;
        }

        const resolution = ws.resolutions.get(refKey(documentId, end.docRef));
        if (!resolution || resolution.status === 'unresolved') continue;
        const target = ws.documents.get(resolution.targetDocId);
        if (!target) continue;
        if (
          end.spdxId !== null &&
          end.spdxId !== target.document.spdxId &&
          target.indexes.elementBySpdxId.has(end.spdxId)
        ) {
          found(makeElementId(target.document.id, end.spdxId));
        } else if (!spliced.has(target.document.id)) {
          spliced.add(target.document.id);
          for (const rootId of docRootSpdxIds(target)) {
            if (capped) break;
            found(makeElementId(target.document.id, rootId));
          }
        }
      }
    }
  }
  return { ids, capped };
}

/** The document a node target belongs to. */
export function targetDocId(target: NodeTarget): DocumentId {
  switch (target.kind) {
    case 'document':
    case 'extraRefs':
      return target.docId;
    case 'element':
    case 'cycle':
      return splitElementId(target.elementId).documentId;
    case 'placeholder':
      return target.owningDocId;
  }
}

/**
 * Drops expansion paths that touch a removed document, and paths with a key
 * nothing stands behind any more. Stale entries would silently re-expand if
 * the same (namespace-keyed) document is re-added. Returns the same Set
 * instance when nothing changed.
 */
export function pruneExpandedPaths(
  expanded: ReadonlySet<string>,
  removedDocs: ReadonlySet<DocumentId>,
): ReadonlySet<string> {
  if (removedDocs.size === 0 || expanded.size === 0) return expanded;
  const keep = new Set<string>();
  let changed = false;
  for (const path of expanded) {
    const touchesRemoved = path.split(PATH_SEP).some((key) => {
      const meaning = meaningByToken.get(key.slice(1));
      return meaning === undefined || removedDocs.has(meaning.docId);
    });
    if (touchesRemoved) changed = true;
    else keep.add(path);
  }
  return changed ? keep : expanded;
}

/** Whether a resolved ref of another document points to this one. */
export function isChildDocument(ws: WorkspaceState, docId: DocumentId): boolean {
  return childDocumentIds(ws).has(docId);
}

function documentHasChildren(ws: WorkspaceState, docId: DocumentId): boolean {
  const loaded = ws.documents.get(docId);
  if (!loaded) return false;
  return docRootSpdxIds(loaded).length > 0 || informationalRefs(loaded).length > 0;
}

function elementHasChildren(ws: WorkspaceState, docId: DocumentId, spdxId: string): boolean {
  const loaded = ws.documents.get(docId);
  if (!loaded) return false;
  for (const rule of CHILD_EDGE_RULES) {
    const edges =
      rule.direction === 'forward'
        ? loaded.indexes.outgoing.get(spdxId)
        : loaded.indexes.incoming.get(spdxId);
    if (!edges) continue;
    for (const edge of edges) {
      if (edge.type !== rule.type) continue;
      const end = rule.direction === 'forward' ? edge.to : edge.from;
      if (end.kind === 'special') continue;
      if (rule.externalOnly && end.kind !== 'external') continue;
      if (end.kind === 'local') {
        if (end.spdxId !== spdxId && loaded.indexes.elementBySpdxId.has(end.spdxId)) return true;
      } else {
        return true; // placeholder or collapse — either way, expandable
      }
    }
  }
  if (isChildDocument(ws, docId) && docRootSpdxIds(loaded)[0] === spdxId) {
    return informationalRefs(loaded).length > 0;
  }
  return false;
}
