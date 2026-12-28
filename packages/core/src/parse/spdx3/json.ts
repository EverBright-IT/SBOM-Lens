import type {
  ArtifactStatement,
  Checksum,
  ElementRef,
  ExternalDocumentRef,
  ExternalRef,
  Relationship,
  SbomElement,
  VulnerabilityData,
} from '../../model/document';
import type { Diagnostic } from '../../model/diagnostics';
import { diag } from '../../model/diagnostics';
import { makeDocumentId, makeElementId } from '../../model/ids';
import { contextText } from '../../util/jsonld-context';
import { asArray, asRecordArray, asString, asStringArray, isRecord } from '../../util/narrow';
import type { ParseResult, SourceInput } from '../parser';
import { licenseExpressionError } from '../spec-lint';
import { dedupeBySpdxId } from '../spdx2/common';
import { vocabularyTerm } from './individuals';
import {
  ARTIFACTS_PER_ELEMENT,
  HASH_VALUE_MAX,
  HASHES_PER_ARTIFACT,
  LOCATORS_PER_ARTIFACT,
  PURPOSES_PER_ARTIFACT,
} from '../artifact-limits';
import { hasTrPurposeMarker, identifierEntries, isPackageUrlType, isSourceArtifactNode, licenseExpressionOf, refLocators } from './terms';
import { validateSpdx3Structure } from './validate';

/**
 * SPDX 3.0.x JSON-LD → document model. Additive next to the 2.x parsers:
 * SPDX 2.x support is unchanged, this maps the 3.x element graph onto the
 * same element-shaped model, so every view, profile, and analysis works on
 * both. Same tolerance rules as the 2.x parsers: missing pieces degrade to
 * diagnostics, never to a refusal.
 *
 * Scope (stated in README/docs): packages, files, relationships
 * (including multi-target `to` lists), creation info and agents, hashes,
 * purl/CPE external identifiers, licenses expressed through
 * hasDeclaredLicense / hasConcludedLicense relationships, and
 * cross-document imports (ExternalMap): import entries become external
 * document references (grouped by the defining document's IRI), and
 * relationship ends pointing at imported IRIs become external element
 * refs, so the existing cascade resolution links 3.x documents exactly
 * like 2.x ones. AI and dataset packages (ai_AIPackage, dataset_DatasetPackage,
 * both Package subclasses) map as packages with purpose MODEL / DATA; their
 * profile-specific fields (ai_*, dataset_*) stay raw. The remaining profile
 * elements (build, security, ...) are counted, not dropped silently.
 */
export function parseSpdx3Json(input: SourceInput, root: Record<string, unknown>): ParseResult {
  const diagnostics: Diagnostic[] = [];
  const graph = asRecordArray(root['@graph']);
  if (graph.length === 0) {
    return {
      document: null,
      diagnostics: [diag('error', 'SPDX3_NO_GRAPH', 'SPDX 3.x document has no @graph element list.')],
    };
  }

  // --- index the graph -------------------------------------------------------
  const byId = new Map<string, Record<string, unknown>>();
  for (const node of graph) {
    const id = asString(node.spdxId) ?? asString(node['@id']);
    if (id) byId.set(id, node);
  }
  const nodeType = (node: Record<string, unknown>): string => asString(node.type) ?? asString(node['@type']) ?? '';

  /**
   * An agent in the SPDX 2 spelling ("Organization: name"). With `contact`,
   * the agent's email, urlScheme or http(s) `other` external identifier
   * rides along as "(contact)": TR-03183-2 appendix 8.2 maps the SBOM
   * creator's and the component creator's contact onto exactly those
   * identifiers. Suppliers keep the bare name, so the Inventory and CSV
   * columns do not move.
   */
  const agentName = (ref: unknown, opts?: { contact?: boolean }): string | undefined => {
    const node = typeof ref === 'string' ? byId.get(ref) : isRecord(ref) ? ref : undefined;
    if (!node) return undefined;
    const name = asString(node.name);
    if (!name) return undefined;
    const type = nodeType(node);
    // SoftwareAgent and Tool are software. A plain Agent says nothing about
    // its nature and takes the same fallback as any other agent type.
    const prefix = type.includes('Organization')
      ? 'Organization'
      : type.includes('Person')
        ? 'Person'
        : type.includes('SoftwareAgent') || type.includes('Tool')
          ? 'Tool'
          : 'Organization';
    const contact = opts?.contact ? agentContact(node) : undefined;
    return `${prefix}: ${name}${contact ? ` (${contact})` : ''}`;
  };

  /**
   * hasDeclaredLicense/hasConcludedLicense targets resolve to the expression
   * form the rest of the model speaks (the same string an SPDX 2 document
   * would carry), never to a licence TEXT: a text is not an expression, and
   * the lint, the profiles, and the Licenses tab would all report it as
   * unparseable.
   *
   *   LicenseExpression element          -> its simplelicensing_licenseExpression
   *   ListedLicense (by IRI or element)  -> the id, the tail of spdx.org/licenses/<id>
   *   NoAssertionLicense / NoneLicense   -> NOASSERTION / NONE (3.0.1 individuals,
   *     by IRI or by the short term the context defines for them)
   *   CustomLicense element              -> LicenseRef-<idstring>, as 2.x spells it
   *   ConjunctiveLicenseSet / DisjunctiveLicenseSet -> members joined by AND / OR,
   *     compound members in parentheses
   *   OrLaterOperator                    -> <licence>+
   *   WithAdditionOperator               -> <licence> WITH <exception or AdditionRef->
   *
   * Members and operands may be IRIs or inline elements. A structure with a
   * part that cannot be read yields nothing rather than half an expression.
   */
  const licenseMemo = new Map<string, string | undefined>();
  const licenseInProgress = new Set<string>();
  const licenseText = (ref: unknown, depth = 0): string | undefined => {
    const iri = typeof ref === 'string' ? ref : isRecord(ref) ? (asString(ref.spdxId) ?? asString(ref['@id'])) : undefined;
    const term = iri !== undefined ? vocabularyTerm(iri) : undefined;
    if (term === 'NoAssertionLicense' || iri?.endsWith('/NoAssertionLicense')) return 'NOASSERTION';
    if (term === 'NoneLicense' || iri?.endsWith('/NoneLicense')) return 'NONE';
    const node = isRecord(ref) ? ref : iri !== undefined ? byId.get(iri) : undefined;
    if (node) {
      const type = nodeType(node);
      if (type.endsWith('NoAssertionLicense')) return 'NOASSERTION';
      if (type.endsWith('NoneLicense')) return 'NONE';
      const expression = licenseExpressionOf(node, type);
      if (expression === null) return undefined; // both spellings, different values: unreadable
      if (expression !== undefined) {
        // One expression element usually serves many packages: spelled once,
        // and every package shares the one text.
        const known = iri !== undefined ? licenseMemo.get(iri) : undefined;
        const text = known ?? upperCaseOperators(expression);
        if (iri !== undefined && known === undefined) licenseMemo.set(iri, text);
        return text;
      }
      if (type.endsWith('ListedLicense')) return iri !== undefined ? iriTail(iri) : undefined;
      if (type.endsWith('CustomLicense')) return customLicenseRef(iri ?? '', node);
      if (depth >= MAX_LICENSE_DEPTH) return undefined;
      // Structures can be shared, and a hostile one can contain itself: each
      // referenced structure is folded once, a cycle reads as unreadable, and
      // the text is capped far above any real expression.
      if (iri !== undefined) {
        if (licenseMemo.has(iri)) return licenseMemo.get(iri);
        if (licenseInProgress.has(iri)) return undefined;
        licenseInProgress.add(iri);
      }
      const folded = foldLicenseStructure(node, type, depth);
      const result = folded !== undefined && folded.length <= MAX_LICENSE_TEXT ? folded : undefined;
      if (iri !== undefined) {
        licenseInProgress.delete(iri);
        licenseMemo.set(iri, result);
      }
      return result;
    }
    if (iri === undefined) return undefined;
    if (iri.includes('/licenses/') || iri.startsWith('spdx.org/licenses/')) return iriTail(iri); // ListedLicense IRI
    return noAssertion(iri);
  };

  /**
   * A licence that can stand inside a set or under an operator: resolved, and
   * neither an absence (NONE, NOASSERTION) nor a reference that resolves to
   * nothing and merely comes back as its own text.
   */
  const licenseOperand = (ref: unknown, depth: number): string | undefined => {
    const text = licenseText(ref, depth);
    return text === undefined || text === 'NONE' || text === 'NOASSERTION' || text === ref ? undefined : text;
  };

  /**
   * The licences one or more relationships state for an element: each of
   * them governs it, so they read as AND, one mention each. What cannot be
   * read, and an absence (NONE, NOASSERTION) next to a licence, is counted.
   */
  const statedLicenses = (refs: readonly unknown[]): { text?: string; unread: number } => {
    if (refs.length === 1) {
      const text = licenseText(refs[0]);
      return text === undefined ? { unread: 1 } : { text, unread: 0 };
    }
    const texts = new Set<string>();
    let unread = 0;
    for (const ref of refs) {
      const text = licenseText(ref);
      if (text === undefined) unread++;
      else texts.add(text);
    }
    if (texts.size > 1) {
      for (const absent of ['NONE', 'NOASSERTION']) if (texts.delete(absent)) unread++;
    }
    if (texts.size < 2) return { text: [...texts][0], unread };
    const parts: string[] = [];
    let length = 0;
    for (const text of texts) {
      const piece = conjunct(text);
      length += (piece?.length ?? 0) + 5;
      if (piece === undefined || length > MAX_LICENSE_TEXT) unread++;
      else parts.push(piece);
    }
    return { text: parts.length > 0 ? parts.join(' AND ') : undefined, unread };
  };

  /** AND/OR sets, or-later and with-addition operators; undefined when a part cannot be read. */
  const foldLicenseStructure = (node: Record<string, unknown>, type: string, depth: number): string | undefined => {
    const conjunctive = type.endsWith('ConjunctiveLicenseSet');
    if (conjunctive || type.endsWith('DisjunctiveLicenseSet')) {
      const parts: string[] = [];
      let length = 0;
      for (const member of asArray(node.expandedlicensing_member)) {
        const part = licenseOperand(member, depth + 1);
        if (part === undefined) return undefined;
        const piece = conjunct(part);
        if (piece === undefined) return undefined;
        length += piece.length + 5;
        if (length > MAX_LICENSE_TEXT) return undefined;
        parts.push(piece);
      }
      return parts.length > 0 ? parts.join(conjunctive ? ' AND ' : ' OR ') : undefined;
    }
    if (type.endsWith('OrLaterOperator')) {
      const subject = licenseOperand(node.expandedlicensing_subjectLicense, depth + 1);
      return subject !== undefined && /^[A-Za-z0-9.:-]+$/.test(subject) ? `${subject}+` : undefined;
    }
    if (type.endsWith('WithAdditionOperator')) {
      const subject = licenseOperand(node.expandedlicensing_subjectExtendableLicense, depth + 1);
      const addition = additionText(node.expandedlicensing_subjectAddition);
      return subject !== undefined && addition !== undefined && /^[A-Za-z0-9.:-]+\+?$/.test(subject)
        ? `${subject} WITH ${addition}`
        : undefined;
    }
    return undefined;
  };

  /** The operand after WITH: a listed exception by its id, a custom addition as AdditionRef-<idstring>. */
  const additionText = (ref: unknown): string | undefined => {
    const iri = typeof ref === 'string' ? ref : isRecord(ref) ? (asString(ref.spdxId) ?? asString(ref['@id'])) : undefined;
    const node = isRecord(ref) ? ref : iri !== undefined ? byId.get(iri) : undefined;
    const type = node ? nodeType(node) : '';
    if (type.endsWith('CustomLicenseAddition')) {
      const tail = iri !== undefined ? iriTail(iri) : '';
      if (/^AdditionRef-[A-Za-z0-9.-]+$/.test(tail)) return tail;
      return `AdditionRef-${idstring(tail || asString(node?.name) || 'custom') || 'custom'}`;
    }
    if (iri !== undefined && (type.endsWith('ListedLicenseException') || iri.includes('/licenses/'))) return iriTail(iri);
    return undefined;
  };

  // --- document identity ------------------------------------------------------
  const docNode = graph.find((n) => nodeType(n) === 'SpdxDocument');
  // A graph may carry several Sboms: TR-03183-2 appendix 8.2 (table 12)
  // writes each referenced BOM as a software_Sbom of its own that describes
  // the component it covers. This document's own Sbom is the one its
  // SpdxDocument names as rootElement (table 10); a lone Sbom is its own.
  const sbomNodes = graph.filter((n) => nodeType(n) === 'software_Sbom');
  const docRootRefs = refList(docNode?.rootElement);
  const docRootSet = new Set(docRootRefs);
  const namedSbom = sbomNodes.find((n) => {
    const id = nodeIdOf(n);
    return id !== undefined && docRootSet.has(id);
  });
  const sbomNode = namedSbom ?? sbomNodes[0];
  if (namedSbom === undefined && sbomNodes.length > 1) {
    diagnostics.push(
      diag(
        'info',
        'SPDX3_SBOM_AMBIGUOUS',
        `${sbomNodes.length} software_Sbom elements, and the SpdxDocument names none of them as its rootElement; the first is read as this document's own.`,
      ),
    );
  }
  const namespace = asString(docNode?.spdxId) ?? asString(sbomNode?.spdxId) ?? null;
  if (!docNode) {
    diagnostics.push(
      diag('info', 'SPDX3_NO_DOCUMENT_ELEMENT', 'No SpdxDocument element in the graph; document identity is derived from the content.'),
    );
  }
  const documentId = makeDocumentId(namespace, input.sha1);
  const docSpdxId = namespace ?? 'SPDXRef-DOCUMENT';

  const creationRef = docNode?.creationInfo ?? sbomNode?.creationInfo;
  const creationNode =
    (typeof creationRef === 'string' ? byId.get(creationRef) : isRecord(creationRef) ? creationRef : undefined) ??
    graph.find((n) => nodeType(n) === 'CreationInfo');
  const creators: string[] = [];
  for (const ref of [...asStringArray(creationNode?.createdBy), ...asStringArray(creationNode?.createdUsing)]) {
    const name = agentName(ref, { contact: true });
    if (name) creators.push(name);
  }

  // --- imports (ExternalMap) --------------------------------------------------
  // Import entries name elements DEFINED in other documents by IRI. We group
  // them by the defining document: the IRI part before the fragment doubles
  // as that document's namespace (its SpdxDocument @id), which is exactly
  // what the namespace resolution matches once both files are loaded.
  // verifiedUsing hashes ride along (SHA1 feeds the checksum resolver;
  // anything else still renders as the expected hash).
  const externalDocumentRefs: ExternalDocumentRef[] = [];
  const refByDocKey = new Map<string, ExternalDocumentRef>();
  /** imported element IRI -> docRef of its defining document's reference. */
  const importedElements = new Map<string, string>();
  for (const entry of [...asRecordArray(docNode?.import), ...asRecordArray(sbomNode?.import)]) {
    const externalSpdxId = asString(entry.externalSpdxId);
    if (!externalSpdxId) continue;
    const hash = externalSpdxId.indexOf('#');
    const docIri = hash > 0 ? externalSpdxId.slice(0, hash) : undefined;
    const locationHint = asString(entry.locationHint);
    const docKey = docIri ?? locationHint ?? externalSpdxId;
    const hashes = readHashes(entry.verifiedUsing);
    const checksum = hashes?.find((h) => h.algorithm === 'SHA1') ?? hashes?.[0];
    let ref = refByDocKey.get(docKey);
    if (!ref) {
      ref = {
        docRef: docKey,
        uri: docIri ?? locationHint ?? externalSpdxId,
        ...(checksum ? { checksum } : {}),
      };
      refByDocKey.set(docKey, ref);
      externalDocumentRefs.push(ref);
    } else if (!ref.checksum && checksum) {
      // Several imports may point into the same defining document; any one
      // of them carrying a hash is enough to feed the checksum resolver.
      ref.checksum = checksum;
    }
    importedElements.set(externalSpdxId, ref.docRef);
  }

  /** Relationship ends resolve against imports first, local otherwise. */
  const elementRef = (iri: string): ElementRef => {
    const special = specialElement(iri);
    if (special) return { kind: 'special', value: special };
    const docRef = importedElements.get(iri);
    return docRef !== undefined
      ? { kind: 'external', docRef, spdxId: iri }
      : { kind: 'local', spdxId: iri };
  };

  // --- elements ---------------------------------------------------------------
  const elements: SbomElement[] = [];
  const skippedTypes = new Map<string, number>();
  let anonCounter = 0;

  for (const node of graph) {
    const type = nodeType(node);
    const impliedPurpose = Object.hasOwn(PURPOSE_BY_PACKAGE_TYPE, type) ? PURPOSE_BY_PACKAGE_TYPE[type] : undefined;
    if (type === 'software_Package' || type === 'software_File' || impliedPurpose !== undefined) {
      const kind = type === 'software_File' ? 'file' : 'package';
      const name = asString(node.name) ?? `(unnamed ${kind})`;
      const spdxId = asString(node.spdxId) ?? `SPDXRef-sbomlens-anonymous-${++anonCounter}`;
      const identifiers = readExternalIdentifiers(identifierEntries(node));
      const links = readExternalRefs(node.externalRef);
      const externalRefs = identifiers || links ? [...(identifiers ?? []), ...(links ?? [])] : undefined;
      // SPDX 3.0.1 carries the purl as its own property on software_Package
      // (software_packageUrl); generators that use the externalIdentifier
      // form instead are read through readExternalIdentifiers.
      const purl = asString(node.software_packageUrl) ?? identifiers?.find((r) => r.type === 'purl')?.locator;
      elements.push({
        id: makeElementId(documentId, spdxId),
        documentId,
        spdxId,
        kind,
        name,
        version: asString(node.software_packageVersion),
        purl,
        supplier: agentName(node.suppliedBy),
        originator: asStringArray(node.originatedBy)
          .map((ref) => agentName(ref, { contact: true }))
          .find(Boolean),
        downloadLocation: noAssertion(asString(node.software_downloadLocation)),
        copyright: noAssertion(asString(node.software_copyrightText)),
        // The AI and dataset profiles say what the package is even when
        // primaryPurpose is absent; a stated purpose still wins.
        purpose: asString(node.software_primaryPurpose)?.toUpperCase() ?? impliedPurpose,
        description: asString(node.description) ?? asString(node.summary),
        comment: asString(node.comment),
        checksums: readHashes(node.verifiedUsing),
        externalRefs,
        // 3.0.1 has no packageFileName: the filename is the name of the File
        // reached through hasDistributionArtifact, filled in below. The
        // property is still read when a generator writes it.
        fileName: asString(node.software_packageFileName),
        // Core/Artifact: supportLevel is a list of SupportType; the first
        // entry is what a coverage meter can act on. validUntilTime means
        // "reassess after", not "end of support" - profiles that read it say so.
        supportLevel: asString(node.supportLevel) ?? asStringArray(node.supportLevel)[0],
        validUntil: asString(node.validUntilTime),
        raw: { kind: 'json', value: node },
      });
      continue;
    }
    // Metadata and licensing nodes are consumed, not elements of the tree.
    if (
      type === 'SpdxDocument' ||
      type === 'software_Sbom' ||
      type === 'CreationInfo' ||
      type === 'Relationship' ||
      type === 'LifecycleScopedRelationship' ||
      type === 'ExternalIdentifier' ||
      type === 'ExternalRef' ||
      type === 'ExternalMap' ||
      type === 'NamespaceMap' ||
      type === 'DictionaryEntry' ||
      type === 'PositiveIntegerRange' ||
      type === 'PackageVerificationCode' ||
      type === 'Hash' ||
      type.includes('Agent') ||
      type === 'Person' ||
      type === 'Organization' ||
      type === 'Tool' ||
      // Either case: TR-03183-2 appendix 8.2 prints simpleLicensing_.
      /^(simplelicensing|expandedlicensing)_/i.test(type) ||
      type === ''
    ) {
      continue;
    }
    skippedTypes.set(type, (skippedTypes.get(type) ?? 0) + 1);
  }

  if (skippedTypes.size > 0) {
    const list = [...skippedTypes.entries()].map(([t, n]) => `${t} (${n})`).join(', ');
    diagnostics.push(
      diag('info', 'SPDX3_ELEMENTS_SKIPPED', `Element types not displayed in this version: ${list}.`),
    );
  }

  // --- relationships ----------------------------------------------------------
  const relationships: Relationship[] = [];
  const describes = new Set<string>();
  const licenseByElement = new Map<string, { declared: unknown[]; concluded: unknown[] }>();
  /** element -> the targets of its hasDistributionArtifact relationships, in order. */
  const distributionArtifacts = new Map<string, string[]>();
  /** element -> the nodes that generate it (a source artifact when the node says it is source). */
  const generatedBy = new Map<string, string[]>();
  const append = (map: Map<string, string[]>, key: string, value: string) => {
    const list = map.get(key);
    if (list) list.push(value);
    else map.set(key, [value]);
  };
  let malformedRels = 0;
  let unmappedLicenses = 0;
  // A describes names this document's primary only when it comes from the
  // document or its own Sbom. One from a referenced BOM's Sbom (table 12) or
  // from any other element stays an edge and is counted. A graph without
  // either node keeps the old reading: every describes counts.
  const ownIds = new Set<string>();
  for (const node of [docNode, sbomNode]) {
    const id = node ? nodeIdOf(node) : undefined;
    if (id !== undefined) ownIds.add(id);
  }
  const sbomIds = new Set<string>();
  for (const node of sbomNodes) {
    const id = nodeIdOf(node);
    if (id !== undefined) sbomIds.add(id);
  }
  let describesFromOtherSbom = 0;
  let describesFromElsewhere = 0;

  for (const node of graph) {
    const relClass = nodeType(node);
    if (relClass !== 'Relationship' && relClass !== 'LifecycleScopedRelationship') continue;
    const from = asString(node.from);
    const relTypeText = asString(node.relationshipType);
    const relType = relTypeText !== undefined ? iriTail(relTypeText) : undefined;
    // License relationships fold into the element's license fields instead of
    // becoming tree edges (license expressions are not tree elements here).
    // The package is governed by each `to` of each such relationship (Core
    // RelationshipType), and a licence may be written into `to` itself.
    if (from && (relType === 'hasDeclaredLicense' || relType === 'hasConcludedLicense')) {
      const stated = Array.isArray(node.to) ? (node.to as unknown[]) : node.to === undefined || node.to === null ? [] : [node.to];
      if (stated.length > 0) {
        const entry = licenseByElement.get(from) ?? { declared: [], concluded: [] };
        const list = relType === 'hasDeclaredLicense' ? entry.declared : entry.concluded;
        for (const ref of stated) list.push(ref);
        licenseByElement.set(from, entry);
        continue;
      }
    }
    // `to` is a list in 3.x; the single-value shorthand occurs in the wild.
    const targets = typeof node.to === 'string' ? [node.to] : asStringArray(node.to);
    if (!from || !relType || targets.length === 0) {
      malformedRels++;
      continue;
    }
    const scopeText = asString(node.scope);
    const scope = scopeText !== undefined ? iriTail(scopeText) : undefined;
    const completenessText = asString(node.completeness);
    const completeness = completenessText !== undefined ? iriTail(completenessText) : undefined;
    // License relationships fold into the element's license fields instead of
    // becoming tree edges (license expressions are not tree elements here).
    if (relType === 'hasDistributionArtifact') for (const to of targets) append(distributionArtifacts, from, to);
    if (relType === 'generates') for (const to of targets) append(generatedBy, to, from);
    const describesOwn = relType === 'describes' && (ownIds.size === 0 || ownIds.has(from));
    if (relType === 'describes' && !describesOwn) {
      if (sbomIds.has(from)) describesFromOtherSbom += targets.length;
      else describesFromElsewhere += targets.length;
    }
    for (const to of targets) {
      if (describesOwn && !importedElements.has(to) && !specialElement(to)) describes.add(to);
      relationships.push({
        from: elementRef(from),
        type: camelToScreamingSnake(relType),
        to: elementRef(to),
        comment: asString(node.comment),
        ...(scope !== undefined ? { scope } : {}),
        ...(completeness !== undefined ? { completeness } : {}),
      });
    }
  }
  if (malformedRels > 0) {
    diagnostics.push(
      diag('warning', 'REL_MALFORMED', `${malformedRels} relationship(s) without from/relationshipType/to skipped.`),
    );
  }
  if (describesFromOtherSbom + describesFromElsewhere > 0) {
    const sources: string[] = [];
    if (describesFromOtherSbom > 0) sources.push(`${describesFromOtherSbom} from another software_Sbom, a referenced BOM`);
    if (describesFromElsewhere > 0) sources.push(`${describesFromElsewhere} from other elements`);
    diagnostics.push(
      diag(
        'info',
        'SPDX3_DESCRIBES_NOT_ROOT',
        `${describesFromOtherSbom + describesFromElsewhere} describes statement(s) do not come from this document or its own software_Sbom (${sources.join('; ')}); they stay relationships but name no primary component of this document.`,
      ),
    );
  }
  // First element per spdxId, as the lookups below always took; duplicates
  // are reported by dedupeBySpdxId.
  const elementBySpdxId = new Map<string, SbomElement>();
  for (const element of elements) {
    if (!elementBySpdxId.has(element.spdxId)) elementBySpdxId.set(element.spdxId, element);
  }

  for (const [spdxId, licenses] of licenseByElement) {
    const element = elementBySpdxId.get(spdxId);
    if (!element) continue;
    const unread: ('declared' | 'concluded')[] = [];
    for (const field of ['declared', 'concluded'] as const) {
      if (licenses[field].length === 0) continue;
      const read = statedLicenses(licenses[field]);
      if (read.text !== undefined) element[field === 'declared' ? 'licenseDeclared' : 'licenseConcluded'] = read.text;
      if (read.unread > 0) unread.push(field);
      unmappedLicenses += read.unread;
    }
    if (unread.length > 0) element.licenseUnread = unread;
  }

  if (unmappedLicenses > 0) {
    diagnostics.push(
      diag(
        'info',
        'SPDX3_LICENSE_NOT_MAPPED',
        `${unmappedLicenses} licence statement(s) point at a licence structure this version cannot read as an expression; the field stays empty or holds only the rest, and the licence review counts it as unclear.`,
      ),
    );
  }

  // TR-03183-2 appendix 8.2: a package's filename is the name of the File it
  // reaches through hasDistributionArtifact. The edge stays in the tree.
  for (const [spdxId, targets] of distributionArtifacts) {
    const element = elementBySpdxId.get(spdxId);
    const file = targets.map((target) => elementBySpdxId.get(target)).find((target) => target?.kind === 'file');
    if (element && file && element.fileName === undefined) element.fileName = file.name;
  }

  // The artifacts a package states (TR-03183-2 5.2.2, 5.2.4, 5.2.5): its
  // distribution artifacts (tables 9 and 11) with their hash, URI and BSI
  // properties, and the source artifact that generates it (tables 11 and
  // 12) with its hash and URI. A node of the abstract SoftwareArtifact class
  // (as the TR prints the source artifact) is read here and only here: as
  // the artifact of the package it is tied to, never as a component.
  //
  // One node can be named by any number of packages. Each node is read
  // once per role, its lists are bounded, and every package that names it
  // shares the one statement; reading it per package multiplied its size
  // by theirs.
  let artifactsCapped = false;
  const readArtifact = (role: ArtifactStatement['role'], node: Record<string, unknown>, id: string): ArtifactStatement => {
    const name = asString(node.name);
    const hashes = readArtifactHashes(node.verifiedUsing);
    if (hashes.capped) artifactsCapped = true;
    let locators =
      role === 'distribution'
        ? [
            ...refLocators(node, 'binaryArtifact', LOCATORS_PER_ARTIFACT + 1),
            ...(Object.hasOwn(node, 'binaryArtifact') ? firstStrings(node.binaryArtifact, LOCATORS_PER_ARTIFACT + 1) : []),
          ]
        : refLocators(node, 'sourceArtifact', LOCATORS_PER_ARTIFACT + 1);
    if (locators.length > LOCATORS_PER_ARTIFACT) {
      artifactsCapped = true;
      locators = locators.slice(0, LOCATORS_PER_ARTIFACT);
    }
    let purposes = role === 'distribution' ? firstStrings(node.software_additionalPurpose, PURPOSES_PER_ARTIFACT + 1) : [];
    if (purposes.length > PURPOSES_PER_ARTIFACT) {
      artifactsCapped = true;
      purposes = purposes.slice(0, PURPOSES_PER_ARTIFACT);
    }
    return {
      role,
      spdxId: id,
      ...(name !== undefined ? { name } : {}),
      ...(locators.length > 0 ? { locators } : {}),
      ...(hashes.checksums.length > 0 ? { checksums: hashes.checksums } : {}),
      ...(purposes.length > 0 ? { purposes } : {}),
      ...(role === 'distribution' && hasTrPurposeMarker(node) ? { marked: true as const } : {}),
    };
  };
  const statementsByRole = { distribution: new Map<string, ArtifactStatement | null>(), source: new Map<string, ArtifactStatement | null>() };
  const artifactOf = (role: ArtifactStatement['role'], id: string): ArtifactStatement | undefined => {
    const known = statementsByRole[role].get(id);
    if (known !== undefined) return known ?? undefined;
    const node = byId.get(id);
    const statement = node ? readArtifact(role, node, id) : null;
    statementsByRole[role].set(id, statement);
    return statement ?? undefined;
  };
  // Whether a generating node is source code, decided once per node.
  const sourceNodes = new Map<string, boolean>();
  const isSource = (id: string): boolean => {
    let known = sourceNodes.get(id);
    if (known === undefined) {
      const node = byId.get(id);
      known = node !== undefined && isSourceArtifactNode(node);
      sourceNodes.set(id, known);
    }
    return known;
  };
  for (const element of elementBySpdxId.values()) {
    const distribution = [...new Set(distributionArtifacts.get(element.spdxId) ?? [])];
    const source = [...new Set(generatedBy.get(element.spdxId) ?? [])].filter(isSource);
    const statements: ArtifactStatement[] = [];
    for (const [role, ids] of [['distribution', distribution], ['source', source]] as const) {
      for (const id of ids) {
        if (statements.length >= ARTIFACTS_PER_ELEMENT) {
          artifactsCapped = true;
          break;
        }
        const statement = artifactOf(role, id);
        if (statement) statements.push(statement);
      }
    }
    if (statements.length > 0) element.artifacts = statements;
  }
  if (artifactsCapped) {
    diagnostics.push(
      diag(
        'warning',
        'SPDX3_ARTIFACTS_CAPPED',
        `An element states more than ${ARTIFACTS_PER_ELEMENT} artifacts, or an artifact more than ${HASHES_PER_ARTIFACT} hashes, ${LOCATORS_PER_ARTIFACT} locations or ${PURPOSES_PER_ARTIFACT} purposes, or a hash value longer than ${HASH_VALUE_MAX} characters; the first were read and over-long hash values left out.`,
      ),
    );
  }

  // rootElement is a list in the SPDX JSON schema; TR-03183-2 table 10 writes
  // a single value, which the lint names. The document's entry may point at
  // its own Sbom, whose rootElement then names the primary; only elements count.
  for (const rootRef of [...docRootRefs, ...refList(sbomNode?.rootElement)]) {
    if (elementBySpdxId.has(rootRef)) describes.add(rootRef);
  }

  const vulnerabilityScan = scanVulnerabilityData(asArray(root['@graph']));
  const vulnerabilityData = vulnerabilityScan.data;
  if (vulnerabilityScan.unreadable === 'depth') {
    diagnostics.push(
      diag(
        'warning',
        'SPDX3_VULNERABILITY_SCAN_CAPPED',
        `The graph nests deeper than ${SECURITY_SCAN_DEPTH} levels; whether it carries vulnerability information (Security profile elements) could not be read.`,
      ),
    );
  } else if (vulnerabilityScan.unreadable === 'type') {
    diagnostics.push(
      diag(
        'warning',
        'SPDX3_TYPE_UNREADABLE',
        'A node carries a type that is neither a string nor a list of strings; whether the graph carries vulnerability information (Security profile elements) could not be read.',
      ),
    );
  }

  // Spec lint last: parser notes explain what could not be read, spec findings
  // what the document itself gets wrong. The document loads either way.
  diagnostics.push(...validateSpdx3Structure(graph, byId));

  const specVersion = asString(creationNode?.specVersion) ?? versionFromContext(root) ?? '3.x';
  const document = {
    id: documentId,
    spec: { model: 'spdx-3' as const, version: `SPDX-${specVersion}`, serialization: 'json' as const },
    spdxId: docSpdxId,
    name: asString(docNode?.name) ?? asString(sbomNode?.name) ?? input.fileName,
    namespace,
    created: asString(creationNode?.created),
    creators,
    comment: asString(docNode?.comment),
    dataLicense: licenseText(asString(docNode?.dataLicense)) ?? asString(docNode?.dataLicense),
    describes: [...describes],
    externalDocumentRefs,
    elements: dedupeBySpdxId(elements, diagnostics),
    relationships,
    vulnerabilityData,
    diagnostics,
    // software_Sbom.sbomType (design, source, build, analyzed, deployed,
    // runtime) - a list in the model; the first entry names the kind.
    ...(sbomType(sbomNode) ? { sbomType: sbomType(sbomNode) } : {}),
  };
  return { document, diagnostics };
}

/** Nesting cap for structured licence sets: deep enough for any real document. */
const MAX_LICENSE_DEPTH = 16;
/** Length cap for a folded licence expression, far above any real one. */
const MAX_LICENSE_TEXT = 8192;

/** Package subclasses of the AI and dataset profiles, and the purpose they imply. Read with Object.hasOwn: the key comes from the document. */
const PURPOSE_BY_PACKAGE_TYPE: Record<string, string> = {
  ai_AIPackage: 'MODEL',
  dataset_DatasetPackage: 'DATA',
};

/** Deeper than any real SPDX 3 graph nests; past it the scan cannot say "none". */
const SECURITY_SCAN_DEPTH = 64;

/**
 * A type of the Security profile in any spelling JSON-LD allows: the term
 * of the SPDX context (security_Vulnerability), the full IRI
 * (.../terms/Security/Vulnerability) or a prefixed name
 * (security:Vulnerability).
 */
function isSecurityType(type: string): boolean {
  const lower = type.toLowerCase();
  if (lower.startsWith('security_') || lower.startsWith('security:')) return true;
  const slash = lower.lastIndexOf('/');
  return slash > 0 && lower.slice(lower.lastIndexOf('/', slash - 1) + 1, slash) === 'security';
}

/**
 * What a node's type says. `type` stands for `@type` in the SPDX context,
 * and both may hold a list: one Security type in it is enough. A type that
 * is neither a string nor a list of strings cannot be read.
 */
function securityTypeReading(node: Record<string, unknown>): 'security' | 'other' | 'unreadable' {
  let reading: 'other' | 'unreadable' = 'other';
  for (const key of ['type', '@type']) {
    if (!Object.hasOwn(node, key)) continue;
    const value = node[key];
    const types: unknown[] = typeof value === 'string' ? [value] : Array.isArray(value) ? value : [value];
    for (const type of types) {
      if (typeof type !== 'string') reading = 'unreadable';
      else if (isSecurityType(type)) return 'security';
    }
  }
  return reading;
}

/**
 * Vulnerability information in an SPDX 3 graph: elements of the Security
 * profile, at the top level or inlined anywhere below another element. The
 * walk takes own keys only, visits each object once (a YAML document can
 * share one under many aliases) and stops at a depth no real document
 * reaches. Past that depth, or with a type it cannot read, the answer is
 * unreadable, never none.
 */
function scanVulnerabilityData(graph: unknown[]): { data: VulnerabilityData; unreadable?: 'depth' | 'type' } {
  let entries = 0;
  let unreadableType = false;
  const seen = new WeakSet<object>();
  const stack: [unknown, number][] = graph.map((node): [unknown, number] => [node, 0]);
  while (stack.length > 0) {
    const [value, depth] = stack.pop()!;
    if (typeof value !== 'object' || value === null || seen.has(value)) continue;
    seen.add(value);
    if (depth > SECURITY_SCAN_DEPTH) return { data: { state: 'unreadable' }, unreadable: 'depth' };
    if (Array.isArray(value)) {
      for (const item of value) stack.push([item, depth + 1]);
      continue;
    }
    if (!isRecord(value)) continue;
    const reading = securityTypeReading(value);
    if (reading === 'security') entries++;
    else if (reading === 'unreadable') unreadableType = true;
    for (const key of Object.keys(value)) stack.push([value[key], depth + 1]);
  }
  if (entries > 0) return { data: { state: 'present', entries } };
  return unreadableType ? { data: { state: 'unreadable' }, unreadable: 'type' } : { data: { state: 'none' } };
}

function nodeIdOf(node: Record<string, unknown>): string | undefined {
  return asString(node.spdxId) ?? asString(node['@id']);
}

/** A list of references, also when written as a single value. */
function refList(value: unknown): string[] {
  return typeof value === 'string' ? [value] : asStringArray(value);
}

function sbomType(sbomNode: Record<string, unknown> | undefined): string | undefined {
  if (!sbomNode) return undefined;
  return asString(sbomNode.software_sbomType) ?? asStringArray(sbomNode.software_sbomType)[0];
}

/** Up to `limit` strings of a value that may also be a single string. */
function firstStrings(value: unknown, limit: number): string[] {
  if (typeof value === 'string') return [value];
  const out: string[] = [];
  for (const entry of asArray(value)) {
    if (typeof entry !== 'string') continue;
    out.push(entry);
    if (out.length >= limit) break;
  }
  return out;
}

/**
 * An artifact's hashes, read only as far as the bound: at most
 * HASHES_PER_ARTIFACT, and no value longer than HASH_VALUE_MAX characters,
 * which no digest is.
 */
function readArtifactHashes(value: unknown): { checksums: Checksum[]; capped: boolean } {
  const checksums: Checksum[] = [];
  let capped = false;
  for (const entry of asArray(value)) {
    if (!isRecord(entry)) continue;
    const algorithm = asString(entry.algorithm);
    const hashValue = asString(entry.hashValue);
    if (!algorithm || !hashValue) continue;
    if (hashValue.length > HASH_VALUE_MAX) {
      capped = true;
      continue;
    }
    if (checksums.length === HASHES_PER_ARTIFACT) {
      capped = true;
      break;
    }
    checksums.push({ algorithm: algorithm.toUpperCase().replace(/-/g, ''), value: hashValue.toLowerCase() });
  }
  return { checksums, capped };
}

/** SPDX 3 hash algorithm ids are lowercase ('sha256'); our display uppercases. */
function readHashes(value: unknown): Checksum[] | undefined {
  const hashes: Checksum[] = [];
  for (const entry of asRecordArray(value)) {
    const algorithm = asString(entry.algorithm);
    const hashValue = asString(entry.hashValue);
    if (algorithm && hashValue) {
      hashes.push({ algorithm: algorithm.toUpperCase().replace(/-/g, ''), value: hashValue.toLowerCase() });
    }
  }
  return hashes.length > 0 ? hashes : undefined;
}

function readExternalIdentifiers(entries: Record<string, unknown>[]): ExternalRef[] | undefined {
  const refs: ExternalRef[] = [];
  for (const entry of entries) {
    const type = asString(entry.externalIdentifierType);
    const identifier = asString(entry.identifier);
    if (!type || !identifier) continue;
    if (isPackageUrlType(type)) refs.push({ category: 'PACKAGE-MANAGER', type: 'purl', locator: identifier });
    else if (type.startsWith('cpe')) refs.push({ category: 'SECURITY', type, locator: identifier });
    else refs.push({ category: 'OTHER', type, locator: identifier });
  }
  return refs.length > 0 ? refs : undefined;
}

/**
 * General externalRef links (vcs, securityAdvisory, ...): one entry per
 * locator, category OTHER, the type as its vocabulary term. They are links,
 * not identifiers, so the unique-identifier checks do not count them.
 */
function readExternalRefs(value: unknown): ExternalRef[] | undefined {
  const refs: ExternalRef[] = [];
  for (const entry of asRecordArray(value)) {
    const typeText = asString(entry.externalRefType);
    const type = typeText !== undefined ? iriTail(typeText) : 'other';
    const locators = typeof entry.locator === 'string' ? [entry.locator] : asStringArray(entry.locator);
    for (const locator of locators) {
      if (locator.length > 0) refs.push({ category: 'OTHER', type, locator });
    }
  }
  return refs.length > 0 ? refs : undefined;
}

/**
 * The Core individuals that stand for "no element" and "no assertion" as a
 * relationship end, by IRI or by the context's short term. An element of the
 * document's own whose IRI merely ends in one of these names stays an element.
 */
function specialElement(ref: string): 'NONE' | 'NOASSERTION' | undefined {
  const term = vocabularyTerm(ref);
  if (term === 'NoneElement') return 'NONE';
  if (term === 'NoAssertionElement') return 'NOASSERTION';
  return undefined;
}

/** The contact an agent states: an email, else a urlScheme, else an http(s) identifier of type other. */
function agentContact(node: Record<string, unknown>): string | undefined {
  const identifiers = identifierEntries(node).flatMap((entry) => {
    const type = asString(entry.externalIdentifierType);
    const identifier = asString(entry.identifier);
    return type && identifier ? [{ type, identifier }] : [];
  });
  return (
    identifiers.find((i) => i.type === 'email')?.identifier ??
    identifiers.find((i) => i.type === 'urlScheme')?.identifier ??
    identifiers.find((i) => i.type === 'other' && /^https?:\/\//.test(i.identifier))?.identifier
  );
}

/** 'dependsOn' → 'DEPENDS_ON', 'contains' → 'CONTAINS' (matches the 2.x vocab). */
function camelToScreamingSnake(type: string): string {
  return type.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toUpperCase();
}

/** SPDX 3 spells absence as Core individuals; align with the 2.x sentinels. */
function noAssertion(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  if (value.endsWith('NoAssertion')) return 'NOASSERTION';
  if (value.endsWith('/None') || value === 'None') return 'NONE';
  return value;
}

/**
 * A licence text as one operand among others: a single term as it is, a
 * compound one in parentheses. Undefined for a text that is no expression:
 * joined with the others it could end their group or make all of them
 * unreadable.
 */
function conjunct(text: string): string | undefined {
  if (/^[A-Za-z0-9.+:-]+$/.test(text)) return text;
  if (licenseExpressionError(text, { spdx3: true }) !== undefined) return undefined;
  return /[\s()](?:AND|OR)[\s()]/i.test(text) ? `(${text})` : text;
}

/**
 * SPDX 3.0.1 allows `and`/`or`/`with` in lower case; the rest of the model
 * speaks the 2.3 form (upper case only), so the mapping normalises them.
 * Operands are untouched: identifiers are case-insensitive by definition.
 */
function upperCaseOperators(expression: string): string {
  return expression.replace(/(^|[\s()])(and|or|with)(?=[\s()]|$)/g, (_m, before: string, op: string) => `${before}${op.toUpperCase()}`);
}

/** The last path or fragment segment of an IRI. */
function iriTail(iri: string): string {
  return iri.slice(Math.max(iri.lastIndexOf('/'), iri.lastIndexOf('#')) + 1);
}

/**
 * A CustomLicense has no expression form of its own; SPDX 2 spells the same
 * thing LicenseRef-<idstring> (Annex D), and that is what the profiles and the
 * Licenses tab count as a reference rather than as text. Generators that
 * follow the 3.0.1 examples already end the IRI in LicenseRef-…; for the
 * rest, the IRI tail (or the name) becomes the idstring.
 */
function customLicenseRef(iri: string, node: Record<string, unknown>): string {
  const tail = iriTail(iri);
  if (/^LicenseRef-[A-Za-z0-9.-]+$/.test(tail)) return tail;
  return `LicenseRef-${idstring(tail || asString(node.name) || 'custom') || 'custom'}`;
}

/**
 * An idstring as SPDX spells it: every run of other characters becomes one
 * hyphen, and no hyphen stays at either end. The ends are trimmed by index,
 * not by a regular expression: `-+$` backtracks quadratically over a long
 * hyphen run, and the IRI comes from the document.
 */
function idstring(text: string): string {
  const collapsed = text.replace(/[^A-Za-z0-9.-]+/g, '-');
  let start = 0;
  let end = collapsed.length;
  while (start < end && collapsed.charCodeAt(start) === 45) start++;
  while (end > start && collapsed.charCodeAt(end - 1) === 45) end--;
  return collapsed.slice(start, end);
}

/**
 * The version a context URL names: its whole path segment, so a release
 * candidate (`/rdf/3.1-rc1/`) stays one instead of reading as 3.1.
 */
function versionFromContext(root: Record<string, unknown>): string | undefined {
  const match = /spdx\.org\/rdf\/(3\.[^/\s"]*)/.exec(contextText(root['@context']));
  return match?.[1];
}
