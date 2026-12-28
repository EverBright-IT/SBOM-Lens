import type {
  ArtifactStatement,
  Checksum,
  ExternalDocumentRef,
  ExternalRef,
  PropertyList,
  Relationship,
  SbomDocument,
  SbomElement,
  SpecInfo,
  StatedOrganization,
  VulnerabilityData,
} from '../../model/document';
import type { CryptoElementExt, CryptoRelatedAsset } from '../../model/crypto';
import type { Diagnostic } from '../../model/diagnostics';
import { diag } from '../../model/diagnostics';
import { makeDocumentId, makeElementId } from '../../model/ids';
import { asArray, asRecordArray, asString, asStringArray, isRecord } from '../../util/narrow';
import type { ParseResult, SourceInput } from '../parser';
import { ARTIFACTS_PER_ELEMENT, HASH_VALUE_MAX, HASHES_PER_ARTIFACT } from '../artifact-limits';
import { COMPOSITION_LIMITS, readCompositions } from './compositions';
import { cdxLicenseEntries, joinedLicenses } from './licenses';
import { CDX_MAX_NESTING, CONTENT_IDS_PER_LIST, COUNTRY_MAX, CRYPTO_LIST_MAX, ENTITIES_PER_LIST } from './limits';
import { OCCURRENCE_LIMITS, newOccurrenceBudget, readOccurrences } from './occurrences';
import type { PropertiesRead } from './properties';
import { PROPERTY_LIMITS, newPropertyBudget, readProperties } from './properties';
import { validateCdxStructure } from './validate';

/**
 * CycloneDX 1.x JSON → document model. Additive next to the SPDX parsers,
 * same contract: read-only viewing, tolerant parsing (anomalies degrade to
 * diagnostics, never to a refusal), nothing invented, the full component
 * node rides in `raw` for the source view.
 *
 * Cross-document story: a CDX document's namespace is its BOM-Link identity
 * `urn:cdx:<serialNumber-uuid>/<version>`, and every external reference of
 * type "bom" whose URL is a BOM-Link becomes an ExternalDocumentRef with
 * that URN as the URI — the existing namespace resolution then links loaded
 * CDX documents into one cascade exactly like SPDX namespaces, including
 * actionable placeholders for unresolved links. BOM-Links carry no document
 * hash, so the checksum resolution stage honestly does not apply.
 *
 * The ML-BOM reading in the AIBOM flavor predates this parser and stays
 * separate until it can rebase onto this shared core.
 */


const PURPOSE_BY_TYPE: Record<string, string> = {
  application: 'APPLICATION',
  framework: 'FRAMEWORK',
  library: 'LIBRARY',
  container: 'CONTAINER',
  device: 'DEVICE',
  firmware: 'FIRMWARE',
  platform: 'PLATFORM',
  'operating-system': 'OPERATING-SYSTEM',
  'machine-learning-model': 'MODEL',
  data: 'DATA',
  // Kept as its own purpose so an inventory facet can isolate the CBOM part.
  'cryptographic-asset': 'CRYPTOGRAPHIC-ASSET',
};

export function parseCdxJson(
  input: SourceInput,
  root: Record<string, unknown>,
  serialization: 'json' | 'yaml' | 'xml',
): ParseResult {
  const diagnostics: Diagnostic[] = [];
  const specVersion = asString(root.specVersion) ?? 'unknown';
  const serial = asString(root.serialNumber);
  const bomVersion =
    typeof root.version === 'number' && Number.isInteger(root.version)
      ? root.version
      : typeof root.version === 'string' && /^\d+$/.test(root.version)
        ? Number(root.version)
        : 1;
  // The BOM-Link identity doubles as the namespace so link targets resolve
  // through the same matcher SPDX namespaces use.
  // Lowercased on both sides (here and in bomLinkRef): URN scheme/NID are
  // case-insensitive and UUIDs are canonically lowercase, but real BOMs mix
  // cases - a byte-exact comparison would silently never resolve.
  const namespace = serial ? `urn:cdx:${serial.replace(/^urn:uuid:/i, '').toLowerCase()}/${bomVersion}` : null;
  const documentId = makeDocumentId(namespace, input.sha1);
  const spec: SpecInfo = { model: 'cyclonedx', version: `CycloneDX-${specVersion}`, serialization };

  const metadata = isRecord(root.metadata) ? root.metadata : {};
  const elements: SbomElement[] = [];
  const relationships: Relationship[] = [];
  const usedIds: IdPool = { used: new Set<string>(), next: new Map<string, number>() };
  const idByBomRef = new Map<string, string>();
  /** bom-refs more than one component carries: a composition naming one attaches to neither. */
  const ambiguousBomRefs = new Set<string>();
  /** bom-refs on what is not read as a component (services, tools, components without a name). */
  const otherBomRefs = new Set<string>();

  // BOM-Links: urn:cdx:<uuid>/<version>[#bom-ref] → external document refs,
  // deduped by target URN; the fragment addresses an element over there.
  const externalDocumentRefs: ExternalDocumentRef[] = [];
  const docRefByUrn = new Map<string, string>();
  const bomLinkRef = (url: string): { docRef: string; fragment: string | null } => {
    const hash = url.indexOf('#');
    const urn = (hash === -1 ? url : url.slice(0, hash)).toLowerCase();
    const fragment = hash === -1 ? null : decodeFragment(url.slice(hash + 1));
    let docRef = docRefByUrn.get(urn);
    if (!docRef) {
      docRef = `DocumentRef-cdx${docRefByUrn.size + 1}`;
      docRefByUrn.set(urn, docRef);
      externalDocumentRefs.push({ docRef, uri: urn });
    }
    return { docRef, fragment: fragment !== null && fragment !== '' ? fragment : null };
  };

  /** type "bom" references become cascade links; the owner depends on them. */
  const collectBomLinks = (refs: unknown, ownerSpdxId: string | undefined): void => {
    for (const r of asRecordArray(refs)) {
      const url = asString(r.url);
      if (asString(r.type) !== 'bom' || !url?.toLowerCase().startsWith('urn:cdx:')) continue;
      const { docRef, fragment } = bomLinkRef(url);
      if (ownerSpdxId) {
        relationships.push({
          from: { kind: 'local', spdxId: ownerSpdxId },
          type: 'DEPENDS_ON',
          to: { kind: 'external', docRef, spdxId: fragment },
        });
      }
    }
  };

  let nestingCapped = false;
  let assetsWithoutProperties = 0;
  const artifactsCapped = { hit: false };
  const occurrenceBudget = newOccurrenceBudget();
  const cryptoRead: CryptoReadState = { listsCapped: false, unread: new Map() };
  const countryRead: CountryReadState = { capped: false };
  const manufacturersRead: ManufacturersReadState = { capped: false };
  const contentIdsRead: ContentIdsReadState = { capped: false };
  // metadata.supplier is "the organization that supplied the component that
  // the BOM describes" (bom-1.6.schema.json): the described component's
  // supplier when it names none of its own. It is not the BOM's creator.
  const describedSupplier = statedOrganization(own(metadata, 'supplier'), countryRead);
  // The document's own property lists come first, so a BOM whose components
  // exhaust the per-document bound still shows them.
  const propertyBudget = newPropertyBudget();
  const metadataProperties = propertyList(readProperties(own(metadata, 'properties'), propertyBudget));
  const bomProperties = propertyList(readProperties(own(root, 'properties'), propertyBudget));
  const addComponent = (
    node: Record<string, unknown>,
    parentSpdxId?: string,
    depth = 0,
    derived = false,
    described = false,
  ): void => {
    if (depth > CDX_MAX_NESTING) {
      nestingCapped = true;
      return; // a malformed or hostile BOM must not overflow the worker stack
    }
    const name = asString(node.name);
    if (!name) {
      diagnostics.push(
        diag('warning', 'CDX_COMPONENT_MALFORMED', 'A component without a name was skipped.'),
      );
      const skippedRef = asString(node['bom-ref']);
      if (skippedRef) otherBomRefs.add(skippedRef);
      return;
    }
    const bomRef = asString(node['bom-ref']);
    // bom-refs become spdxIds VERBATIM (the SPDX-3 IRI precedent: spdxId is
    // an internal string, arbitrary values are fine). BOM-Link fragments
    // address elements by bom-ref, so any transformation here would break
    // cross-document element resolution. Invented SPDXRef-<name> ids exist
    // only for components without a bom-ref; duplicate bom-refs are
    // spec-invalid and get a suffix.
    const spdxId = bomRef ? uniqueRaw(bomRef, usedIds) : uniqueId(`SPDXRef-${name}`, usedIds);
    if (bomRef) {
      if (idByBomRef.has(bomRef)) ambiguousBomRefs.add(bomRef);
      idByBomRef.set(bomRef, spdxId);
    }
    const type = asString(node.type)?.toLowerCase() ?? '';
    const isFile = type === 'file';
    const occurrences = readOccurrences(node.evidence, occurrenceBudget);
    // The supplier the component names, else (for the described component
    // only) metadata.supplier, else the publisher string. A country is read
    // only from the organization whose name became the supplier; a
    // publisher is a plain string without one.
    const supplier = statedOrganization(own(node, 'supplier'), countryRead) ?? (described ? describedSupplier : undefined);
    // The creator and its countries come from the same organizations: the
    // first ENTITIES_PER_LIST of a manufacturer list that name one.
    const makers = namedEntities(own(node, 'manufacturer'), manufacturersRead);
    const originatorCountry = manufacturerCountries(makers, countryRead);
    const properties = readProperties(own(node, 'properties'), propertyBudget);
    elements.push({
      id: makeElementId(documentId, spdxId),
      documentId,
      spdxId,
      kind: isFile ? 'file' : 'package',
      name,
      version: asString(node.version),
      purl: asString(node.purl),
      supplier: supplier?.name ?? asString(node.publisher),
      ...(supplier?.country !== undefined ? { supplierCountry: supplier.country } : {}),
      // The entity that created the component: 1.6 manufacturer (with its
      // contact email or url, the TR-03183-2 8.2 form of the component
      // creator), else the authors list (1.6, each with an email when
      // stated), else the single author string (1.5 and earlier). This is
      // the "producer" the CISA 2026 and G7 elements ask for.
      // TR-03183-2 appendix 8.2 prints the manufacturer as a list (table 9);
      // its entries are joined like the authors are.
      originator: joined(withContacts(makers)) ?? entityNames(node.authors) ?? asString(node.author),
      ...(originatorCountry !== undefined ? { originatorCountry } : {}),
      copyright: asString(node.copyright),
      ...licenseFields(node.licenses),
      ...(isFile ? {} : { purpose: (Object.hasOwn(PURPOSE_BY_TYPE, type) ? PURPOSE_BY_TYPE[type] : undefined) ?? (type ? type.toUpperCase() : undefined) }),
      description: asString(node.description),
      checksums: readHashes(node.hashes),
      externalRefs: readExternalRefs(node, contentIdsRead),
      artifacts: readArtifacts(node, artifactsCapped),
      ...(properties.properties ? { properties: properties.properties } : {}),
      ...(properties.stated !== undefined ? { propertiesStated: properties.stated } : {}),
      ...(occurrences.occurrences ? { occurrences: occurrences.occurrences } : {}),
      ...(occurrences.stated !== undefined ? { occurrencesStated: occurrences.stated } : {}),
      ...(isRecord(node.cryptoProperties) ? { crypto: readCryptoProperties(node.cryptoProperties, cryptoRead) } : {}),
      raw: { kind: 'json', value: node },
    });
    if (type === 'cryptographic-asset' && !isRecord(node.cryptoProperties)) assetsWithoutProperties++;
    if (parentSpdxId) {
      relationships.push({
        from: { kind: 'local', spdxId: parentSpdxId },
        type: 'CONTAINS',
        to: { kind: 'local', spdxId },
        ...(derived ? { derived: true as const } : {}),
      });
    }
    collectBomLinks(node.externalReferences, spdxId);
    // Nested assemblies: a component may carry its own components.
    for (const child of asRecordArray(node.components)) addComponent(child, spdxId, depth + 1);
  };

  // The BOM's subject (metadata.component) is the described root when present.
  const describes: string[] = [];
  const subject = isRecord(metadata.component) ? metadata.component : null;
  if (subject) {
    addComponent(subject, undefined, 0, false, true);
    const rootId = elements[0]?.spdxId;
    if (rootId) {
      describes.push(rootId);
      relationships.push({
        from: { kind: 'local', spdxId: 'SPDXRef-DOCUMENT' },
        type: 'DESCRIBES',
        to: { kind: 'local', spdxId: rootId },
      });
    }
  }
  const rootSpdxId = describes[0];
  // The components list is the subject's inventory; rendering it as CONTAINS
  // under the described root mirrors how syft-style SPDX nests packages. An
  // interpretation for the tree, not a spec claim: the edge is marked derived
  // so dependency checks do not count it; dependencies[] and nested
  // components carry the graph the BOM actually states.
  for (const component of asRecordArray(root.components)) addComponent(component, rootSpdxId, 0, true);
  collectBomLinks(root.externalReferences, rootSpdxId);

  // dependencies[]: { ref, dependsOn[] } in bom-ref space; a dependsOn entry
  // that is itself a BOM-Link points into another document.
  const dependencyEntries = asRecordArray(root.dependencies);
  // An entry that names no dependsOn target is a statement, not an omission:
  // CycloneDX declares a component without dependencies as an empty element
  // of the graph (TR-03183-2 appendix 8.2 requires it). It becomes DEPENDS_ON
  // NONE, the SPDX idiom for the same fact: once per component, and never for
  // a component that names targets in another entry of its own. Targets that
  // merely fail to resolve do not count as none, and neither does a
  // dependsOn that is present but no list of bom-refs: it states nothing.
  const refsWithTargets = new Set<string>();
  for (const dep of dependencyEntries) {
    const ref = asString(dep.ref);
    if (ref !== undefined && asArray(dep.dependsOn).some((t) => typeof t === 'string')) refsWithTargets.add(ref);
  }
  const statedNone = new Set<string>();
  let unmappedDeps = 0;
  let unreadableDeps = 0;
  for (const dep of dependencyEntries) {
    const fromRef = asString(dep.ref);
    const from = fromRef !== undefined ? idByBomRef.get(fromRef) : undefined;
    if (fromRef === undefined || from === undefined) {
      unmappedDeps++;
      continue;
    }
    const dependsOn = Object.hasOwn(dep, 'dependsOn') ? dep.dependsOn : undefined;
    const statesNone = dependsOn === undefined || (Array.isArray(dependsOn) && dependsOn.length === 0);
    if (!statesNone && !(Array.isArray(dependsOn) && dependsOn.some((t) => typeof t === 'string'))) unreadableDeps++;
    if (statesNone && !refsWithTargets.has(fromRef) && !statedNone.has(from)) {
      statedNone.add(from);
      relationships.push({ from: { kind: 'local', spdxId: from }, type: 'DEPENDS_ON', to: { kind: 'special', value: 'NONE' } });
    }
    for (const target of Array.isArray(dep.dependsOn) ? dep.dependsOn : []) {
      if (typeof target !== 'string') continue;
      if (target.toLowerCase().startsWith('urn:cdx:')) {
        const { docRef, fragment } = bomLinkRef(target);
        relationships.push({
          from: { kind: 'local', spdxId: from },
          type: 'DEPENDS_ON',
          to: { kind: 'external', docRef, spdxId: fragment },
        });
        continue;
      }
      const to = idByBomRef.get(target);
      if (!to) {
        unmappedDeps++;
        continue;
      }
      relationships.push({
        from: { kind: 'local', spdxId: from },
        type: 'DEPENDS_ON',
        to: { kind: 'local', spdxId: to },
      });
    }
    // provides[] (1.6+): what this component makes available, e.g. a library
    // providing the algorithms a CBOM lists. Rendered as PROVIDES, an open
    // type the tree does not follow (it is not containment).
    for (const target of Array.isArray(dep.provides) ? dep.provides : []) {
      if (typeof target !== 'string') continue;
      if (target.toLowerCase().startsWith('urn:cdx:')) {
        const { docRef, fragment } = bomLinkRef(target);
        relationships.push({ from: { kind: 'local', spdxId: from }, type: 'PROVIDES', to: { kind: 'external', docRef, spdxId: fragment } });
        continue;
      }
      const to = idByBomRef.get(target);
      if (!to) {
        unmappedDeps++;
        continue;
      }
      relationships.push({ from: { kind: 'local', spdxId: from }, type: 'PROVIDES', to: { kind: 'local', spdxId: to } });
    }
  }
  if (unmappedDeps > 0) {
    diagnostics.push(
      diag(
        'info',
        'CDX_DEPENDENCIES_UNMAPPED',
        `${unmappedDeps} dependency reference(s) point outside this BOM's components.`,
      ),
    );
  }
  if (unreadableDeps > 0) {
    diagnostics.push(
      diag(
        'warning',
        'CDX_DEPENDENCY_UNREADABLE',
        `${unreadableDeps} dependency entr${unreadableDeps === 1 ? 'y carries' : 'ies carry'} a dependsOn that is not a list of bom-refs; ${unreadableDeps === 1 ? 'it states' : 'they state'} nothing, not "no dependencies".`,
      ),
    );
  }
  if (nestingCapped) {
    diagnostics.push(
      diag(
        'warning',
        'CDX_NESTING_CAPPED',
        `Component nesting exceeded ${CDX_MAX_NESTING} levels; deeper assemblies were not read.`,
      ),
    );
  }
  if (artifactsCapped.hit) {
    diagnostics.push(
      diag(
        'warning',
        'CDX_ARTIFACTS_CAPPED',
        `A component states more than ${ARTIFACTS_PER_ELEMENT} distribution or source references, or a reference more than ${HASHES_PER_ARTIFACT} hashes or a hash value longer than ${HASH_VALUE_MAX} characters; the first were read and over-long hash values left out.`,
      ),
    );
  }
  if (assetsWithoutProperties > 0) {
    // Legal (cryptoProperties is optional on every component type), but
    // such an asset carries nothing the CBOM views or profiles can read.
    diagnostics.push(
      diag(
        'info',
        'CDX_CRYPTO_PROPERTIES_MISSING',
        `${assetsWithoutProperties} cryptographic-asset component(s) carry no cryptoProperties and are listed without algorithm, certificate, key or protocol data.`,
      ),
    );
  }
  if (occurrenceBudget.capped) {
    diagnostics.push(
      diag(
        'warning',
        'CDX_OCCURRENCES_CAPPED',
        `Occurrences were left out: at most ${OCCURRENCE_LIMITS.perElement.toLocaleString('en-US')} are kept per component and ${OCCURRENCE_LIMITS.perDocument.toLocaleString('en-US')} per document, a location longer than ${OCCURRENCE_LIMITS.locationMax.toLocaleString('en-US')} characters is not kept, and a symbol or context longer than ${OCCURRENCE_LIMITS.textMax} is omitted. The components that lost some say how many they state.`,
      ),
    );
  }
  if (propertyBudget.capped) {
    diagnostics.push(
      diag(
        'warning',
        'CDX_PROPERTIES_CAPPED',
        `Properties were left out: at most ${PROPERTY_LIMITS.perList.toLocaleString('en-US')} are kept per list (a component, the metadata, the BOM) and ${PROPERTY_LIMITS.perDocument.toLocaleString('en-US')} per document, and a property whose name is longer than ${PROPERTY_LIMITS.nameMax} or whose value is longer than ${PROPERTY_LIMITS.valueMax.toLocaleString('en-US')} characters is not copied into a field or export. A component that lost some says how many it states, and a profile row that reads properties is not evaluated while such a component is in scope. The Source tab shows the file as written.`,
      ),
    );
  }
  // The BOM's own creators read the manufacturer list too: before its note.
  const creators = readCreators(metadata, manufacturersRead);
  if (contentIdsRead.capped) {
    diagnostics.push(
      diag(
        'warning',
        'CDX_CONTENT_IDS_CAPPED',
        `A component lists more than ${CONTENT_IDS_PER_LIST} OmniBOR ids or SWHIDs: the first ${CONTENT_IDS_PER_LIST} of each are kept. The Source tab shows them as written.`,
      ),
    );
  }
  const unreadLicenses = elements.reduce((n, element) => n + (element.licenseUnread?.length ?? 0), 0);
  if (unreadLicenses > 0) {
    diagnostics.push(
      diag(
        'info',
        'CDX_LICENSE_UNREADABLE',
        `${unreadLicenses} licence list(s) hold an entry that names no identifier, name or expression; the licence review counts such an entry as unclear.`,
      ),
    );
  }
  if (manufacturersRead.capped) {
    diagnostics.push(
      diag(
        'warning',
        'CDX_MANUFACTURERS_CAPPED',
        `A manufacturer list names more than ${ENTITIES_PER_LIST} organizations: the first ${ENTITIES_PER_LIST} are read as the creator, with their countries, and the rest is not copied into a field or export. The Source tab shows them as written.`,
      ),
    );
  }
  if (countryRead.capped) {
    diagnostics.push(
      diag(
        'warning',
        'CDX_COUNTRY_CAPPED',
        `Address countries were left out: a value longer than ${COUNTRY_MAX} characters is not copied into a field or export. The Source tab shows them as written.`,
      ),
    );
  }
  if (cryptoRead.listsCapped) {
    diagnostics.push(
      diag(
        'warning',
        'CDX_CRYPTO_LISTS_CAPPED',
        `A cryptoProperties list holds more than ${CRYPTO_LIST_MAX} entries (cipher suites, algorithms, identifiers, groups, functions, states or related assets); the first ${CRYPTO_LIST_MAX} of each were read.`,
      ),
    );
  }
  if (cryptoRead.unread.size > 0) {
    const named = UNREAD_CRYPTO_FIELDS.filter((field) => cryptoRead.unread.has(field)).map(
      (field) => `${field} (${cryptoRead.unread.get(field)!})`,
    );
    diagnostics.push(diag('info', 'CDX_CRYPTO_FIELDS_NOT_READ', `Fields present in this BOM that this version does not read: ${named.join(', ')}.`));
  }

  // Present in the BOM but not read in this version: said, not dropped.
  // The BOM's own key only. A value that is not a list could hold
  // vulnerability information in a form this reader does not know: it is
  // unreadable, never none.
  const vulnerabilitiesValue = Object.hasOwn(root, 'vulnerabilities') ? root.vulnerabilities : undefined;
  const vulnerabilityData: VulnerabilityData =
    vulnerabilitiesValue === undefined || vulnerabilitiesValue === null
      ? { state: 'none' }
      : !Array.isArray(vulnerabilitiesValue)
        ? { state: 'unreadable' }
        : vulnerabilitiesValue.length === 0
          ? { state: 'none' }
          : { state: 'present', entries: vulnerabilitiesValue.length };
  if (vulnerabilityData.state === 'unreadable') {
    diagnostics.push(
      diag(
        'warning',
        'CDX_VULNERABILITIES_MALFORMED',
        'vulnerabilities is not a list; whether this BOM carries vulnerability information could not be read.',
      ),
    );
  }
  const vulnerabilityCount = vulnerabilityData.state === 'present' ? vulnerabilityData.entries : 0;
  if (vulnerabilityCount > 0) {
    diagnostics.push(
      diag(
        'info',
        'CDX_VULNERABILITIES_NOT_READ',
        `${vulnerabilityCount} vulnerability entr${vulnerabilityCount === 1 ? 'y is' : 'ies are'} in this BOM but not read: vulnerability status is read from OpenVEX and CSAF documents loaded next to the SBOM.`,
      ),
    );
  }

  // compositions[]: completeness statements (TR-03183-2 5.2.2), read from the
  // BOM's own key and resolved through this BOM's bom-refs. A bom-ref that a
  // component shares with another component, a service, a tool or a skipped
  // component cannot say which it means: the composition attaches to neither.
  for (const ref of nonComponentBomRefs(root, metadata)) otherBomRefs.add(ref);
  const compositionsRead = readCompositions(Object.hasOwn(root, 'compositions') ? root.compositions : undefined, (ref) =>
    ambiguousBomRefs.has(ref) || (otherBomRefs.has(ref) && idByBomRef.has(ref)) ? 'ambiguous' : idByBomRef.get(ref),
  );
  if (compositionsRead.unread === 'malformed') {
    diagnostics.push(
      diag('warning', 'CDX_COMPOSITIONS_MALFORMED', 'compositions is not a list; no completeness statement could be read from it.'),
    );
  } else if (compositionsRead.skipped > 0) {
    diagnostics.push(
      diag(
        'warning',
        'CDX_COMPOSITIONS_MALFORMED',
        `${compositionsRead.skipped} composition entr${compositionsRead.skipped === 1 ? 'y is' : 'ies are'} not an object and ${compositionsRead.skipped === 1 ? 'was' : 'were'} skipped.`,
      ),
    );
  }
  if (compositionsRead.unread === 'capped') {
    diagnostics.push(
      diag(
        'warning',
        'CDX_COMPOSITIONS_CAPPED',
        `More than ${COMPOSITION_LIMITS.compositions.toLocaleString('en-US')} compositions or ${COMPOSITION_LIMITS.refs.toLocaleString('en-US')} references: the read stopped there, and completeness is not evaluated for this BOM.`,
      ),
    );
  }
  if (compositionsRead.unresolved > 0) {
    diagnostics.push(
      diag(
        'info',
        'CDX_COMPOSITIONS_UNRESOLVED',
        `${compositionsRead.unresolved} composition reference(s) name no component of this BOM (a service, a BOM-Link, or an unknown or ambiguous bom-ref); they count for no component.`,
      ),
    );
  }

  // Spec lint last: parser notes explain what could not be read, spec findings
  // what the BOM itself gets wrong. It loads either way.
  diagnostics.push(...validateCdxStructure(root));

  const lifecycles = readLifecycles(metadata);
  const document: SbomDocument = {
    id: documentId,
    spec,
    spdxId: 'SPDXRef-DOCUMENT',
    name: asString(subject?.name) ?? input.fileName,
    namespace,
    created: asString(metadata.timestamp),
    creators,
    describes,
    externalDocumentRefs,
    elements,
    relationships,
    ...(compositionsRead.compositions.length > 0 ? { compositions: compositionsRead.compositions } : {}),
    ...(compositionsRead.unread !== undefined ? { compositionsUnread: compositionsRead.unread } : {}),
    vulnerabilityData,
    diagnostics,
    // CycloneDX has no sbomType; the first lifecycle phase is the closest
    // statement of "what kind of BOM this is" and is reported as such.
    ...(lifecycles ? { lifecycles, sbomType: lifecycles[0] } : {}),
    ...(describedSupplier ? { describedSupplier } : {}),
    ...(metadataProperties || bomProperties
      ? {
          documentProperties: {
            ...(metadataProperties ? { metadata: metadataProperties } : {}),
            ...(bomProperties ? { bom: bomProperties } : {}),
          },
        }
      : {}),
  };
  return { document, diagnostics };
}

// -- field readers -------------------------------------------------------------

function readHashes(value: unknown): Checksum[] | undefined {
  const out: Checksum[] = [];
  for (const h of asRecordArray(value)) {
    const alg = asString(h.alg);
    const content = asString(h.content);
    if (alg && content) {
      out.push({ algorithm: alg.toUpperCase().replace(/-/g, ''), value: content.toLowerCase() });
    }
  }
  return out.length > 0 ? out : undefined;
}

/**
 * External references plus the identifiers a component states in fields of
 * its own. The cpe field is first-class in CycloneDX and lands as a SECURITY
 * reference, which is exactly where the VEX overlay's CPE matching looks; the
 * SWID tag id, the OmniBOR ids and the SWHIDs follow.
 */
function readExternalRefs(node: Record<string, unknown>, state: ContentIdsReadState): ExternalRef[] | undefined {
  const out: ExternalRef[] = [];
  const cpe = asString(node.cpe);
  if (cpe) {
    const lower = cpe.toLowerCase();
    out.push({
      category: 'SECURITY',
      // Only claim a concrete form when the string actually has it; matching
      // reads the locator either way.
      type: lower.startsWith('cpe:2.3:') ? 'cpe23Type' : lower.startsWith('cpe:/') ? 'cpe22Type' : 'cpe',
      locator: cpe,
    });
  }
  // A SWID tag id is another unique identifier (TR-03183-2 table 11); SPDX
  // 2.3 files swid under the security category, as it does the CPE.
  const swid = isRecord(node.swid) ? asString(node.swid.tagId) : undefined;
  if (swid) out.push({ category: 'SECURITY', type: 'swid', locator: swid });
  // OmniBOR artifact ids (gitoid) and SWHIDs (1.6+): persistent identifiers
  // of the component's content, under PERSISTENT-ID as SPDX 2.3 files gitoid
  // and swh. Lists in the schema; a single string is read as one entry. An
  // absence (NONE, NOASSERTION) identifies nothing.
  for (const field of ['omniborId', 'swhid'] as const) {
    const value = own(node, field);
    let kept = 0;
    for (const id of typeof value === 'string' ? [value] : asStringArray(value)) {
      const text = id.trim();
      if (text === '' || text === 'NONE' || text === 'NOASSERTION') continue;
      if (kept === CONTENT_IDS_PER_LIST) {
        state.capped = true;
        break;
      }
      kept++;
      out.push({ category: 'PERSISTENT-ID', type: field, locator: id });
    }
  }
  for (const r of asRecordArray(node.externalReferences)) {
    const url = asString(r.url);
    if (url) out.push({ type: asString(r.type) ?? 'other', locator: url });
  }
  return out.length > 0 ? out : undefined;
}

/**
 * The artifacts a component states (TR-03183-2 5.2.2, 5.2.4, 5.2.5): its
 * distribution references (the deployable form: hash in table 9, URI in
 * table 11) and source-distribution references (the source code: URI in
 * table 11, hash in table 12). Table 9 states the hash on a reference
 * without url, so a reference counts with whatever it carries. Bounded per
 * component and per reference.
 */
/**
 * The bom-refs of services (nested ones too) and of tools given as
 * components or services: references this BOM defines on things it does
 * not read as components. Own keys only, down to the nesting bound.
 */
function nonComponentBomRefs(root: Record<string, unknown>, metadata: Record<string, unknown>): Set<string> {
  const refs = new Set<string>();
  const own = (record: Record<string, unknown>, key: string): unknown => (Object.hasOwn(record, key) ? record[key] : undefined);
  const stack: [unknown, number][] = [];
  const push = (list: unknown, depth: number): void => {
    for (const item of asArray(list)) stack.push([item, depth]);
  };
  push(own(root, 'services'), 0);
  const tools = own(metadata, 'tools');
  if (isRecord(tools)) {
    push(own(tools, 'components'), 0);
    push(own(tools, 'services'), 0);
  }
  while (stack.length > 0) {
    const [node, depth] = stack.pop()!;
    if (!isRecord(node) || depth > CDX_MAX_NESTING) continue;
    const ref = asString(own(node, 'bom-ref'));
    if (ref) refs.add(ref);
    push(own(node, 'services'), depth + 1);
    push(own(node, 'components'), depth + 1);
  }
  return refs;
}

function readArtifacts(node: Record<string, unknown>, capped: { hit: boolean }): ArtifactStatement[] | undefined {
  const out: ArtifactStatement[] = [];
  for (const ref of asRecordArray(node.externalReferences)) {
    const type = asString(ref.type);
    const role = type === 'distribution' ? 'distribution' : type === 'source-distribution' ? 'source' : undefined;
    if (role === undefined) continue;
    if (out.length >= ARTIFACTS_PER_ELEMENT) {
      capped.hit = true;
      break;
    }
    const entries = asRecordArray(ref.hashes);
    if (entries.length > HASHES_PER_ARTIFACT) capped.hit = true;
    // No digest is longer than HASH_VALUE_MAX characters; such a value is not read as one.
    const read = readHashes(entries.slice(0, HASHES_PER_ARTIFACT)) ?? [];
    const hashes = read.filter((hash) => hash.value.length <= HASH_VALUE_MAX);
    if (hashes.length < read.length) capped.hit = true;
    const url = asString(ref.url);
    out.push({ role, ...(url ? { locators: [url] } : {}), ...(hashes.length > 0 ? { checksums: hashes } : {}) });
  }
  return out.length > 0 ? out : undefined;
}

/** A key the record itself carries; inherited keys read as absent. */
function own(record: Record<string, unknown>, key: string): unknown {
  return Object.hasOwn(record, key) ? record[key] : undefined;
}

/** A name that names someone: not blank, not NONE or NOASSERTION, also behind "Organization: ". A country belongs only to such a name. */
function usableName(value: unknown): string | undefined {
  const name = asString(value)?.trim().replace(/^Organization:\s*/, '').trim();
  return name && name !== 'NOASSERTION' && name !== 'NONE' ? name : undefined;
}

/** Whether a manufacturer list named more organizations than are read. */
interface ContentIdsReadState {
  capped: boolean;
}

interface ManufacturersReadState {
  capped: boolean;
}

/** What reading address countries left out. */
interface CountryReadState {
  /** A country longer than COUNTRY_MAX. */
  capped: boolean;
}

/** A supplier (organizationalEntity) with a name: the name, and its address country when stated. */
function statedOrganization(value: unknown, state: CountryReadState): StatedOrganization | undefined {
  if (!isRecord(value)) return undefined;
  const name = asString(own(value, 'name'));
  if (!name) return undefined;
  const country = entityCountry(value, state);
  return country !== undefined ? { name, country } : { name };
}

/**
 * The country an organizationalEntity states in its address (CycloneDX 1.6+
 * `address.country`: "the country name or the two-letter ISO 3166-1 country
 * code"), verbatim apart from surrounding whitespace. Read only together with
 * the entity's name: a country without a named organization says nothing
 * about whom. Nothing is derived, not from a purl, a registry or a domain.
 */
function entityCountry(value: unknown, state: CountryReadState): string | undefined {
  if (!isRecord(value) || usableName(own(value, 'name')) === undefined) return undefined;
  const address = own(value, 'address');
  if (!isRecord(address)) return undefined;
  const country = own(address, 'country');
  if (typeof country !== 'string') return undefined;
  const trimmed = country.trim();
  if (trimmed === '') return undefined;
  if (trimmed.length > COUNTRY_MAX) {
    state.capped = true;
    return undefined;
  }
  return trimmed;
}

/**
 * The countries of a manufacturer: one object in the format, a list in
 * TR-03183-2 appendix 8.2. Distinct values in order, joined like the names
 * are; which entity stated which country stays in the raw node.
 */
function manufacturerCountries(value: unknown, state: CountryReadState): string | undefined {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const entry of Array.isArray(value) ? value : [value]) {
    const country = entityCountry(entry, state);
    if (country === undefined || seen.has(country)) continue;
    seen.add(country);
    out.push(country);
  }
  return joined(out);
}

/**
 * An organizationalEntity as "name (contact)": the first contact email,
 * else the first url. TR-03183-2 appendix 8.2 maps the creator's email or
 * URL onto exactly these fields, and a creator-with-contact check reads the
 * suffix. Nothing is invented: no contact, no suffix. The url is a list in
 * the format; the TR's tables print one string, read as a one-entry list
 * (the lint names it).
 */
function entityWithContact(value: unknown): string | undefined {
  if (!isRecord(value)) return undefined;
  const name = asString(value.name);
  if (!name) return undefined;
  const email = asRecordArray(value.contact)
    .map((c) => asString(c.email))
    .find((e): e is string => e !== undefined && e !== '');
  const urls = typeof value.url === 'string' ? [value.url] : asStringArray(value.url);
  const contact = email ?? urls.find((u) => u !== '');
  return contact ? `${name} (${contact})` : name;
}

/**
 * The entities of a manufacturer that name an organization: one object in
 * the format, a list in TR-03183-2 appendix 8.2 (tables 8 and 9), which the
 * lint names. The first ENTITIES_PER_LIST of a list are read.
 */
function namedEntities(value: unknown, state: ManufacturersReadState): Record<string, unknown>[] {
  const out: Record<string, unknown>[] = [];
  for (const entry of Array.isArray(value) ? value : [value]) {
    if (!isRecord(entry) || !asString(entry.name)) continue;
    if (out.length >= ENTITIES_PER_LIST) {
      state.capped = true;
      break;
    }
    out.push(entry);
  }
  return out;
}

function withContacts(entities: readonly Record<string, unknown>[]): string[] {
  return entities.map(entityWithContact).filter((entity): entity is string => entity !== undefined);
}

function joined(values: string[]): string | undefined {
  return values.length > 0 ? values.join(', ') : undefined;
}

/** The names of an organizationalContact list, each with its email when stated, joined; undefined when none. */
function entityNames(value: unknown): string | undefined {
  const names = asRecordArray(value)
    .map((entry) => {
      const name = asString(entry.name);
      if (!name) return undefined;
      const email = asString(entry.email);
      return email ? `${name} (${email})` : name;
    })
    .filter((name): name is string => name !== undefined);
  return names.length > 0 ? names.join(', ') : undefined;
}

/** A document-level property list as read; absent when the list states nothing readable. */
function propertyList(read: PropertiesRead): PropertyList | undefined {
  if (!read.properties && read.stated === undefined) return undefined;
  return { entries: read.properties ?? [], ...(read.stated !== undefined ? { stated: read.stated } : {}) };
}

/** `metadata.lifecycles[].phase` (1.5+), in order. */
function readLifecycles(metadata: Record<string, unknown>): string[] | undefined {
  const phases = asRecordArray(metadata.lifecycles)
    .map((l) => asString(l.phase) ?? asString(l.name))
    .filter((p): p is string => p !== undefined);
  return phases.length > 0 ? phases : undefined;
}

/** The licence fields of a component: the entries of each acknowledgement as one text, and which of the two hold an entry that names none. */
function licenseFields(value: unknown): Pick<SbomElement, 'licenseDeclared' | 'licenseConcluded' | 'licenseUnread'> {
  const declared = cdxLicenseEntries(value, 'declared');
  const concluded = cdxLicenseEntries(value, 'concluded');
  const unread = [
    ...(declared.includes(undefined) ? (['declared'] as const) : []),
    ...(concluded.includes(undefined) ? (['concluded'] as const) : []),
  ];
  return {
    licenseDeclared: joinedLicenses(declared),
    licenseConcluded: joinedLicenses(concluded),
    ...(unread.length > 0 && { licenseUnread: unread }),
  };
}

/**
 * The BOM's creators in the SPDX spelling: tools, then the manufacturer of
 * the BOM (1.6 `manufacturer`, `manufacture` before that) as an Organization
 * with its contact email or url, then the authors as Persons with their
 * email. `metadata.supplier` is NOT a creator: CycloneDX defines it as the
 * supplier of the component the BOM describes, and TR-03183-2 3.2.9 keeps
 * the supplier apart from the creator as well.
 */
function readCreators(metadata: Record<string, unknown>, manufacturersRead: ManufacturersReadState): string[] {
  const out: string[] = [];
  const tools = isRecord(metadata.tools)
    ? asRecordArray(metadata.tools.components)
    : asRecordArray(metadata.tools);
  for (const t of tools) {
    const name = asString(t.name);
    if (name) out.push(`Tool: ${name}${asString(t.version) ? `-${asString(t.version)}` : ''}`);
  }
  const manufacturers = withContacts(namedEntities(metadata.manufacturer, manufacturersRead));
  for (const manufacturer of manufacturers.length > 0 ? manufacturers : withContacts(namedEntities(metadata.manufacture, manufacturersRead))) {
    out.push(`Organization: ${manufacturer}`);
  }
  for (const a of asRecordArray(metadata.authors)) {
    const name = asString(a.name);
    if (!name) continue;
    const email = asString(a.email);
    out.push(`Person: ${name}${email ? ` (${email})` : ''}`);
  }
  return out;
}

/** A BOM-Link fragment, percent-decoded when it decodes; a malformed escape stays verbatim rather than refusing the document. */
function decodeFragment(fragment: string): string {
  try {
    return decodeURIComponent(fragment);
  } catch {
    return fragment;
  }
}

/**
 * Ids handed out so far, and per base id the next suffix worth trying. Ids
 * are never released, so every suffix below `next` is taken: the n-th
 * duplicate costs one step instead of n, and a BOM with many duplicate
 * bom-refs or names cannot stall the parse worker.
 */
interface IdPool {
  used: Set<string>;
  next: Map<string, number>;
}

function claimId(base: string, pool: IdPool): string {
  let id = base;
  if (pool.used.has(id)) {
    let suffix = pool.next.get(base) ?? 2;
    while (pool.used.has(`${base}-${suffix}`)) suffix++;
    id = `${base}-${suffix}`;
    pool.next.set(base, suffix + 1);
  }
  pool.used.add(id);
  return id;
}

/** Verbatim id, suffixed only on (spec-invalid) duplicates. */
function uniqueRaw(candidate: string, pool: IdPool): string {
  return claimId(candidate, pool);
}

function uniqueId(candidate: string, pool: IdPool): string {
  return claimId(candidate.replace(/[^A-Za-z0-9.-]/g, '-'), pool);
}

/** What reading the cryptoProperties of one document left out or did not read. */
interface CryptoReadState {
  /** A list was longer than CRYPTO_LIST_MAX. */
  listsCapped: boolean;
  /** Fields present but not read, by name, with the number of assets carrying them. */
  unread: Map<string, number>;
}

const UNREAD_KEY_VALUE = 'value of key material';
/** The fields the reader leaves aside, in the order the note names them. */
const UNREAD_CRYPTO_FIELDS = ['certificateExtensions', 'ikev2TransformTypes', UNREAD_KEY_VALUE] as const;

/**
 * `cryptoProperties` (CBOM, 1.6 and 1.7) into the crypto extension. Tolerant
 * of both generations: 1.6 `curve` and the per-field refs, 1.7
 * `ellipticCurve`, `algorithmFamily` and `relatedCryptographicAssets`. The
 * XML mapper produces the same object shape, so one reader serves both.
 * Every list is bounded by CRYPTO_LIST_MAX. Three fields are noted, not
 * read: the certificate extension list and the IKEv2 transform types (1.7),
 * and the value of key material, which may be a secret: no field of the
 * extension carries it, so no detail row, report or export does. The
 * element's `raw` node still holds the component as the file wrote it,
 * which is what the source view shows.
 */
function readCryptoProperties(cp: Record<string, unknown>, state: CryptoReadState): CryptoElementExt {
  const cap = <T>(list: T[]): T[] => {
    if (list.length <= CRYPTO_LIST_MAX) return list;
    state.listsCapped = true;
    return list.slice(0, CRYPTO_LIST_MAX);
  };
  const noteUnread = (node: Record<string, unknown>, key: string, name: (typeof UNREAD_CRYPTO_FIELDS)[number]) => {
    if (Object.hasOwn(node, key) && node[key] !== undefined && node[key] !== null) state.unread.set(name, (state.unread.get(name) ?? 0) + 1);
  };
  const related: CryptoRelatedAsset[] = [];
  const collectRelated = (node: Record<string, unknown>) => {
    for (const entry of cap(asRecordArray(node.relatedCryptographicAssets))) {
      const ref = asString(entry.ref);
      if (ref) related.push({ type: asString(entry.type) ?? 'related', ref });
    }
  };
  const ext: CryptoElementExt = {
    ...(asString(cp.assetType) !== undefined ? { assetType: asString(cp.assetType)! } : {}),
    ...(asString(cp.oid) !== undefined ? { oid: asString(cp.oid)! } : {}),
  };
  const ap = isRecord(cp.algorithmProperties) ? cp.algorithmProperties : undefined;
  if (ap) {
    ext.algorithm = compact({
      primitive: asString(ap.primitive),
      family: asString(ap.algorithmFamily),
      parameterSet: asString(ap.parameterSetIdentifier),
      ellipticCurve: asString(ap.ellipticCurve),
      curve: asString(ap.curve),
      executionEnvironment: asString(ap.executionEnvironment),
      implementationPlatform: asString(ap.implementationPlatform),
      certificationLevel: nonEmpty(cap(strings(ap.certificationLevel))),
      mode: asString(ap.mode),
      padding: asString(ap.padding),
      cryptoFunctions: nonEmpty(cap(strings(ap.cryptoFunctions))),
      classicalSecurityLevel: asInteger(ap.classicalSecurityLevel),
      nistQuantumSecurityLevel: asInteger(ap.nistQuantumSecurityLevel),
    });
  }
  const cert = isRecord(cp.certificateProperties) ? cp.certificateProperties : undefined;
  if (cert) {
    const fingerprint = isRecord(cert.fingerprint) ? cert.fingerprint : undefined;
    ext.certificate = compact({
      serialNumber: asString(cert.serialNumber),
      subjectName: asString(cert.subjectName),
      issuerName: asString(cert.issuerName),
      notValidBefore: asString(cert.notValidBefore),
      notValidAfter: asString(cert.notValidAfter),
      certificateFormat: asString(cert.certificateFormat),
      fileExtension: asString(cert.certificateFileExtension) ?? asString(cert.certificateExtension),
      // Pre-defined states carry `state`, custom ones `name` (1.7).
      states: nonEmpty(
        cap(
          asRecordArray(cert.certificateState)
            .map((s) => asString(s.state) ?? asString(s.name))
            .filter((s): s is string => s !== undefined && s !== '')
            .concat(strings(cert.certificateState)),
        ),
      ),
      creationDate: asString(cert.creationDate),
      activationDate: asString(cert.activationDate),
      deactivationDate: asString(cert.deactivationDate),
      revocationDate: asString(cert.revocationDate),
      destructionDate: asString(cert.destructionDate),
      fingerprint: fingerprint ? nonEmptyObject(compact({ algorithm: asString(fingerprint.alg), value: asString(fingerprint.content) })) : undefined,
    });
    for (const [field, type] of [
      ['signatureAlgorithmRef', 'signatureAlgorithm'],
      ['subjectPublicKeyRef', 'subjectPublicKey'],
    ] as const) {
      const ref = asString(cert[field]);
      if (ref) related.push({ type, ref });
    }
    collectRelated(cert);
    noteUnread(cert, 'certificateExtensions', 'certificateExtensions');
  }
  const mat = isRecord(cp.relatedCryptoMaterialProperties) ? cp.relatedCryptoMaterialProperties : undefined;
  if (mat) {
    const securedBy = isRecord(mat.securedBy) ? mat.securedBy : undefined;
    const materialFingerprint = isRecord(mat.fingerprint) ? mat.fingerprint : undefined;
    // `value` holds the material itself (a public key, or a private one):
    // counted for the note, copied into no field of the extension.
    noteUnread(mat, 'value', UNREAD_KEY_VALUE);
    ext.material = compact({
      type: asString(mat.type),
      id: asString(mat.id),
      state: asString(mat.state),
      creationDate: asString(mat.creationDate),
      activationDate: asString(mat.activationDate),
      updateDate: asString(mat.updateDate),
      expirationDate: asString(mat.expirationDate),
      size: asInteger(mat.size),
      format: asString(mat.format),
      securedBy: securedBy
        ? nonEmptyObject(compact({ mechanism: asString(securedBy.mechanism), algorithmRef: asString(securedBy.algorithmRef) }))
        : undefined,
      fingerprint: materialFingerprint
        ? nonEmptyObject(compact({ algorithm: asString(materialFingerprint.alg), value: asString(materialFingerprint.content) }))
        : undefined,
    });
    const ref = asString(mat.algorithmRef);
    if (ref) related.push({ type: 'algorithm', ref });
    collectRelated(mat);
  }
  const proto = isRecord(cp.protocolProperties) ? cp.protocolProperties : undefined;
  if (proto) {
    ext.protocol = compact({
      type: asString(proto.type),
      version: asString(proto.version),
      cipherSuites: nonEmpty(
        cap(asRecordArray(proto.cipherSuites))
          .map((suite) =>
            nonEmptyObject(
              compact({
                name: asString(suite.name),
                algorithms: nonEmpty(cap(strings(suite.algorithms))),
                identifiers: nonEmpty(cap(strings(suite.identifiers))),
                tlsGroups: nonEmpty(cap(strings(suite.tlsGroups))),
                tlsSignatureSchemes: nonEmpty(cap(strings(suite.tlsSignatureSchemes))),
              }),
            ),
          )
          .filter((suite): suite is NonNullable<typeof suite> => suite !== undefined),
      ),
    });
    for (const ref of cap(strings(proto.cryptoRefArray))) related.push({ type: 'protocolCrypto', ref });
    collectRelated(proto);
    noteUnread(proto, 'ikev2TransformTypes', 'ikev2TransformTypes');
  }
  if (related.length > 0) ext.related = cap(related);
  return ext;
}

function asInteger(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isInteger(value)) return value;
  if (typeof value === 'string' && /^\d+$/.test(value)) return Number(value);
  return undefined;
}

function nonEmpty<T>(list: T[]): T[] | undefined {
  return list.length > 0 ? list : undefined;
}

/** Non-empty strings of a list (an empty XML element reads as ""). */
function strings(value: unknown): string[] {
  return asStringArray(value).filter((s) => s !== '');
}

/** An object that states nothing is not worth carrying. */
function nonEmptyObject<T extends object>(value: T): T | undefined {
  return Object.keys(value).length > 0 ? value : undefined;
}

type Compact<T> = { [K in keyof T]?: Exclude<T[K], undefined> };

/** Drops undefined members so the model carries only what the BOM said. */
function compact<T extends Record<string, unknown>>(value: T): Compact<T> {
  return Object.fromEntries(Object.entries(value).filter(([, v]) => v !== undefined)) as Compact<T>;
}
