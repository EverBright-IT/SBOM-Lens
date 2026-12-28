import type { DocumentId, ElementId } from './ids';
import type { Diagnostic } from './diagnostics';
import type { CryptoElementExt } from './crypto';

export type Serialization = 'json' | 'yaml' | 'tag-value' | 'xml';

export interface SpecInfo {
  model: 'spdx-2' | 'spdx-3' | 'cyclonedx';
  /** Raw version string, e.g. "SPDX-2.3". */
  version: string;
  serialization: Serialization;
}

export interface Checksum {
  /** Uppercase, e.g. "SHA1", "SHA256". */
  algorithm: string;
  /** Lowercase hex. */
  value: string;
}

/** `ExternalDocumentRef: DocumentRef-X <uri> SHA1:<hash>` */
export interface ExternalDocumentRef {
  docRef: string;
  uri: string;
  checksum?: Checksum;
}

/**
 * One side of a relationship. External refs carry the `DocumentRef-X` prefix;
 * a bare `DocumentRef-X` without an element part occurs in the wild.
 */
export type ElementRef =
  | { kind: 'local'; spdxId: string }
  | { kind: 'external'; docRef: string; spdxId: string | null }
  | { kind: 'special'; value: 'NOASSERTION' | 'NONE' };

export interface Relationship {
  from: ElementRef;
  /** Uppercase-normalized. Open set: non-standard types occur in real documents. */
  type: string;
  to: ElementRef;
  comment?: string;
  /**
   * Set by a parser on an edge it derived for the tree, not one the document
   * states: the CycloneDX flat `components[]` list rendered as CONTAINS under
   * the BOM subject. Dependency checks skip derived edges.
   */
  derived?: true;
  /**
   * SPDX 3 LifecycleScopedRelationship: the lifecycle phase the relationship
   * holds in (design, development, build, test, runtime, other), verbatim.
   */
  scope?: string;
  /**
   * SPDX 3 RelationshipCompleteness: whether the `to` list is complete
   * (complete, incomplete, noAssertion), verbatim. TR-03183-2 5.2.2 makes
   * it a MUST for a component's dependency enumeration.
   */
  completeness?: string;
}

/**
 * Lossless passthrough of everything the source said about an element,
 * for the detail/source views. JSON keeps a pointer into the parsed object;
 * tag-value keeps the ordered tag/value pairs of the block.
 */
export type RawFields =
  | { kind: 'json'; value: Record<string, unknown> }
  | { kind: 'tv'; pairs: ReadonlyArray<readonly [string, string]> };

export interface ExternalRef {
  category?: string;
  type: string;
  locator: string;
}

export interface SbomElement {
  id: ElementId;
  documentId: DocumentId;
  spdxId: string;
  kind: 'package' | 'file';
  name: string;
  /** versionInfo, or derived from the purl when absent (common in trivy output). */
  version?: string;
  purl?: string;
  supplier?: string;
  originator?: string;
  /**
   * The country in the address of the organization `supplier` names
   * (CycloneDX 1.6+ supplier.address.country: a country name or a two-letter
   * ISO 3166-1 code), verbatim. Never derived; SPDX has no field for it.
   */
  supplierCountry?: string;
  /**
   * The country in the address of the manufacturer `originator` names
   * (CycloneDX 1.6+ manufacturer.address.country), verbatim; for a
   * manufacturer list, its distinct countries in order, joined by ", ".
   */
  originatorCountry?: string;
  downloadLocation?: string;
  /** License fields stay raw strings — viewing, not compliance. */
  licenseConcluded?: string;
  licenseDeclared?: string;
  /**
   * Licence fields the document states, wholly or in part, in a form this
   * version cannot read: a list where the format wants one text, a repeated
   * tag, an entry without identifier, name or expression, a licence
   * structure that cannot be resolved. The field above holds what could be
   * read, if anything; the licence review counts the rest as unclear.
   */
  licenseUnread?: readonly ('declared' | 'concluded')[];
  copyright?: string;
  /** primaryPackagePurpose, open string. */
  purpose?: string;
  description?: string;
  comment?: string;
  /** What the element itself states; artifact hashes live in `artifacts`. */
  checksums?: Checksum[];
  externalRefs?: ExternalRef[];
  /**
   * What the element states about its deployable form and its source code
   * (TR-03183-2 5.2.2, 5.2.4, 5.2.5): SPDX 3 elements reached through
   * hasDistributionArtifact or generating it as source, CycloneDX
   * distribution and source-distribution references. Kept apart from
   * `checksums`, which the version diff, the delivery acceptance and the
   * OCM binding read as the element's own.
   */
  artifacts?: ArtifactStatement[];
  /**
   * The artifact as delivered: SPDX 2 packageFileName; SPDX 3 the name of the
   * File reached through hasDistributionArtifact (3.0.1 has no
   * packageFileName). CycloneDX has no field; the profile engine reads the
   * BSI property bsi:component:filename from `properties` instead.
   */
  fileName?: string;
  /**
   * Support status as the producer states it. SPDX 3.0.1 `supportLevel`
   * vocabulary (support, limitedSupport, endOfSupport, noSupport,
   * development, deployed, noAssertion) kept verbatim; other formats carry
   * it only through conventions the parsers name explicitly.
   */
  supportLevel?: string;
  /**
   * SPDX 2.3 ValidUntilDate (end of the support period, §7.27) or SPDX 3.0.1
   * validUntilTime (when the data should be reassessed). The two are not the
   * same statement; profiles that care say which one they read.
   */
  validUntil?: string;
  /** CycloneDX `properties[]` (name/value), verbatim and bounded (parse/cdx/properties.ts); SPDX has no equivalent. */
  properties?: Property[];
  /** How many properties the element states, when more than `properties` holds (which may be none of them). */
  propertiesStated?: number;
  /**
   * CycloneDX evidence.occurrences: where the component was found (a file
   * and line, or a URI). Verbatim and bounded (parse/cdx/occurrences.ts).
   */
  occurrences?: Occurrence[];
  /** How many occurrences the element states, when more than `occurrences` holds (which may be none of them). */
  occurrencesStated?: number;
  /** CycloneDX cryptoProperties (CBOM): present on cryptographic-asset components. */
  crypto?: CryptoElementExt;
  raw: RawFields;
}

/**
 * The license string a viewer should show: concluded wins over declared;
 * NOASSERTION/NONE count as absent.
 */
export function effectiveLicense(element: SbomElement): string | undefined {
  for (const value of [element.licenseConcluded, element.licenseDeclared]) {
    if (value && value !== 'NOASSERTION' && value !== 'NONE') return value;
  }
  return undefined;
}

/**
 * Relationship types that state a dependency or containment between
 * components: SPDX 2 and 3 DEPENDS_ON, CONTAINS and their variants, which
 * CycloneDX dependencies[] and nested components map onto. DESCRIBES,
 * licence, lineage and documentation relationships are not dependencies,
 * and neither is an edge a parser derived for the tree (Relationship.derived).
 * Shared by analysis/quality.ts and the profile engine, which the NTIA
 * parity test pins against each other.
 */
const DEPENDENCY_RELATIONSHIP =
  /^(DEPENDS_ON|DEPENDENCY_OF|(DEV|BUILD|RUNTIME|OPTIONAL|PROVIDED|TEST)_DEPENDENCY_OF|HAS_(OPTIONAL|PROVIDED)_DEPENDENCY|CONTAINS|CONTAINED_BY|HAS_PREREQUISITE|PREREQUISITE_FOR|STATIC_LINK|DYNAMIC_LINK|HAS_(STATIC|DYNAMIC)_LINK|HAS_OPTIONAL_COMPONENT|OPTIONAL_COMPONENT_OF|DEV_TOOL_OF|BUILD_TOOL_OF)$/;

export function isDependencyRelationship(rel: Relationship): boolean {
  return rel.derived !== true && DEPENDENCY_RELATIONSHIP.test(rel.type);
}

/**
 * The types of DEPENDENCY_RELATIONSHIP that state the dependency from the
 * other end: "A DEPENDENCY_OF B" enumerates a dependency of B. Every other
 * type in that list enumerates a dependency of `from`.
 */
const REVERSE_DEPENDENCY = new Set([
  'DEPENDENCY_OF',
  'DEV_DEPENDENCY_OF',
  'BUILD_DEPENDENCY_OF',
  'RUNTIME_DEPENDENCY_OF',
  'OPTIONAL_DEPENDENCY_OF',
  'PROVIDED_DEPENDENCY_OF',
  'TEST_DEPENDENCY_OF',
  'CONTAINED_BY',
  'PREREQUISITE_FOR',
  'OPTIONAL_COMPONENT_OF',
  'DEV_TOOL_OF',
  'BUILD_TOOL_OF',
]);

/** Which end of a dependency relationship has its dependencies enumerated; undefined for any other relationship. */
export function dependencySubjectEnd(rel: Relationship): 'from' | 'to' | undefined {
  if (!isDependencyRelationship(rel)) return undefined;
  return REVERSE_DEPENDENCY.has(rel.type) ? 'to' : 'from';
}

/**
 * Identifier references, as opposed to references that point somewhere:
 * purl, CPE, SWID, SWHID and gitoid (TR-03183-2 5.2.4 names CPE, purl and
 * SWID; NTIA and CISA 2026 add SWHID and gitoid), plus anything an SPDX
 * document files under PACKAGE-MANAGER or PERSISTENT-ID. A website, vcs,
 * advisory, bom or url reference identifies nothing. Shared for the same
 * parity reason as isDependencyRelationship.
 */
const IDENTIFIER_CATEGORIES = new Set(['PACKAGE-MANAGER', 'PERSISTENT-ID']);
const IDENTIFIER_TYPES = /^(cpe22Type|cpe23Type|cpe22|cpe23|cpe|purl|swid|swhid|gitoid|omniborId)$/i;

export function hasUniqueIdentifier(element: SbomElement): boolean {
  if (element.purl) return true;
  return (element.externalRefs ?? []).some(
    (ref) =>
      (ref.category !== undefined && IDENTIFIER_CATEGORIES.has(ref.category.toUpperCase().replace(/_/g, '-'))) ||
      IDENTIFIER_TYPES.test(ref.type),
  );
}

export interface SbomDocument {
  id: DocumentId;
  spec: SpecInfo;
  spdxId: string;
  name: string;
  namespace: string | null;
  created?: string;
  creators: string[];
  comment?: string;
  dataLicense?: string;
  /** SPDXIDs of root elements (documentDescribes ∪ DESCRIBES relationships). */
  describes: string[];
  externalDocumentRefs: ExternalDocumentRef[];
  /**
   * What kind of SBOM this is, as the producer declared it: SPDX 3.0.1
   * `software_sbomType` (design, source, build, analyzed, deployed, runtime)
   * or, for CycloneDX, the first `metadata.lifecycles[].phase`. SPDX 2.x has
   * no field for it.
   */
  sbomType?: string;
  /** CycloneDX `metadata.lifecycles[]` in order: the pre-defined `phase`, or a custom lifecycle's `name`. */
  lifecycles?: string[];
  /**
   * CycloneDX `metadata.supplier`: "the organization that supplied the
   * component that the BOM describes", with its address country when stated.
   * The described component reads it as its supplier when it names none of
   * its own.
   */
  describedSupplier?: StatedOrganization;
  /**
   * CycloneDX `metadata.properties` and the BOM's top-level `properties`,
   * verbatim and bounded like an element's. Absent when the BOM states none.
   */
  documentProperties?: { metadata?: PropertyList; bom?: PropertyList };
  /** Packages and files, flat. */
  elements: SbomElement[];
  relationships: Relationship[];
  /**
   * CycloneDX compositions: how complete an enumeration of assemblies or
   * dependencies is (TR-03183-2 5.2.2). Absent when the BOM states none or
   * the format has no such list.
   */
  compositions?: CompositionStatement[];
  /** Set when the compositions could not be read in full; completeness is then not evaluated. */
  compositionsUnread?: 'capped' | 'malformed';
  /** Whether the document carries vulnerability information (TR-03183-2 3.1). Absent: the parser has no reader for it. */
  vulnerabilityData?: VulnerabilityData;
  diagnostics: Diagnostic[];
}

/** One CycloneDX property: a name and a value, both verbatim. */
export interface Property {
  name: string;
  value: string;
}

/** A list of properties as read, and how many the list states when more than `entries` holds. */
export interface PropertyList {
  entries: Property[];
  stated?: number;
}

/** An organization as a document names it: its name, and the country of its address when stated (verbatim). */
export interface StatedOrganization {
  name: string;
  country?: string;
}

/** Where a component was found, as CycloneDX evidence.occurrences states it; fields are absent when not stated. */
export interface Occurrence {
  /** A path or URI (filesystem:///..., container://..., tcp://host:port), verbatim. */
  location: string;
  line?: number;
  offset?: number;
  symbol?: string;
  additionalContext?: string;
}

/** One artifact statement of an element; fields are absent when not stated. */
export interface ArtifactStatement {
  /** distribution: the deployable form; source: the source code. */
  role: 'distribution' | 'source';
  /** SPDX 3: the artifact element (a File, a Package, or a node of the abstract SoftwareArtifact class). */
  spdxId?: string;
  name?: string;
  /** URIs: the CycloneDX reference url; SPDX 3 binaryArtifact or sourceArtifact references. */
  locators?: string[];
  checksums?: Checksum[];
  /** SPDX 3 software_additionalPurpose on the artifact, verbatim (TR-03183-2 table 9 puts the BSI properties there). */
  purposes?: string[];
  /** The artifact carries the TR's comment that software_additionalPurpose indicates the BSI properties. */
  marked?: true;
}

/**
 * Vulnerability information in an SBOM, as three values: none, present
 * (with the number of entries), or unreadable, when the place for it holds
 * something that could not be read. Unreadable is never none: TR-03183-2
 * 3.1 says an SBOM MUST NOT carry such information, and a check built on
 * this fact may pass only on a document that was read in full.
 */
export type VulnerabilityData = { state: 'none' } | { state: 'present'; entries: number } | { state: 'unreadable' };

/**
 * One CycloneDX composition. `assemblies` and `dependencies` hold the
 * spdxIds of the components of this BOM the composition names; a reference
 * that names none (a service, a BOM-Link, an unknown or ambiguous bom-ref)
 * attaches to nothing and is counted in `unresolved`.
 */
export interface CompositionStatement {
  /** The aggregateType, verbatim; absent when the composition states none. */
  aggregate?: string;
  /** The composition's own identifier (bom-ref; `ref` as TR-03183-2 table 9 prints it). */
  bomRef?: string;
  assemblies: string[];
  dependencies: string[];
  unresolved: number;
}
