/**
 * Public surface of the framework-free core. The app layer imports only from
 * here; deep imports are reserved for core-internal code and tests.
 *
 * SPDX only — OCM component descriptors and delivery archives live behind
 * `@sbomlens/core/ocm` so a product that doesn't want them doesn't ship them.
 */
export type { DocumentId, ElementId } from './model/ids';
export { makeDocumentId, makeElementId, splitElementId } from './model/ids';
export type { Diagnostic, DiagnosticSeverity } from './model/diagnostics';
// Consumed by the viewer AND the CLI; the `_SCHEMA_` code convention it keys
// on is a contract, not a detail. See parse/spec-lint.ts.
export { isSpecFinding } from './parse/spec-lint';
export type {
  Checksum,
  ElementRef,
  ExternalDocumentRef,
  ExternalRef,
  RawFields,
  Relationship,
  ArtifactStatement,
  Occurrence,
  CompositionStatement,
  Property,
  PropertyList,
  SbomDocument,
  SbomElement,
  Serialization,
  SpecInfo,
  StatedOrganization,
  VulnerabilityData,
} from './model/document';
export type { DependencyFact } from './analysis/dependencies';
export { dependencyFacts } from './analysis/dependencies';
export type { AlgorithmIdentity, IdentitySource } from './analysis/crypto-identity';
export { identifyAlgorithm } from './analysis/crypto-identity';
export { OCCURRENCE_LIMITS } from './parse/cdx/occurrences';
export { PROPERTY_LIMITS } from './parse/cdx/properties';
export { COUNTRY_MAX } from './parse/cdx/limits';
export type { GroupedProperties, PropertyGroup } from './analysis/properties';
export { groupProperties } from './analysis/properties';

export type { ParseResult, SourceInput } from './parse/parser';
export { parseDocument } from './parse/parser';
export { sniffContainer } from './util/binary';
export type { ContainerKind } from './util/binary';
export type { Detection } from './parse/detect';
export { detect, registerYamlParser } from './parse/detect';
export { parseElementRef, refToString } from './parse/spdx2/common';

export { hashHex, sha1Hex } from './util/sha1';

export type { DocumentIndexes, EdgeRec } from './graph/indexes';
export { buildIndexes } from './graph/indexes';
export type { SearchFacets, SearchHit, SearchResult } from './graph/search';
export { emptyFacets, searchWorkspace } from './graph/search';

export type { RefResolution, ResolutionMethod } from './workspace/resolve';
export { refKey, splitRefKey } from './workspace/resolve';
export type {
  AddResult,
  BatchAddResult,
  DocumentSource,
  LoadedDocument,
  WorkspaceState,
} from './workspace/workspace';
export {
  addDocument,
  addDocuments,
  bindRef,
  emptyWorkspace,
  removeDocument,
  removeDocuments,
  workspaceRoots,
} from './workspace/workspace';
export type { FetchCandidate } from './workspace/fetchPlan';
export { collectFetchCandidates } from './workspace/fetchPlan';
export type { RemovalPlan } from './workspace/removalPlan';
export { removalPlan } from './workspace/removalPlan';

export type { NodeTarget, TreeNode } from './tree/derive';
export {
  CHILD_EDGE_RULES,
  PATH_SEP,
  collectElementSubtree,
  collectSubtreePaths,
  docRootSpdxIds,
  flattenVisible,
  forgetTreeKeys,
  getChildren,
  informationalRefs,
  isChildDocument,
  nodeKey,
  pruneExpandedPaths,
  rootNodes,
  targetDocId,
  targetFromNodeKey,
} from './tree/derive';
export type { RevealTarget } from './tree/reveal';
export { revealPath } from './tree/reveal';
export type { TreeFilterResult } from './tree/filter';
export { filterTree } from './tree/filter';

export { effectiveLicense } from './model/document';
export type { InventoryRow, InventorySortKey } from './analysis/inventory';
export {
  inventoryRows,
  inventoryToCsv,
  inventoryToJson,
  sortInventory,
} from './analysis/inventory';
export type { ConflictGroup, VersionGroup, VersionOccurrence } from './analysis/conflicts';
export { NO_VERSION, findVersionConflicts, packageKey } from './analysis/conflicts';
export { compareText } from './util/collate';
export type { CascadeDiff, DiffChange, DiffEntry, DiffReason, DiffSide } from './analysis/diff';
export { diffCascades, diffToMarkdown, reachableDocs } from './analysis/diff';
export type { QualityReport } from './analysis/quality';
export { documentIssues, documentQuality } from './analysis/quality';
export type {
  CsafRequirementFinding,
  VexCoverage,
  VexDocument,
  VexFinding,
  VexMatchOptions,
  VexMatchResult,
  VexProductHash,
  VexProductRef,
  VexRemediation,
  VexStatement,
  VexStatus,
} from './analysis/vex';
export {
  MAX_VEX_BYTES,
  VEX_INDEX_MAX,
  VEX_MATCH_MAX,
  VEX_STATUS_ORDER,
  matchVex,
  matchVexWithin,
  parseOpenVex,
  purlMatchKey,
  sniffVex,
  vexCoverage,
  worstVexStatus,
} from './analysis/vex';
export { MAX_CSAF_BYTES, parseCsaf, sniffCsaf } from './analysis/csaf';
export { lintCsafTr03191 } from './analysis/csaf-tr03191';
export type { CpeMatchKey } from './analysis/cpe';
export { cpeMatchKey } from './analysis/cpe';
export type {
  AcceptanceReport,
  AcceptanceVerdict,
  DeliveredFile,
  ExtraFile,
  FileAcceptance,
} from './analysis/acceptance';
export { checkDelivery, deliveryAlgorithms, hasVerifiableFiles } from './analysis/acceptance';

export type {
  ComplianceProfile,
  CryptoField,
  DocumentField,
  LicensePolicy,
  LicensePolicyEntry,
  LicensePolicyLevel,
  PackageField,
  ProfileCheck,
} from './profile/model';
export {
  LICENSE_POLICY_LEVELS,
  MAX_PROFILE_BYTES,
  PROFILE_SCHEMA_V1,
  PROFILE_SCHEMA_V2,
  PROFILE_SCHEMA_V3,
  PROFILE_SCHEMA_V4,
  PROFILE_SCHEMA_V5,
  PROFILE_SCHEMA_V6,
  PROFILE_SCHEMA_V7,
  PROFILE_SCHEMA_V8,
} from './profile/model';
export type { ProfileValidation } from './profile/validate';
export { sniffProfile, validateProfile } from './profile/validate';
export type { CoverageStat, ProfileCheckResult, ProfileReport } from './profile/evaluate';
export { coverageShare, evaluateProfile } from './profile/evaluate';
export { NTIA_PROFILE } from './profile/ntia';
export { BSI_TR_03183_PROFILE } from './profile/bsi';
export { CISA_2026_PROFILE } from './profile/cisa2026';
export { AUTOMOTIVE_SBOM_PROFILE } from './profile/automotive';
export { FDA_524B_PROFILE } from './profile/fda';
export { BSI_LICENSING_PROFILE } from './profile/bsi-licensing';
export { G7_AI_SBOM_PROFILE } from './profile/g7-ai';
export { CRYPTO_EU_ROADMAP_PROFILE } from './profile/crypto-eu-roadmap';
export { CRYPTO_DORA_PROFILE } from './profile/crypto-dora';
export { CRYPTO_PCI_PROFILE } from './profile/crypto-pci';
export { CRYPTO_BSI_TR02102_PROFILE } from './profile/crypto-bsi-tr02102';
export { profileReportToMarkdown } from './profile/markdown';
export type { StarterList, StarterListId } from './profile/license-policies';
export { STARTER_LISTS, starterList, starterListFile } from './profile/license-policies';
export { licenseIdsInExpression } from './parse/spec-lint';
export type { LicenseIdKind, LicenseIdRow, LicenseInventory } from './analysis/licenses';
export { kindOf as licenseIdKind, licenseInventory, licenseInventoryToCsv, licenseInventoryToMarkdown } from './analysis/licenses';
export type {
  CountedValue,
  SupplierList,
  SupplierListJsonMeta,
  SupplierListOptions,
  SupplierRole,
  SupplierRow,
} from './analysis/suppliers';
export {
  NO_SUPPLIER,
  statedName,
  statedOriginator,
  statedSupplier,
  supplierList,
  supplierListToCsv,
  supplierListToJson,
} from './analysis/suppliers';
export type { LicenseClass, ScanCodeCategory } from './spec/license-classes';
export { LICENSE_CLASSES, LICENSE_CLASS_LABEL, LICENSE_CLASS_SOURCE } from './spec/license-classes';
export type { DecisiveTerm, ExpressionVerdict, PolicyDecision, PolicyVerdict } from './analysis/license-expression';
export { classifyExpression, describeDecisive } from './analysis/license-expression';
export type {
  ClassCounts,
  CountedIdentifier,
  LevelCounts,
  LicenseReview,
  LicenseReviewDocument,
  LicenseReviewExportMeta,
  LicenseReviewGroup,
  LicenseReviewHeadline,
  LicenseReviewPolicy,
  LicenseReviewPolicyOrigin,
  LicenseReviewRow,
  LicenseReviewSummary,
} from './analysis/license-review';
export {
  SYSTEM_PURL_TYPES,
  levelLabel,
  levelParts,
  licenseReview,
  licenseReviewFilesLine,
  licenseReviewHeadline,
  licenseReviewToCsv,
  licenseReviewToJson,
  licenseReviewToMarkdown,
} from './analysis/license-review';
export {
  SPDX_LICENSE_LIST_SOURCE,
  isDeprecatedExceptionId,
  isDeprecatedLicenseId,
  isKnownExceptionId,
  isKnownLicenseId,
} from './spec/spdx-license-ids';

export type {
  CryptoAlgorithm,
  CryptoCertificate,
  CryptoCipherSuite,
  CryptoElementExt,
  CryptoMaterial,
  CryptoProtocol,
  CryptoRelatedAsset,
} from './model/crypto';
export {
  CDX_CRYPTO_REGISTRY_SOURCE,
  canonicalCurve,
  isKnownCryptoFamily,
  isKnownCurve,
  resolveCryptoFamily,
} from './spec/cdx-crypto-registry';
export type { SpecFieldDoc } from './spec/spdx23-field-docs';
export { SPDX23_DOCS } from './spec/spdx23-field-docs';
export type { Spdx3FieldDoc } from './spec/spdx3-field-docs';
export { SPDX3_DOCS } from './spec/spdx3-field-docs';
export type { CdxDocs, CdxFieldDoc } from './spec/cdx-field-docs';
export { cdxDocsFor } from './spec/cdx-field-docs';

export type {
  DocGraphEdge,
  DocGraphNode,
  DocGraphStub,
  DocumentGraph,
} from './graph/documentGraph';
export { documentGraph } from './graph/documentGraph';
