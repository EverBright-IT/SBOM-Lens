/**
 * OCM surface — component descriptors, delivery archives, and the tar/gzip
 * plumbing they need. Deliberately NOT part of `@sbomlens/core`: nothing here
 * is reachable from the main barrel, so an SPDX-only product carries none of
 * it. Import it, then `registerOcmParser(parseOcmComponentDescriptor)` to
 * teach `parseDocument` about descriptors.
 *
 * The shared model keeps its `ocm?:` extension fields — types erase at build
 * time, so that costs a product that never imports this module nothing.
 */
export type { OcmParser } from './parse/parser';
export { registerOcmParser } from './parse/parser';

export type { OcmBlobContext } from './parse/ocm/cd';
export { ocmNamespace, parseOcmComponentDescriptor } from './parse/ocm/cd';
export type { DeliveryResult, PreparsedDoc } from './parse/ocm/archive';
export { readOcmDelivery, readOcmDeliveryFrom } from './parse/ocm/archive';
export type { DeliveryWalkOptions } from './parse/ocm/archive';

// OCM Lens 2.0: the OCM-native bundle model, built on the same walk.
export type {
  OcmArtifact,
  OcmArtifactSbom,
  OcmBlobStat,
  OcmBundle,
  OcmBundleResult,
  OcmCompleteness,
  OcmCv,
  OcmCvId,
  OcmRef,
  OcmTransport,
} from './model/ocm-bundle';
export { ocmCvId } from './model/ocm-bundle';
export {
  bundleFromDescriptor,
  bundleFromDescriptors,
  EAGER_HASH_BUDGET_DEFAULT,
  readOcmBundle,
  readOcmBundleFrom,
} from './parse/ocm/bundle';
export type { BlobExtraction } from './parse/ocm/extract';
export { digestDeliveryBlob, extractDeliveryBlob } from './parse/ocm/extract';
export type {
  AcceptanceReport,
  AcceptanceReportInput,
  AcceptanceSignatureEntry,
} from './ocm/report';
export { acceptanceReport, digestSummary, digestVerdict } from './ocm/report';
export type { DigestSummary, DigestVerdict } from './ocm/report';
export type { ReferenceCheck, ReferenceResolver } from './ocm/verify';
export { SIGNATURES_MAX, referenceDigestChecker, signatureVerifier, verifyRawSignatures } from './ocm/verify';
export type {
  ArtifactIdentity,
  NtiaSummary,
  ResourceRef,
  SbomAnalysis,
  SbomBinding,
  SbomBindingNote,
  SbomBindingStrength,
  SbomCoverageRow,
  SbomCoverageStatus,
  SbomDeclaredReason,
  SbomEvidence,
  SbomEvidenceCounts,
  SbomOccurrence,
  SbomSubject,
  SbomSummary,
} from './ocm/sbom-evidence';
export {
  artifactIdentity,
  bsiLabel,
  ntiaLabel,
  ntiaSummary,
  parseImageReference,
  SBOM_EXPECTED_TYPES,
  sbomEvidence,
  sbomExpected,
} from './ocm/sbom-evidence';
export type { SbomAnalysisInput } from './ocm/sbom-analyze';
export {
  analyzeDeliverySboms,
  analyzeSbom,
  packageList,
  readSbomPackages,
  readVexDocument,
  SBOM_ANALYSIS_BUDGET_DEFAULT,
  sbomSubject,
  sbomSummary,
} from './ocm/sbom-analyze';
export type {
  DeliveryConflict,
  DeliveryLicenseRow,
  DeliveryLicenses,
  DeliveryPackage,
  DeliveryPackages,
  NotListedReason,
  PackageAnswer,
  PackageFilter,
  PackagePlace,
  PackageScope,
  PackageSearch,
  PackageSource,
  PackagesExportMeta,
  SbomPackageList,
} from './ocm/sbom-packages';
export {
  coveragePlaceKey,
  deliveryConflicts,
  deliveryLicenses,
  deliveryPackages,
  isIdentifier,
  NOT_LISTED_LABEL,
  packagesToCsv,
  packagesToJson,
  packageWorkspace,
  placeBinding,
  placeLabel,
  searchAnswer,
  searchPackages,
} from './ocm/sbom-packages';
export type {
  DeliveryVex,
  VexOrigin,
  VexResource,
  VexSource,
  VexStatusCounts,
  VexUnmatched,
  VexVulnerability,
} from './ocm/sbom-vex';
export {
  DELIVERY_VEX_CAPPED_NOTE,
  deliveryVex,
  findVulnerabilities,
  tr03191Summary,
  VEX_STATUS_LABEL,
  vexResources,
} from './ocm/sbom-vex';
export type { ByteSource } from './util/bytesource';
export { blobSource } from './util/bytesource';

export { gunzip } from './util/binary';
export type { TarEntry, TarResult } from './util/tar';
export { readTar } from './util/tar';

export type { OcmFieldDoc } from './spec/ocm-field-docs';
export { OCM_DOCS } from './spec/ocm-field-docs';
export { OCM_ESSENTIALS_PROFILE } from './profile/ocm';

export type { NormalisationAlgorithm } from './ocm/normalize';
export { normalizeDescriptor, SUPPORTED_NORMALISATIONS } from './ocm/normalize';
export { KeyImportError, spkiFromPem } from './ocm/pem';
export type { SignatureNode, SignatureResult, SignatureVerdict } from './ocm/verify';
export { verifyDocumentSignatures, verifySignature } from './ocm/verify';

export type {
  OcmAccessInfo,
  OcmBlobInfo,
  OcmBlobPreview,
  OcmDigest,
  OcmDocumentExt,
  OcmElementExt,
  OcmLabel,
  OcmOciLayerInfo,
  OcmReferenceExt,
  OcmRepositoryContext,
  OcmSignatureInfo,
} from './model/ocm';
