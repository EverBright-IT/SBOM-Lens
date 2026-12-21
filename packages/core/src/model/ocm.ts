/**
 * The pieces of an OCM component descriptor the bundle model of OCM Lens
 * carries (labels, digests, signatures, repository contexts, access specs)
 * and what the walk learns about a delivered blob.
 */

export interface OcmLabel {
  name: string;
  /** Verbatim label value — objects render pretty-printed. */
  value: unknown;
  /** Labels with `signing: true` are part of the signed payload. */
  signing?: boolean;
  version?: string;
}

/** The OCM digest triple (hash + normalization + value). */
export interface OcmDigest {
  hashAlgorithm?: string;
  normalisationAlgorithm?: string;
  value?: string;
}

export interface OcmSignatureInfo {
  name?: string;
  digest?: OcmDigest;
  algorithm?: string;
  /** Signature value, typically hex — truncated in the UI, copyable. */
  value?: string;
  mediaType?: string;
  issuer?: string;
}

export interface OcmRepositoryContext {
  type?: string;
  baseUrl?: string;
  subPath?: string;
  componentNameMapping?: string;
}

export interface OcmAccessInfo {
  type?: string;
  /** The full access node, verbatim — rendered as key/value rows. */
  raw: Record<string, unknown>;
}

/** One previewable text pulled out of a delivery blob (hard-capped). */
export interface OcmBlobPreview {
  name: string;
  text: string;
  truncated?: boolean;
}

export interface OcmOciLayerInfo {
  digest?: string;
  size?: number;
  mediaType?: string;
}

/**
 * What a localBlob resource physically contains, inspected inside the
 * worker. Only these capped summaries cross the thread boundary; the raw
 * blob bytes never leave the parse worker.
 */
export interface OcmBlobInfo {
  /** Stored size in the delivery (before any gunzip). */
  size: number;
  mediaType?: string;
  kind: 'text' | 'json' | 'yaml' | 'binary' | 'tar' | 'helm-chart' | 'oci-artifact';
  /** True when the blob was stored gzip-compressed. */
  compressed?: boolean;
  /**
   * Result of checking the declared OCM digest against the actual bytes.
   * Only explicit genericBlobDigest/v1 and ociArtifactDigest/v1 are
   * computed — anything else stays 'unchecked' rather than risking a wrong
   * verdict. Absent when the resource declares no digest. 'pending' means
   * the check was deferred at load time (large delivery, eager-hash budget
   * exhausted) and can be run on demand — only the bundle path (OCM Lens
   * 2.0) ever produces it.
   */
  digestCheck?: 'match' | 'mismatch' | 'unchecked' | 'pending';
  /**
   * True when the blob exceeded the in-memory materialization cap and was
   * indexed without loading its content: no previews or file lists, but the
   * digest verdict is still real (hashed straight off the archive).
   */
  notInspected?: boolean;
  previews?: OcmBlobPreview[];
  files?: { name: string; size: number }[];
  filesTruncated?: boolean;
  /**
   * OCI artifacts: the layers, and for an image or chart stored by value
   * the config blob its manifest names (an image's config digest is its
   * image ID, one of the identities an SBOM may state for its subject).
   */
  oci?: { layers: OcmOciLayerInfo[]; config?: OcmOciLayerInfo };
  /**
   * For an image stored as one artifact set and declared with
   * ociArtifactDigest/v1: how many blobs below its main artifact the set
   * lacks. Such a digest is not confirmed.
   */
  partsMissing?: number;
}

