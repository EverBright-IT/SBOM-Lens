import type { Diagnostic, SbomDocument } from '@sbomlens/core';

export interface ParseJobRequest {
  id: number;
  fileName: string;
  /** Transferred, not cloned. Exactly one of buffer/blob is set. */
  buffer?: ArrayBuffer;
  /**
   * A file too large to post as one message (a big SBOM the VS Code host
   * hands over by URI) rides as a Blob handle instead; the worker reads it.
   */
  blob?: Blob;
  /**
   * When set, this is a delivery-acceptance HASH job, not a parse: the worker
   * digests the bytes for these algorithms and returns the digests only — the
   * delivered bytes never cross back to the UI thread.
   */
  hashAlgorithms?: string[];
}

export type ParseJobResponse =
  | {
      id: number;
      ok: true;
      kind: 'document';
      fileName: string;
      sha1: string;
      byteSize: number;
      text: string;
      document: SbomDocument | null;
      diagnostics: Diagnostic[];
    }
  | {
      id: number;
      ok: true;
      /** Delivery-acceptance hash job: digests of the delivered bytes only. */
      kind: 'digest';
      fileName: string;
      byteSize: number;
      /** Algorithm (uppercase) → lowercase hex; a subset of what was asked. */
      digests: Record<string, string>;
    }
  | { id: number; ok: false; fileName: string; error: string };
