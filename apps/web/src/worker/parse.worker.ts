import type { ContainerKind } from '@sbomlens/core';
import { hashHex, parseDocument, registerYamlParser, sha1Hex, sniffContainer } from '@sbomlens/core';
import { parseYaml } from '@sbomlens/core/yaml';
import type { ParseJobRequest, ParseJobResponse } from './protocol';

// YAML lives in the worker chunk only; the main bundle stays lean.
registerYamlParser(parseYaml);

/**
 * Thin shell: hashing and parsing happen here so the UI thread never
 * blocks. All logic lives in core and is tested synchronously.
 * Binary sniffing runs BEFORE TextDecoder — decoding an archive as text
 * would destroy it.
 */
const scope = self as unknown as {
  onmessage: ((event: MessageEvent) => void) | null;
  postMessage: (message: ParseJobResponse, transfer?: Transferable[]) => void;
};

/** Bytes that will never become a document, with wording SBOM Lens can back up. */
function rejectBinary(container: ContainerKind): { code: string; message: string } | null {
  if (container === 'zip') {
    return {
      code: 'ARCHIVE_ZIP_NOT_SUPPORTED',
      message: 'ZIP archives are not supported: unpack it and drop the documents in.',
    };
  }
  if (container === 'gzip' || container === 'tar') {
    return {
      code: 'ARCHIVE_NOT_SUPPORTED',
      message: 'Archives are not supported: unpack it and drop the documents in.',
    };
  }
  if (container === 'binary') {
    return {
      code: 'UNRECOGNIZED_BINARY',
      message: 'Unrecognized binary file: expected an SPDX document as text, JSON, or YAML, or a CycloneDX BOM as JSON or XML.',
    };
  }
  return null;
}

/** Delivery-acceptance hash job: digest the bytes, return digests only. */
const WEBCRYPTO_NAME: Record<string, 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512'> = {
  SHA1: 'SHA-1',
  SHA256: 'SHA-256',
  SHA384: 'SHA-384',
  SHA512: 'SHA-512',
};

function canonicalAlgorithm(algorithm: string): string {
  const upper = algorithm.toUpperCase();
  return upper.startsWith('SHA3-') ? upper : upper.replace(/-/g, '');
}

async function handleHash(
  id: number,
  fileName: string,
  buffer: ArrayBuffer,
  algorithms: readonly string[],
): Promise<void> {
  const digests: Record<string, string> = {};
  // De-dupe canonical names so "SHA-256" and "SHA256" hash once.
  for (const canonical of new Set(algorithms.map(canonicalAlgorithm))) {
    const webcrypto = WEBCRYPTO_NAME[canonical];
    // Algorithms crypto.subtle cannot compute (MD5, SHA3) are left out; the
    // acceptance report then reports those files as unverifiable, never wrong.
    if (webcrypto) digests[canonical] = await hashHex(webcrypto, buffer);
  }
  scope.postMessage({ id, ok: true, kind: 'digest', fileName, byteSize: buffer.byteLength, digests });
}

scope.onmessage = async (event: MessageEvent) => {
  const { id, fileName, buffer, blob, hashAlgorithms } = event.data as ParseJobRequest;
  try {
    if (hashAlgorithms !== undefined) {
      const bytes = blob !== undefined ? await blob.arrayBuffer() : buffer!;
      return handleHash(id, fileName, bytes, hashAlgorithms);
    }
    // Blob payload: a file too large to post as one message (a big SBOM in
    // VS Code), read here instead of on the UI thread.
    if (blob !== undefined) return handleBuffer(id, fileName, await blob.arrayBuffer());
    return handleBuffer(id, fileName, buffer!);
  } catch (error) {
    scope.postMessage({ id, ok: false, fileName, error: String(error) });
  }
};

async function handleBuffer(id: number, fileName: string, buffer: ArrayBuffer): Promise<void> {
  try {
    const bytes = new Uint8Array(buffer);
    const rejection = rejectBinary(sniffContainer(bytes));
    if (rejection) {
      scope.postMessage({
        id,
        ok: true,
        kind: 'document',
        fileName,
        sha1: await sha1Hex(buffer),
        byteSize: buffer.byteLength,
        text: '',
        document: null,
        diagnostics: [{ severity: 'error', ...rejection }],
      });
      return;
    }

    const sha1 = await sha1Hex(buffer);
    const text = new TextDecoder().decode(buffer);
    const { document, diagnostics } = parseDocument({
      fileName,
      text,
      sha1,
      byteSize: buffer.byteLength,
    });
    scope.postMessage({
      id,
      ok: true,
      kind: 'document',
      fileName,
      sha1,
      byteSize: buffer.byteLength,
      text,
      document,
      diagnostics,
    });
  } catch (error) {
    scope.postMessage({ id, ok: false, fileName, error: String(error) });
  }
}
