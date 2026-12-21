import type { OcmDigest, OcmLabel, OcmRepositoryContext, OcmSignatureInfo } from '../../model/ocm';
import { asRecordArray, asString, isRecord } from '../../util/narrow';
import { localBlobReference } from './access';

/**
 * Reading an OCM component descriptor (v2, and v3alpha1 best-effort): the
 * normalizer that takes either schema to one shape, and the small node
 * mappers for labels, digests, repository contexts and signatures that the
 * bundle builder (./bundle.ts) puts on its model.
 */

export interface NormalizedCd {
  schemaLabel: string;
  name: string;
  version: string;
  provider?: string;
  providerLabels?: OcmLabel[];
  creationTime?: string;
  labels?: OcmLabel[];
  repositoryContexts: Record<string, unknown>[];
  resources: Record<string, unknown>[];
  sources: Record<string, unknown>[];
  references: Record<string, unknown>[];
  signatures: Record<string, unknown>[];
  /** The verbatim component node — the root element's raw/source view. */
  componentNode: Record<string, unknown>;
  v3: boolean;
}

function normalize(root: Record<string, unknown>): NormalizedCd | null {
  if (isRecord(root.component)) {
    const component = root.component;
    const name = asString(component.name);
    const version = asString(component.version);
    if (!name || !version) return null;
    return {
      schemaLabel: asString((root.meta as Record<string, unknown>)?.schemaVersion) ?? 'v2',
      name,
      version,
      provider: providerName(component.provider),
      providerLabels: providerLabels(component.provider),
      creationTime: asString(component.creationTime) ?? labelValue(component.labels, 'ocm.software/creationTime'),
      labels: ocmLabels(component.labels),
      repositoryContexts: asRecordArray(component.repositoryContexts),
      resources: asRecordArray(component.resources),
      sources: asRecordArray(component.sources),
      references: asRecordArray(component.componentReferences),
      signatures: asRecordArray(root.signatures),
      componentNode: component,
      v3: false,
    };
  }
  // v3alpha1: metadata + spec
  const metadata = isRecord(root.metadata) ? root.metadata : null;
  const specNode = isRecord(root.spec) ? root.spec : {};
  const name = asString(metadata?.name);
  const version = asString(metadata?.version);
  if (!name || !version) return null;
  return {
    schemaLabel: 'v3alpha1',
    name,
    version,
    provider: providerName(metadata?.provider),
    providerLabels: providerLabels(metadata?.provider),
    creationTime: asString(metadata?.creationTime) ?? labelValue(metadata?.labels, 'ocm.software/creationTime'),
    labels: ocmLabels(metadata?.labels),
    repositoryContexts: asRecordArray(root.repositoryContexts),
    resources: asRecordArray(specNode.resources),
    sources: asRecordArray(specNode.sources),
    references: asRecordArray(specNode.references),
    signatures: asRecordArray(root.signatures),
    componentNode: { metadata: root.metadata, spec: root.spec },
    v3: true,
  };
}

/**
 * The provider as a descriptor holds it: a name, a map with name and labels,
 * or that map written as a JSON string, which is how the ocm CLI stores a
 * provider with labels in the v2 structure (normalisation reads it the same
 * way).
 */
function providerNode(provider: unknown): Record<string, unknown> | undefined {
  if (isRecord(provider)) return provider;
  if (typeof provider !== 'string') return undefined;
  if (provider.trimStart().startsWith('{')) {
    try {
      const parsed: unknown = JSON.parse(provider);
      if (isRecord(parsed)) return parsed;
    } catch {
      // A name that happens to start with a brace.
    }
  }
  return { name: provider };
}

function providerName(provider: unknown): string | undefined {
  return asString(providerNode(provider)?.name);
}

function providerLabels(provider: unknown): OcmLabel[] | undefined {
  const node = providerNode(provider);
  return node && node.labels !== undefined ? ocmLabels(node.labels) : undefined;
}

function labelValue(labels: unknown, key: string): string | undefined {
  for (const label of asRecordArray(labels)) {
    if (label.name === key) return asString(label.value);
  }
  return undefined;
}

function artifactLocation(access: Record<string, unknown>): string | undefined {
  return (
    asString(access.imageReference) ??
    asString(access.url) ??
    asString(access.repoUrl) ??
    localBlobReference(access)
  );
}

export function isSbomResource(raw: Record<string, unknown>, access: Record<string, unknown>): boolean {
  const type = asString(raw.type)?.toLowerCase();
  if (type === 'sbom' || type === 'spdx' || type === 'cyclonedx' || type === 'cdx') return true;
  // application/spdx+json, application/vnd.cyclonedx+json, application/vnd.cyclonedx+xml
  const mediaType = asString(access.mediaType)?.toLowerCase() ?? '';
  return mediaType.includes('spdx') || mediaType.includes('cyclonedx');
}

// -- ocm-extension mapping helpers --------------------------------------------

function ocmLabels(labels: unknown): OcmLabel[] | undefined {
  const list = asRecordArray(labels)
    .map((label): OcmLabel | null => {
      const name = asString(label.name);
      if (!name) return null;
      return {
        name,
        value: label.value,
        signing: label.signing === true ? true : undefined,
        version: asString(label.version),
      };
    })
    .filter((l): l is OcmLabel => l !== null);
  return list.length > 0 ? list : undefined;
}

function ocmDigest(digest: unknown): OcmDigest | undefined {
  if (!isRecord(digest)) return undefined;
  const result: OcmDigest = {
    hashAlgorithm: asString(digest.hashAlgorithm),
    normalisationAlgorithm: asString(digest.normalisationAlgorithm),
    value: asString(digest.value),
  };
  return result.hashAlgorithm || result.value ? result : undefined;
}

function stringRecord(value: unknown): Record<string, string> | undefined {
  if (!isRecord(value)) return undefined;
  const entries = Object.entries(value).filter((e): e is [string, string] => typeof e[1] === 'string');
  return entries.length > 0 ? Object.fromEntries(entries) : undefined;
}

function repositoryContexts(contexts: Record<string, unknown>[]): OcmRepositoryContext[] | undefined {
  const list = contexts.map((ctx) => ({
    type: asString(ctx.type),
    baseUrl: asString(ctx.baseUrl),
    subPath: asString(ctx.subPath),
    componentNameMapping: asString(ctx.componentNameMapping),
  }));
  return list.length > 0 ? list : undefined;
}

// The v2/v3alpha1 normalizer and the small node mappers the bundle builder
// (./bundle.ts) reads descriptors with.
export {
  normalize as normalizeCd,
  artifactLocation,
  ocmDigest,
  ocmLabels,
  repositoryContexts as mapRepositoryContexts,
  signatures as mapSignatures,
  stringRecord,
};

function signatures(nodes: Record<string, unknown>[]): OcmSignatureInfo[] | undefined {
  const list = nodes.map((node) => {
    const signature = isRecord(node.signature) ? node.signature : {};
    return {
      name: asString(node.name),
      digest: ocmDigest(node.digest),
      algorithm: asString(signature.algorithm),
      value: asString(signature.value),
      mediaType: asString(signature.mediaType),
      issuer: asString(signature.issuer),
    } satisfies OcmSignatureInfo;
  });
  return list.length > 0 ? list : undefined;
}
