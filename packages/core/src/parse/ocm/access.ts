import { asString } from '../../util/narrow';

/**
 * Reading an access node the way the ocm CLIs write it. Access types carry
 * a version suffix in current CLI output ("LocalBlob/v1", "OCIImage/v1") and
 * none in older output ("localBlob", "ociArtifact"); the suffix never
 * changes what the access means.
 */

/** The access type in lower case without its version suffix: "LocalBlob/v1" is "localblob". */
export function accessKind(access: Record<string, unknown>): string | undefined {
  return asString(access.type)
    ?.toLowerCase()
    .replace(/\/v\d+[a-z0-9]*$/, '');
}

/**
 * The blob a local access names: its `localReference`, the `filename` of
 * older descriptors, or, for the legacy `localOciBlob` access that OCM v1
 * wrote (and the ocm CLI reads since 0.25.0), the digest it carries.
 */
export function localBlobReference(access: Record<string, unknown>): string | undefined {
  const reference = asString(access.localReference) ?? asString(access.filename);
  if (reference) return reference;
  return accessKind(access) === 'localociblob' ? asString(access.digest) : undefined;
}

/** Access type "none": the resource is described, but nothing can be fetched for it. */
export function isNoneAccess(access: Record<string, unknown>): boolean {
  return accessKind(access) === 'none';
}
