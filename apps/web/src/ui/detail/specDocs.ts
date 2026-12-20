import type { SbomDocument, SbomElement, SpecFieldDoc } from '@sbomlens/core';
import { SPDX23_DOCS, SPDX3_DOCS, cdxDocsFor } from '@sbomlens/core';
import { OCM_DOCS } from '@sbomlens/core/ocm';
import { HAS_DELIVERIES } from '../../app/brand';

/**
 * Field documentation per document model: SPDX 2.x documents get the SPDX-2.3
 * texts (deep links into spdx.github.io), SPDX 3.x documents the curated 3.0.1
 * set, CycloneDX BOMs a curated set whose links follow the BOM's own
 * specVersion (cyclonedx.org), OCM component descriptors the hand-curated OCM
 * set (links into the ocm-spec). Keys mirror the SPDX lookups, so call sites
 * stay one-liners; a missing key simply renders no ⓘ. A product without
 * deliveries can never hold a descriptor, so its build folds that branch away
 * and drops the OCM texts.
 */
export interface SpecDocs {
  document: Record<string, SpecFieldDoc>;
  package: Record<string, SpecFieldDoc>;
  file: Record<string, SpecFieldDoc>;
  relationshipType?: SpecFieldDoc;
}

export function docsFor(doc: SbomDocument): SpecDocs {
  if (HAS_DELIVERIES && doc.spec.model === 'ocm') return OCM_DOCS;
  // Curated 3.0.1 texts with links into the 3.0.1 model pages — a 2.3
  // chapter link on a 3.x document would be confidently wrong.
  if (doc.spec.model === 'spdx-3') return SPDX3_DOCS;
  if (doc.spec.model === 'cyclonedx') return cdxDocsFor(doc.spec.version);
  return SPDX23_DOCS;
}

/**
 * What the detail view calls an element's id. CycloneDX has no SPDXID: the id
 * is the component's bom-ref, or one the parser generated where the BOM states
 * none or repeats one (parse/cdx/json.ts). A generated id is not in the file,
 * so it must not pass for a bom-ref.
 */
export function elementIdLabel(doc: SbomDocument, element: SbomElement): string {
  if (doc.spec.model !== 'cyclonedx') return 'SPDXID';
  const stated = element.raw.kind === 'json' ? element.raw.value['bom-ref'] : undefined;
  return stated === element.spdxId ? 'bom-ref' : 'Generated id';
}
