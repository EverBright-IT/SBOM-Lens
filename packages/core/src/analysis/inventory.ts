import type { SearchFacets } from '../graph/search';
import { searchWorkspace } from '../graph/search';
import type { SbomElement } from '../model/document';
import { effectiveLicense } from '../model/document';
import type { DocumentId, ElementId } from '../model/ids';
import { collateBy } from '../util/collate';
import { csvCell } from '../util/csv';
import type { WorkspaceState } from '../workspace/workspace';
import type { VexFinding } from './vex';
import { worstVexStatus } from './vex';

/**
 * The aggregated bill of materials across every loaded document — the
 * "give me the parts list of this release as a file" workflow.
 */

export interface InventoryRow {
  element: SbomElement;
  docId: DocumentId;
  docName: string;
}

export type InventorySortKey =
  | 'name'
  | 'version'
  | 'license'
  | 'supplier'
  | 'purpose'
  | 'purl'
  | 'document';

export function inventoryRows(
  ws: WorkspaceState,
  query: string,
  facets: SearchFacets,
): InventoryRow[] {
  const { hits } = searchWorkspace(ws, query, facets, Number.MAX_SAFE_INTEGER);
  return hits.map((hit) => ({
    element: hit.element,
    docId: hit.docId,
    docName: ws.documents.get(hit.docId)?.document.name ?? '',
  }));
}

export function sortInventory(
  rows: readonly InventoryRow[],
  key: InventorySortKey,
  direction: 'asc' | 'desc',
): InventoryRow[] {
  const sign = direction === 'asc' ? 1 : -1;
  const compare = key === 'version' ? BY_VERSION : BY_TEXT;
  return [...rows].sort((a, b) => sign * compare(sortValue(a, key), sortValue(b, key)));
}

const BY_TEXT = collateBy({ sensitivity: 'base' });
const BY_VERSION = collateBy({ sensitivity: 'base', numeric: true });

function sortValue(row: InventoryRow, key: InventorySortKey): string {
  switch (key) {
    case 'name':
      return row.element.name;
    case 'version':
      return row.element.version ?? '';
    case 'license':
      return effectiveLicense(row.element) ?? '';
    case 'supplier':
      return row.element.supplier ?? '';
    case 'purpose':
      return row.element.purpose ?? '';
    case 'purl':
      return row.element.purl ?? '';
    case 'document':
      return row.docName;
  }
}

const CSV_COLUMNS = [
  'name',
  'version',
  'license',
  'supplier',
  'purpose',
  'purl',
  'spdxId',
  'kind',
  'document',
] as const;

/** The VEX overlay rides the exports only when one is loaded. */
export type VexOverlay = ReadonlyMap<ElementId, VexFinding[]>;

function vexCells(findings: readonly VexFinding[] | undefined): [status: string, vulns: string] {
  if (!findings || findings.length === 0) return ['', ''];
  return [
    worstVexStatus(findings) ?? '',
    findings.map((f) => `${f.vulnerability} (${f.status})`).join('; '),
  ];
}

/**
 * Where a component was found (CycloneDX evidence.occurrences) rides the
 * exports only when a row has occurrences: a count column in CSV (what the
 * BOM states, which may be more than were kept), the kept list in JSON.
 */
function hasOccurrences(rows: readonly InventoryRow[]): boolean {
  return rows.some((row) => row.element.occurrences !== undefined || row.element.occurrencesStated !== undefined);
}

function occurrenceCount(element: InventoryRow['element']): string {
  const count = element.occurrencesStated ?? element.occurrences?.length;
  return count === undefined ? '' : String(count);
}

/**
 * What a row states about origin rides the CSV only when a row states a
 * country (CycloneDX 1.6+ address of the supplier or manufacturer): the
 * country of each, with the originator it belongs to.
 */
function hasOrigin(rows: readonly InventoryRow[]): boolean {
  return rows.some((row) => row.element.supplierCountry !== undefined || row.element.originatorCountry !== undefined);
}

/** Properties ride the CSV as a count (what the element states); their names vary per row, so the list goes to JSON. */
function hasProperties(rows: readonly InventoryRow[]): boolean {
  return rows.some((row) => row.element.properties !== undefined || row.element.propertiesStated !== undefined);
}

function propertyCount(element: InventoryRow['element']): string {
  const count = element.propertiesStated ?? element.properties?.length;
  return count === undefined ? '' : String(count);
}

export function inventoryToCsv(rows: readonly InventoryRow[], vex?: VexOverlay): string {
  const withVex = vex !== undefined && vex.size > 0;
  const withOccurrences = hasOccurrences(rows);
  const withOrigin = hasOrigin(rows);
  const withProperties = hasProperties(rows);
  const lines = [
    [
      ...CSV_COLUMNS,
      ...(withOccurrences ? ['occurrences'] : []),
      ...(withOrigin ? ['supplier_country', 'originator', 'originator_country'] : []),
      ...(withProperties ? ['properties'] : []),
      ...(withVex ? ['vex_status', 'vex_vulnerabilities'] : []),
    ].join(','),
  ];
  for (const row of rows) {
    lines.push(
      [
        row.element.name,
        row.element.version ?? '',
        effectiveLicense(row.element) ?? '',
        row.element.supplier ?? '',
        row.element.purpose ?? '',
        row.element.purl ?? '',
        row.element.spdxId,
        row.element.kind,
        row.docName,
        ...(withOccurrences ? [occurrenceCount(row.element)] : []),
        ...(withOrigin ? [row.element.supplierCountry ?? '', row.element.originator ?? '', row.element.originatorCountry ?? ''] : []),
        ...(withProperties ? [propertyCount(row.element)] : []),
        ...(withVex ? vexCells(vex.get(row.element.id)) : []),
      ]
        .map(csvCell)
        .join(','),
    );
  }
  return lines.join('\r\n') + '\r\n';
}

export function inventoryToJson(rows: readonly InventoryRow[], vex?: VexOverlay): string {
  const withVex = vex !== undefined && vex.size > 0;
  return (
    JSON.stringify(
      rows.map((row) => {
        const findings = withVex ? vex.get(row.element.id) : undefined;
        return {
          name: row.element.name,
          version: row.element.version,
          license: effectiveLicense(row.element),
          supplier: row.element.supplier,
          ...(row.element.supplierCountry !== undefined ? { supplierCountry: row.element.supplierCountry } : {}),
          ...(row.element.originator !== undefined ? { originator: row.element.originator } : {}),
          ...(row.element.originatorCountry !== undefined ? { originatorCountry: row.element.originatorCountry } : {}),
          purpose: row.element.purpose,
          purl: row.element.purl,
          spdxId: row.element.spdxId,
          kind: row.element.kind,
          document: row.docName,
          documentId: row.docId,
          ...(row.element.occurrences ? { occurrences: row.element.occurrences } : {}),
          ...(row.element.occurrencesStated !== undefined ? { occurrencesStated: row.element.occurrencesStated } : {}),
          ...(row.element.properties ? { properties: row.element.properties } : {}),
          ...(row.element.propertiesStated !== undefined ? { propertiesStated: row.element.propertiesStated } : {}),
          ...(findings && findings.length > 0
            ? {
                vexStatus: worstVexStatus(findings),
                vexFindings: findings.map((f) => ({ vulnerability: f.vulnerability, status: f.status })),
              }
            : {}),
        };
      }),
      null,
      2,
    ) + '\n'
  );
}
