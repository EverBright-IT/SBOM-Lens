import { licenseIdsInExpression, licenseExpressionError } from '../parse/spec-lint';
import { isDeprecatedLicenseId, isKnownLicenseId } from '../spec/spdx-license-ids';
import type { DocumentId } from '../model/ids';
import { compareText } from '../util/collate';
import { csvCell } from '../util/csv';
import { markdownText } from '../util/markdown';
import type { WorkspaceState } from '../workspace/workspace';
import { SPDX_LICENSE_LIST_SOURCE } from '../spec/spdx-license-ids';

/**
 * The licence inventory across the whole workspace: which SPDX identifiers
 * the loaded documents name, in how many packages and documents each, and
 * whether the identifier is on the SPDX License List, deprecated there, a
 * LicenseRef, or none of these. Counts and facts only: BSI TR-03183-2 asks
 * for identifiers, this answers whether they are there. Sorting packages by
 * licence class, after the ScanCode LicenseDB or a policy its user loads, is
 * the licence review (license-review.ts). Neither interprets obligations or
 * compatibility.
 */

export type LicenseIdKind =
  /** On the SPDX License List and current. */
  | 'listed'
  /** On the SPDX License List but marked deprecated. */
  | 'deprecated'
  /** `LicenseRef-...` (including the ScanCode fallback `LicenseRef-scancode-...`). */
  | 'ref'
  /** Parses as an identifier but is not on the list and not a LicenseRef. */
  | 'unknown';

export interface LicenseIdRow {
  id: string;
  kind: LicenseIdKind;
  /** Packages naming this identifier in the declared field. */
  declared: number;
  /** Packages naming this identifier in the concluded field. */
  concluded: number;
  /** Packages naming it in either field (a package counts once). */
  packages: number;
  documents: number;
}

export interface LicenseInventory {
  rows: LicenseIdRow[];
  /** Packages considered (files never carry the fields the TR asks for). */
  packagesTotal: number;
  /** Packages whose declared licence is missing, NONE or NOASSERTION. */
  withoutDeclared: number;
  /** Packages whose concluded licence is missing, NONE or NOASSERTION. */
  withoutConcluded: number;
  /** Packages whose declared or concluded value is not a parsable SPDX expression (a licence text, a typo). */
  unparseable: number;
}

const ABSENT = new Set(['NONE', 'NOASSERTION']);

/** A licence field that states something: present, not blank, not NONE or NOASSERTION. */
function statedValue(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const text = value.trim();
  return text === '' || ABSENT.has(text) ? undefined : value;
}

export function licenseInventory(ws: WorkspaceState): LicenseInventory {
  const byId = new Map<string, { declared: number; concluded: number; packages: number; documents: Set<DocumentId> }>();
  let packagesTotal = 0;
  let withoutDeclared = 0;
  let withoutConcluded = 0;
  let unparseable = 0;

  const entry = (id: string) => {
    let row = byId.get(id);
    if (!row) {
      row = { declared: 0, concluded: 0, packages: 0, documents: new Set() };
      byId.set(id, row);
    }
    return row;
  };
  const numbers = new Map<string, number>();
  const numberOf = (text: string): number => {
    let n = numbers.get(text);
    if (n === undefined) numbers.set(text, (n = numbers.size));
    return n;
  };

  for (const [docId, loaded] of ws.documents) {
    // SPDX 3 documents may carry the 3.0.1 additions the 2.x grammar lacks.
    const dialect = { spdx3: loaded.document.spec.model === 'spdx-3' };
    // Many packages share one pair of values, and one expression can name
    // thousands of identifiers: each pair is read once and counted.
    const pairs = new Map<string, { declared?: string; concluded?: string; packages: number }>();
    for (const element of loaded.document.elements) {
      if (element.kind !== 'package') continue;
      packagesTotal++;
      const declared = statedValue(element.licenseDeclared);
      const concluded = statedValue(element.licenseConcluded);
      if (declared === undefined) withoutDeclared++;
      if (concluded === undefined) withoutConcluded++;
      if (declared === undefined && concluded === undefined) continue;
      const key = `${declared === undefined ? '' : numberOf(declared)}|${concluded === undefined ? '' : numberOf(concluded)}`;
      const pair = pairs.get(key);
      if (pair) pair.packages++;
      else pairs.set(key, { ...(declared !== undefined && { declared }), ...(concluded !== undefined && { concluded }), packages: 1 });
    }
    for (const pair of pairs.values()) {
      let broken = false;
      const named = new Set<string>();
      for (const field of ['declared', 'concluded'] as const) {
        const value = pair[field];
        if (value === undefined) continue;
        if (licenseExpressionError(value, dialect) !== undefined) {
          broken = true;
          continue;
        }
        for (const id of licenseIdsInExpression(value, dialect)) {
          entry(id)[field] += pair.packages;
          named.add(id);
        }
      }
      for (const id of named) {
        const row = entry(id);
        row.packages += pair.packages;
        row.documents.add(docId);
      }
      if (broken) unparseable += pair.packages;
    }
  }

  const rows: LicenseIdRow[] = [...byId.entries()]
    .map(([id, row]) => ({
      id,
      kind: kindOf(id),
      declared: row.declared,
      concluded: row.concluded,
      packages: row.packages,
      documents: row.documents.size,
    }))
    .sort((a, b) => b.packages - a.packages || compareText(a.id, b.id));

  return { rows, packagesTotal, withoutDeclared, withoutConcluded, unparseable };
}

export function kindOf(id: string): LicenseIdKind {
  if (/^(DocumentRef-[^:]+:)?LicenseRef-/.test(id)) return 'ref';
  if (isDeprecatedLicenseId(id)) return 'deprecated';
  if (isKnownLicenseId(id)) return 'listed';
  return 'unknown';
}

const CSV_HEADER = 'identifier,status,declared,concluded,packages,documents';

export function licenseInventoryToCsv(inventory: LicenseInventory): string {
  const lines = [CSV_HEADER];
  for (const row of inventory.rows) {
    lines.push([csvCell(row.id), row.kind, row.declared, row.concluded, row.packages, row.documents].join(','));
  }
  return lines.join('\n') + '\n';
}

export function licenseInventoryToMarkdown(inventory: LicenseInventory, opts: { generatedAt?: string } = {}): string {
  const lines: string[] = ['# License inventory', ''];
  if (opts.generatedAt) lines.push(`- Generated: ${opts.generatedAt}`);
  lines.push(`- SPDX License List: ${SPDX_LICENSE_LIST_SOURCE}`);
  lines.push(`- Packages: ${inventory.packagesTotal}`);
  lines.push(`- Without a declared licence (missing, NONE or NOASSERTION): ${inventory.withoutDeclared}`);
  lines.push(`- Without a concluded licence: ${inventory.withoutConcluded}`);
  lines.push(`- With a value that is not an SPDX expression: ${inventory.unparseable}`);
  lines.push('');
  lines.push('Identifiers are checked against the SPDX License List (ids and deprecation only). This table states nothing about what a licence obliges.');
  lines.push('');
  lines.push('| Identifier | Status | Declared | Concluded | Packages | Documents |');
  lines.push('| --- | --- | ---: | ---: | ---: | ---: |');
  for (const row of inventory.rows) {
    lines.push(`| ${markdownText(row.id)} | ${row.kind} | ${row.declared} | ${row.concluded} | ${row.packages} | ${row.documents} |`);
  }
  lines.push('');
  return lines.join('\n');
}
