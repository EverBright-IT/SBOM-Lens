import type { LicenseClass, LicenseReview, LicenseReviewRow, LicenseReviewSummary } from '@sbomlens/core';
import { LICENSE_CLASSES, LICENSE_CLASS_LABEL, levelLabel, levelParts, licenseIdsInExpression } from '@sbomlens/core';

/**
 * What the Review tab lists, as plain data: the rows to look at, the closed
 * groups for the rest and for system packages, filtered by the search box,
 * flattened into one list for the virtualizer. No React, so the tests read
 * it directly.
 */

export interface ReviewSections {
  /** Application rows to look at; empty when the answer counts system packages. */
  look: LicenseReviewRow[];
  /** Application rows that need nothing. */
  fine: LicenseReviewRow[];
  system: LicenseReviewRow[];
}

/** A row matches the search box by package name or by its licence value. */
export function matchesQuery(row: LicenseReviewRow, query: string): boolean {
  if (query === '') return true;
  return row.name.toLowerCase().includes(query) || (row.license?.toLowerCase().includes(query) ?? false);
}

export function reviewSections(review: LicenseReview, rawQuery: string): ReviewSections {
  const query = rawQuery.trim().toLowerCase();
  const sections: ReviewSections = { look: [], fine: [], system: [] };
  for (const row of review.rows) {
    if (!matchesQuery(row, query)) continue;
    if (row.group === 'system') sections.system.push(row);
    else if (row.look) sections.look.push(row);
    else sections.fine.push(row);
  }
  return sections;
}

export type GroupId = 'fine' | 'system';

export type ReviewItem =
  | { kind: 'heading'; text: string }
  | { kind: 'group'; id: GroupId; open: boolean; title: string; detail: string; rows: number }
  | { kind: 'row'; row: LicenseReviewRow }
  | { kind: 'note'; text: string };

const plural = (count: number, one: string, many: string) => `${count.toLocaleString('en-US')} ${count === 1 ? one : many}`;

/** The title of the group of application packages that need nothing: their class, or their level in the words of the policy. */
export function fineGroupTitle(review: LicenseReview): string {
  if (!review.policy) return LICENSE_CLASS_LABEL.permissive;
  return levelLabel('allow', review.policy.origin);
}

/**
 * What the system group says after its count: with a policy its levels
 * ("114 denied, 64 to review", for a starter list "to look at first"),
 * without one how many name a copyleft licence.
 */
export function systemGroupDetail(review: LicenseReview): string {
  const system = review.system;
  const count = plural(system.packages, 'package', 'packages');
  if (review.policy && system.levels) {
    const parts = levelParts(system.levels, review.policy.origin);
    if (parts.length > 0) return `${count}, ${parts.join(', ')}`;
    return `${count}, ${review.policy.origin === 'starter' ? 'nothing flagged' : 'nothing denied or to review'}`;
  }
  return `${count}, ${system.namingCopyleft.toLocaleString('en-US')} ${system.namingCopyleft === 1 ? 'names' : 'name'} a copyleft licence`;
}

/** "System packages (deb, apk)". */
export function systemGroupTitle(review: LicenseReview): string {
  const types = review.system.purlTypes;
  return types.length > 0 ? `System packages (${types.join(', ')})` : 'System packages';
}

/**
 * The flat list: the rows to look at under a heading, then the two groups,
 * each open or closed. A group opens by itself while the search box holds
 * text, and the system group when the answer counts system packages.
 */
export function reviewItems(review: LicenseReview, sections: ReviewSections, open: Record<GroupId, boolean>, query: string): ReviewItem[] {
  const searching = query.trim() !== '';
  const items: ReviewItem[] = [];
  const systemFocus = review.focus === 'system';
  if (!systemFocus) {
    // Nothing to look at needs no heading: the answer line says it.
    const look = review.application.look;
    if (look > 0) items.push({ kind: 'heading', text: `To look at: ${plural(look, 'package', 'packages')}` });
    if (sections.look.length === 0 && look > 0) items.push({ kind: 'note', text: 'No package to look at matches the search box.' });
    for (const row of sections.look) items.push({ kind: 'row', row });

    const fineOpen = open.fine || searching;
    const finePackages = review.application.packages - review.application.look;
    if (finePackages > 0) {
      items.push({
        kind: 'group',
        id: 'fine',
        open: fineOpen,
        title: fineGroupTitle(review),
        detail: plural(finePackages, 'package', 'packages'),
        rows: sections.fine.length,
      });
      if (fineOpen) for (const row of sections.fine) items.push({ kind: 'row', row });
    }
  }
  if (review.system.packages > 0) {
    const systemOpen = open.system || searching || systemFocus;
    items.push({
      kind: 'group',
      id: 'system',
      open: systemOpen,
      title: systemGroupTitle(review),
      detail: systemGroupDetail(review),
      rows: sections.system.length,
    });
    if (systemOpen) for (const row of sections.system) items.push({ kind: 'row', row });
  }
  if (searching && sections.look.length + sections.fine.length + sections.system.length === 0) {
    items.push({ kind: 'note', text: 'No package or identifier matches the search box.' });
  }
  return items;
}

export interface BarSegment {
  cls: LicenseClass;
  label: string;
  packages: number;
  /** Share of the group's packages, 0 to 100. */
  share: number;
}

/** One segment per class in display order, including empty ones (the count line names them all). */
export function classBar(summary: LicenseReviewSummary): BarSegment[] {
  return LICENSE_CLASSES.map((cls) => ({
    cls,
    label: LICENSE_CLASS_LABEL[cls],
    packages: summary.classes[cls],
    share: summary.packages === 0 ? 0 : (summary.classes[cls] * 100) / summary.packages,
  }));
}

/**
 * The identifiers a row's click shows in the inventory: the licences of the
 * deciding terms (a WITH over a group names those of the group), without
 * exception and or-later plus, as the identifier facet matches them. A term
 * cut for length names none.
 */
export function facetIds(row: LicenseReviewRow): string[] {
  const ids = new Set<string>();
  for (const term of row.decisive) {
    for (const id of licenseIdsInExpression(term.text, { spdx3: true })) ids.add(id);
  }
  return [...ids];
}

/** The reason cell: the note of the deciding rule first when there is one, the reason after it; the reason alone otherwise. */
export function reasonParts(row: LicenseReviewRow): { primary: string; secondary?: string } {
  return row.note !== undefined ? { primary: row.note, secondary: row.reason } : { primary: row.reason };
}
