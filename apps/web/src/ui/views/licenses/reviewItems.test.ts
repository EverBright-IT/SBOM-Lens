import { addDocuments, emptyWorkspace, licenseReview } from '@sbomlens/core';
import { loadFixture, loadedFromText } from '@sbomlens/core/test-fixtures';
import { describe, expect, it } from 'vitest';
import { classBar, facetIds, fineGroupTitle, reasonParts, reviewItems, reviewSections, systemGroupTitle } from './reviewItems';

/**
 * The Review tab's list: rows to look at first, then the packages that need
 * nothing and the system packages in closed groups; the search box filters
 * by package name and identifier and opens the groups while it holds text.
 */

const fixtures = () =>
  addDocuments(emptyWorkspace, [
    loadedFromText('acme-shop-image.spdx.json', loadFixture('licenses/acme-shop-image.spdx.json')),
    loadedFromText('acme-api-image.cdx.json', loadFixture('licenses/acme-api-image.cdx.json')),
  ]).workspace;
const closed = { fine: false, system: false };
const kinds = (items: ReturnType<typeof reviewItems>) => items.map((i) => (i.kind === 'row' ? 'row' : i.kind === 'group' ? `group:${i.id}:${i.open}` : i.kind));

describe('review items', () => {
  it('lists the rows to look at, then two closed groups', () => {
    const review = licenseReview(fixtures());
    const items = reviewItems(review, reviewSections(review, ''), closed, '');
    expect(items[0]).toEqual({ kind: 'heading', text: 'To look at: 23 packages' });
    expect(kinds(items).filter((k) => k === 'row')).toHaveLength(21);
    expect(items.filter((i) => i.kind === 'group')).toEqual([
      { kind: 'group', id: 'fine', open: false, title: 'Permissive', detail: '9 packages', rows: 9 },
      { kind: 'group', id: 'system', open: false, title: 'System packages (deb, rpm, apk)', detail: '11 packages, 7 name a copyleft licence', rows: 11 },
    ]);
  });

  it('opens a group on request, and every group while the search box holds text', () => {
    const review = licenseReview(fixtures());
    expect(kinds(reviewItems(review, reviewSections(review, ''), { fine: true, system: false }, '')).filter((k) => k === 'row')).toHaveLength(30);
    const query = 'zlib';
    const items = reviewItems(review, reviewSections(review, query), closed, query);
    expect(kinds(items)).toEqual(['heading', 'note', 'group:fine:true', 'group:system:true', 'row', 'row']);
    const byId = reviewItems(review, reviewSections(review, 'classpath'), closed, 'classpath');
    expect(byId.filter((i) => i.kind === 'row').map((i) => (i.kind === 'row' ? i.row.name : ''))).toEqual(['ecme-classpath', 'ecme-java-bridge']);
    expect(reviewItems(review, reviewSections(review, 'nothing-like-this'), closed, 'nothing-like-this').at(-1)).toEqual({
      kind: 'note',
      text: 'No package or identifier matches the search box.',
    });
  });

  it('opens the system group and leaves out the application parts when there is nothing else', () => {
    const doc = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      components: [
        { type: 'library', name: 'glibc', version: '2.34', purl: 'pkg:rpm/ecme/glibc@2.34', licenses: [{ expression: 'LGPL-2.1-or-later AND GPL-2.0-or-later' }] },
        { type: 'library', name: 'zlib', version: '1.2.11', purl: 'pkg:rpm/ecme/zlib@1.2.11', licenses: [{ license: { id: 'Zlib' } }] },
      ],
    });
    const review = licenseReview(addDocuments(emptyWorkspace, [loadedFromText('s.cdx.json', doc)]).workspace);
    expect(kinds(reviewItems(review, reviewSections(review, ''), closed, ''))).toEqual(['group:system:true', 'row', 'row']);
    expect(systemGroupTitle(review)).toBe('System packages (rpm)');
  });

  it('names the groups in the words of the policy', () => {
    const ws = fixtures();
    expect(fineGroupTitle(licenseReview(ws))).toBe('Permissive');
    expect(fineGroupTitle(licenseReview(ws, { policy: { name: 'S', origin: 'starter', policy: {} } }))).toBe('Nothing flagged');
    expect(fineGroupTitle(licenseReview(ws, { policy: { name: 'O', origin: 'own', policy: {} } }))).toBe('Allowed');
  });

  it('drops the heading when nothing is to be looked at', () => {
    const doc = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      components: [{ type: 'library', name: 'a', version: '1', purl: 'pkg:npm/a@1', licenses: [{ license: { id: 'MIT' } }] }],
    });
    const review = licenseReview(addDocuments(emptyWorkspace, [loadedFromText('a.cdx.json', doc)]).workspace);
    expect(kinds(reviewItems(review, reviewSections(review, ''), closed, ''))).toEqual(['group:fine:false']);
  });

  it('gives the system group its levels with a policy, and the copyleft count without one', () => {
    const ws = fixtures();
    const system = (policy?: Parameters<typeof licenseReview>[1]) => {
      const review = licenseReview(ws, policy);
      return reviewItems(review, reviewSections(review, ''), closed, '').find((i) => i.kind === 'group' && i.id === 'system');
    };
    expect(system()).toMatchObject({ detail: '11 packages, 7 name a copyleft licence' });
    const own = { name: 'O', origin: 'own' as const, policy: { classes: { permissive: 'allow' as const, copyleft: 'deny' as const } } };
    expect(system({ policy: own })).toMatchObject({ detail: '11 packages, 5 denied, 2 to review' });
    expect(system({ policy: { ...own, origin: 'starter' } })).toMatchObject({ detail: '11 packages, 5 to look at first, 2 to review' });
    const lenient = { name: 'L', origin: 'own' as const, policy: { classes: { permissive: 'allow' as const, 'limited-copyleft': 'allow' as const, copyleft: 'allow' as const, unclear: 'allow' as const } } };
    expect(system({ policy: lenient })).toMatchObject({ detail: '11 packages, nothing denied or to review' });
    expect(system({ policy: { ...lenient, origin: 'starter' } })).toMatchObject({ detail: '11 packages, nothing flagged' });
  });

  it('draws one segment per class, and links a row to the identifiers that decide it', () => {
    const review = licenseReview(fixtures());
    const bar = classBar(review.application);
    expect(bar.map((s) => s.label)).toEqual(['Permissive', 'Limited copyleft', 'Copyleft', 'Restricted use', 'Unclear', 'No statement']);
    expect(bar.reduce((sum, s) => sum + s.packages, 0)).toBe(32);
    expect(Math.round(bar.reduce((sum, s) => sum + s.share, 0))).toBe(100);
    expect(facetIds(review.rows.find((r) => r.name === 'ecme-java-bridge')!)).toEqual(['GPL-2.0-only']);
    expect(facetIds(review.rows.find((r) => r.name === 'ecme-legacy')!)).toEqual(['GPL-2.0']);
    expect(facetIds(review.rows.find((r) => r.name === 'ecme-expression')!)).toEqual(['Apache-2.0', 'MIT']);
  });

  it('links a WITH over a group to the identifiers of the group', () => {
    const doc = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      components: [{ type: 'library', name: 'g', version: '1', purl: 'pkg:npm/g@1', licenses: [{ expression: '(GPL-2.0-only OR GPL-3.0-only) WITH Classpath-exception-2.0' }] }],
    });
    const row = licenseReview(addDocuments(emptyWorkspace, [loadedFromText('g.cdx.json', doc)]).workspace).rows[0]!;
    expect(row.decisive.map((t) => t.text)).toEqual(['(GPL-2.0-only OR GPL-3.0-only) WITH Classpath-exception-2.0']);
    expect(facetIds(row)).toEqual(['GPL-2.0-only', 'GPL-3.0-only']);
  });
});

describe('reason cell', () => {
  it('shows the note of the deciding rule first and the reason after it, the reason alone otherwise', () => {
    const ws = fixtures();
    const policy = JSON.parse(loadFixture('licenses/acme-licence-policy.json')) as { licensePolicy: object };
    const review = licenseReview(ws, { policy: { name: 'ACME', origin: 'own', policy: policy.licensePolicy } });
    expect(reasonParts(review.rows.find((r) => r.name === 'ecme-mpl')!)).toEqual({ primary: 'Cleared for unmodified use', secondary: 'rule MPL-2.0' });
    expect(reasonParts(review.rows.find((r) => r.name === 'ecme-agpl')!)).toEqual({ primary: 'class Copyleft' });
  });
});
