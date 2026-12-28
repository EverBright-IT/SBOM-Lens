import { describe, expect, it } from 'vitest';
import { loadFixture, loadFixtureDocument, loadedFromText } from '../test-fixtures';
import type { LoadedDocument } from '../workspace/workspace';
import { addDocuments, emptyWorkspace } from '../workspace/workspace';
import { createExpressionClassifier, createLicensePolicyEvaluator } from './license-expression';
import type { LicenseReviewPolicy } from './license-review';
import {
  levelLabel,
  licenseReview,
  licenseReviewHeadline,
  licenseReviewToCsv,
  licenseReviewToJson,
  licenseReviewToMarkdown,
} from './license-review';

/**
 * The licence review (plan S5, S9): application and system packages apart,
 * images left out and named, the concluded licence else the declared one,
 * "look" for every class but permissive (every level but allow with a
 * policy), equal rows folded, sorted by level or class then name, and three
 * exports that name the policy, the source and the documents with SHA-1.
 */

const workspace = (...loaded: LoadedDocument[]) => addDocuments(emptyWorkspace, loaded).workspace;
const fixtures = () =>
  workspace(loadFixtureDocument('licenses/acme-shop-image.spdx.json'), loadFixtureDocument('licenses/acme-api-image.cdx.json'));
const acme = JSON.parse(loadFixture('licenses/acme-licence-policy.json')) as { name: string; licensePolicy: LicenseReviewPolicy['policy'] };
const own: LicenseReviewPolicy = { name: acme.name, origin: 'own', policy: acme.licensePolicy };

function spdx(name: string, packages: { name: string; version?: string; purl?: string; declared?: string; concluded?: string; purpose?: string }[]) {
  const lines = [
    'SPDXVersion: SPDX-2.3',
    'DataLicense: CC0-1.0',
    'SPDXID: SPDXRef-DOCUMENT',
    `DocumentName: ${name}`,
    `DocumentNamespace: https://example.org/spdxdocs/${name}`,
    'Creator: Organization: ACME',
    'Created: 2026-12-01T10:00:00Z',
    '',
  ];
  packages.forEach((p, i) => {
    lines.push(`PackageName: ${p.name}`, `SPDXID: SPDXRef-P${i}`, 'PackageDownloadLocation: NOASSERTION');
    if (p.version) lines.push(`PackageVersion: ${p.version}`);
    if (p.purl) lines.push(`ExternalRef: PACKAGE-MANAGER purl ${p.purl}`);
    if (p.declared) lines.push(`PackageLicenseDeclared: ${p.declared}`);
    if (p.concluded) lines.push(`PackageLicenseConcluded: ${p.concluded}`);
    if (p.purpose) lines.push(`PrimaryPackagePurpose: ${p.purpose}`);
    lines.push('');
  });
  return loadedFromText(`${name}.spdx`, lines.join('\n'));
}

describe('licenseReview: groups and counts', () => {
  it('counts application and system packages apart and leaves the images out, by name', () => {
    const review = licenseReview(fixtures());
    expect(review.application).toMatchObject({
      packages: 32,
      look: 23,
      classes: { permissive: 11, 'limited-copyleft': 6, copyleft: 6, restricted: 3, unclear: 4, none: 2 },
      purlTypes: ['npm', 'maven', 'pypi', 'golang', 'cargo'],
    });
    expect(review.system).toMatchObject({ packages: 11, look: 7, namingCopyleft: 7, purlTypes: ['deb', 'rpm', 'apk'] });
    expect(review.images).toEqual({ packages: 4, names: ['acme-shop-image', 'debian', 'acme-api-image', 'ecme-linux'] });
    expect(review.focus).toBe('application');
    expect(review.documents.map((d) => d.fileName)).toEqual(['acme-shop-image.spdx.json', 'acme-api-image.cdx.json']);
    expect(review.documents.every((d) => /^[0-9a-f]{40}$/.test(d.sha1))).toBe(true);
  });

  it('folds equal rows with a count, across documents, and sorts by class then name', () => {
    const review = licenseReview(fixtures());
    const gpl = review.rows.filter((r) => r.name === 'ecme-gpl');
    expect(gpl).toHaveLength(1);
    expect(gpl[0]).toMatchObject({ packages: 2, documents: [0] });
    expect(review.rows.find((r) => r.name === 'ecme-mpl')).toMatchObject({ packages: 2, documents: [0, 1] });
    const classes = review.rows.map((r) => r.class);
    expect(classes.indexOf('restricted')).toBe(0);
    expect(classes.lastIndexOf('permissive')).toBe(classes.length - 1);
    expect(review.rows.slice(0, 3).map((r) => r.name)).toEqual(['ecme-nc-icons', 'ecme-sissl', 'ecme-sspl-store']);
    // Application packages come first, so the exports start with what a person needs.
    const groups = review.rows.map((r) => r.group);
    expect(groups.lastIndexOf('application')).toBeLessThan(groups.indexOf('system'));
    expect(licenseReviewToCsv(review).split('\r\n')[1]).toMatch(/^application,ecme-nc-icons,/);
  });

  it('reads the concluded licence, else the declared one, and says when the two differ in class', () => {
    const review = licenseReview(fixtures());
    expect(review.rows.find((r) => r.name === 'ecme-mixed')).toMatchObject({
      license: 'MIT',
      readFrom: 'concluded',
      class: 'permissive',
      look: true,
      reason: 'ScanCode category: Permissive; the declared licence reads as Copyleft, stricter than the concluded one',
    });
    expect(review.rows.find((r) => r.name === 'ecme-gpl')).toMatchObject({ readFrom: 'declared' });
    expect(review.rows.find((r) => r.name === 'ecme-silent')).toMatchObject({ class: 'none', reason: 'No licence stated (NOASSERTION)' });
    expect(review.rows.find((r) => r.name === 'ecme-none')).toMatchObject({ class: 'none', reason: 'No licence stated' });
    expect(review.rows.find((r) => r.license === 'MIT License')).toMatchObject({ class: 'unclear', reason: 'Not an SPDX expression' });
    expect(review.rows.find((r) => r.name === 'acme-internal')!.reason).toBe('a LicenseRef the source does not classify');
    // One term is the whole expression: the reason says what the sorting rests on, not the licence again.
    expect(review.rows.find((r) => r.name === 'ecme-sissl')!.reason).toBe('ScanCode category: Proprietary Free');
    expect(review.rows.find((r) => r.name === 'ecme-custom')!.reason).toBe('not on the SPDX License List');
    expect(review.rows.find((r) => r.name === 'ecme-java-bridge')!.reason).toBe('ScanCode category: Copyleft Limited');
  });

  it('says when a CycloneDX component lists several licences without an operator', () => {
    const row = licenseReview(fixtures()).rows.find((r) => r.name === 'ecme-two-licences')!;
    expect(row).toMatchObject({ license: 'MIT AND GPL-2.0-only', class: 'copyleft' });
    expect(row.reason).toBe('names GPL-2.0-only; the BOM lists several licences without AND or OR, read as AND');
    expect(licenseReview(fixtures()).rows.find((r) => r.name === 'ecme-expression')!.reason).toBe('names Apache-2.0 and MIT');
  });

  it('lists the identifiers the packages that need nothing name most', () => {
    const review = licenseReview(fixtures());
    // Only the terms that decide count, with their exception: MIT OR GPL-3.0-only names GPL-3.0-only, but MIT decides.
    expect(review.frequentIds.slice(0, 2)).toEqual([
      { value: 'MIT', packages: 4 },
      { value: 'Apache-2.0', packages: 3 },
    ]);
    expect(review.frequentIds).toContainEqual({ value: 'Apache-2.0 WITH LLVM-exception', packages: 1 });
    expect(review.frequentIds.map((f) => f.value)).not.toContain('GPL-2.0-only');
    expect(review.frequentIds.map((f) => f.value)).not.toContain('GPL-3.0-only');
  });

  it('answers for the system packages when the documents list nothing else', () => {
    const only = workspace(
      spdx('system', [
        { name: 'libc6', purl: 'pkg:deb/debian/libc6@2.36', declared: 'LGPL-2.1-or-later AND GPL-2.0-or-later' },
        { name: 'zlib1g', purl: 'pkg:deb/debian/zlib1g@1.2.13', declared: 'Zlib' },
        { name: 'img', purl: 'pkg:oci/img', purpose: 'CONTAINER' },
      ]),
    );
    const review = licenseReview(only);
    expect(review.focus).toBe('system');
    expect(licenseReviewHeadline(review).answer).toBe('1 of 2 system packages needs a look');
  });
});

describe('licenseReview: declared and concluded', () => {
  const pair = (concluded: string, declared: string, name = 'p') => ({ name, version: '1.0.0', purl: `pkg:npm/${name}@1.0.0`, concluded, declared });

  it('asks for a look when the declared licence reads stricter, and keeps the class of the concluded one', () => {
    const review = licenseReview(workspace(spdx('d', [pair('MIT', 'GPL-3.0-only'), { name: 'q', purl: 'pkg:npm/q@1', declared: 'MIT' }])));
    expect(licenseReviewHeadline(review).answer).toBe('1 of 2 application packages needs a look');
    expect(review.application.classes.permissive).toBe(2);
    expect(review.rows[0]).toMatchObject({ name: 'p', class: 'permissive', look: true });
    expect(review.rows[0]!.reason).toBe('ScanCode category: Permissive; the declared licence reads as Copyleft, stricter than the concluded one');
    // A milder declared licence is a note, not a reason to look.
    const milder = licenseReview(workspace(spdx('m', [pair('LGPL-2.1-only', 'MIT')]))).rows[0]!;
    expect(milder).toMatchObject({ class: 'limited-copyleft', look: true, reason: 'ScanCode category: Copyleft Limited; the declared licence reads as Permissive' });
    expect(licenseReview(workspace(spdx('n', [pair('MIT', 'ISC')]))).rows[0]).toMatchObject({ look: false, reason: 'ScanCode category: Permissive' });
  });

  it('with a policy, turns an allowed concluded licence into review when the declared one fares worse, never into deny', () => {
    const review = licenseReview(workspace(spdx('d', [pair('MIT', 'GPL-3.0-only'), pair('LGPL-2.1-only', 'GPL-3.0-only', 'r'), pair('MIT', 'Apache-2.0', 's')])), { policy: own });
    const byName = (name: string) => review.rows.find((r) => r.name === name)!;
    expect(byName('p')).toMatchObject({ class: 'permissive', level: 'review', look: true });
    expect(byName('p').reason).toBe('class Permissive; the declared licence reads as Copyleft, which the policy does not allow');
    expect(byName('r')).toMatchObject({ level: 'review' });
    expect(byName('s')).toMatchObject({ level: 'allow', look: false });
    expect(review.application.levels).toEqual({ deny: 0, review: 2, allow: 1 });
  });

  it('with a policy, lets the levels decide whatever the classes', () => {
    const policy = (licensePolicy: LicenseReviewPolicy['policy']): LicenseReviewPolicy => ({ name: 'P', origin: 'own', policy: licensePolicy });
    const agpl = licenseReview(workspace(spdx('a', [pair('GPL-3.0-only', 'AGPL-3.0-only')])), {
      policy: policy({ classes: { copyleft: 'allow' }, licenses: { 'AGPL-*': 'deny' } }),
    });
    expect(agpl.rows[0]).toMatchObject({ class: 'copyleft', level: 'review', look: true, reason: 'class Copyleft; the policy does not allow the declared licence' });
    expect(licenseReviewHeadline(agpl).answer).toBe('Of 1 application package: 1 to review');
    const json = licenseReview(workspace(spdx('j', [pair('MIT', 'JSON')])), { policy: policy({ classes: { permissive: 'allow' }, licenses: { JSON: 'review' } }) });
    expect(json.rows[0]).toMatchObject({ level: 'review', reason: 'class Permissive; the policy does not allow the declared licence' });
    // A milder declared class that the policy still does not allow: the classes differ, so the wording names the class.
    const milder = licenseReview(workspace(spdx('m', [pair('GPL-3.0-only', 'MIT')])), { policy: policy({ classes: { copyleft: 'allow' }, licenses: { MIT: 'deny' } }) });
    expect(milder.rows[0]).toMatchObject({ level: 'review', reason: 'class Copyleft; the declared licence reads as Permissive, which the policy does not allow' });
    // Never deny, and nothing changes without a policy.
    expect(licenseReview(workspace(spdx('n', [pair('GPL-3.0-only', 'AGPL-3.0-only')]))).rows[0]).toMatchObject({ look: true, reason: 'ScanCode category: Copyleft' });
  });

  it('folds only rows with the same class, level and reason, whatever the order of the documents', () => {
    const a = spdx('a', [pair('MIT', 'GPL-3.0-only')]);
    const b = spdx('b', [pair('MIT', 'MIT')]);
    for (const docs of [
      [a, b],
      [b, a],
    ]) {
      const rows = licenseReview(workspace(...docs)).rows.filter((r) => r.name === 'p');
      expect(rows).toHaveLength(2);
      expect(rows.some((r) => r.look && r.reason.includes('stricter than the concluded one'))).toBe(true);
      expect(rows.some((r) => !r.look)).toBe(true);
    }
    const same = licenseReview(workspace(spdx('c', [pair('MIT', 'GPL-3.0-only')]), spdx('e', [pair('MIT', 'GPL-3.0-only')]))).rows;
    expect(same).toHaveLength(1);
    expect(same[0]!.packages).toBe(2);
  });
});

describe('licenseReview: with a policy', () => {
  it('decides by level, sorts by level, and carries the note of the deciding rule', () => {
    const review = licenseReview(fixtures(), { policy: own });
    expect(review.application.levels).toEqual({ deny: 9, review: 9, allow: 14 });
    expect(review.application.look).toBe(18);
    expect(review.rows.find((r) => r.name === 'ecme-mpl')).toMatchObject({
      level: 'allow',
      look: false,
      note: 'Cleared for unmodified use',
      reason: 'rule MPL-2.0',
    });
    expect(review.rows.find((r) => r.name === 'acme-internal')).toMatchObject({ level: 'allow', reason: 'rule LicenseRef-acme-*' });
    expect(review.rows.find((r) => r.name === 'ecme-custom')).toMatchObject({ level: 'review', reason: 'class Unclear, not in the policy' });
    expect(review.rows.find((r) => r.name === 'ecme-agpl')!.reason).toBe('class Copyleft');
    // A compound expression still names the terms that decide.
    expect(review.rows.find((r) => r.name === 'ecme-two-licences')!.reason).toBe('names GPL-2.0-only (class Copyleft); the BOM lists several licences without AND or OR, read as AND');
    const levels = review.rows.map((r) => r.level);
    const application = review.rows.filter((r) => r.group === 'application').map((r) => r.level);
    expect(application.indexOf('review')).toBeGreaterThan(application.lastIndexOf('deny'));
    expect(application.indexOf('allow')).toBeGreaterThan(application.lastIndexOf('review'));
    expect(levels.slice(application.length)).toEqual(review.rows.filter((r) => r.group === 'system').map((r) => r.level));
  });

  it('labels levels by where the policy comes from', () => {
    expect(['deny', 'review', 'allow'].map((l) => levelLabel(l as 'deny', 'own'))).toEqual(['Denied', 'Review', 'Allowed']);
    expect(['deny', 'review', 'allow'].map((l) => levelLabel(l as 'deny', 'starter'))).toEqual(['Look first', 'Review', 'Nothing flagged']);
  });
});

describe('licenseReviewHeadline', () => {
  const pkgs = (licences: string[]) => workspace(spdx('h', licences.map((declared, i) => ({ name: `p${i}`, purl: `pkg:npm/p${i}@1.0.0`, declared }))));

  it('answers with classes only', () => {
    expect(licenseReviewHeadline(licenseReview(pkgs(['MIT', 'GPL-3.0-only', 'MPL-2.0'])))).toEqual({
      answer: '2 of 3 application packages need a look',
      detail: 'Sorted by licence class, source: ScanCode LicenseDB. Not legal advice.',
    });
    expect(licenseReviewHeadline(licenseReview(pkgs(['MIT', 'GPL-3.0-only']))).answer).toBe('1 of 2 application packages needs a look');
    expect(licenseReviewHeadline(licenseReview(pkgs(['GPL-3.0-only']))).answer).toBe('1 of 1 application package needs a look');
    expect(licenseReviewHeadline(licenseReview(pkgs(['MIT', 'ISC']))).answer).toBe('None of 2 application packages needs a look');
    expect(licenseReviewHeadline(licenseReview(pkgs(['MIT']))).answer).toBe('1 application package, nothing to look at');
    expect(licenseReviewHeadline(licenseReview(workspace())).answer).toBe('No packages to review');
  });

  it('answers with a starter list', () => {
    const starter: LicenseReviewPolicy = {
      name: 'Starter list: shipped software',
      origin: 'starter',
      policy: { classes: { permissive: 'allow', copyleft: 'deny' } },
      detail: 'Starter list for software you ship. A starting point to edit, not legal advice.',
    };
    const answer = (licences: string[]) => licenseReviewHeadline(licenseReview(pkgs(licences), { policy: starter }));
    expect(answer(['GPL-3.0-only', 'AGPL-3.0-only', 'MPL-2.0', 'LicenseRef-x', 'NOASSERTION', 'MIT'])).toEqual({
      answer: 'Of 6 application packages: 2 to look at first, 3 to review',
      detail: 'Starter list for software you ship. A starting point to edit, not legal advice.',
    });
    expect(answer(['MPL-2.0', 'MIT']).answer).toBe('Of 2 application packages: 1 to review');
    expect(answer(['MIT', 'ISC']).answer).toBe('Nothing flagged in 2 application packages');
  });

  it('answers with an own policy', () => {
    const answer = (licences: string[]) => licenseReviewHeadline(licenseReview(pkgs(licences), { policy: own }));
    expect(answer(['GPL-3.0-only', 'SSPL-1.0', 'LGPL-2.1-only', 'LicenseRef-ecme-x', 'MIT', 'MPL-2.0'])).toEqual({
      answer: 'Of 6 application packages: 2 denied, 2 to review, 2 allowed',
      detail: 'Decisions from "ACME licence policy", loaded on this device.',
    });
    expect(answer(['MIT', 'ISC']).answer).toBe('Nothing denied or to review in 2 application packages');
    expect(answer(['GPL-3.0-only']).answer).toBe('Of 1 application package: 1 denied');
    expect(answer(['GPL-3.0-only', 'MIT']).answer).toBe('Of 2 application packages: 1 denied, 1 allowed');
    expect(licenseReviewHeadline(licenseReview(pkgs(['MIT']), { policy: { ...own, origin: 'catalog' } })).detail).toBe(
      'Decisions from "ACME licence policy", rolled out with this deployment.',
    );
  });
});

describe('numbers in the answer', () => {
  const many = (gpl: number, total: number) =>
    workspace(spdx('n', Array.from({ length: total }, (_, i) => ({ name: `p${i}`, purl: `pkg:npm/p${i}@1`, declared: i < gpl ? 'GPL-3.0-only' : 'MIT' }))));

  it('groups every number in the en-US way', { timeout: 60_000 }, () => {
    const ws = many(1204, 12_000);
    expect(licenseReviewHeadline(licenseReview(ws)).answer).toBe('1,204 of 12,000 application packages need a look');
    expect(licenseReviewHeadline(licenseReview(ws, { policy: own })).answer).toBe('Of 12,000 application packages: 1,204 denied, 10,796 allowed');
    const starter: LicenseReviewPolicy = { name: 'S', origin: 'starter', policy: { classes: { permissive: 'allow', copyleft: 'deny' } } };
    expect(licenseReviewHeadline(licenseReview(ws, { policy: starter })).answer).toBe('Of 12,000 application packages: 1,204 to look at first');
    expect(licenseReviewHeadline(licenseReview(many(0, 12_000), { policy: starter })).answer).toBe('Nothing flagged in 12,000 application packages');
    expect(licenseReviewHeadline(licenseReview(many(0, 12_000))).answer).toBe('None of 12,000 application packages needs a look');
    expect(licenseReviewToMarkdown(licenseReview(ws), { generatedAt: 'x' })).toContain('## To look at (1,204 rows)');
  });
});

describe('licence review exports', () => {
  it('writes Markdown with the policy, the source, the documents and the rows to look at', () => {
    const md = licenseReviewToMarkdown(licenseReview(fixtures(), { policy: own }), { generatedAt: '2026-12-17T10:00:00Z', tool: { name: 'ACME viewer', version: '1.0.0' } });
    expect(md).toContain('- Policy: ACME licence policy (loaded on this device)');
    expect(md).toContain('- Classes: ScanCode LicenseDB, index of 2026-12-17 (SHA-256 ');
    expect(md).toMatch(/- Document: acme-shop-image\.spdx\.json \(SHA-1 [0-9a-f]{40}\)/);
    expect(md).toContain('**Of 32 application packages: 9 denied, 9 to review, 14 allowed**');
    expect(md).toContain('Decisions from "ACME licence policy", loaded on this device.');
    expect(md).toContain('| ecme-gpl | 0.9.0 |');
    expect(md).toContain('## To look at (17 rows)');
    expect(md).toContain('not legally precise');
    expect(md).toContain('not legal advice');
    expect(md).not.toContain('| ecme-mpl |');
  });

  it('escapes the name of a policy in the line under the answer, and nothing else of it', () => {
    const md = licenseReviewToMarkdown(licenseReview(fixtures(), { policy: { ...own, name: 'Evil | [x](https://e.example)' } }), { generatedAt: 'x' });
    expect(md).toContain('Decisions from "Evil \\| \\[x\\](https\\://e.example)", loaded on this device.');
    expect(md).toContain('- Policy: Evil \\| \\[x\\](https\\://e.example) (loaded on this device)');
  });

  it('keeps text from a document from making Markdown structure', () => {
    const hostile = workspace(spdx('m', [{ name: 'a|b', purl: 'pkg:npm/x@1', declared: 'GPL-3.0-only' }]));
    const name = hostile.documents.values().next().value!.document.elements[0]!;
    // Tag-value cannot carry a line break in a name; set one the way a JSON document could.
    (name as { name: string }).name = 'evil | name\n## injected <b>x</b> [link](https://example.org)';
    const md = licenseReviewToMarkdown(licenseReview(hostile), { generatedAt: 'x' });
    const row = md.split('\n').find((line) => line.includes('evil'))!;
    // The version comes from the purl; a pipe, a tag, a link and a line break are escaped or folded.
    expect(row).toBe('| evil \\| name ## injected \\<b\\>x\\</b\\> \\[link\\](https\\://example.org) | 1 | GPL-3.0-only | Copyleft | ScanCode category: Copyleft |  | 1 |');
    expect(md).not.toMatch(/^## injected/m);
    expect(row.split(/(?<!\\)\|/)).toHaveLength(9);
  });

  it('writes CSV for every row with each text cell guarded', () => {
    const hostile = workspace(spdx('c', [{ name: '=HYPERLINK("http://example.org")', version: '+1', purl: 'pkg:npm/x@1', declared: 'MIT' }]));
    const csv = licenseReviewToCsv(licenseReview(hostile));
    const lines = csv.split('\r\n');
    expect(lines[0]).toBe('group,name,version,license,read_from,class,scancode_category,level,look,reason,note,packages,documents,policy,class_source');
    expect(lines[1]).toMatch(/^application,"'=HYPERLINK\(""http:\/\/example\.org""\)",'\+1,MIT,declared,permissive,Permissive,,no,ScanCode category: Permissive,,1,c\.spdx \(SHA-1 [0-9a-f]{40}\),Licence classes only,"ScanCode LicenseDB, index of /);
    expect(csv.endsWith('\r\n')).toBe(true);
    expect(licenseReviewToCsv(licenseReview(fixtures())).split('\r\n')).toHaveLength(licenseReview(fixtures()).rows.length + 2);
  });

  it('writes JSON sbomlens-license-review/v1 with every package row', () => {
    const review = licenseReview(fixtures(), { policy: own });
    const json = JSON.parse(licenseReviewToJson(review, { generatedAt: '2026-12-17T10:00:00Z' }, own.policy)) as Record<string, unknown>;
    expect(json).toMatchObject({
      schema: 'sbomlens-license-review/v1',
      policy: { name: 'ACME licence policy', origin: 'own', licensePolicy: own.policy },
      classSource: { name: 'ScanCode LicenseDB', license: 'CC-BY-4.0' },
      totals: { application: { packages: 32 }, system: { packages: 11 }, images: { packages: 4 } },
    });
    expect((json.packages as unknown[]).length).toBe(review.rows.length);
    expect((json.documents as { sha1: string }[])[0]!.sha1).toMatch(/^[0-9a-f]{40}$/);
    expect(JSON.parse(licenseReviewToJson(licenseReview(fixtures()), { generatedAt: 'x' })).policy).toBeNull();
  });
});

describe('licenseReview at scale', () => {
  it('reviews 50,000 packages in one pass, each distinct expression evaluated once', { timeout: 60_000 }, () => {
    const components = Array.from({ length: 50_000 }, (_, i) => ({
      type: 'library',
      name: `lib${i % 25_000}`,
      version: '1.0.0',
      purl: i % 5 === 0 ? `pkg:deb/ecme/lib${i}@1` : `pkg:npm/lib${i}@1.0.0`,
      licenses: [{ expression: i % 3 === 0 ? 'MIT OR GPL-3.0-only' : i % 3 === 1 ? 'GPL-2.0-only' : `LicenseRef-x${i % 100}` }],
    }));
    const loaded = loadedFromText('big.cdx.json', JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', components }));
    const classifier = createExpressionClassifier();
    const evaluator = createLicensePolicyEvaluator(own.policy);
    const review = licenseReview(workspace(loaded), { policy: own, classifier, evaluator });
    expect(review.application.packages + review.system.packages).toBe(50_000);
    expect(review.system.packages).toBe(10_000);
    expect(classifier.evaluated).toBeLessThanOrEqual(102);
    expect(evaluator.evaluated).toBeLessThanOrEqual(102);
    expect(review.rows.length).toBeLessThanOrEqual(50_000);
    expect(review.frequentIds.length).toBeLessThanOrEqual(12);
  });
});
