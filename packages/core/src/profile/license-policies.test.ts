import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { compileLicensePolicy, evaluateLicensePolicy, parsePolicyKey } from '../analysis/license-expression';
import type { LicenseClass, ScanCodeCategory } from '../spec/license-classes';
import { LICENSE_CLASS_COUNT, classOfCategory, licenseCategory } from '../spec/license-classes';
import { STARTER_LISTS, starterList, starterListFile } from './license-policies';
import type { LicensePolicyLevel } from './model';
import { PROFILE_SCHEMA_V8 } from './model';
import { validateProfile } from './validate';

/**
 * The two starter lists: a starting point to edit, for software you ship
 * and for a hosted service. Pinned: the level of each class, every
 * identifier a single entry reaches, that an entry never allows and never
 * repeats its class, and that each list saves as a file the profile import
 * accepts. docs/licenses.md has the evidence behind each entry.
 */

type ListId = 'shipped' | 'hosted';

const level = (id: ListId, expression: string | undefined) =>
  evaluateLicensePolicy(expression, {}, compileLicensePolicy(starterList(id).profile.licensePolicy!)).level;

/** Every identifier of the vendored SPDX list, from the snapshot the class table is generated from. */
const LISTED: readonly string[] = Object.keys(
  (JSON.parse(readFileSync(new URL('../../scripts/data/scancode-licensedb/licenses.json', import.meta.url), 'utf8')) as { licenses: Record<string, string> })
    .licenses,
);

const classOf = (id: string): LicenseClass => classOfCategory(licenseCategory(id) as ScanCodeCategory);
const classLevel = (list: ListId, id: string): LicensePolicyLevel => starterList(list).profile.licensePolicy!.classes![classOf(id)]!;
const entries = (list: ListId) => Object.entries(starterList(list).profile.licensePolicy!.licenses!) as [string, { level: LicensePolicyLevel; note: string }][];

/** The listed identifiers a key reaches: itself, or every identifier that starts with its prefix. */
function reached(key: string): string[] {
  const parsed = parsePolicyKey(key)!;
  return LISTED.filter((id) => (parsed.kind === 'prefix' ? id.toLowerCase().startsWith(parsed.norm) : id.toLowerCase() === parsed.norm)).sort();
}

/**
 * Identifiers whose own text makes use over a network, deployment or
 * operation a trigger for conditions on source code or on the licence of the
 * work, with the clause read on 2026-12-18. Blue Oak Council files all but
 * TGPPL-1.0 and UCL-1.0 in its network and maximal copyleft families.
 */
const NETWORK_CLAUSE: Readonly<Record<string, LicenseClass>> = {
  'AGPL-1.0': 'copyleft', // section 2(d)
  'AGPL-1.0-only': 'copyleft',
  'AGPL-1.0-or-later': 'copyleft',
  'AGPL-3.0': 'copyleft', // section 13
  'AGPL-3.0-only': 'copyleft',
  'AGPL-3.0-or-later': 'copyleft',
  'OSL-1.0': 'copyleft', // section 5, External Deployment
  'OSL-1.1': 'copyleft',
  'OSL-2.0': 'copyleft',
  'OSL-2.1': 'copyleft',
  'OSL-3.0': 'copyleft',
  'NPOSL-3.0': 'copyleft', // section 5
  'CPAL-1.0': 'copyleft', // section 15, Network Use
  'TGPPL-1.0': 'copyleft', // section 5
  'CAL-1.0': 'copyleft', // section 4, a Recipient over a network connection
  'Parity-6.0.0': 'copyleft', // condition 3
  'Parity-7.0.0': 'copyleft', // Copyleft
  'EUPL-1.1': 'limited-copyleft', // article 1, Distribution and/or Communication
  'EUPL-1.2': 'limited-copyleft',
  'APSL-1.0': 'limited-copyleft', // sections 1.3 and 2.2(b)
  'APSL-1.1': 'limited-copyleft', // sections 1.4 and 2.2(b)
  'APSL-1.2': 'limited-copyleft', // sections 1.4 and 2.2(c)
  'APSL-2.0': 'limited-copyleft', // sections 1.4 and 2.2(c)
  'RPSL-1.0': 'limited-copyleft', // sections 1.7 and 2.1(d)
  'RPL-1.1': 'limited-copyleft', // sections 1.2, 1.14 and 6.1
  'RPL-1.5': 'limited-copyleft',
  'UCL-1.0': 'limited-copyleft', // section 5
  'CAL-1.0-Combined-Work-Exception': 'limited-copyleft', // section 4
};

/** CeCILL: section 5.3 as the CeCILL FAQ of its publishers reads it. Named where the class would let it pass. */
const STEWARD_READING = ['CECILL-1.1', 'CECILL-2.0', 'CECILL-2.1'];

describe('starter lists', () => {
  it('are valid v8 profiles without checks', () => {
    expect(STARTER_LISTS.map((s) => s.id)).toEqual(['shipped', 'hosted']);
    for (const list of STARTER_LISTS) {
      expect(list.profile.schema).toBe(PROFILE_SCHEMA_V8);
      expect(list.profile.checks).toEqual([]);
      expect(validateProfile(JSON.parse(JSON.stringify(list.profile))).ok).toBe(true);
    }
    expect(starterList('shipped').profile.name).toBe('Starter list: shipped software');
    expect(starterList('hosted').profile.name).toBe('Starter list: hosted service');
    expect(starterList('shipped').detail).toBe('Starter list for software you ship. A starting point to edit, not legal advice.');
    expect(starterList('hosted').detail).toBe('Starter list for a hosted service. A starting point to edit, not legal advice.');
  });

  it('give each class its level', () => {
    expect(starterList('shipped').profile.licensePolicy!.classes).toEqual({
      permissive: 'allow',
      'limited-copyleft': 'review',
      copyleft: 'deny',
      restricted: 'deny',
      unclear: 'review',
      none: 'review',
    });
    expect(starterList('hosted').profile.licensePolicy!.classes).toEqual({
      permissive: 'allow',
      'limited-copyleft': 'allow',
      copyleft: 'review',
      restricted: 'deny',
      unclear: 'review',
      none: 'review',
    });
  });

  it.each([
    ['MIT', 'allow', 'allow'],
    ['MPL-2.0', 'review', 'allow'],
    ['LGPL-2.1-only', 'review', 'allow'],
    ['GPL-3.0-only', 'deny', 'review'],
    ['SSPL-1.0', 'deny', 'deny'],
    ['CC-BY-NC-4.0', 'deny', 'deny'],
    ['LicenseRef-acme-x', 'review', 'review'],
    ['MIT License', 'review', 'review'],
    ['NOASSERTION', 'review', 'review'],
    [undefined, 'review', 'review'],
    ['JSON', 'review', 'review'],
    ['AGPL-3.0-only', 'deny', 'deny'],
    ['AGPL-3.0-or-later', 'deny', 'deny'],
    ['AGPL-1.0', 'deny', 'deny'],
    ['OSL-3.0', 'deny', 'deny'],
    ['CPAL-1.0', 'deny', 'deny'],
    ['EUPL-1.0', 'deny', 'review'],
    ['EUPL-1.1', 'review', 'review'],
    ['EUPL-1.2', 'review', 'review'],
    ['APSL-2.0', 'review', 'review'],
    ['CECILL-2.1', 'review', 'review'],
    ['CECILL-C', 'deny', 'review'],
    ['OFL-1.1', 'review', 'allow'],
    ['OFL-1.1-RFN', 'review', 'allow'],
    ['Sendmail', 'review', 'allow'],
    ['Latex2e', 'review', 'allow'],
    // A rule for an identifier holds with an exception too; without a rule the class of the licence decides.
    ['AGPL-3.0-only WITH Classpath-exception-2.0', 'review', 'deny'],
    ['GPL-2.0-only WITH Classpath-exception-2.0', 'review', 'allow'],
    ['GPL-3.0-only WITH LLVM-exception', 'deny', 'review'],
    ['SSPL-1.0 WITH LLVM-exception', 'deny', 'deny'],
    ['MIT OR AGPL-3.0-only', 'allow', 'allow'],
    ['MIT AND EUPL-1.2', 'review', 'review'],
  ])('%s: shipped %s, hosted %s', (expression, shipped, hosted) => {
    expect(level('shipped', expression)).toBe(shipped);
    expect(level('hosted', expression)).toBe(hosted);
  });

  it('never let a licence with a network or deployment clause pass for a hosted service', () => {
    for (const [id, cls] of Object.entries(NETWORK_CLAUSE)) {
      expect(LISTED, id).toContain(id);
      expect(classOf(id), id).toBe(cls);
      // One step stricter than the class: copyleft is looked at first, limited copyleft is reviewed.
      expect(level('hosted', id), id).toBe(cls === 'copyleft' ? 'deny' : 'review');
      expect(level('shipped', id), id).toBe(cls === 'copyleft' ? 'deny' : 'review');
    }
    for (const id of STEWARD_READING) {
      expect(classOf(id), id).toBe('limited-copyleft');
      expect(level('hosted', id), id).toBe('review');
    }
    // The restricted class already denies the licences that name a service or count internal use.
    for (const id of ['SSPL-1.0', 'Watcom-1.0', 'Elastic-2.0', 'BUSL-1.1']) expect(level('hosted', id), id).toBe('deny');
  });

  it('reach exactly these identifiers of the SPDX list with their single entries', () => {
    expect(LISTED).toHaveLength(LICENSE_CLASS_COUNT);
    expect(Object.fromEntries(entries('shipped').map(([key]) => [key, reached(key)]))).toEqual({
      JSON: ['JSON'],
      'OFL-*': ['OFL-1.0', 'OFL-1.0-RFN', 'OFL-1.0-no-RFN', 'OFL-1.1', 'OFL-1.1-RFN', 'OFL-1.1-no-RFN'],
      Sendmail: ['Sendmail'],
      'Sendmail-Open-Source-1.1': ['Sendmail-Open-Source-1.1'],
      Latex2e: ['Latex2e'],
      'Latex2e-translated-notice': ['Latex2e-translated-notice'],
      Abstyles: ['Abstyles'],
      'CERN-OHL-1.1': ['CERN-OHL-1.1'],
      'CERN-OHL-1.2': ['CERN-OHL-1.2'],
    });
    expect(Object.fromEntries(entries('hosted').map(([key]) => [key, reached(key)]))).toEqual({
      'AGPL-*': ['AGPL-1.0', 'AGPL-1.0-only', 'AGPL-1.0-or-later', 'AGPL-3.0', 'AGPL-3.0-only', 'AGPL-3.0-or-later'],
      'OSL-*': ['OSL-1.0', 'OSL-1.1', 'OSL-2.0', 'OSL-2.1', 'OSL-3.0'],
      'NPOSL-3.0': ['NPOSL-3.0'],
      'CPAL-1.0': ['CPAL-1.0'],
      'TGPPL-1.0': ['TGPPL-1.0'],
      'CAL-1.0': ['CAL-1.0'],
      'Parity-*': ['Parity-6.0.0', 'Parity-7.0.0'],
      'EUPL-1.1': ['EUPL-1.1'],
      'EUPL-1.2': ['EUPL-1.2'],
      'APSL-*': ['APSL-1.0', 'APSL-1.1', 'APSL-1.2', 'APSL-2.0'],
      'RPSL-1.0': ['RPSL-1.0'],
      'RPL-*': ['RPL-1.1', 'RPL-1.5'],
      'UCL-1.0': ['UCL-1.0'],
      'CAL-1.0-Combined-Work-Exception': ['CAL-1.0-Combined-Work-Exception'],
      'CECILL-1.1': ['CECILL-1.1'],
      'CECILL-2.0': ['CECILL-2.0'],
      'CECILL-2.1': ['CECILL-2.1'],
      JSON: ['JSON'],
    });
    // Every identifier with a clause is reached, and the entries reach nothing else but CeCILL and JSON.
    const hosted = entries('hosted').flatMap(([key]) => reached(key));
    expect([...hosted].sort()).toEqual([...Object.keys(NETWORK_CLAUSE), ...STEWARD_READING, 'JSON'].sort());
  });

  it('only add to what gets a look: no entry allows, and none repeats its class', () => {
    for (const list of ['shipped', 'hosted'] as const) {
      for (const [key, value] of entries(list)) {
        expect(value.level, key).not.toBe('allow');
        const changed = reached(key).filter((id) => classLevel(list, id) !== value.level);
        // One identifier of a prefix may sit where its class puts it anyway: OFL-1.1 is limited copyleft.
        const same = reached(key).filter((id) => classLevel(list, id) === value.level);
        expect(changed.length, `${list} ${key} changes nothing`).toBeGreaterThan(0);
        expect(same, `${list} ${key}`).toEqual(list === 'shipped' && key === 'OFL-*' ? ['OFL-1.1'] : []);
        // Stricter than the class, never milder.
        const rank = { allow: 0, review: 1, deny: 2 } as const;
        for (const id of changed) expect(rank[value.level], `${list} ${key} ${id}`).toBeGreaterThan(rank[classLevel(list, id)]);
      }
    }
  });

  it('say in a note what each entry rests on, in plain characters', () => {
    for (const list of ['shipped', 'hosted'] as const) {
      for (const [key, value] of entries(list)) {
        expect(value.note.length, key).toBeGreaterThan(20);
        expect(value.note.length, key).toBeLessThanOrEqual(200);
        expect(value.note, key).toMatch(/^[\x20-\x7e]+$/);
        expect(value.note, key).toMatch(/[Ss]ection|[Cc]lause|[Aa]rticle|[Cc]ondition|text|notice/);
      }
    }
  });

  it('sort the whole SPDX list like this', () => {
    const count = (list: ListId) => {
      const totals = { allow: 0, review: 0, deny: 0 };
      for (const id of LISTED) totals[level(list, id)]++;
      return totals;
    };
    const byClass: Partial<Record<LicenseClass, number>> = {};
    for (const id of LISTED) byClass[classOf(id)] = (byClass[classOf(id)] ?? 0) + 1;
    expect(byClass).toEqual({ permissive: 452, 'limited-copyleft': 140, copyleft: 65, restricted: 62, unclear: 2 });
    // Shipped: its entries move 13 identifiers from allow to review.
    expect(count('shipped')).toEqual({ allow: 452 - 13, review: 140 + 2 + 13, deny: 65 + 62 });
    // Hosted: 17 identifiers from review to deny, 14 of limited copyleft and JSON from allow to review.
    expect(count('hosted')).toEqual({ allow: 452 + 140 - 14 - 1, review: 65 + 2 - 17 + 14 + 1, deny: 62 + 17 });
  });

  it('save as a file the import accepts, under a name of their own', () => {
    for (const list of ['shipped', 'hosted'] as const) {
      const text = starterListFile(list);
      const result = validateProfile(JSON.parse(text));
      expect(result.ok).toBe(true);
      if (!result.ok) return;
      expect(result.profile.name).toBe(list === 'hosted' ? 'Licence policy for a hosted service' : 'Licence policy for shipped software');
      expect(result.profile.licensePolicy).toEqual(starterList(list).profile.licensePolicy);
      expect(text.endsWith('\n')).toBe(true);
      expect(new TextEncoder().encode(text).length).toBeLessThan(64 * 1024);
    }
  });
});
