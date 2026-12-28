import { describe, expect, it } from 'vitest';
import { compileLicensePolicy, evaluateLicensePolicy } from '../analysis/license-expression';
import { loadFixture } from '../test-fixtures';
import type { LicensePolicy, LicensePolicyLevel } from './model';
import { PROFILE_SCHEMA_V7, PROFILE_SCHEMA_V8 } from './model';
import { validateProfile } from './validate';

/**
 * Schema v8: the licence policy. A profile carries checks, a policy, or
 * both; with a policy its checks may be absent or empty. The policy decides
 * per class and per identifier; whatever it does not name is `review`, never
 * allowed. Validation is fail-closed like every profile key: an unknown key,
 * class or level rejects the whole profile.
 */

const ACME = JSON.parse(loadFixture('licenses/acme-licence-policy.json')) as Record<string, unknown>;
const errorsOf = (raw: unknown) => {
  const result = validateProfile(raw);
  return result.ok ? [] : result.errors;
};
const withPolicy = (licensePolicy: unknown, extra: Record<string, unknown> = {}) => ({
  schema: PROFILE_SCHEMA_V8,
  name: 'policy test',
  licensePolicy,
  ...extra,
});
const policyOf = (licensePolicy: LicensePolicy) => {
  const result = validateProfile(withPolicy(licensePolicy));
  if (!result.ok) throw new Error(result.errors.join('; '));
  return compileLicensePolicy(result.profile.licensePolicy!);
};
const level = (licensePolicy: LicensePolicy, expression: string | undefined, spdx3 = false) =>
  evaluateLicensePolicy(expression, { spdx3 }, policyOf(licensePolicy)).level;

describe('profile schema v8: validation', () => {
  it('accepts the policy of the plan, without checks, and keeps it as written', () => {
    const result = validateProfile(ACME);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.profile.checks).toEqual([]);
    expect(result.profile.licensePolicy).toEqual(ACME.licensePolicy);
    expect(JSON.parse(JSON.stringify(result.profile))).toMatchObject({ schema: PROFILE_SCHEMA_V8, licensePolicy: ACME.licensePolicy });
  });

  it('accepts checks and a policy together, and an empty list of checks next to a policy', () => {
    expect(errorsOf(withPolicy({ classes: { copyleft: 'deny' } }, { checks: [{ type: 'package-coverage', field: 'version' }] }))).toEqual([]);
    expect(errorsOf(withPolicy({ classes: { copyleft: 'deny' } }, { checks: [] }))).toEqual([]);
    expect(errorsOf(withPolicy({}))).toEqual([]);
  });

  it('still wants checks from a profile without a policy, in v8 too', () => {
    expect(errorsOf({ schema: PROFILE_SCHEMA_V8, name: 'no policy' })).toContain('"checks" must be a non-empty array');
    expect(errorsOf(withPolicy({}, { checks: 'all' }))).toContain('"checks" must be an array');
  });

  it('refuses a policy below v8, and the next schema id', () => {
    expect(errorsOf({ ...ACME, schema: PROFILE_SCHEMA_V7 }).join(' ')).toContain('"licensePolicy" requires schema "sbomlens-profile/v8"');
    expect(errorsOf({ ...ACME, schema: 'sbomlens-profile/v9' }).join(' ')).toContain('unsupported profile schema');
  });

  it.each([
    [[], '"licensePolicy" must be an object'],
    [{ classes: {}, rules: {} }, '"licensePolicy": unknown key "rules"'],
    [{ classes: { gpl: 'deny' } }, '"licensePolicy.classes": unknown class "gpl" (the classes are permissive, limited-copyleft, copyleft, restricted, unclear, none)'],
    [{ classes: { copyleft: 'forbid' } }, '"licensePolicy.classes.copyleft" must be "allow", "review" or "deny"'],
    [{ classes: [] }, '"licensePolicy.classes" must be an object'],
    [{ licenses: { MIT: 'ok' } }, '"licensePolicy.licenses.MIT" must be "allow", "review" or "deny", or an object with "level" and "note"'],
    [{ licenses: { MIT: { level: 'allow', why: 'x' } } }, '"licensePolicy.licenses.MIT": unknown key "why"'],
    [{ licenses: { MIT: { level: 'allow', note: 'x'.repeat(201) } } }, '"licensePolicy.licenses.MIT": "note" must be a non-empty string of at most 200 characters'],
    [{ licenses: { MIT: { note: 'no level' } } }, '"licensePolicy.licenses.MIT" must be "allow", "review" or "deny", or an object with "level" and "note"'],
  ])('refuses %j', (licensePolicy, message) => {
    expect(errorsOf(withPolicy(licensePolicy))).toContain(message);
  });

  it.each(['GP*', '*', 'A*B', 'MIT OR Apache-2.0', 'MIT WITH', 'NOASSERTION', 'NONE', 'and', 'acme_licence', 'MIT WITH (Classpath-exception-2.0)'])(
    'refuses the key %j',
    (key) => {
      expect(errorsOf(withPolicy({ licenses: { [key]: 'allow' } })).join(' ')).toContain('is not an identifier, an identifier WITH an exception, or a prefix');
    },
  );

  it('refuses two keys that name the same identifier', () => {
    expect(errorsOf(withPolicy({ licenses: { MIT: 'allow', mit: 'deny' } })).join(' ')).toContain('"mit" names the same as "MIT"');
    expect(errorsOf(withPolicy({ licenses: { 'GPL-2.0+': 'allow', 'GPL-2.0': 'deny' } })).join(' ')).toContain('names the same as');
  });

  it('holds at most 2,000 entries and reports the first errors of a long list only', () => {
    const many = (count: number, value: unknown) => Object.fromEntries(Array.from({ length: count }, (_, i) => [`LicenseRef-a${i}`, value]));
    expect(errorsOf(withPolicy({ licenses: many(2000, 'allow') }))).toEqual([]);
    expect(errorsOf(withPolicy({ licenses: many(2001, 'allow') }))).toContain('"licensePolicy.licenses" holds more than 2000 entries');
    const errors = errorsOf(withPolicy({ licenses: many(500, 'maybe') }));
    expect(errors.length).toBeLessThanOrEqual(21);
    expect(errors.at(-1)).toBe('"licensePolicy.licenses": 480 more entries are invalid');
  });

  it('bounds the length of a key and keeps it without surplus blanks', () => {
    const padded = validateProfile({ schema: 'sbomlens-profile/v8', name: 'p', licensePolicy: { licenses: { ['MIT' + ' '.repeat(65_000)]: 'allow' } } });
    expect(padded.ok).toBe(false);
    if (!padded.ok) expect(padded.errors[0]!.length).toBeLessThan(200);
    const spaced = validateProfile({ schema: 'sbomlens-profile/v8', name: 'p', licensePolicy: { licenses: { '  GPL-2.0-only   WITH  Classpath-exception-2.0 ': 'allow' } } });
    expect(spaced.ok && Object.keys(spaced.profile.licensePolicy!.licenses!)).toEqual(['GPL-2.0-only WITH Classpath-exception-2.0']);
  });

  it('says how the policy is spelled instead of loading a profile without it', () => {
    const result = validateProfile({ schema: 'sbomlens-profile/v8', name: 'p', checks: [{ id: 'a', label: 'A', type: 'document-field', field: 'created' }], licencePolicy: { classes: { copyleft: 'deny' } } });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.errors).toContain('"licencePolicy" is no key of a profile: the policy is spelled "licensePolicy"');
  });

  it('reads only the keys the policy states, never inherited ones', () => {
    const result = validateProfile(withPolicy(JSON.parse('{"licenses":{"constructor":"deny","toString":"allow"}}')));
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const policy = compileLicensePolicy(result.profile.licensePolicy!);
    expect(evaluateLicensePolicy('constructor', {}, policy).level).toBe('deny');
    expect(evaluateLicensePolicy('valueOf', {}, policy).level).toBe('review');
    expect(validateProfile(withPolicy(JSON.parse('{"__proto__":{"classes":{}}}'))).ok).toBe(false);
  });
});

describe('profile schema v8: evaluation', () => {
  const acme = ACME.licensePolicy as LicensePolicy;

  it('decides by class, by identifier, by pair and by prefix, and reviews the rest', () => {
    expect(level(acme, 'MIT')).toBe('allow');
    expect(level(acme, 'LGPL-2.1-only')).toBe('review');
    expect(level(acme, 'GPL-3.0-only')).toBe('deny');
    expect(level(acme, 'SSPL-1.0')).toBe('deny');
    expect(level(acme, 'MPL-2.0')).toBe('allow');
    expect(level(acme, 'GPL-2.0-only WITH Classpath-exception-2.0')).toBe('allow');
    expect(level(acme, 'LicenseRef-acme-proprietary')).toBe('allow');
    // Not named, so review: neither the class unclear nor this reference is in the policy.
    expect(level(acme, 'LicenseRef-ecme-x')).toBe('review');
    expect(level(acme, 'MIT License')).toBe('review');
    expect(level(acme, 'NOASSERTION')).toBe('review');
    expect(level(acme, undefined)).toBe('review');
  });

  it('names the rule that decided, with its note', () => {
    const policy = policyOf(acme);
    expect(evaluateLicensePolicy('MPL-2.0', {}, policy).decision).toEqual({
      level: 'allow',
      source: 'license',
      key: 'MPL-2.0',
      note: 'Cleared for unmodified use',
    });
    expect(evaluateLicensePolicy('GPL-3.0-only', {}, policy).decision).toEqual({ level: 'deny', source: 'class', key: 'copyleft' });
    expect(evaluateLicensePolicy('LicenseRef-acme-x', {}, policy).decision).toMatchObject({ source: 'prefix', key: 'LicenseRef-acme-*' });
    expect(evaluateLicensePolicy('LicenseRef-ecme-x', {}, policy).decision).toEqual({ level: 'review', source: 'default', key: 'unclear' });
    expect(evaluateLicensePolicy('GPL-2.0-only WITH Classpath-exception-2.0', {}, policy).decision).toMatchObject({ source: 'pair' });
  });

  it('prefers the pair over the identifier, the identifier over the prefix, the longest prefix over a shorter one', () => {
    const policy: LicensePolicy = {
      licenses: {
        'GPL-2.0-only': 'deny',
        'GPL-2.0-only WITH Classpath-exception-2.0': 'allow',
        'LicenseRef-acme-*': 'allow',
        'LicenseRef-acme-legacy-*': 'deny',
        'LicenseRef-acme-legacy-ok': 'review',
      },
    };
    expect(level(policy, 'GPL-2.0-only WITH Classpath-exception-2.0')).toBe('allow');
    expect(level(policy, 'GPL-2.0-only')).toBe('deny');
    expect(level(policy, 'LicenseRef-acme-new')).toBe('allow');
    expect(level(policy, 'LicenseRef-acme-legacy-old')).toBe('deny');
    expect(level(policy, 'LicenseRef-acme-legacy-ok')).toBe('review');
    // A rule for the identifier holds with an exception too.
    expect(level(policy, 'GPL-2.0-only WITH Linux-syscall-note')).toBe('deny');
  });

  it('matches case-insensitively with the or-later plus stripped', () => {
    expect(level({ licenses: { 'gpl-2.0+': 'allow' } }, 'GPL-2.0')).toBe('allow');
    expect(level({ licenses: { 'GPL-2.0': 'allow' } }, 'gpl-2.0+')).toBe('allow');
    expect(level({ licenses: { 'licenseref-ACME-*': 'allow' } }, 'LicenseRef-acme-x')).toBe('allow');
  });

  it('takes the best level under OR and the worst under AND, whatever the classes', () => {
    const policy: LicensePolicy = { classes: { copyleft: 'allow' }, licenses: { MIT: 'deny' } };
    expect(level(policy, 'MIT OR GPL-3.0-only')).toBe('allow');
    expect(level(policy, 'MIT AND GPL-3.0-only')).toBe('deny');
    expect(level(policy, 'MIT AND (GPL-3.0-only OR LGPL-2.1-only)')).toBe('deny');
    expect(level(policy, 'LGPL-2.1-only OR GPL-3.0-only')).toBe('allow');
  });

  it('holds an exception it does not know at the level of unclear at least, even next to an allowed licence', () => {
    const allowApache: LicensePolicy = { classes: { permissive: 'allow' }, licenses: { 'Apache-2.0': 'allow' } };
    expect(level(allowApache, 'Apache-2.0 WITH AdditionRef-x', true)).toBe('review');
    expect(level(allowApache, 'Apache-2.0 WITH Ecme-exception')).toBe('review');
    expect(level({ ...allowApache, classes: { permissive: 'allow', unclear: 'deny' } }, 'Apache-2.0 WITH AdditionRef-x', true)).toBe('deny');
    expect(level({ ...allowApache, classes: { permissive: 'allow', unclear: 'allow' } }, 'Apache-2.0 WITH AdditionRef-x', true)).toBe('allow');
    // A rule for exactly this pair is the policy's own decision about it.
    expect(level({ licenses: { 'Apache-2.0 WITH AdditionRef-x': 'allow' } }, 'Apache-2.0 WITH AdditionRef-x', true)).toBe('allow');
    expect(evaluateLicensePolicy('Apache-2.0 WITH AdditionRef-x', { spdx3: true }, policyOf(allowApache)).decision).toMatchObject({
      source: 'exception',
      key: 'unclear',
    });
  });

  it('lets a WITH over a group decide when it changes the level of the group', () => {
    const policy = policyOf({ classes: { permissive: 'allow', unclear: 'deny' } });
    const verdict = evaluateLicensePolicy('(MIT OR Apache-2.0) WITH Ecme-exception', {}, policy);
    expect(verdict.level).toBe('deny');
    expect(verdict.decision).toEqual({ level: 'deny', source: 'exception', key: 'unclear' });
    expect(verdict.decisive.map((t) => t.text)).toEqual(['(MIT OR Apache-2.0) WITH Ecme-exception']);
    // Unchanged by the WITH, the group decides: a rule inside it holds through the exception.
    const ruled = evaluateLicensePolicy('(GPL-2.0-only OR MIT) WITH Ecme-exception', {}, policyOf({ classes: { unclear: 'review' }, licenses: { 'GPL-2.0-only': 'deny', MIT: 'deny' } }));
    expect(ruled.level).toBe('deny');
    expect(ruled.decision).toMatchObject({ source: 'license' });
  });

  it('names the deciding terms of the levels, not of the classes', () => {
    const verdict = evaluateLicensePolicy('MIT AND GPL-3.0-only AND LicenseRef-acme-x', {}, policyOf(acme));
    expect(verdict.level).toBe('deny');
    expect(verdict.decisive.map((t) => t.text)).toEqual(['GPL-3.0-only']);
  });

  it('decides a 1 MB expression against 2,000 prefixes in one pass', { timeout: 30_000 }, () => {
    const licenses = Object.fromEntries(
      Array.from({ length: 2000 }, (_, i): [string, LicensePolicyLevel] => [`LicenseRef-p${i}-*`, i % 2 === 0 ? 'allow' : 'deny']),
    );
    const policy = policyOf({ licenses });
    const terms: string[] = [];
    for (let i = 0, length = 0; length < 1_000_000; i++) {
      terms.push(`LicenseRef-p${i % 2000}-${'x'.repeat(i % 50)}`);
      length += terms[terms.length - 1]!.length + 4;
    }
    expect(evaluateLicensePolicy(terms.join(' OR '), {}, policy).level).toBe('allow');
    expect(evaluateLicensePolicy(terms.join(' AND '), {}, policy).level).toBe('deny');
    const long = `LicenseRef-p1-${'y'.repeat(1_000_000)}`;
    expect(evaluateLicensePolicy(long, {}, policy).level).toBe('deny');
  });
});
