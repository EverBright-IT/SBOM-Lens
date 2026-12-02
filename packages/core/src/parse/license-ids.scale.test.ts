import { describe, expect, it } from 'vitest';
import { timed } from '../test-scale';
import { licenseIdsInExpression } from './spec-lint';

/**
 * licenseIdsInExpression runs on the UI thread for the licence view, the
 * licence facet of the search and every licence check of a profile. Its
 * cost follows the length of the expression, not the square of the number
 * of ids it names.
 */
describe('licenseIdsInExpression at scale', () => {
  it('names 60,000 distinct ids in order without comparing each with all before it', () => {
    const expression = Array.from({ length: 60_000 }, (_, i) => `LicenseRef-a${i}`).join(' AND ');
    const { ms, value } = timed(() => licenseIdsInExpression(expression));
    expect(value).toHaveLength(60_000);
    expect(value[0]).toBe('LicenseRef-a0');
    expect(value[59_999]).toBe('LicenseRef-a59999');
    expect(ms).toBeLessThan(2000);
  });

  it('still names each id once, in the order of first mention', () => {
    expect(licenseIdsInExpression('MIT AND (Apache-2.0 OR MIT+) AND GPL-2.0-only WITH Classpath-exception-2.0 AND Apache-2.0')).toEqual([
      'MIT',
      'Apache-2.0',
      'GPL-2.0-only',
    ]);
    const repeated = Array.from({ length: 30_000 }, (_, i) => (i % 2 === 0 ? 'MIT' : 'Apache-2.0')).join(' OR ');
    expect(licenseIdsInExpression(repeated)).toEqual(['MIT', 'Apache-2.0']);
  });
});
