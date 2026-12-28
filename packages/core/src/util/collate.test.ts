import { describe, expect, it } from 'vitest';
import { collatable, collateBy, compareText } from './collate';

/**
 * Sorting text a document supplied. A locale's order costs a multiple of the
 * length once a name carries a long run of combining marks, so runs are
 * shortened before they are compared. The tests check the bound, not a time.
 */

const mark = '\u0f71';

describe('collatable', () => {
  it('leaves ordinary names alone, combining marks of real scripts included', () => {
    for (const name of ['openssl', 'Zoe\u0308', 'e\u0301tude', '\u0e19\u0e49\u0e33', '\u092a\u094d\u0930\u094b\u0917\u094d\u0930\u093e\u092e', 'a' + mark.repeat(8), '']) {
      expect(collatable(name), JSON.stringify(name)).toBe(name);
    }
  });

  it('shortens every longer run to its first eight marks', () => {
    expect(collatable('a' + mark.repeat(9) + 'b')).toBe('a' + mark.repeat(8) + 'b');
    expect(collatable('a' + mark.repeat(5000) + 'b' + '\u0301'.repeat(5000))).toBe('a' + mark.repeat(8) + 'b' + '\u0301'.repeat(8));
    expect(collatable('x'.repeat(10) + mark.repeat(100_000))).toHaveLength(18);
  });
});

describe('compareText', () => {
  it('orders as the English collation does, then by code units', () => {
    expect(['b', 'a', 'B', 'A', '\u00e4'].sort(compareText)).toEqual(['a', 'A', '\u00e4', 'b', 'B']);
    expect(compareText('a', 'a')).toBe(0);
  });

  it('still tells names apart that differ only past the marks it compares', () => {
    const one = 'a' + mark.repeat(20) + '\u0301';
    const two = 'a' + mark.repeat(20) + '\u0302';
    expect(compareText(one, two)).toBeLessThan(0);
    expect(compareText(two, one)).toBeGreaterThan(0);
  });
});

describe('collateBy', () => {
  it('takes the options of a collator', () => {
    const byVersion = collateBy({ numeric: true });
    expect(['1.10', '1.9', '1.2'].sort(byVersion)).toEqual(['1.2', '1.9', '1.10']);
    expect(collateBy({ sensitivity: 'base' })('Alpha', 'alpha')).toBe(0);
  });
});
