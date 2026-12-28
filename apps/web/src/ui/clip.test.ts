import { describe, expect, it } from 'vitest';
import { DETAIL_LIST_CAP, LINE_TEXT_MAX, TITLE_TEXT_MAX, clip, clipTitle, moreThan } from './clip';

describe('clip', () => {
  it('leaves what fits alone and cuts the rest to a fixed length', () => {
    expect(clip('openssl')).toBe('openssl');
    expect(clip('x'.repeat(LINE_TEXT_MAX))).toHaveLength(LINE_TEXT_MAX);
    expect(clip('x'.repeat(5_000_000))).toBe(`${'x'.repeat(LINE_TEXT_MAX)}...`);
    expect(clip('abcdef', 3)).toBe('abc...');
    expect(clipTitle('x'.repeat(5_000_000))).toHaveLength(TITLE_TEXT_MAX + 3);
  });

  it('says how much of a list is left out', () => {
    expect(moreThan(DETAIL_LIST_CAP, DETAIL_LIST_CAP)).toBeUndefined();
    expect(moreThan(500, 288_229)).toBe('and 287,729 more');
  });
});
