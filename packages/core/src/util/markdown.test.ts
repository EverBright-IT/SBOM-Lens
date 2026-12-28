import { describe, expect, it } from 'vitest';
import { markdownText } from './markdown';

describe('markdownText', () => {
  it('folds line breaks and escapes what opens inline structure', () => {
    expect(markdownText('a\n\n| b |')).toBe('a \\| b \\|');
    expect(markdownText('<img src=x onerror=y>')).toBe('\\<img src=x onerror=y\\>');
    expect(markdownText('[x](javascript:alert(1)) `code` *em* _em_ ~s~ &amp; !')).toBe(
      '\\[x\\](javascript:alert(1)) \\`code\\` \\*em\\* \\_em\\_ \\~s\\~ \\&amp; \\!',
    );
    expect(markdownText('see www.example.org')).toBe('see www\\.example.org');
    expect(markdownText('$x$')).toBe('\\$x\\$');
  });

  it('escapes a colon only where it can start an autolink', () => {
    expect(markdownText('https://example.org and ftp://x')).toBe('https\\://example.org and ftp\\://x');
    expect(markdownText('mailto:a@example.org, XMPP:b@example.org')).toBe('mailto\\:a@example.org, XMPP\\:b@example.org');
    expect(markdownText('ScanCode category: Copyleft; a:b')).toBe('ScanCode category: Copyleft; a:b');
  });

  it('escapes what opens a block at the start of a list item', () => {
    expect(markdownText('# Verdict')).toBe('\\# Verdict');
    expect(markdownText('- item')).toBe('\\- item');
    expect(markdownText('+ item')).toBe('\\+ item');
    expect(markdownText('12. item')).toBe('12\\. item');
    expect(markdownText('3) item')).toBe('3\\) item');
    expect(markdownText('-')).toBe('-');
    expect(markdownText('#1 of 2')).toBe('#1 of 2');
  });

  it('leaves identifiers and versions readable', () => {
    expect(markdownText('GPL-2.0-only WITH Classpath-exception-2.0')).toBe('GPL-2.0-only WITH Classpath-exception-2.0');
    expect(markdownText('1.2.3-rc.1+build')).toBe('1.2.3-rc.1+build');
  });

  it('stays linear on long runs', { timeout: 30_000 }, () => {
    expect(markdownText(`${' \n'.repeat(500_000)}x${'|'.repeat(500_000)}`)).toHaveLength(1 + 1_000_000);
  });
});
