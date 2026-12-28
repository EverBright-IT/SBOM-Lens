import { describe, expect, it } from 'vitest';
import { csvCell } from './csv';

/**
 * Pinned: a cell a spreadsheet would read as a formula becomes text through
 * a leading single quote, npm scopes keep their name, everything else comes
 * out as before, and separators inside a value cannot start a new cell.
 */

describe('csvCell', () => {
  it('turns the OWASP formula starts into text', () => {
    expect(csvCell('=1+1')).toBe("'=1+1");
    expect(csvCell('+1+1')).toBe("'+1+1");
    expect(csvCell('-2+3')).toBe("'-2+3");
    expect(csvCell('@SUM(A1:A2)')).toBe("'@SUM(A1:A2)");
    expect(csvCell("=cmd|' /C calc'!A0")).toBe("'=cmd|' /C calc'!A0");
    // Spreadsheets may skip a leading tab or line break, or split there: the
    // quote stands before it and before the formula.
    expect(csvCell('\t=1+1')).toBe(`"'\t'=1+1"`);
    expect(csvCell('\r=1+1')).toBe(`"'\r'=1+1"`);
    expect(csvCell('\n=1+1')).toBe(`"'\n'=1+1"`);
    // Full-width = + - @
    for (const start of ['＝', '＋', '－', '＠']) {
      expect(csvCell(`${start}1+1`)).toBe(`'${start}1+1`);
    }
  });

  it('guards first and quotes after, so the quote mark ends up inside the cell', () => {
    expect(csvCell('=HYPERLINK("http://example.org/?"&A1,"click")')).toBe(
      `"'=HYPERLINK(""http://example.org/?""&A1,""click"")"`,
    );
  });

  it('keeps npm scopes, whatever their case', () => {
    expect(csvCell('@types/node')).toBe('@types/node');
    expect(csvCell('@babel/plugin-transform-runtime')).toBe('@babel/plugin-transform-runtime');
    expect(csvCell('@Azure/core-auth')).toBe('@Azure/core-auth');
    expect(csvCell('@socket.io/component-emitter')).toBe('@socket.io/component-emitter');
    expect(csvCell('@types/lodash.merge')).toBe('@types/lodash.merge');
  });

  it('quotes a scope whose parts a spreadsheet reads as a cell reference or a number', () => {
    // `@a1/b1` is a valid npm name and, opened in a spreadsheet, divides two cells.
    for (const value of [
      '@A1/B1',
      '@a1/b1',
      '@A1-B2.5/C1',
      '@a1-b2.5/c1',
      '@A1/B1.C1',
      '@a1/b1.c1',
      '@XFD1048576/a',
      '@r1c1/x',
      '@x/rc',
      '@x/1',
      '@1/x',
      '@x/y.1e5',
      '@babel/preset-es2015',
      '@aws-sdk/client-s3',
      '@true/true',
      '@false/x',
      '@x/TRUE',
    ]) {
      expect(csvCell(value), value).toBe(`'${value}`);
    }
  });

  it('does not take a formula for a scope', () => {
    expect(csvCell('@SUM(A1)/2')).toBe("'@SUM(A1)/2");
    expect(csvCell('@a/b|c')).toBe("'@a/b|c");
    expect(csvCell('@a/b/c')).toBe("'@a/b/c");
    expect(csvCell('@-a/b')).toBe("'@-a/b");
    expect(csvCell('@types/')).toBe("'@types/");
    expect(csvCell('@types')).toBe("'@types");
    expect(csvCell('＠types/node')).toBe("'＠types/node");
  });

  it('leaves ordinary values alone', () => {
    for (const value of [
      '',
      'left-pad',
      '1.3.0-rc.1',
      'MIT OR Apache-2.0',
      'pkg:npm/%40types/node@20.11.0',
      'Organization: ACME',
      'SPDXRef-Package-1',
      'a=b',
      "O'Brien",
    ]) {
      expect(csvCell(value)).toBe(value);
    }
  });

  it('quotes quotes, separators and line breaks', () => {
    expect(csvCell('weird, "pkg"')).toBe('"weird, ""pkg"""');
    expect(csvCell('a;b')).toBe('"a;b"');
    expect(csvCell('a\tb')).toBe('"a\tb"');
    expect(csvCell('a\nb')).toBe('"a\nb"');
    expect(csvCell('a\r\nb')).toBe('"a\r\nb"');
  });

  it('keeps a formula behind a comma inside its cell', () => {
    // The files are comma-separated: quotes at the start of a field hold.
    expect(csvCell('x,=1+1')).toBe('"x,=1+1"');
  });

  it('guards every place where a field begins for another list separator', () => {
    // With `;` or a tab as separator the quote stands in the middle of a
    // field and does not hold the cell together.
    expect(csvCell('x;=1+1')).toBe(`"x;'=1+1"`);
    expect(csvCell('x\t=1+1')).toBe(`"x\t'=1+1"`);
    expect(csvCell('x\n=1+1')).toBe(`"x\n'=1+1"`);
    expect(csvCell('x\r\n-1+1')).toBe(`"x\r\n'-1+1"`);
    expect(csvCell("acme;=cmd|'/C calc'!A0;x")).toBe(`"acme;'=cmd|'/C calc'!A0;x"`);
    expect(csvCell('a; @SUM(A1);+1')).toBe(`"a; '@SUM(A1);'+1"`);
    expect(csvCell('=1;=2')).toBe(`"'=1;'=2"`);
    expect(csvCell('x;＝1')).toBe(`"x;'＝1"`);
  });

  it('keeps an npm scope behind a separator, and quotes one that is arithmetic', () => {
    expect(csvCell('left-pad; @types/node; @babel/core')).toBe('"left-pad; @types/node; @babel/core"');
    expect(csvCell('left-pad; @a1/b1')).toBe(`"left-pad; '@a1/b1"`);
    // At commas the list is one cell that starts with an @ and is no scope.
    expect(csvCell('@types/node; @babel/core')).toBe(`"'@types/node; @babel/core"`);
  });

  it('looks behind blanks and control characters a spreadsheet may drop', () => {
    expect(csvCell('\0=5+37')).toBe("'\0=5+37");
    expect(csvCell(' =5+37')).toBe("' =5+37");
    expect(csvCell('\ufeff@SUM(A1)')).toBe("'\ufeff@SUM(A1)");
    expect(csvCell('\u00a0-1')).toBe("'\u00a0-1");
  });

  it('reads a cell of nothing but separators once', () => {
    const cell = csvCell(`x${';\t'.repeat(200_000)}=1`);
    expect(cell.endsWith(`'=1"`)).toBe(true);
  });
});
