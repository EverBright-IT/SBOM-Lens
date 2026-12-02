import { describe, expect, it } from 'vitest';
import { saveDialogName } from './fileName';

describe('saveDialogName', () => {
  it.each([
    ['report.md', 'report.md'],
    ['sbom.spdx.json', 'sbom.spdx.json'],
    ['../../.bashrc', 'bashrc'],
    ['.vscode/settings.json', 'settings.json'],
    ['C:\\Users\\x\\run.cmd', 'run.cmd'],
    ['a/b\\c/..\\evil', 'evil'],
    ['name with space (1).json', 'name-with-space--1-.json'],
    ['...hidden', 'hidden'],
    ['--flag.txt', 'flag.txt'],
    ['image:1.0@sha256:abc', 'image-1.0-sha256-abc'],
  ])('reduces %s to %s', (name, expected) => {
    expect(saveDialogName(name, 'document')).toBe(expected);
  });

  it.each(['', '..', '.', '../', 'a/', '///', '\u0000', '....'])('falls back for %j', (name) => {
    expect(saveDialogName(name, 'document')).toBe('document');
  });

  it('keeps a name to a length a file system takes', () => {
    expect(saveDialogName('x'.repeat(5000), 'document')).toHaveLength(200);
  });
});
