import { parse } from 'yaml';
import { describe, expect, it } from 'vitest';
import { loadFixture } from '../test-fixtures';
import { MAX_YAML_ALIASES, parseYaml } from './yaml';

describe('parseYaml', () => {
  it('reads what the library reads', () => {
    for (const text of [loadFixture('minimal.spdx.yaml'), 'a: 1\nb: [x, {c: ~}]\n"d e": |\n  text\n  more\n', 'base: &b {x: 1}\nuse: *b\n', '- 1\n- "2"\n', '']) {
      expect(parseYaml(text)).toEqual(parse(text));
    }
  });

  it('refuses a repeated key at any depth, and names it with its line', () => {
    expect(() => parseYaml('packages:\n  - name: a\n    licenseConcluded: GPL-3.0-only\n    licenseConcluded: MIT\n')).toThrow('Map keys must be unique: "licenseConcluded" (line 4)');
    expect(() => parseYaml('a: 1\n"a": 2\n')).toThrow('Map keys must be unique');
    expect(parseYaml('a: {x: 1}\nb: {x: 1}\n')).toEqual({ a: { x: 1 }, b: { x: 1 } });
  });

  it('refuses broken YAML and says where', () => {
    expect(() => parseYaml('a: 1\nb: [1, 2\nc: 3\n')).toThrow(/line \d+/);
    expect(() => parseYaml('a: 1\n---\nb: 2\n')).toThrow();
  });

  it('keeps a key named __proto__ a key', () => {
    const value = parseYaml('__proto__: {polluted: true}\n') as Record<string, unknown>;
    expect(Object.hasOwn(value, '__proto__')).toBe(true);
    expect(({} as { polluted?: boolean }).polluted).toBeUndefined();
  });

  it('bounds the number of aliases', () => {
    const pairs = (n: number) => Array.from({ length: n }, (_, i) => `a${i}: &x${i} ${i}\nb${i}: *x${i}\n`).join('');
    expect((parseYaml(pairs(MAX_YAML_ALIASES)) as Record<string, number>).b999).toBe(999);
    expect(() => parseYaml(pairs(MAX_YAML_ALIASES + 1))).toThrow('more than 1000 YAML aliases');
  });

  it('takes a map of many keys in one pass', { timeout: 30_000 }, () => {
    const keys = 60_000;
    const value = parseYaml(Array.from({ length: keys }, (_, i) => `k${i}: 1`).join('\n')) as Record<string, number>;
    expect(Object.keys(value)).toHaveLength(keys);
  });
});
