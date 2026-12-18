import { describe, expect, it } from 'vitest';
import { groupProperties } from './properties';

/** Properties grouped for display: by the namespace before the first colon, in order of appearance, bounded. */

const p = (name: string, value = 'v') => ({ name, value });

describe('groupProperties', () => {
  it('groups by the first segment of the name, in order of first appearance, duplicates kept', () => {
    const { groups, shown, total } = groupProperties([
      p('sovbom:type', 'iaas'),
      p('cdx:npm:package:path'),
      p('sovbom:jurisdiction', 'AT'),
      p('plain'),
      p('sovbom:type', 'platform'),
    ]);
    expect(groups.map((g) => [g.namespace, g.properties.map((x) => x.value)])).toEqual([
      ['sovbom', ['iaas', 'AT', 'platform']],
      ['cdx', ['v']],
      ['', ['v']],
    ]);
    expect({ shown, total }).toEqual({ shown: 5, total: 5 });
  });

  it('treats a leading colon as no namespace', () => {
    expect(groupProperties([p(':odd')]).groups[0]!.namespace).toBe('');
  });

  it('shows at most the bound and counts the rest', () => {
    const many = Array.from({ length: 10 }, (_, i) => p(`ns${i % 2}:p${i}`));
    const { groups, shown, total } = groupProperties(many, 4);
    expect(shown).toBe(4);
    expect(total).toBe(10);
    expect(groups.reduce((n, g) => n + g.properties.length, 0)).toBe(4);
  });
});
