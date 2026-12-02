import { describe, expect, it } from 'vitest';
import { loadedFromText } from '../test-fixtures';
import { workspaceOf } from '../test-scale';
import type { VexDocument } from './vex';
import { VEX_MATCH_MAX, matchVex, matchVexWithin } from './vex';

/**
 * matchVexWithin is matchVex with a bound (matches: one statement applying
 * to one element) and a scope (the elements of some documents). The app
 * matches on the UI thread and uses both.
 */

function sbom(name: string, packages: number) {
  const lines = [
    'SPDXVersion: SPDX-2.3',
    'DataLicense: CC0-1.0',
    'SPDXID: SPDXRef-DOCUMENT',
    `DocumentName: ${name}`,
    `DocumentNamespace: https://example.org/spdxdocs/${name}`,
    'Creator: Tool: test',
    'Created: 2026-01-01T00:00:00Z',
  ];
  for (let i = 0; i < packages; i++) {
    lines.push('PackageName: x', `SPDXID: SPDXRef-P${i}`, `PackageVersion: 1.0.${i}`, 'PackageDownloadLocation: NOASSERTION', `ExternalRef: PACKAGE-MANAGER purl pkg:npm/x@1.0.${i}`);
  }
  return loadedFromText(`${name}.spdx`, `${lines.join('\n')}\n`);
}

const vex = (id: string, statements: number): VexDocument => ({
  id,
  fileName: `${id}.openvex.json`,
  format: 'openvex',
  timestamp: '2026-01-01T00:00:00Z',
  diagnostics: [],
  statements: Array.from({ length: statements }, (_, i) => ({
    vulnerability: `CVE-2026-${i}`,
    products: [{ id: 'pkg:npm/x', subcomponents: [] }],
    status: 'affected' as const,
  })),
});

describe('matchVexWithin', () => {
  const a = sbom('a', 10);
  const b = sbom('b', 10);
  const ws = workspaceOf(a, b);
  const docs = [vex('urn:v', 4)];

  it('is matchVex when nothing bounds or scopes it', () => {
    const whole = matchVexWithin(ws, docs);
    expect(whole.findings).toEqual(matchVex(ws, docs));
    expect(whole.capped).toBe(false);
    expect([...whole.spent]).toEqual([
      [a.document.id, 40],
      [b.document.id, 40],
    ]);
  });

  it('stops at the first element that does not fit and gives every element before it all its findings', () => {
    const { findings, spent, capped } = matchVexWithin(ws, docs, { budget: 50 });
    expect(capped).toBe(true);
    // 12 elements of 4 matches fit into 50; the 13th would make 52.
    expect(findings.size).toBe(12);
    for (const list of findings.values()) expect(list).toHaveLength(4);
    expect([...spent]).toEqual([
      [a.document.id, 40],
      [b.document.id, 8],
    ]);
    expect(matchVexWithin(ws, docs, { budget: 80 }).capped).toBe(false);
    expect(matchVexWithin(ws, docs, { budget: 0 })).toMatchObject({ capped: true, findings: { size: 0 } });
  });

  it('matches only the documents it is scoped to', () => {
    const { findings, spent } = matchVexWithin(ws, docs, { documents: new Set([b.document.id]) });
    expect(findings.size).toBe(10);
    expect([...findings.keys()].every((id) => id.startsWith(`${b.document.id}#`))).toBe(true);
    expect([...spent.keys()]).toEqual([b.document.id]);
  });

  it('indexes a list of documents again when it was changed in place', () => {
    const list = [vex('urn:one', 1)];
    expect([...matchVex(ws, list).values()][0]).toHaveLength(1);
    list.push({ ...vex('urn:two', 3), statements: vex('urn:two', 3).statements.map((s) => ({ ...s, vulnerability: `OTHER-${s.vulnerability}` })) });
    expect([...matchVex(ws, list).values()][0]).toHaveLength(4);
  });

  it('bounds the app at a quarter of a million matches', () => {
    expect(VEX_MATCH_MAX).toBe(250_000);
  });
});
