import type { LoadedDocument, VexDocument, VexFinding } from '@sbomlens/core';
import { buildIndexes, matchVex, parseDocument } from '@sbomlens/core';
import { beforeEach, describe, expect, it } from 'vitest';
import { VEX_CAPPED_NOTE, useAppStore } from './store';

/**
 * The VEX overlay is matched on the UI thread whenever documents come or go.
 * Its work is bounded (statement-to-package matches, not packages times
 * statements), the bound is visible, and adding an SBOM matches only the
 * new documents.
 */

function sbom(name: string, packages: number, purlName = 'x'): LoadedDocument {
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
    lines.push(
      `PackageName: ${purlName}`,
      `SPDXID: SPDXRef-P${i}`,
      `PackageVersion: 1.0.${i}`,
      'PackageDownloadLocation: NOASSERTION',
      `ExternalRef: PACKAGE-MANAGER purl pkg:npm/${purlName}@1.0.${i}`,
    );
  }
  const text = `${lines.join('\n')}\n`;
  const sha1 = name.padEnd(40, '0');
  const { document } = parseDocument({ fileName: `${name}.spdx`, text, sha1, byteSize: text.length });
  if (!document) throw new Error('fixture did not parse');
  return { document, indexes: buildIndexes(document), source: { fileName: `${name}.spdx`, byteSize: text.length, sha1, text } };
}

/** `statements` versionless statements about pkg:npm/<name>, one vulnerability each unless `same`. */
function vex(id: string, statements: number, options: { name?: string; same?: boolean } = {}): VexDocument {
  return {
    id,
    fileName: `${id}.openvex.json`,
    format: 'openvex',
    timestamp: '2026-01-01T00:00:00Z',
    diagnostics: [],
    statements: Array.from({ length: statements }, (_, i) => ({
      vulnerability: options.same ? 'CVE-2026-0001' : `CVE-2026-${i}`,
      products: [{ id: `pkg:npm/${options.name ?? 'x'}`, subcomponents: [] }],
      status: 'affected' as const,
    })),
  };
}

const total = (findings: ReadonlyMap<string, VexFinding[]>) => {
  let sum = 0;
  for (const list of findings.values()) sum += list.length;
  return sum;
};

describe('VEX overlay in the store', () => {
  beforeEach(() => useAppStore.getState().actions.clearAll());
  const state = () => useAppStore.getState();

  it('stops at 250,000 matches and says so: 2000 packages and 2000 statements about them', () => {
    state().actions.addLoadedBatch([sbom('a', 2000)]);
    const started = performance.now();
    state().actions.addVexDocument(vex('urn:v', 2000));
    const elapsed = performance.now() - started;
    expect(total(state().vex.findings)).toBeLessThanOrEqual(250_000);
    expect(state().vex.capped).toBe(true);
    // A package the overlay reached carries all its statements, never a part of them.
    for (const list of state().vex.findings.values()) expect(list).toHaveLength(2000);
    expect(elapsed).toBeLessThan(5000);
    expect(VEX_CAPPED_NOTE).toContain('250,000');
  });

  it('counts the work, not the findings: 20,000 statements about one vulnerability', () => {
    state().actions.addLoadedBatch([sbom('a', 2000)]);
    const started = performance.now();
    state().actions.addVexDocument(vex('urn:v', 20_000, { same: true }));
    expect(performance.now() - started).toBeLessThan(5000);
    expect(state().vex.capped).toBe(true);
    expect(state().vex.findings.size).toBeLessThanOrEqual(13);
  });

  it('leaves an overlay below the cap complete and unmarked', () => {
    state().actions.addLoadedBatch([sbom('a', 50)]);
    state().actions.addVexDocument(vex('urn:v', 20));
    expect(state().vex.capped).toBe(false);
    expect(total(state().vex.findings)).toBe(50 * 20);
    expect(state().vex.findings).toEqual(matchVex(state().ws, state().vex.documents));
  });

  it('matches only the new documents when an SBOM is added, with the same result as a full match', () => {
    state().actions.addLoadedBatch([sbom('a', 30)]);
    state().actions.addVexDocuments([vex('urn:v', 10), vex('urn:other', 5, { name: 'y' })]);
    const before = state().vex.findings;
    const first = [...before.values()][0];

    state().actions.addLoadedBatch([sbom('b', 40), sbom('c', 7, 'y')]);
    const after = state().vex.findings;
    expect(after).toEqual(matchVex(state().ws, state().vex.documents));
    expect(total(after)).toBe(30 * 10 + 40 * 10 + 7 * 5);
    // What was matched before was not matched again.
    expect([...after.values()][0]).toBe(first);

    state().actions.removeDocs([state().ws.order[0]!]);
    expect(state().vex.findings).toEqual(matchVex(state().ws, state().vex.documents));
    expect(total(state().vex.findings)).toBe(40 * 10 + 7 * 5);
    expect(state().vex.capped).toBe(false);
  });

  it('reaches further again once documents leave a capped overlay', () => {
    state().actions.addLoadedBatch([sbom('a', 200), sbom('b', 200)]);
    state().actions.addVexDocument(vex('urn:v', 1000));
    expect(state().vex.capped).toBe(true); // 400,000 matches asked for
    const reachedB = () => [...state().vex.findings.keys()].filter((id) => id.includes('/b#')).length;
    expect(reachedB()).toBe(50);
    // A later SBOM comes after the cap in workspace order: nothing to match for it.
    state().actions.addLoadedBatch([sbom('c', 10)]);
    expect(state().vex.capped).toBe(true);
    expect([...state().vex.findings.keys()].some((id) => id.includes('/c#'))).toBe(false);

    state().actions.removeDocs([state().ws.order[0]!]);
    expect(state().vex.capped).toBe(false);
    expect(reachedB()).toBe(200);
    expect(state().vex.findings).toEqual(matchVex(state().ws, state().vex.documents));
  });
});
