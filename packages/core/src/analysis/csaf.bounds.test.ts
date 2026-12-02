import { describe, expect, it } from 'vitest';
import { loadedFromText } from '../test-fixtures';
import { timed, workspaceOf } from '../test-scale';
import { CSAF_GROUP_EXPANSION_MAX, CSAF_PRODUCT_HASHES_MAX, parseCsaf } from './csaf';
import { VEX_INDEX_MAX, VEX_MATCH_MAX, matchVex, matchVexWithin } from './vex';

/**
 * What one CSAF document may cost the page, whatever its authors write:
 * a product group named by every flag, remediation and threat of thousands
 * of vulnerabilities, a product listed thousands of times in one status
 * bucket, a product with thousands of file hashes. Each is read once, and
 * where reading would still multiply, a bound stops it and the document
 * says so.
 */

const header = {
  csaf_version: '2.0',
  category: 'csaf_vex',
  title: 'bounds',
  publisher: { category: 'vendor', name: 'Example', namespace: 'https://example.org' },
  tracking: {
    id: 'EX-2',
    version: '1',
    status: 'final',
    initial_release_date: '2026-01-01T00:00:00Z',
    current_release_date: '2026-01-01T00:00:00Z',
    revision_history: [{ number: '1', date: '2026-01-01T00:00:00Z', summary: 'first' }],
  },
};

describe('a product group named from every annotation of every vulnerability', () => {
  /** One group of `members` products, `vulns` vulnerabilities each naming it in a flag, a remediation and a threat. */
  function advisory(members: number, vulns: number, listed: number, duplicates = 1) {
    const ids = Array.from({ length: members }, (_, i) => `P${i}`);
    return {
      document: header,
      product_tree: {
        full_product_names: ids.slice(0, Math.max(listed, 1)).map((id) => ({
          product_id: id,
          name: id,
          product_identification_helper: { purl: `pkg:npm/${id.toLowerCase()}@1.0.0` },
        })),
        // Listing the members more than once must not multiply the work either.
        product_groups: [{ group_id: 'G', product_ids: Array.from({ length: duplicates }, () => ids).flat() }],
      },
      vulnerabilities: Array.from({ length: vulns }, (_, v) => ({
        cve: `CVE-2026-${10000 + v}`,
        product_status: { known_not_affected: ids.slice(0, listed) },
        flags: [{ label: 'component_not_present', group_ids: ['G'] }],
        remediations: [{ category: 'vendor_fix', details: `Fix ${v}`, group_ids: ['G'] }],
        threats: [{ category: 'impact', details: `Impact ${v}`, group_ids: ['G'] }],
      })),
    };
  }

  it('reads the shape of the attack in milliseconds: 3000 vulnerabilities, a group of 50,000 products', () => {
    const input = advisory(50_000, 3000, 2);
    const { ms, value } = timed(() => parseCsaf('groups.json', input));
    expect(ms).toBeLessThan(2000);
    expect(value.statements).toHaveLength(3000);
    expect(value.statements[0]).toMatchObject({
      status: 'not_affected',
      justification: 'component_not_present',
      actionStatement: 'Fix 0',
      impactStatement: 'Impact 0',
    });
    expect(value.statements[0]!.products).toHaveLength(2);
    expect(value.diagnostics.some((d) => d.code === 'CSAF_GROUP_EXPANSION_CAPPED')).toBe(false);
  });

  it('expands a group listed many times over as its distinct members', () => {
    // 80,000 entries for 200 products, named from every annotation of 3000
    // vulnerabilities that list 20 of them.
    const input = advisory(200, 3000, 20, 400);
    const { ms, value } = timed(() => parseCsaf('dups.json', input));
    expect(ms).toBeLessThan(1000);
    expect(value.statements[0]!.products).toHaveLength(20);
    expect(value.statements[0]!.justification).toBe('component_not_present');
  });

  it('stops where every vulnerability lists the whole group, and says so', () => {
    // 400 vulnerabilities that list and name 6000 products: 2.4 million
    // lookups before any assignment. The time here is the statements
    // themselves (2.4 million product references), so the bound is asserted,
    // not a time, and the test gets room for seconds on a slow CI runner.
    const input = advisory(6000, 400, 6000);
    const value = parseCsaf('wide.json', input);
    const capped = value.diagnostics.filter((d) => d.code === 'CSAF_GROUP_EXPANSION_CAPPED');
    expect(capped).toHaveLength(1);
    expect(capped[0]!.message).toContain(CSAF_GROUP_EXPANSION_MAX.toLocaleString('en-US'));
    // Before the bound, every listed product carries the group's annotations.
    expect(value.statements[0]).toMatchObject({ justification: 'component_not_present', actionStatement: 'Fix 0' });
    expect(value.statements[0]!.products).toHaveLength(6000);
  }, 30_000);
});

describe('a product listed over and over, with thousands of file hashes', () => {
  function advisory(listings: number, hashes: number) {
    return {
      document: header,
      product_tree: {
        full_product_names: [
          {
            product_id: 'BIG',
            name: 'big',
            product_identification_helper: {
              hashes: [
                {
                  filename: 'firmware.bin',
                  file_hashes: Array.from({ length: hashes }, (_, i) => ({
                    algorithm: 'sha256',
                    value: i.toString(16).padStart(64, '0'),
                  })),
                },
              ],
            },
          },
        ],
      },
      vulnerabilities: [{ cve: 'CVE-2026-20000', product_status: { known_affected: Array.from({ length: listings }, () => 'BIG') } }],
    };
  }

  const sbom = loadedFromText(
    'one.spdx',
    [
      'SPDXVersion: SPDX-2.3',
      'DataLicense: CC0-1.0',
      'SPDXID: SPDXRef-DOCUMENT',
      'DocumentName: one',
      'DocumentNamespace: https://example.org/spdxdocs/one',
      'Creator: Tool: test',
      'Created: 2026-01-01T00:00:00Z',
      'PackageName: firmware',
      'SPDXID: SPDXRef-FW',
      'PackageDownloadLocation: NOASSERTION',
      `PackageChecksum: SHA256: ${'0'.repeat(64)}`,
      '',
    ].join('\n'),
  );

  it('names the product once and keeps a bounded number of its hashes, saying so', () => {
    const input = advisory(10_000, 10_000);
    const { ms, value } = timed(() => parseCsaf('hashes.json', input));
    expect(ms).toBeLessThan(2000);
    expect(value.statements).toHaveLength(1);
    expect(value.statements[0]!.products).toHaveLength(1);
    expect(value.statements[0]!.products[0]!.hashes).toHaveLength(CSAF_PRODUCT_HASHES_MAX);
    expect(value.diagnostics.some((d) => d.code === 'CSAF_PRODUCT_HASHES_CAPPED')).toBe(true);
  });

  it('matches it in milliseconds, by the hash it still carries', () => {
    const vex = parseCsaf('hashes.json', advisory(10_000, 10_000));
    const ws = workspaceOf(sbom);
    const { ms, value } = timed(() => matchVex(ws, [vex]));
    expect(ms).toBeLessThan(2000);
    expect([...value.values()][0]).toMatchObject([{ vulnerability: 'CVE-2026-20000', status: 'affected', matchedBy: 'hash' }]);
  });
});

describe('the statement index', () => {
  const sbom = loadedFromText(
    'one.spdx',
    [
      'SPDXVersion: SPDX-2.3',
      'DataLicense: CC0-1.0',
      'SPDXID: SPDXRef-DOCUMENT',
      'DocumentName: one',
      'DocumentNamespace: https://example.org/spdxdocs/one',
      'Creator: Tool: test',
      'Created: 2026-01-01T00:00:00Z',
      'PackageName: x',
      'SPDXID: SPDXRef-X',
      'PackageVersion: 1.0.0',
      'PackageDownloadLocation: NOASSERTION',
      'ExternalRef: PACKAGE-MANAGER purl pkg:npm/x@1.0.0',
      '',
    ].join('\n'),
  );

  it('gives one finding for one statement, however often its products repeat it', () => {
    const repeated = {
      id: 'urn:repeat',
      fileName: 'repeat.openvex.json',
      format: 'openvex' as const,
      timestamp: '2026-01-01T00:00:00Z',
      diagnostics: [],
      statements: [
        {
          vulnerability: 'CVE-2026-30000',
          status: 'affected' as const,
          products: Array.from({ length: 50_000 }, () => ({ id: 'pkg:npm/x@1.0.0', subcomponents: [] })),
        },
      ],
    };
    const { ms, value } = timed(() => matchVexWithin(workspaceOf(sbom), [repeated], { budget: VEX_MATCH_MAX }));
    expect(ms).toBeLessThan(2000);
    expect(value.capped).toBe(false);
    expect([...value.findings.values()][0]).toHaveLength(1);
  });

  // The index fills to its bound before it stops: a million entries, seconds
  // on a slow CI runner. The bound is asserted, not a time.
  it('stops filing at its bound and says the overlay is capped', () => {
    const many = {
      id: 'urn:many',
      fileName: 'many.openvex.json',
      format: 'openvex' as const,
      timestamp: '2026-01-01T00:00:00Z',
      diagnostics: [],
      statements: Array.from({ length: VEX_INDEX_MAX / 1000 + 10 }, (_, s) => ({
        vulnerability: `CVE-2026-${40000 + s}`,
        status: 'affected' as const,
        products: Array.from({ length: 1000 }, (_, p) => ({ id: `pkg:npm/other-${p}@1.0.0`, subcomponents: [] })),
      })),
    };
    const value = matchVexWithin(workspaceOf(sbom), [many], { budget: VEX_MATCH_MAX });
    expect(value.capped).toBe(true);
  }, 30_000);
});
