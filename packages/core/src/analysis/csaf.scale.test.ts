import { describe, expect, it } from 'vitest';
import { timed } from '../test-scale';
import { CSAF_GROUP_EXPANSION_MAX, parseCsaf } from './csaf';

/**
 * A CSAF document is read on the UI thread. Flags, threats and remediations
 * may name product groups instead of products, and a document can name one
 * large group from every annotation: the reader applies a group once where
 * that changes nothing, and bounds the expansion where it cannot.
 */

interface Shape {
  flags?: number;
  remediations?: number;
  /** none_available remediations that name a group of products the vulnerability does not list. */
  noFix?: number;
}

function csaf(products: number, shape: Shape) {
  const ids = Array.from({ length: products }, (_, i) => `P${i}`);
  return {
    document: {
      csaf_version: '2.0',
      category: 'csaf_vex',
      title: 'scale',
      publisher: { category: 'vendor', name: 'Example', namespace: 'https://example.org' },
      tracking: {
        id: 'EX-1',
        version: '1',
        status: 'final',
        initial_release_date: '2026-01-01T00:00:00Z',
        current_release_date: '2026-01-01T00:00:00Z',
        revision_history: [{ number: '1', date: '2026-01-01T00:00:00Z', summary: 'first' }],
      },
    },
    product_tree: {
      full_product_names: ids.map((id) => ({
        product_id: id,
        name: id,
        product_identification_helper: { purl: `pkg:npm/${id.toLowerCase()}@1.0.0` },
      })),
      product_groups: [
        { group_id: 'ALL', product_ids: ids },
        { group_id: 'ELSEWHERE', product_ids: ids.map((id) => `${id}-elsewhere`) },
      ],
    },
    vulnerabilities: [
      {
        cve: 'CVE-2026-1000',
        product_status: { known_not_affected: shape.flags ? ids : [], known_affected: shape.flags ? [] : ids },
        flags: Array.from({ length: shape.flags ?? 0 }, (_, i) => ({
          label: i === 0 ? 'component_not_present' : 'vulnerable_code_not_present',
          group_ids: ['ALL'],
        })),
        remediations: [
          ...Array.from({ length: shape.remediations ?? 0 }, (_, i) => ({
            category: 'vendor_fix',
            details: `Update to build ${i}`,
            group_ids: ['ALL'],
          })),
          ...Array.from({ length: shape.noFix ?? 0 }, (_, i) => ({
            category: 'none_available',
            details: `Nothing for ${i}`,
            group_ids: ['ELSEWHERE'],
          })),
        ],
      },
    ],
  };
}

describe('CSAF product groups at scale', () => {
  it('applies a group once: 30,000 flags that all name one group of 30,000 products', () => {
    const { ms, value } = timed(() => parseCsaf('flags.json', csaf(30_000, { flags: 30_000 })));
    expect(ms).toBeLessThan(3000);
    // The first flag wins for every product, as before.
    expect(value.statements).toHaveLength(1);
    expect(value.statements[0]).toMatchObject({ status: 'not_affected', justification: 'component_not_present' });
    expect(value.statements[0]!.products).toHaveLength(30_000);
  });

  it('bounds what remediations expand: 6000 remediations that all name one group of 6000 products', () => {
    const { ms, value } = timed(() => parseCsaf('remediations.json', csaf(6000, { remediations: 6000 })));
    expect(ms).toBeLessThan(3000);
    expect(value.statements).toHaveLength(1);
    const [statement] = value.statements;
    expect(statement!.products).toHaveLength(6000);
    // The group is reduced to its 6000 listed members once; what is left of
    // the bound is spent on assignments of 6000 per remediation, the first
    // remediation wins as the action.
    expect(statement!.remediations).toHaveLength(Math.floor((CSAF_GROUP_EXPANSION_MAX - 6000) / 6000));
    expect(statement!.remediations![0]).toEqual({ category: 'vendor_fix', details: 'Update to build 0' });
    expect(statement!.actionStatement).toBe('Update to build 0');
    const capped = value.diagnostics.filter((d) => d.code === 'CSAF_GROUP_EXPANSION_CAPPED');
    expect(capped).toHaveLength(1);
    expect(capped[0]!.severity).toBe('warning');
    expect(capped[0]!.message).toContain(CSAF_GROUP_EXPANSION_MAX.toLocaleString('en-US'));
  });

  it('does not expand a group to learn that it names no affected product: 20,000 no-fix remediations', () => {
    const { ms, value } = timed(() => parseCsaf('nofix.json', csaf(20_000, { noFix: 20_000 })));
    expect(ms).toBeLessThan(3000);
    expect(value.statements[0]!.remediations).toBeUndefined();
    // TR-03191 4.2: a no-fix remediation counts only when it addresses an affected product.
    expect(value.tr03191!.find((f) => f.id === 'tr03191-fixed-versions')).toMatchObject({ pass: false });
    expect(value.diagnostics.some((d) => d.code === 'CSAF_GROUP_EXPANSION_CAPPED')).toBe(false);
  });
});

describe('CSAF product groups, small and exact', () => {
  const doc = (vulnerability: Record<string, unknown>) => ({
    ...csaf(4, {}),
    vulnerabilities: [{ cve: 'CVE-2026-2000', ...vulnerability }],
  });

  it('keeps first-writer-wins across products and groups, in document order', () => {
    const { statements, diagnostics } = parseCsaf(
      'small.json',
      doc({
        product_status: { known_not_affected: ['P0', 'P1', 'P2', 'P3'] },
        flags: [
          { label: 'component_not_present', product_ids: ['P2'] },
          { label: 'vulnerable_code_not_present', group_ids: ['ALL', 'ALL'] },
          { label: 'inline_mitigations_already_exist', product_ids: ['P0'], group_ids: ['ALL'] },
        ],
      }),
    );
    expect(diagnostics.some((d) => d.code === 'CSAF_GROUP_EXPANSION_CAPPED')).toBe(false);
    const byJustification = Object.fromEntries(statements.map((s) => [s.justification, s.products.map((p) => p.id)]));
    expect(byJustification).toEqual({
      vulnerable_code_not_present: ['pkg:npm/p0@1.0.0', 'pkg:npm/p1@1.0.0', 'pkg:npm/p3@1.0.0'],
      component_not_present: ['pkg:npm/p2@1.0.0'],
    });
  });

  it('lists every remediation per product in document order, a product named twice twice', () => {
    const { statements } = parseCsaf(
      'small.json',
      doc({
        product_status: { known_affected: ['P0', 'P1', 'P2'] },
        remediations: [
          { category: 'vendor_fix', details: 'A', group_ids: ['ALL'] },
          { category: 'workaround', details: 'B', product_ids: ['P1'], group_ids: ['ALL'] },
          { category: 'vendor_fix', details: 'A', product_ids: ['P2'] },
        ],
      }),
    );
    const details = (id: string) => statements.find((s) => s.products.some((p) => p.id === id))!.remediations!.map((r) => r.details);
    expect(details('pkg:npm/p0@1.0.0')).toEqual(['A', 'B']);
    expect(details('pkg:npm/p1@1.0.0')).toEqual(['A', 'B', 'B']);
    expect(details('pkg:npm/p2@1.0.0')).toEqual(['A', 'B', 'A']);
    expect(statements).toHaveLength(3);
  });

  it('keeps products with equal annotations in one statement and others apart', () => {
    const { statements } = parseCsaf(
      'small.json',
      doc({
        product_status: { known_affected: ['P0', 'P1', 'P2', 'P3'] },
        remediations: [
          { category: 'vendor_fix', details: 'same text', product_ids: ['P0'] },
          { category: 'vendor_fix', details: 'same text', product_ids: ['P1'] },
          { category: 'vendor_fix', details: 'other text', product_ids: ['P2'] },
        ],
        threats: [{ category: 'impact', details: 'x y', product_ids: ['P3'] }],
      }),
    );
    // Two remediations with the same content are the same remediation.
    expect(statements.map((s) => s.products.map((p) => p.id))).toEqual([
      ['pkg:npm/p0@1.0.0', 'pkg:npm/p1@1.0.0'],
      ['pkg:npm/p2@1.0.0'],
      ['pkg:npm/p3@1.0.0'],
    ]);
  });
});
