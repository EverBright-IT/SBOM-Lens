import { describe, expect, it } from 'vitest';
import { sniffCsaf } from '../analysis/csaf';
import { sniffVex } from '../analysis/vex';
import { sbomDeliveryCtf } from '../ocm/test-sbom-delivery';
import { fakeSha1, loadFixture } from '../test-fixtures';
import { detect } from './detect';
import { readOcmBundle } from './ocm/bundle';
import { cd, sortedCd } from './ocm/test-ctf';
import { parseDocument } from './parser';

/** The window detect() reads for format markers; every text here outgrows it. */
const HEAD = 64 * 1024;

/**
 * An SPDX 2.3 document as spdx/tools-golang writes YAML: keys in alphabetical
 * order, so the document's `SPDXID:` opens the text and `spdxVersion:` closes
 * it. `packages` packages, each with a purl and a DESCRIBES relationship.
 */
function sortedSpdxYaml(packages: number): string {
  const lines = [
    'SPDXID: SPDXRef-DOCUMENT',
    'creationInfo:',
    "  created: '2026-12-20T00:00:00Z'",
    '  creators:',
    "  - 'Tool: sbomlens-fixtures'",
    'dataLicense: CC0-1.0',
    'documentNamespace: https://example.org/spdxdocs/sorted',
    'name: sorted',
    packages === 0 ? 'packages: []' : 'packages:',
  ];
  for (let i = 0; i < packages; i++) {
    lines.push(
      `- SPDXID: SPDXRef-Package-${i}`,
      '  downloadLocation: NOASSERTION',
      '  externalRefs:',
      '  - referenceCategory: PACKAGE-MANAGER',
      `    referenceLocator: pkg:npm/component-${i}@1.0.${i}`,
      '    referenceType: purl',
      `  name: component-${i}`,
      `  versionInfo: 1.0.${i}`,
    );
  }
  lines.push(packages === 0 ? 'relationships: []' : 'relationships:');
  for (let i = 0; i < packages; i++) {
    lines.push(
      `- relatedSpdxElement: SPDXRef-Package-${i}`,
      '  relationshipType: DESCRIBES',
      '  spdxElementId: SPDXRef-DOCUMENT',
    );
  }
  lines.push('spdxVersion: SPDX-2.3');
  return `${lines.join('\n')}\n`;
}

describe('detect: an SPDX 2 YAML document larger than the head window', () => {
  it('recognizes one with sorted keys, SPDXID first and spdxVersion last', () => {
    const text = sortedSpdxYaml(300);
    expect(text.startsWith('SPDXID: SPDXRef-DOCUMENT\n')).toBe(true);
    expect(text.indexOf('\nspdxVersion:')).toBeGreaterThan(HEAD);
    expect(detect(text)).toMatchObject({ format: 'spdx2-json', serialization: 'yaml' });
    expect(detect(text.replace(/\n/g, '\r\n'))).toMatchObject({ format: 'spdx2-json' });
  });

  it('is read by SBOM Lens with every package', () => {
    const text = sortedSpdxYaml(300);
    const input = {
      fileName: 'sorted.spdx.yaml',
      text,
      sha1: fakeSha1('sorted-spdx'),
      byteSize: text.length,
    };
    const { document, diagnostics } = parseDocument(input);
    expect(diagnostics.filter((d) => d.severity === 'error')).toEqual([]);
    expect(document!.name).toBe('sorted');
    expect(document!.elements).toHaveLength(300);
    expect(document!.describes).toHaveLength(300);
  });

  it('is read as an SBOM when an OCM delivery carries it', async () => {
    const ctf = sbomDeliveryCtf([
      {
        name: 'acme.org/app',
        version: '1.0.0',
        resources: [
          {
            kind: 'sbom',
            name: 'app-sbom',
            content: sortedSpdxYaml(300),
            mediaType: 'application/spdx+yaml',
          },
        ],
      },
    ]);
    const { bundle, extracted, diagnostics } = await readOcmBundle('delivery.ctf.tar', ctf);
    expect(diagnostics.map((d) => d.code)).not.toContain('OCM_SBOM_FORMAT_UNSUPPORTED');
    const sbom = bundle!.componentVersions[0]!.resources[0]!.sbom!;
    expect(sbom.format).toBe('spdx');
    expect(extracted[sbom.extractedIndex]!.fileName).toMatch(/\.spdx\.yaml$/);
  });
});

describe('detect: a v2 YAML descriptor larger than the head window', () => {
  it('recognizes and parses one with sorted keys, component first and meta last', () => {
    const text = sortedCd('acme.org/root', '1.0.0', [['acme.org/dep', '2.0.0']], {
      resources: 300,
    });
    expect(text.startsWith('component:\n')).toBe(true);
    expect(text.indexOf('\nmeta:')).toBeGreaterThan(HEAD);

    const result = detect(text);
    expect(result).toMatchObject({ format: 'ocm-cd', serialization: 'yaml' });
    if (result.format !== 'ocm-cd') return;
    expect(result.parsed.meta).toEqual({ schemaVersion: 'v2' });
    expect(result.parsed.component).toMatchObject({ name: 'acme.org/root', version: '1.0.0' });
    expect((result.parsed.component as { resources: unknown[] }).resources).toHaveLength(300);
  });

  it('finds meta when more than a window of signatures follows it', () => {
    // Why a window at the end of the text would not do either.
    const text = sortedCd('acme.org/signed', '1.0.0', [], { resources: 300, signatures: 60 });
    const meta = text.indexOf('\nmeta:');
    expect(meta).toBeGreaterThan(HEAD);
    expect(text.length - meta).toBeGreaterThan(HEAD);
    expect(detect(text)).toMatchObject({ format: 'ocm-cd', serialization: 'yaml' });
  });

  it('reads CRLF line endings the same way', () => {
    const text = sortedCd('acme.org/root', '1.0.0', [], { resources: 300 }).replace(/\n/g, '\r\n');
    expect(detect(text)).toMatchObject({ format: 'ocm-cd', serialization: 'yaml' });
  });

  it('still recognizes one that puts meta first, and a v3alpha1 descriptor', () => {
    const labels = Array.from(
      { length: 2000 },
      (_, i) => `    - name: acme.org/label-${i}\n      value: v${i}\n`,
    );
    const metaFirst = cd('acme.org/root', '1.0.0', [], `  labels:\n${labels.join('')}`);
    expect(metaFirst.length).toBeGreaterThan(HEAD);
    expect(detect(metaFirst)).toMatchObject({ format: 'ocm-cd', serialization: 'yaml' });

    const v3 = `${loadFixture('ocm/cd-v3alpha1.yaml')}\n${'# padding\n'.repeat(8000)}`;
    expect(v3.length).toBeGreaterThan(HEAD);
    expect(detect(v3)).toMatchObject({ format: 'ocm-cd', serialization: 'yaml' });
  });

  it('is named as a descriptor in SBOM Lens instead of an unknown format', () => {
    // No OCM parser is registered in this file, as in a SBOM Lens build.
    const text = sortedCd('acme.org/root', '1.0.0', [], { resources: 300 });
    const input = {
      fileName: 'component-descriptor.yaml',
      text,
      sha1: fakeSha1('sorted'),
      byteSize: text.length,
    };
    const result = parseDocument(input);
    expect(result.document).toBeNull();
    expect(result.diagnostics.map((d) => d.code)).toEqual(['OCM_CD_UNSUPPORTED']);
  });
});

describe('detect: large documents of other formats stay what they are', () => {
  it('keeps an SPDX YAML that quotes a descriptor in its package comments SPDX', () => {
    const quoted = sortedCd('acme.org/quoted', '1.0.0', [], { resources: 3 }).replace(
      /^/gm,
      '      ',
    );
    const packages = Array.from(
      { length: 100 },
      (_, i) =>
        `  - name: component-${i}\n    SPDXID: SPDXRef-Package-${i}\n    versionInfo: 1.0.${i}\n` +
        `    downloadLocation: NOASSERTION\n    comment: |\n${quoted}\n`,
    );
    const text =
      'spdxVersion: SPDX-2.3\ndataLicense: CC0-1.0\nSPDXID: SPDXRef-DOCUMENT\nname: large\n' +
      'documentNamespace: https://example.org/spdxdocs/large\ncreationInfo:\n' +
      '  created: "2026-12-20T00:00:00Z"\n  creators:\n    - "Tool: sbomlens-fixtures"\n' +
      `packages:\n${packages.join('')}`;
    expect(text.length).toBeGreaterThan(HEAD);
    expect(detect(text)).toMatchObject({ format: 'spdx2-json', serialization: 'yaml' });
  });

  it('keeps large CycloneDX JSON and XML CycloneDX', () => {
    const components = Array.from({ length: 600 }, (_, i) => ({
      type: 'library',
      'bom-ref': `lib-${i}`,
      name: `component-${i}`,
      version: '1.0.0',
      properties: [{ name: 'meta', value: 'schemaVersion' }],
    }));
    const json = JSON.stringify(
      {
        bomFormat: 'CycloneDX',
        specVersion: '1.6',
        metadata: { component: { type: 'application', 'bom-ref': 'app', name: 'app' } },
        components,
      },
      null,
      2,
    );
    expect(json.length).toBeGreaterThan(HEAD);
    expect(detect(json)).toMatchObject({ format: 'cdx-json', serialization: 'json' });

    const entries = Array.from(
      { length: 1500 },
      (_, i) =>
        `    <component type="library"><name>component-${i}</name><version>1.0.0</version></component>\n`,
    );
    const xml =
      '<?xml version="1.0" encoding="UTF-8"?>\n<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">\n' +
      `  <components>\n${entries.join('')}  </components>\n</bom>\n`;
    expect(xml.length).toBeGreaterThan(HEAD);
    expect(detect(xml)).toMatchObject({ format: 'cdx-json', serialization: 'xml' });
  });

  it('leaves large OpenVEX and CSAF documents to their own readers', () => {
    const statements = Array.from({ length: 400 }, (_, i) => ({
      vulnerability: { name: `CVE-2026-${10000 + i}` },
      products: [{ '@id': `pkg:oci/component-${i}@sha256:${'a'.repeat(64)}` }],
      status: 'not_affected',
      justification: 'component_not_present',
    }));
    const vex = JSON.stringify(
      {
        '@context': 'https://openvex.dev/ns/v0.2.0',
        '@id': 'https://example.org/vex/large',
        author: 'ACME',
        timestamp: '2026-12-20T00:00:00Z',
        version: 1,
        statements,
      },
      null,
      2,
    );
    expect(vex.length).toBeGreaterThan(HEAD);
    expect(detect(vex)).toMatchObject({ format: 'unsupported', code: 'JSON_NOT_SPDX' });
    expect(sniffVex(vex).isVex).toBe(true);

    const products = Array.from({ length: 600 }, (_, i) => ({
      name: `component-${i}`,
      product_id: `CSAFPID-${i}`,
      product_identification_helper: { purl: `pkg:oci/component-${i}@1.0.0` },
    }));
    const csaf = JSON.stringify(
      {
        document: {
          category: 'csaf_vex',
          csaf_version: '2.0',
          title: 'large',
          publisher: { category: 'vendor', name: 'ACME', namespace: 'https://example.org' },
          tracking: {
            id: 'ACME-2026-0001',
            status: 'final',
            version: '1',
            initial_release_date: '2026-12-20T00:00:00Z',
            current_release_date: '2026-12-20T00:00:00Z',
            revision_history: [{ date: '2026-12-20T00:00:00Z', number: '1', summary: 'Initial' }],
          },
        },
        product_tree: { full_product_names: products },
        vulnerabilities: [
          {
            cve: 'CVE-2026-0001',
            product_status: { known_not_affected: products.map((p) => p.product_id) },
          },
        ],
      },
      null,
      2,
    );
    expect(csaf.length).toBeGreaterThan(HEAD);
    expect(detect(csaf)).toMatchObject({ format: 'unsupported', code: 'JSON_NOT_SPDX' });
    expect(sniffCsaf(csaf).isCsaf).toBe(true);
  });

  it('does not parse a large YAML whose top-level component has no top-level meta', () => {
    const replicas = Array.from({ length: 6000 }, (_, i) => `  replica-${i}: ready\n`).join('');
    const text = `component:\n  name: frontend\n  meta:\n    schemaVersion: v2\n${replicas}`;
    expect(text.length).toBeGreaterThan(HEAD);
    expect(detect(text)).toMatchObject({ format: 'unsupported', code: 'UNRECOGNIZED_FORMAT' });
  });

  it('does not parse a large YAML whose top-level SPDXID has no spdxVersion', () => {
    const text = sortedSpdxYaml(300).replace('spdxVersion: SPDX-2.3\n', '');
    expect(text.length).toBeGreaterThan(HEAD);
    expect(detect(text)).toMatchObject({ format: 'unsupported', code: 'UNRECOGNIZED_FORMAT' });
  });

  it('leaves a long text alone whose document-like lines start past the head', () => {
    // A manual with a descriptor and an SBOM example far down: only a
    // top-level key in the head makes detect() search the rest.
    const prose = 'The delivery is described below, field by field.\n'.repeat(1500);
    const examples = `${sortedCd('acme.org/root', '1.0.0', [])}\`\`\`\n\n\`\`\`yaml\n${sortedSpdxYaml(2)}`;
    const text = `# Delivery manual\n\n${prose}\n\`\`\`yaml\n${examples}\`\`\`\n`;
    expect(text.indexOf('component:')).toBeGreaterThan(HEAD);
    expect(text.indexOf('SPDXID:')).toBeGreaterThan(HEAD);
    expect(detect(text)).toMatchObject({ format: 'unsupported', code: 'UNRECOGNIZED_FORMAT' });
  });
});
