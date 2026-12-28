import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import {
  addDocuments,
  buildIndexes,
  emptyWorkspace,
  matchVex,
  parseDocument,
  parseOpenVex,
  sniffVex,
} from '@sbomlens/core';
import { describe, expect, it } from 'vitest';

/**
 * The demo catalog ships copies of core fixtures (scripts/generate-examples.mjs
 * writes them). Copies drift; these tests pin them to their sources and check
 * that every file the catalog names is shipped.
 */

const publicFile = (name: string) => new URL(`../public/${name}`, import.meta.url);
const coreFixture = (name: string) => new URL(`../../../packages/core/fixtures/${name}`, import.meta.url);
const catalog = JSON.parse(readFileSync(publicFile('sbomlens.catalog.json'), 'utf8')) as {
  sources: { label: string; description?: string; urls: string[]; delivery?: string[] }[];
  profiles?: { url: string }[];
};

describe('demo catalog', () => {
  it.each([
    ['examples/cdx/acme-payments.cbom.json', 'cdx/cbomkit-style.cbom.json'],
    ['examples/cdx/acme-vpn.cbom.json', 'cdx/crypto.cdx.json'],
    ['examples/cdx/acme-portal.cdx.json', 'cdx/origin.cdx.json'],
    ['examples/licenses/acme-shop-image.spdx.json', 'licenses/acme-shop-image.spdx.json'],
    ['examples/licenses/acme-api-image.cdx.json', 'licenses/acme-api-image.cdx.json'],
    ['examples/acme-licence-policy.sbomlens-profile.json', 'licenses/acme-licence-policy.json'],
  ])('%s equals the core fixture %s byte for byte', (example, fixture) => {
    expect(new Uint8Array(readFileSync(publicFile(example)))).toEqual(new Uint8Array(readFileSync(coreFixture(fixture))));
  });

  it('ships every file a catalog entry names', () => {
    const named = [...catalog.sources.flatMap((s) => [...s.urls, ...(s.delivery ?? [])]), ...(catalog.profiles ?? []).map((p) => p.url)];
    const elsewhere = named.filter((url) => URL.canParse(url));
    const shipped = named.filter((url) => !URL.canParse(url));
    expect(shipped.length).toBeGreaterThan(0);
    for (const url of shipped) expect(existsSync(publicFile(url)), url).toBe(true);
    // Only Kubernetes is loaded from elsewhere, from the project's own server.
    expect(elsewhere).toEqual([
      'https://dl.k8s.io/release/v1.38.0/kubernetes-release.spdx',
      'https://dl.k8s.io/release/v1.38.0/kubernetes-source.spdx',
    ]);
    // The licence demo: two image SBOMs and a licence policy the select offers.
    expect(named).toEqual(expect.arrayContaining(['examples/licenses/acme-shop-image.spdx.json', 'examples/acme-licence-policy.sbomlens-profile.json']));
  });
});

/** A real pair: the SBOM and the VEX document the PHP Group publishes for one build. */
describe('the PHP example', () => {
  const entry = catalog.sources.find((source) => source.label.startsWith('PHP '))!;

  it.each([
    ['spdx', '6c6bf90f99ab77eac70d9cd981a8b4fa226c03ab7f21dfd4c2bdf72bca3d5344'],
    ['openvex', '5750340d22c95411299b2927ebd6b762b09a8b0f5a275282619fa6edb0e5d560'],
  ])('ships the %s file as published', (kind, sha256) => {
    const name = entry.urls.find((url) => url.endsWith(`.${kind}.json`))!;
    expect(createHash('sha256').update(readFileSync(publicFile(name))).digest('hex')).toBe(sha256);
    expect(readFileSync(publicFile('examples/php/README.txt'), 'utf8')).toContain(sha256);
  });

  it('has a package in the SBOM for every statement, as many as its entry says', () => {
    const [sbom, vex] = entry.urls.map((url) => ({ fileName: url.split('/').pop()!, text: readFileSync(publicFile(url), 'utf8') }));
    const source = { ...sbom!, sha1: 'php', byteSize: sbom!.text.length };
    const { document, diagnostics } = parseDocument(source);
    expect(diagnostics).toEqual([]);
    const sniffed = sniffVex(vex!.text);
    const statements = parseOpenVex(vex!.fileName, sniffed.isVex ? sniffed.raw : undefined);
    const { workspace } = addDocuments(emptyWorkspace, [{ document: document!, indexes: buildIndexes(document!), source }]);
    const found = matchVex(workspace, [statements]);
    const statuses = [...found.values()].flat().map((finding) => finding.status);
    expect(statuses).toHaveLength(statements.statements.length);
    expect(statuses.filter((status) => status === 'fixed')).toHaveLength(39);
    expect(statuses.filter((status) => status === 'not_affected')).toHaveLength(12);
    expect(entry.description).toContain(`${statuses.length} VEX statements on ${found.size} packages`);
  });
});
