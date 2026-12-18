import { existsSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

/**
 * The demo catalog ships copies of core fixtures (scripts/generate-examples.mjs
 * writes them). Copies drift; these tests pin them to their sources and check
 * that every file the catalog names is shipped.
 */

const publicFile = (name: string) => new URL(`../public/${name}`, import.meta.url);
const coreFixture = (name: string) => new URL(`../../../packages/core/fixtures/${name}`, import.meta.url);

describe('demo catalog', () => {
  it.each([
    ['examples/cdx/acme-payments.cbom.json', 'cdx/cbomkit-style.cbom.json'],
    ['examples/cdx/acme-vpn.cbom.json', 'cdx/crypto.cdx.json'],
    ['examples/cdx/acme-portal.cdx.json', 'cdx/origin.cdx.json'],
  ])('%s equals the core fixture %s byte for byte', (example, fixture) => {
    expect(new Uint8Array(readFileSync(publicFile(example)))).toEqual(new Uint8Array(readFileSync(coreFixture(fixture))));
  });

  it('ships every file a catalog entry names', () => {
    const catalog = JSON.parse(readFileSync(publicFile('sbomlens.catalog.json'), 'utf8')) as {
      sources: { urls: string[]; delivery?: string[] }[];
      profiles?: { url: string }[];
    };
    const named = [...catalog.sources.flatMap((s) => [...s.urls, ...(s.delivery ?? [])]), ...(catalog.profiles ?? []).map((p) => p.url)];
    expect(named.length).toBeGreaterThan(0);
    for (const url of named) expect(existsSync(publicFile(url)), url).toBe(true);
  });
});
