import { describe, expect, it } from 'vitest';
import { dependencyFacts } from './analysis/dependencies';
import { matchVex } from './analysis/vex';
import { BSI_LICENSING_PROFILE } from './profile/bsi-licensing';
import { BSI_TR_03183_PROFILE } from './profile/bsi';
import type { ProfileCheckResult } from './profile/evaluate';
import { evaluateProfile } from './profile/evaluate';
import { hashOnlyCsaf, loadFixtureDocument } from './test-fixtures';
import { addDocument, emptyWorkspace } from './workspace/workspace';

/**
 * The four documents in fixtures/bsi are built literally from the tables of
 * BSI TR-03183-2 v2.1.0, appendix 8.2: one per format with the format's own
 * spellings, and one per format with the spellings the tables print. They
 * describe the same delivery: acme-app (the primary component), acme-lib,
 * and vendor-crypto, whose own SBOM is referenced. Each reader this release
 * adds is pinned against them.
 */

const FIXTURES = ['bsi/tr-8.2.spdx3.json', 'bsi/tr-8.2-literal.spdx3.json', 'bsi/tr-8.2.cdx.json', 'bsi/tr-8.2-literal.cdx.json'];

function primaryNames(name: string): string[] {
  const { document } = loadFixtureDocument(name);
  const byId = new Map(document.elements.map((e) => [e.spdxId, e]));
  return document.describes.map((id) => byId.get(id)?.name ?? `(no element: ${id})`);
}

describe('the TR-03183-2 appendix 8.2 fixtures', () => {
  it.each(FIXTURES)('%s loads with three components', (name) => {
    const { document } = loadFixtureDocument(name);
    const packages = document.elements.filter((e) => e.kind === 'package').map((e) => e.name);
    expect(packages.sort()).toEqual(['acme-app', 'acme-lib', 'vendor-crypto']);
  });

  it.each(FIXTURES)('%s names acme-app as its primary component, not the component a referenced BOM describes', (name) => {
    expect(primaryNames(name)).toEqual(['acme-app']);
  });
});

/** What the BSI checks read per component, by name. */
function componentFacts(name: string) {
  const { document } = loadFixtureDocument(name);
  return {
    creators: document.creators,
    components: Object.fromEntries(
      document.elements
        .filter((e) => e.kind === 'package')
        .map((e) => [e.name, { version: e.version, originator: e.originator, purl: e.purl, concluded: e.licenseConcluded, declared: e.licenseDeclared }]),
    ),
  };
}

const codesOf = (name: string) => loadFixtureDocument(name).document.diagnostics.map((d) => d.code);

describe('the literal SPDX 3 variant (terms as the TR prints them)', () => {
  it('reads the same creator contacts, identifiers and licences as the format-correct variant', () => {
    expect(componentFacts('bsi/tr-8.2-literal.spdx3.json')).toEqual(componentFacts('bsi/tr-8.2.spdx3.json'));
    expect(componentFacts('bsi/tr-8.2.spdx3.json').creators).toEqual(['Organization: ACME Corp (sbom@acme.example)']);
  });

  it('names its spellings, and the format-correct variant names none', () => {
    expect(codesOf('bsi/tr-8.2-literal.spdx3.json')).toEqual(
      expect.arrayContaining(['SPDX3_SCHEMA_NONSTANDARD_TERM', 'SPDX3_SCHEMA_NONSTANDARD_SHAPE']),
    );
    const clean = codesOf('bsi/tr-8.2.spdx3.json');
    expect(clean).not.toContain('SPDX3_SCHEMA_NONSTANDARD_TERM');
    expect(clean).not.toContain('SPDX3_SCHEMA_NONSTANDARD_SHAPE');
    expect(clean.filter((code) => code.startsWith('SPDX3_SCHEMA_'))).toEqual([]);
  });
});

describe('the literal CycloneDX variant (shapes as the TR prints them)', () => {
  it('reads the same component creators, identifiers and licences as the format-correct variant', () => {
    expect(componentFacts('bsi/tr-8.2-literal.cdx.json').components).toEqual(componentFacts('bsi/tr-8.2.cdx.json').components);
    // The tables give the BOM creator a url XOR a contact; each variant carries one.
    expect(componentFacts('bsi/tr-8.2.cdx.json').creators).toEqual(['Organization: ACME Corp (sbom@acme.example)']);
    expect(componentFacts('bsi/tr-8.2-literal.cdx.json').creators).toEqual(['Organization: ACME Corp (https://acme.example)']);
  });

  it('reads the SWID tag of acme-lib as an identifier (table 11)', () => {
    const lib = loadFixtureDocument('bsi/tr-8.2-literal.cdx.json').document.elements.find((e) => e.name === 'acme-lib')!;
    expect(lib.externalRefs).toContainEqual({ category: 'SECURITY', type: 'swid', locator: 'example.acme.acme-lib-1.4.0' });
  });

  it('names its shapes, and the format-correct variant names none', () => {
    expect(codesOf('bsi/tr-8.2-literal.cdx.json')).toContain('CDX_SCHEMA_NONSTANDARD_SHAPE');
    expect(codesOf('bsi/tr-8.2.cdx.json').filter((code) => code.startsWith('CDX_SCHEMA_'))).toEqual([]);
  });
});

describe('compositions in the CycloneDX fixtures (table 9)', () => {
  it.each(['bsi/tr-8.2.cdx.json', 'bsi/tr-8.2-literal.cdx.json'])('%s states acme-app and acme-lib complete, vendor-crypto unknown', (name) => {
    const { document } = loadFixtureDocument(name);
    expect(document.compositions?.map((c) => ({ aggregate: c.aggregate, dependencies: c.dependencies, unresolved: c.unresolved }))).toEqual([
      { aggregate: 'complete', dependencies: ['acme-app', 'acme-lib'], unresolved: 0 },
      { aggregate: 'unknown', dependencies: ['vendor-crypto'], unresolved: 0 },
    ]);
    expect(document.compositionsUnread).toBeUndefined();
  });

  it('reads the composition identifier the literal variant prints as ref, and counts it among its shapes', () => {
    const { document } = loadFixtureDocument('bsi/tr-8.2-literal.cdx.json');
    expect(document.compositions?.map((c) => c.bomRef)).toEqual(['composition-acme', 'composition-vendor']);
    // Four manufacturer lists, two url strings, two compositions with ref.
    expect(document.diagnostics.find((d) => d.code === 'CDX_SCHEMA_NONSTANDARD_SHAPE')?.message).toMatch(/^8 value\(s\)/);
  });
});

describe('relationship completeness in the SPDX 3 fixtures (table 9)', () => {
  it.each(['bsi/tr-8.2.spdx3.json', 'bsi/tr-8.2-literal.spdx3.json'])('%s states every relationship complete', (name) => {
    const { document } = loadFixtureDocument(name);
    expect(document.relationships.length).toBeGreaterThan(0);
    expect(new Set(document.relationships.map((r) => r.completeness))).toEqual(new Set(['complete']));
  });
});

describe('vulnerability data in the fixtures (3.1)', () => {
  it.each(FIXTURES)('%s carries none', (name) => {
    expect(loadFixtureDocument(name).document.vulnerabilityData).toEqual({ state: 'none' });
  });
});

/** Hashes and URIs per component and role; the literal CycloneDX variant states them on two references (tables 9 and 11). */
function artifactFacts(name: string) {
  const { document } = loadFixtureDocument(name);
  const facts: Record<string, Record<string, { checksums: string[]; locators: string[] }>> = {};
  for (const element of document.elements.filter((e) => e.kind === 'package')) {
    for (const artifact of element.artifacts ?? []) {
      const byRole = (facts[element.name] ??= {});
      const entry = (byRole[artifact.role] ??= { checksums: [], locators: [] });
      for (const c of artifact.checksums ?? []) entry.checksums.push(`${c.algorithm}:${c.value}`);
      entry.locators.push(...(artifact.locators ?? []));
    }
  }
  for (const byRole of Object.values(facts)) for (const entry of Object.values(byRole)) {
    entry.checksums = [...new Set(entry.checksums)].sort();
    entry.locators = [...new Set(entry.locators)].sort();
  }
  return facts;
}

describe('artifacts in the fixtures (tables 9, 11 and 12)', () => {
  it('states the same distribution and source artifacts in all four variants', () => {
    const reference = artifactFacts('bsi/tr-8.2.spdx3.json');
    expect(Object.keys(reference).sort()).toEqual(['acme-app', 'acme-lib']);
    expect(Object.keys(reference['acme-app']!).sort()).toEqual(['distribution', 'source']);
    expect(reference['acme-app']!.distribution!.checksums[0]).toMatch(/^SHA512:[0-9a-f]{128}$/);
    for (const name of FIXTURES.slice(1)) expect(artifactFacts(name), name).toEqual(reference);
  });

  it.each(['bsi/tr-8.2.spdx3.json', 'bsi/tr-8.2-literal.spdx3.json'])('%s states the BSI properties on the distribution artifact, marked', (name) => {
    const { document } = loadFixtureDocument(name);
    const purposes = (component: string) => document.elements.find((e) => e.name === component)!.artifacts!.find((a) => a.role === 'distribution')!;
    expect(purposes('acme-app')).toMatchObject({ purposes: ['executable', 'firmware'], marked: true });
    expect(purposes('acme-lib')).toMatchObject({ purposes: ['archive', 'container'], marked: true });
  });

  it('keeps the component checksums apart: the artifact hashes are not the component\'s own', () => {
    for (const name of FIXTURES) {
      for (const element of loadFixtureDocument(name).document.elements.filter((e) => e.kind === 'package')) {
        expect(element.checksums ?? [], `${name} ${element.name}`).toEqual([]);
      }
    }
  });
});

/** The SHA-512 of acme-app's distribution or source artifact, as the reference variant states it. */
function acmeAppArtifactHash(role: 'distribution' | 'source'): string {
  const app = loadFixtureDocument('bsi/tr-8.2.spdx3.json').document.elements.find((e) => e.name === 'acme-app')!;
  return app.artifacts!.find((a) => a.role === role)!.checksums![0]!.value;
}

/** Each element a VEX overlay attaches to, by name, with how it matched. */
function vexMatches(name: string, sha512: string): string[] {
  const ws = addDocument(emptyWorkspace, loadFixtureDocument(name)).workspace;
  const elements = new Map([...ws.documents.values()].flatMap((d) => d.document.elements.map((e) => [e.id, e] as const)));
  return [...matchVex(ws, [hashOnlyCsaf('sha-512', sha512.toUpperCase())])].flatMap(([id, findings]) =>
    findings.map((f) => `${elements.get(id)!.kind} ${elements.get(id)!.name}: ${f.vulnerability} ${f.status} by ${f.matchedBy}`),
  );
}

describe('VEX product hashes and the distribution artifact (TR-03191 4.4)', () => {
  it.each(FIXTURES)('%s: a CSAF product hash finds acme-app through the hash of its distribution artifact', (name) => {
    expect(vexMatches(name, acmeAppArtifactHash('distribution'))).toEqual(['package acme-app: CVE-2026-0001 affected by hash']);
  });

  it.each(FIXTURES)('%s: the hash of the source archive finds nothing, it is not what was delivered', (name) => {
    expect(vexMatches(name, acmeAppArtifactHash('source'))).toEqual([]);
  });
});

/** Dependency statement and completeness per component, by name. */
function dependencyFactsByName(name: string) {
  const { document } = loadFixtureDocument(name);
  const facts = dependencyFacts(document);
  return Object.fromEntries(
    document.elements.filter((e) => e.kind === 'package').map((e) => [e.name, facts.get(e.spdxId) ?? { stated: false, completeness: [] }]),
  );
}

describe('dependency statements and their completeness in the fixtures (5.2.2, table 9)', () => {
  it.each(['bsi/tr-8.2.spdx3.json', 'bsi/tr-8.2-literal.spdx3.json'])('%s: acme-app and acme-lib enumerated and complete', (name) => {
    expect(dependencyFactsByName(name)).toEqual({
      'acme-app': { stated: true, completeness: ['complete'] },
      'acme-lib': { stated: true, completeness: ['complete'] },
      'vendor-crypto': { stated: false, completeness: [] },
    });
  });

  it.each(['bsi/tr-8.2.cdx.json', 'bsi/tr-8.2-literal.cdx.json'])('%s: the same, and vendor-crypto of unknown completeness', (name) => {
    expect(dependencyFactsByName(name)).toEqual({
      'acme-app': { stated: true, completeness: ['complete'] },
      'acme-lib': { stated: true, completeness: ['complete'] },
      'vendor-crypto': { stated: false, completeness: ['unknown'] },
    });
  });
});

const gated = (r: ProfileCheckResult) => (r.kind === 'boolean' && !r.informational) || r.coverage?.threshold !== undefined;

describe('the BSI presets on the fixtures (acceptance)', () => {
  it.each(FIXTURES)('%s passes every gate of both presets, and every meter has something to count', (name) => {
    const loaded = loadFixtureDocument(name);
    const report = evaluateProfile(emptyWorkspace, loaded, BSI_TR_03183_PROFILE);
    expect(report.results.filter((r) => gated(r) && !r.pass).map((r) => r.id)).toEqual([]);
    for (const meter of report.results.filter((r) => r.coverage !== undefined && r.coverage.threshold === undefined)) {
      expect(meter.coverage!.satisfied, meter.id).toBeGreaterThan(0);
    }
    expect(report.results.find((r) => r.id === 'sbom-uri')?.pass).toBe(true);
    expect(evaluateProfile(emptyWorkspace, loaded, BSI_LICENSING_PROFILE).gatedFailed).toBe(0);
  });
});
