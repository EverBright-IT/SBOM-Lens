import { describe, expect, it } from 'vitest';
import { OCCURRENCE_LIMITS } from '../parse/cdx/occurrences';
import { loadFixture, loadedFromText } from '../test-fixtures';
import { addDocument, emptyWorkspace } from '../workspace/workspace';
import { evaluateProfile } from './evaluate';
import { profileReportToMarkdown } from './markdown';
import { PROFILE_SCHEMA_V6, PROFILE_SCHEMA_V7 } from './model';
import { validateProfile } from './validate';

/**
 * Schema v7: crypto meters that read what a 1.6 CBOM can say. `identifiedAs`
 * scopes by the class identified from a stated family, the OID or the name;
 * `inCipherSuites` scopes to the algorithms a protocol's cipher suites use;
 * the fields identifiedFamily, occurrences and linked meter identification,
 * where-used evidence and stated relationships. Each is refused below v7,
 * because an older engine would ignore it and measure something else.
 */

function load(fixture: string) {
  const loaded = loadedFromText(fixture.split('/').pop()!, loadFixture(fixture));
  return { loaded, ws: addDocument(emptyWorkspace, loaded).workspace };
}

const profile = (checks: unknown[], schema: string = PROFILE_SCHEMA_V7) => ({ schema, name: 'v7 test', checks });
const errorsOf = (raw: unknown) => {
  const result = validateProfile(raw);
  return result.ok ? [] : result.errors;
};
const run = (fixture: string, checks: unknown[]) => {
  const validated = validateProfile(profile(checks));
  if (!validated.ok) throw new Error(validated.errors.join('; '));
  const { ws, loaded } = load(fixture);
  const report = evaluateProfile(ws, loaded, validated.profile);
  return { report, byId: Object.fromEntries(report.results.map((r) => [r.id, r])) };
};

describe('profile schema v7: validation', () => {
  it('accepts the v7 keys and refuses the next schema id', () => {
    const checks = [
      { id: 'a', type: 'crypto-coverage', field: 'parameterSet', identifiedAs: ['AES'] },
      { id: 'b', type: 'crypto-coverage', field: 'identifiedFamily', assetTypes: ['algorithm'], inCipherSuites: true },
      { id: 'c', type: 'crypto-coverage', field: 'occurrences' },
      { id: 'd', type: 'crypto-coverage', field: 'linked' },
    ];
    expect(errorsOf(profile(checks))).toEqual([]);
    expect(errorsOf(profile(checks, 'sbomlens-profile/v8')).join(' ')).toContain('unsupported profile schema');
  });

  it.each([
    [{ type: 'crypto-coverage', field: 'parameterSet', identifiedAs: ['AES'] }, '"identifiedAs" requires schema'],
    [{ type: 'crypto-coverage', field: 'name', inCipherSuites: true }, '"inCipherSuites" requires schema'],
    [{ type: 'crypto-coverage', field: 'identifiedFamily' }, 'crypto field "identifiedFamily" requires schema'],
    [{ type: 'crypto-coverage', field: 'occurrences' }, 'crypto field "occurrences" requires schema'],
    [{ type: 'crypto-coverage', field: 'linked' }, 'crypto field "linked" requires schema'],
  ])('refuses %j below v7', (check, message) => {
    expect(errorsOf(profile([check], PROFILE_SCHEMA_V6)).join(' ')).toContain(message);
  });

  it('refuses the crypto scopes on package coverage, and inCipherSuites other than true', () => {
    expect(errorsOf(profile([{ type: 'package-coverage', field: 'version', identifiedAs: ['AES'] }])).join(' ')).toContain(
      '"identifiedAs" only applies to "crypto-coverage"',
    );
    expect(errorsOf(profile([{ type: 'package-coverage', field: 'version', inCipherSuites: true }])).join(' ')).toContain(
      '"inCipherSuites" only applies to "crypto-coverage"',
    );
    expect(errorsOf(profile([{ type: 'crypto-coverage', field: 'name', inCipherSuites: false }])).join(' ')).toContain('"inCipherSuites" must be true');
  });

  it('keeps pattern and values off the boolean v7 fields', () => {
    expect(errorsOf(profile([{ type: 'crypto-coverage', field: 'occurrences', values: ['x'] }])).join(' ')).toContain('non-string crypto field');
    expect(errorsOf(profile([{ type: 'crypto-coverage', field: 'identifiedFamily', values: ['AES'] }]))).toEqual([]);
  });
});

describe('profile schema v7: evaluation', () => {
  it('scopes by the identified class on a 1.6 CBOM and says how the class was read', () => {
    const { byId } = run('cdx/cbomkit-style.cbom.json', [
      { id: 'aes-key', type: 'crypto-coverage', field: 'parameterSet', identifiedAs: ['AES'], values: ['128', '192', '256'] },
      { id: 'aes-stated', type: 'crypto-coverage', field: 'parameterSet', families: ['AES'] },
    ]);
    expect(byId['aes-key']!.coverage).toMatchObject({ satisfied: 3, total: 3 });
    expect(byId['aes-key']!.scopeNote).toBe('3 of 3 in scope identified from the OID or the name, not from a stated algorithmFamily');
    // `families` keeps its meaning: the stated 1.7 field only.
    expect(byId['aes-stated']!.coverage).toMatchObject({ satisfied: 0, total: 0 });
    expect(byId['aes-stated']!.scopeNote).toBeUndefined();
  });

  it('meters identification, where-used evidence and stated relationships', () => {
    const { byId } = run('cdx/cbomkit-style.cbom.json', [
      { id: 'identified', type: 'crypto-coverage', field: 'identifiedFamily', assetTypes: ['algorithm'] },
      { id: 'occurrences', type: 'crypto-coverage', field: 'occurrences' },
      { id: 'linked', type: 'crypto-coverage', field: 'linked' },
    ]);
    expect(byId['identified']!.coverage).toMatchObject({ satisfied: 12, total: 15 });
    expect(byId['identified']!.scopeNote).toBe('12 of 12 identified from the OID or the name, not from a stated algorithmFamily');
    expect(byId['occurrences']!.coverage).toMatchObject({ satisfied: 18, total: 18 });
    // The two keys, AES, RSA-2048, RSASSA-PSS and the MGF1 and SHA256 it depends on.
    expect(byId['linked']!.coverage).toMatchObject({ satisfied: 7, total: 18 });
  });

  it('counts an asset a component provides or contains as linked, and a stated empty dependency entry as not', () => {
    const { byId } = run('cdx/crypto.cdx.json', [{ id: 'linked', type: 'crypto-coverage', field: 'linked' }]);
    // The five algorithms openssl provides and the protocol the app depends on; the certificate and the key only refer to them.
    expect(byId['linked']!.coverage).toMatchObject({ satisfied: 6, total: 8 });
    const bom = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      components: [{ type: 'cryptographic-asset', 'bom-ref': 'a', name: 'AES', cryptoProperties: { assetType: 'algorithm' } }],
      dependencies: [{ ref: 'a', dependsOn: [] }],
    });
    const loaded = loadedFromText('empty.cdx.json', bom);
    const validated = validateProfile(profile([{ id: 'linked', type: 'crypto-coverage', field: 'linked' }]));
    const report = evaluateProfile(addDocument(emptyWorkspace, loaded).workspace, loaded, (validated as { ok: true; profile: never }).profile);
    expect(report.results[0]!.coverage).toMatchObject({ satisfied: 0, total: 1 });
  });

  it('counts where-used evidence the BOM states, also when the reader kept none of it', () => {
    // A location past its bound is left out, not cut: the asset still states where it is used.
    const bom = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      components: [
        {
          type: 'cryptographic-asset',
          'bom-ref': 'a',
          name: 'AES',
          evidence: { occurrences: [{ location: 'x'.repeat(OCCURRENCE_LIMITS.locationMax + 1) }] },
          cryptoProperties: { assetType: 'algorithm' },
        },
        { type: 'cryptographic-asset', 'bom-ref': 'b', name: 'RSA', cryptoProperties: { assetType: 'algorithm' } },
      ],
    });
    const loaded = loadedFromText('long.cdx.json', bom);
    expect(loaded.document.elements[0]!.occurrences).toBeUndefined();
    expect(loaded.document.elements[0]!.occurrencesStated).toBe(1);
    const validated = validateProfile(profile([{ id: 'occurrences', type: 'crypto-coverage', field: 'occurrences' }]));
    const report = evaluateProfile(addDocument(emptyWorkspace, loaded).workspace, loaded, (validated as { ok: true; profile: never }).profile);
    expect(report.results[0]!.coverage).toMatchObject({ satisfied: 1, total: 2 });
  });

  it('scopes to the algorithms the cipher suites use', () => {
    const { byId } = run('cdx/fs-scanner-style.cbom.json', [
      { id: 'suite-algorithms', type: 'crypto-coverage', field: 'identifiedFamily', inCipherSuites: true },
    ]);
    // ECDH and AES-256-GCM, out of six algorithms.
    expect(byId['suite-algorithms']!.coverage).toMatchObject({ satisfied: 2, total: 2 });
    const none = run('cdx/cbomkit-style.cbom.json', [{ id: 'x', type: 'crypto-coverage', field: 'identifiedFamily', inCipherSuites: true }]);
    expect(none.byId['x']!.coverage).toMatchObject({ satisfied: 0, total: 0 });
  });

  it('adds no note when every class in scope was stated', () => {
    const { byId } = run('cdx/crypto.cdx.json', [{ id: 'aes', type: 'crypto-coverage', field: 'parameterSet', identifiedAs: ['AES'] }]);
    expect(byId['aes']!.coverage).toMatchObject({ satisfied: 1, total: 1 });
    expect(byId['aes']!.scopeNote).toBeUndefined();
  });

  it('carries the note into the Markdown report', () => {
    const { report } = run('cdx/cbomkit-style.cbom.json', [{ id: 'aes', type: 'crypto-coverage', field: 'parameterSet', identifiedAs: ['AES'] }]);
    expect(profileReportToMarkdown(report, { docName: 'x' })).toContain('(3 of 3 in scope identified from the OID or the name, not from a stated algorithmFamily)');
  });
});
