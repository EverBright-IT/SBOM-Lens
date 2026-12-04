import { describe, expect, it } from 'vitest';
import { loadFixtureDocument, loadedFromText } from '../test-fixtures';
import { CountingArray } from '../test-scale';
import { addDocument, emptyWorkspace } from '../workspace/workspace';
import { coverageShare, evaluateProfile } from './evaluate';
import { profileReportToMarkdown } from './markdown';
import type { ComplianceProfile, ProfileCheck } from './model';
import { PROFILE_SCHEMA_V5, PROFILE_SCHEMA_V6 } from './model';
import { validateProfile } from './validate';

/**
 * Schema v6: checks on the primary component (`subject: "described"`), the
 * absence check on vulnerability data, and the fields TR-03183-2 places per
 * component. Every new key is rejected below v6 and on check types it does
 * not apply to: the validator ignores unknown keys, so without that an
 * older reading would silently measure something else. Each is pinned from
 * both sides.
 */

const v6 = (...checks: ProfileCheck[]): ComplianceProfile => ({ schema: PROFILE_SCHEMA_V6, name: 'v6', checks });
const errorsOf = (raw: unknown) => {
  const result = validateProfile(raw);
  return result.ok ? [] : result.errors;
};

/** An SPDX 2.3 document with a package `widget` (version 1.0) and a file `README`; extra document lines name what it describes. */
function spdx(docLines: string[] = []) {
  const text = [
    'SPDXVersion: SPDX-2.3',
    'DataLicense: CC0-1.0',
    'SPDXID: SPDXRef-DOCUMENT',
    'DocumentName: t',
    'DocumentNamespace: https://example.org/spdxdocs/t',
    'Creator: Organization: ACME',
    'Created: 2026-06-01T10:00:00Z',
    ...docLines,
    '',
    'PackageName: widget',
    'SPDXID: SPDXRef-Package-widget',
    'PackageVersion: 1.0',
    'PackageDownloadLocation: NOASSERTION',
    '',
    'PackageName: helper',
    'SPDXID: SPDXRef-Package-helper',
    'PackageDownloadLocation: NOASSERTION',
    '',
    'FileName: ./README',
    'SPDXID: SPDXRef-File-readme',
    'FileChecksum: SHA1: ' + 'a'.repeat(40),
    '',
  ].join('\n');
  const loaded = loadedFromText('t.spdx', text);
  return { ws: addDocument(emptyWorkspace, loaded).workspace, loaded };
}
const describes = (...ids: string[]) => ids.map((id) => `Relationship: SPDXRef-DOCUMENT DESCRIBES ${id}`);
const evaluate = (profile: ComplianceProfile, docText: ReturnType<typeof spdx>) => evaluateProfile(docText.ws, docText.loaded, profile);
const versionOfPrimary: ProfileCheck = { id: 'primary-version', type: 'package-coverage', field: 'version', threshold: 100, subject: 'described' };

describe('schema v6 validation: subject', () => {
  it('accepts subject "described" on package coverage and keeps it through validation', () => {
    const result = validateProfile(v6(versionOfPrimary));
    expect(result.ok).toBe(true);
    expect(result.ok && result.profile.checks[0]).toMatchObject({ subject: 'described' });
  });

  it.each([
    ['under v5', { ...v6(versionOfPrimary), schema: PROFILE_SCHEMA_V5 }, 'requires schema'],
    ['with another value', v6({ ...versionOfPrimary, subject: 'all' as never }), 'subject'],
    ['next to purposes', v6({ ...versionOfPrimary, purposes: ['library'] }), 'purposes'],
    ['on crypto coverage', v6({ type: 'crypto-coverage', field: 'name', subject: 'described' } as never), 'subject'],
    ['on a document field', v6({ type: 'document-field', field: 'name', subject: 'described' } as never), 'subject'],
    ['on relationships', v6({ type: 'relationships', subject: 'described' } as never), 'subject'],
    ['on created-recency', v6({ type: 'created-recency', maxAgeDays: 30, subject: 'described' } as never), 'subject'],
  ])('rejects it %s', (_, raw, message) => {
    expect(errorsOf(raw).join(' ')).toContain(message);
  });

  it('still rejects a newer schema id', () => {
    expect(errorsOf({ ...v6(versionOfPrimary), schema: 'sbomlens-profile/v7' }).join(' ')).toContain('unsupported profile schema');
  });
});

describe('subject "described": coverage of the primary component', () => {
  it('measures the described package only', () => {
    const result = evaluate(v6(versionOfPrimary), spdx(describes('SPDXRef-Package-widget'))).results[0]!;
    expect(result).toMatchObject({ pass: true, subject: 'described', coverage: { satisfied: 1, total: 1, percent: 100 } });
    expect(result.subjectNote).toBeUndefined();
  });

  it('fails a gate when the document declares no primary component, and never reads 0/0 as passed', () => {
    const report = evaluate(v6(versionOfPrimary), spdx());
    const result = report.results[0]!;
    expect(result).toMatchObject({ pass: false, coverage: { satisfied: 0, total: 0, percent: 0, threshold: 100 } });
    expect(result.subjectNote).toBe('no primary component declared');
    expect(report.noneInScope).toBe(0);
    expect(report.gatedFailed).toBe(1);
  });

  it('fails when the document describes only a file', () => {
    const result = evaluate(v6(versionOfPrimary), spdx(describes('SPDXRef-File-readme'))).results[0]!;
    expect(result.pass).toBe(false);
    expect(result.subjectNote).toBe('the document describes 1 file element and no package');
  });

  it('counts a described id that is no element as a primary that states nothing', () => {
    const result = evaluate(v6(versionOfPrimary), spdx(describes('SPDXRef-Package-widget', 'SPDXRef-Package-ghost'))).results[0]!;
    expect(result).toMatchObject({ pass: false, coverage: { satisfied: 1, total: 2 } });
    expect(result.subjectNote).toBe('1 described id is not an element of this document');
  });

  it('leaves out a described file next to a described package, and says so', () => {
    const result = evaluate(v6(versionOfPrimary), spdx(describes('SPDXRef-Package-widget', 'SPDXRef-File-readme'))).results[0]!;
    expect(result).toMatchObject({ pass: true, coverage: { satisfied: 1, total: 1 } });
    expect(result.subjectNote).toBe('1 described file element not counted');
  });

  it('fails when the described package lacks the field', () => {
    const result = evaluate(v6(versionOfPrimary), spdx(describes('SPDXRef-Package-helper'))).results[0]!;
    expect(result).toMatchObject({ pass: false, coverage: { satisfied: 0, total: 1, percent: 0 } });
  });

  it('keeps a meter a meter: no primary reads as a note, not as a failure or as nothing in scope', () => {
    const report = evaluate(v6({ ...versionOfPrimary, threshold: undefined }), spdx());
    expect(report.results[0]).toMatchObject({ pass: true, subjectNote: 'no primary component declared' });
    expect(report.noneInScope).toBe(0);
    expect(report.informational).toBe(1);
  });

  it('shows no percent for a missing primary or for a scope with nothing in it', () => {
    const report = evaluate(
      v6(
        versionOfPrimary,
        { type: 'package-coverage', field: 'version' },
        { type: 'package-coverage', field: 'version', purposes: ['FIRMWARE'] },
      ),
      spdx(),
    );
    expect(report.results.map(coverageShare)).toEqual(['no primary', '50%', 'none in scope']);
  });

  it('exports the primary checks as their own table, with the note', () => {
    const report = evaluate(v6(versionOfPrimary, { type: 'package-coverage', field: 'version' }), spdx());
    const markdown = profileReportToMarkdown(report, { docName: 't' });
    expect(markdown).toContain('## Primary component (what the document describes)');
    expect(markdown).toContain('no primary component declared');
    expect(markdown).toContain('## Package coverage (2 packages)');
  });
});

describe('schema v6: the absence check on vulnerability data (TR-03183-2 3.1)', () => {
  const noVulnerabilities: ProfileCheck = { id: 'no-vulnerabilities', type: 'document-field', field: 'vulnerabilityData', absent: true };

  it('accepts absent: true on the vulnerabilityData field only', () => {
    expect(validateProfile(v6(noVulnerabilities)).ok).toBe(true);
    const result = validateProfile(v6(noVulnerabilities));
    expect(result.ok && result.profile.checks[0]).toMatchObject({ absent: true, field: 'vulnerabilityData' });
  });

  it.each([
    ['under v5', { ...v6(noVulnerabilities), schema: PROFILE_SCHEMA_V5 }, 'requires schema'],
    ['on another document field', v6({ type: 'document-field', field: 'name', absent: true } as never), 'vulnerabilityData'],
    ['without absent', v6({ type: 'document-field', field: 'vulnerabilityData' } as never), 'absent'],
    ['as false', v6({ ...noVulnerabilities, absent: false } as never), 'absent'],
    ['next to a pattern', v6({ ...noVulnerabilities, pattern: 'x' } as never), 'pattern'],
    ['on package coverage', v6({ type: 'package-coverage', field: 'version', absent: true } as never), 'absent'],
    ['on relationships', v6({ type: 'relationships', absent: true } as never), 'absent'],
  ])('rejects it %s', (_, raw, message) => {
    expect(errorsOf(raw).join(' ')).toContain(message);
  });

  const cdx = (extra: string) =>
    loadedFromText(
      'v.cdx.json',
      // One component: vulnerabilities without any would be refused as a standalone VEX BOM.
      `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"application","bom-ref":"app","name":"app"}},` +
        `"components":[{"type":"library","bom-ref":"lib","name":"lib"}]${extra}}`,
    );
  const check = (loaded: ReturnType<typeof loadedFromText>) => evaluateProfile(emptyWorkspace, loaded, v6(noVulnerabilities)).results[0]!;

  it('passes on none, fails on entries, and never passes what it could not read', () => {
    expect(check(cdx(''))).toMatchObject({ pass: true, actual: 'none' });
    expect(check(cdx(',"vulnerabilities":[{"id":"CVE-2026-0001"},{"id":"CVE-2026-0002"}]'))).toMatchObject({
      pass: false,
      actual: '2 vulnerability entries',
    });
    expect(check(cdx(',"vulnerabilities":"CVE-2026-0001"'))).toMatchObject({
      pass: false,
      actual: 'not evaluated: vulnerability data is present in a form that could not be read',
    });
    const unread = cdx('');
    delete unread.document.vulnerabilityData;
    expect(check(unread)).toMatchObject({ pass: false, actual: 'not evaluated: this document type is not read for vulnerability data' });
  });
});

describe('schema v6: dependency statement and completeness per component (TR-03183-2 5.2.2)', () => {
  const B = 'https://acme.example';
  const ci = '_:ci';
  const pkg = (name: string) => ({ type: 'software_Package', spdxId: `${B}/pkg/${name}`, creationInfo: ci, name, software_packageVersion: '1.0.0' });
  const dependsOn = (from: string, to: string[], completeness?: string) => ({
    type: 'Relationship',
    spdxId: `${B}/rel/${from}-${to.join('-')}`,
    creationInfo: ci,
    from: `${B}/pkg/${from}`,
    relationshipType: 'dependsOn',
    to: to.map((t) => `${B}/pkg/${t}`),
    ...(completeness !== undefined ? { completeness } : {}),
  });
  const spdx3 = (nodes: unknown[]) =>
    loadedFromText(
      'deps.spdx3.json',
      JSON.stringify({
        '@context': 'https://spdx.org/rdf/3.0.1/spdx-context.jsonld',
        '@graph': [
          { type: 'CreationInfo', '@id': ci, specVersion: '3.0.1', created: '2026-12-01T10:00:00Z' },
          { type: 'SpdxDocument', spdxId: `${B}/doc`, creationInfo: ci, name: 'deps', rootElement: [`${B}/pkg/app`] },
          ...nodes,
        ],
      }),
    );
  const coverage = (loaded: ReturnType<typeof loadedFromText>, check: ProfileCheck) => evaluateProfile(emptyWorkspace, loaded, v6(check)).results[0]!;

  it('accepts the two fields under v6 only, and pattern or values only on the completeness', () => {
    expect(validateProfile(v6({ type: 'package-coverage', field: 'dependencies' }, { type: 'package-coverage', field: 'dependencyCompleteness', values: ['complete'] })).ok).toBe(true);
    expect(errorsOf({ ...v6({ type: 'package-coverage', field: 'dependencies' }), schema: PROFILE_SCHEMA_V5 }).join(' ')).toContain('requires schema');
    expect(errorsOf(v6({ type: 'package-coverage', field: 'dependencies', pattern: 'x' })).join(' ')).toContain('non-string');
  });

  it('measures which components enumerate their dependencies and how complete', () => {
    const loaded = spdx3([
      pkg('app'),
      pkg('lib'),
      pkg('both'),
      pkg('x'),
      dependsOn('app', ['lib'], 'complete'),
      dependsOn('both', ['x'], 'complete'),
      dependsOn('both', ['lib'], 'incomplete'),
    ]);
    expect(coverage(loaded, { type: 'package-coverage', field: 'dependencies' }).coverage).toMatchObject({ satisfied: 2, total: 4 });
    expect(coverage(loaded, { type: 'package-coverage', field: 'dependencyCompleteness' }).coverage).toMatchObject({ satisfied: 2, total: 4 });
    // "complete, incomplete" is not "complete": nothing is folded into one value.
    expect(coverage(loaded, { type: 'package-coverage', field: 'dependencyCompleteness', values: ['complete'] }).coverage).toMatchObject({ satisfied: 1 });
    expect(coverage(loaded, { type: 'package-coverage', field: 'dependencyCompleteness', subject: 'described', threshold: 100 }).pass).toBe(true);
  });

  it('reports the completeness as not evaluated when the compositions could not be read', () => {
    const loaded = loadedFromText(
      'c.cdx.json',
      JSON.stringify({
        bomFormat: 'CycloneDX',
        specVersion: '1.6',
        version: 1,
        metadata: { component: { type: 'application', 'bom-ref': 'app', name: 'app' } },
        dependencies: [{ ref: 'app', dependsOn: [] }],
        compositions: 'complete',
      }),
    );
    const completeness = coverage(loaded, { type: 'package-coverage', field: 'dependencyCompleteness', threshold: 100 });
    expect(completeness).toMatchObject({ pass: false, actual: 'not evaluated: the compositions could not be read in full' });
    expect(coverageShare(completeness)).toBe('not evaluated');
    expect(coverage(loaded, { type: 'package-coverage', field: 'dependencies', threshold: 100 }).pass).toBe(true);
  });

  it('works the relationships out once per report, not once per component', () => {
    const names = Array.from({ length: 500 }, (_, i) => `p${i}`);
    const loaded = spdx3([...names.map(pkg), ...names.slice(1).map((name, i) => dependsOn(names[i]!, [name], 'complete'))]);
    const relationships = CountingArray.of_(loaded.document.relationships);
    loaded.document.relationships = relationships;
    const report = evaluateProfile(
      emptyWorkspace,
      loaded,
      v6({ type: 'package-coverage', field: 'dependencies' }, { type: 'package-coverage', field: 'dependencyCompleteness' }),
    );
    expect(report.results.map((r) => r.coverage?.satisfied)).toEqual([499, 499]);
    expect(relationships.walks).toBe(1);
  });
});

describe('schema v6: the fields TR-03183-2 places on the deployable form and the source', () => {
  const FIELDS = ['executableProperty', 'archiveProperty', 'structuredProperty', 'sourceUri', 'deployableUri', 'securityTxt'] as const;

  it('accepts them under v6 only, and algorithms on deployableChecksum', () => {
    expect(validateProfile(v6(...FIELDS.map((field) => ({ type: 'package-coverage' as const, field })))).ok).toBe(true);
    expect(validateProfile(v6({ type: 'package-coverage', field: 'deployableChecksum', algorithms: ['SHA512'] })).ok).toBe(true);
    for (const field of [...FIELDS, 'deployableChecksum' as const]) {
      expect(errorsOf({ ...v6({ type: 'package-coverage', field }), schema: PROFILE_SCHEMA_V5 }).join(' '), field).toContain('requires schema');
    }
    expect(errorsOf(v6({ type: 'package-coverage', field: 'sourceUri', algorithms: ['SHA512'] })).join(' ')).toContain('algorithms');
  });

  /** Which components satisfy a check, by name. */
  const satisfying = (name: string, check: ProfileCheck): string[] => {
    const loaded = loadFixtureDocument(name);
    const profile = v6(check);
    return loaded.document.elements
      .filter((e) => e.kind === 'package')
      .filter((element) => {
        const single = { ...loaded, document: { ...loaded.document, elements: [element] } };
        return evaluateProfile(emptyWorkspace, single, profile).results[0]!.coverage!.satisfied === 1;
      })
      .map((e) => e.name)
      .sort();
  };

  it.each(['bsi/tr-8.2.spdx3.json', 'bsi/tr-8.2-literal.spdx3.json', 'bsi/tr-8.2.cdx.json', 'bsi/tr-8.2-literal.cdx.json'])(
    '%s states the same per component in either format',
    (name) => {
      const field = (fieldName: string, extra: Record<string, unknown> = {}) =>
        satisfying(name, { type: 'package-coverage', field: fieldName, ...extra } as ProfileCheck);
      expect(field('deployableChecksum', { algorithms: ['SHA512'] })).toEqual(['acme-app', 'acme-lib']);
      expect(field('executableProperty', { values: ['executable'] })).toEqual(['acme-app']);
      expect(field('executableProperty', { values: ['non-executable'] })).toEqual(['acme-lib']);
      expect(field('archiveProperty', { values: ['archive'] })).toEqual(['acme-lib']);
      expect(field('archiveProperty', { values: ['no archive'] })).toEqual(['acme-app']);
      expect(field('structuredProperty', { values: ['structured'] })).toEqual(['acme-lib']);
      expect(field('structuredProperty', { values: ['unstructured'] })).toEqual(['acme-app']);
      expect(field('sourceUri')).toEqual(['acme-app']);
      expect(field('deployableUri')).toEqual(['acme-app', 'acme-lib']);
      expect(field('securityTxt')).toEqual(['acme-app']);
    },
  );

  it('reads a missing SPDX 3 purpose as a negative statement only when the TR marker says the list states the properties', () => {
    const B = 'https://acme.example';
    const ci = '_:ci';
    const loaded = loadedFromText(
      'p.spdx3.json',
      JSON.stringify({
        '@context': 'https://spdx.org/rdf/3.0.1/spdx-context.jsonld',
        '@graph': [
          { type: 'CreationInfo', '@id': ci, specVersion: '3.0.1', created: '2026-12-01T10:00:00Z' },
          { type: 'SpdxDocument', spdxId: `${B}/doc`, creationInfo: ci, name: 'p', rootElement: [`${B}/pkg/app`] },
          { type: 'software_Package', spdxId: `${B}/pkg/app`, creationInfo: ci, name: 'app', software_packageVersion: '1' },
          { type: 'software_File', spdxId: `${B}/file/app`, creationInfo: ci, name: 'app.bin', software_additionalPurpose: ['library'] },
          { type: 'Relationship', spdxId: `${B}/rel/d`, creationInfo: ci, from: `${B}/pkg/app`, relationshipType: 'hasDistributionArtifact', to: [`${B}/file/app`] },
        ],
      }),
    );
    for (const field of ['executableProperty', 'archiveProperty', 'structuredProperty'] as const) {
      expect(evaluateProfile(emptyWorkspace, loaded, v6({ type: 'package-coverage', field })).results[0]!.coverage!.satisfied, field).toBe(0);
    }
  });
});
