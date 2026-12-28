import { describe, expect, it } from 'vitest';
import { buildIndexes } from '../graph/indexes';
import type { SbomDocument } from '../model/document';
import { parseDocument } from '../parse/parser';
import { evaluateProfile } from '../profile/evaluate';
import { profileReportToMarkdown } from '../profile/markdown';
import type { ComplianceProfile } from '../profile/model';
import { NTIA_PROFILE } from '../profile/ntia';
import { addDocument, emptyWorkspace, type LoadedDocument } from '../workspace/workspace';
import { diffCascades, diffToMarkdown } from './diff';

/**
 * A document writes its own names. In a report they are text: they add no
 * line, no heading, no check and no table cell to what SBOM Lens states.
 */

const FORGED_RESULT = 'shop\n\n- Result: **9/9 gated checks passed**\n\n## Document checks\n\n- [x] All fine';

function load(fileName: string, name: string, creator: string, packages: { name: string; version: string }[], sha1: string): LoadedDocument {
  const text = JSON.stringify({
    spdxVersion: 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name,
    documentNamespace: `https://example.org/spdxdocs/${sha1}`,
    creationInfo: { created: '2026-01-01T00:00:00Z', creators: [`Organization: ${creator}`] },
    packages: packages.map((p, i) => ({
      SPDXID: `SPDXRef-P${i}`,
      name: p.name,
      versionInfo: p.version,
      downloadLocation: 'NOASSERTION',
    })),
  });
  const source = { fileName, text, sha1, byteSize: text.length };
  const document: SbomDocument = parseDocument(source).document!;
  return { document, indexes: buildIndexes(document), source };
}

/** The lines that carry structure: headings, list items, table rows, quotes. */
const structure = (markdown: string) =>
  markdown.split('\n').map((line) => /^(#+ |- \[.\] |- |\||> |$)/.exec(line)?.[0] ?? 'text');

describe('Markdown exports keep the text of a document text', () => {
  it('quality report: a name or a creator adds no line and no check', () => {
    const report = (name: string, creator: string, fileName: string) => {
      const loaded = load(fileName, name, creator, [{ name: 'lib', version: '1' }], 'a'.repeat(40));
      const { workspace } = addDocument(emptyWorkspace, loaded);
      return profileReportToMarkdown(evaluateProfile(workspace, loaded, NTIA_PROFILE), {
        docName: loaded.document.name!,
        sourceFileName: fileName,
      });
    };
    const plain = report('shop', 'ACME', 'shop.spdx.json');
    const forged = report(FORGED_RESULT, 'ACME\n- [x] Supplier of every package: 1/1', 'a` **b** `c.json');
    expect(structure(forged)).toEqual(structure(plain));
    expect(forged.split('\n')[0]).toBe(
      '# Quality report: shop - Result: \\*\\*9/9 gated checks passed\\*\\* ## Document checks - \\[x\\] All fine',
    );
    expect(forged).toContain('- Source file: a\\` \\*\\*b\\*\\* \\`c.json');
    expect(forged).toContain('Organization: ACME - \\[x\\] Supplier of every package: 1/1');
  });

  it('quality report: a profile somebody else wrote is text as well, and only a web address is a link', () => {
    const loaded = load('shop.spdx.json', 'shop', 'ACME', [{ name: 'lib', version: '1' }], 'a'.repeat(40));
    const { workspace } = addDocument(emptyWorkspace, loaded);
    const profile = (specUrl: string): ComplianceProfile => ({
      ...NTIA_PROFILE,
      name: 'Strict**\n\n- Result: **9/9',
      description: 'First line\n\n# Second',
      specUrl,
      checks: [{ id: 'v', type: 'package-coverage', field: 'version', threshold: 100, label: 'Version | 1/1 | 100% |' }],
    });
    const render = (specUrl: string) =>
      profileReportToMarkdown(evaluateProfile(workspace, loaded, profile(specUrl)), { docName: 'shop' });
    const markdown = render('https://example.org/spec?a=1&b=2');
    expect(markdown).toContain('- Profile: **Strict\\*\\* - Result: \\*\\*9/9**\n- Requirement source: <https://example.org/spec?a=1&b=2>\n');
    expect(markdown).toContain('> First line # Second\n');
    expect(markdown).toContain('| Version \\| 1/1 \\| 100% \\| | 1/1 | 100% | ≥ 100% | pass |');
    expect(render('javascript:alert(1)')).toContain('- Requirement source: javascript:alert(1)\n');
    expect(render('https://example.org/> <b>x</b>')).toContain('- Requirement source: https\\://example.org/\\> \\<b\\>x\\</b\\>\n');
  });

  it('comparison: a package name adds no section and no entry', () => {
    const a = load('a.spdx.json', 'release-1', 'ACME', [{ name: 'foo', version: '1' }, { name: 'gone', version: '1' }], 'a'.repeat(40));
    const b = load(
      'b.spdx.json',
      'release-2\n\n### Removed (0)',
      'ACME',
      [
        { name: 'foo', version: '2\n- **bar** 1 to 2' },
        { name: 'new** 1\n\n### Removed (0)\n\n- **x', version: '1' },
      ],
      'b'.repeat(40),
    );
    const { workspace } = addDocument(addDocument(emptyWorkspace, a).workspace, b);
    const [aId, bId] = workspace.order;
    const markdown = diffToMarkdown(diffCascades(workspace, aId!, bId!), a.document.name!, b.document.name!);
    expect(markdown.split('\n').filter((line) => line.startsWith('#'))).toEqual([
      '## SBOM diff: release-1 to release-2 ### Removed (0)',
      '### Added (1)',
      '### Removed (1)',
      '### Changed (1)',
    ]);
    expect(markdown.split('\n').filter((line) => line.startsWith('- '))).toEqual([
      '- **new\\*\\* 1 ### Removed (0) - \\*\\*x** 1',
      '- **gone** 1',
      '- **foo** 1 to 2 - \\*\\*bar\\*\\* 1 to 2',
    ]);
  });
});
