import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseDocument } from './parse/parser';
import { CRYPTO_BSI_TR02102_PROFILE } from './profile/crypto-bsi-tr02102';
import { CRYPTO_DORA_PROFILE } from './profile/crypto-dora';
import { CRYPTO_EU_ROADMAP_PROFILE } from './profile/crypto-eu-roadmap';
import { CRYPTO_PCI_PROFILE } from './profile/crypto-pci';
import { evaluateProfile } from './profile/evaluate';
import type { ComplianceProfile } from './profile/model';
import { loadedFromText } from './test-fixtures';
import { addDocument, emptyWorkspace } from './workspace/workspace';

/**
 * Optional check against a private SBOM corpus that must never be committed.
 * Runs only when SBOM_CORPUS_DIR is set:
 *
 *   SBOM_CORPUS_DIR=~/sboms npm run check-corpus
 *
 * Asserts that every tag-value .spdx file yields a document, and prints a
 * summary of formats and diagnostic codes across the whole corpus.
 */
const corpusDir = process.env.SBOM_CORPUS_DIR;

describe.skipIf(!corpusDir)('private corpus', () => {
  it('parses every SPDX file in the corpus', () => {
    const files = walk(corpusDir!).filter((f) => /\.(spdx|json|xml)$/i.test(f));
    expect(files.length).toBeGreaterThan(0);

    const stats = { parsed: 0, unsupported: 0, failed: [] as string[] };
    const diagnosticCodes = new Map<string, number>();

    for (const file of files) {
      const text = readFileSync(file, 'utf8');
      const sha1 = createHash('sha1').update(text, 'utf8').digest('hex');
      const { document, diagnostics } = parseDocument({
        fileName: file,
        text,
        sha1,
        byteSize: text.length,
      });
      for (const d of diagnostics) {
        diagnosticCodes.set(d.code, (diagnosticCodes.get(d.code) ?? 0) + 1);
      }
      if (document) {
        stats.parsed++;
      } else if (file.toLowerCase().endsWith('.spdx')) {
        stats.failed.push(`${file}: ${diagnostics[0]?.message}`);
      } else {
        stats.unsupported++; // .json files may legitimately be Trivy-native etc.
      }
    }

    console.log(
      `corpus: ${stats.parsed} parsed, ${stats.unsupported} recognized-unsupported, ${stats.failed.length} failed of ${files.length} files`,
    );
    console.log(
      'diagnostics:',
      Object.fromEntries([...diagnosticCodes.entries()].sort((a, b) => b[1] - a[1])),
    );
    expect(stats.failed, stats.failed.join('\n')).toEqual([]);
  });

  it('reads the CBOMs in the corpus: rows with assets in scope, against the stated family only', () => {
    const presets = [CRYPTO_EU_ROADMAP_PROFILE, CRYPTO_PCI_PROFILE, CRYPTO_BSI_TR02102_PROFILE, CRYPTO_DORA_PROFILE];
    // The same rows scoped by the stated 1.7 family alone: identification may widen a row, never narrow it.
    const statedOnly = (profile: ComplianceProfile): ComplianceProfile => ({
      ...profile,
      checks: profile.checks.map((check) =>
        check.type === 'crypto-coverage' && check.identifiedAs ? { ...check, families: check.identifiedAs, identifiedAs: undefined } : check,
      ),
    });
    const inScope = (report: ReturnType<typeof evaluateProfile>) => report.results.filter((r) => (r.coverage?.total ?? 0) > 0).length;
    let cboms = 0;
    for (const file of walk(corpusDir!).filter((f) => /\.(json|xml)$/i.test(f))) {
      let loaded: ReturnType<typeof loadedFromText>;
      try {
        loaded = loadedFromText(file.split('/').pop()!, readFileSync(file, 'utf8'));
      } catch {
        continue; // not an SBOM; the first test accounts for such files
      }
      if (!loaded.document.elements.some((e) => e.crypto !== undefined)) continue;
      cboms++;
      const ws = addDocument(emptyWorkspace, loaded).workspace;
      const parts = presets.map((profile) => {
        const read = inScope(evaluateProfile(ws, loaded, profile));
        const stated = inScope(evaluateProfile(ws, loaded, statedOnly(profile)));
        expect(read, `${file}: ${profile.name}`).toBeGreaterThanOrEqual(stated);
        return `${profile.name.split(':')[0]} ${stated}->${read}`;
      });
      console.log(`${file.split('/').pop()}: ${parts.join(' | ')}`);
    }
    console.log(`cbom: ${cboms} CBOM(s) in the corpus`);
  });
});

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name.startsWith('.')) continue;
    const path = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(path));
    else if (entry.isFile()) out.push(path);
  }
  return out;
}
