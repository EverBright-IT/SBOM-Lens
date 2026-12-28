import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  DECISIVE_SAMPLE,
  classifyExpression,
  createExpressionClassifier,
  describeDecisive,
  parseExpressionTree,
} from './license-expression';
import { EXCEPTION_CLASS_COUNT, exceptionCategory } from '../spec/license-classes';

/**
 * Evaluating a licence expression (plan S3). OR takes the mildest class,
 * AND the strictest, in the order permissive, unclear, limited copyleft,
 * copyleft, restricted. WITH keeps the class of the licence, except that an
 * exception filed as Copyleft Limited limits a copyleft licence. WITH
 * binds tighter than AND, AND tighter than OR. The grammar and the SPDX 3
 * lower-case operators are the ones of parse/spec-lint.ts. The verdict names
 * the identifiers that decide it.
 */

const cls = (expression: string | undefined, spdx3 = false) => classifyExpression(expression, { spdx3 }).class;

/** Every exception of the vendored SPDX list, from the snapshot the class table is generated from. */
function listedExceptions(): string[] {
  const snapshot = JSON.parse(
    readFileSync(new URL('../../scripts/data/scancode-licensedb/licenses.json', import.meta.url), 'utf8'),
  ) as { exceptions: Record<string, string> };
  const ids = Object.keys(snapshot.exceptions);
  expect(ids).toHaveLength(EXCEPTION_CLASS_COUNT);
  return ids;
}
const texts = (expression: string) => classifyExpression(expression).decisive.map((t) => t.text);

describe('classifyExpression: one identifier', () => {
  it.each([
    ['MIT', 'permissive', 'Permissive'],
    ['CC0-1.0', 'permissive', 'Public Domain'],
    ['MPL-2.0', 'limited-copyleft', 'Copyleft Limited'],
    ['GPL-3.0-only', 'copyleft', 'Copyleft'],
    ['SSPL-1.0', 'restricted', 'Source-available'],
    ['SISSL', 'restricted', 'Proprietary Free'],
    ['any-OSI', 'unclear', 'Unstated License'],
  ])('%s reads as %s, from the category %s', (expression, expected, category) => {
    const verdict = classifyExpression(expression);
    expect(verdict).toMatchObject({ class: expected, form: 'expression', decisiveCount: 1 });
    expect(verdict.decisive[0]).toMatchObject({ text: expression, category });
  });

  it('reads a LicenseRef, an identifier not on the list and a licence name as unclear, and says why', () => {
    expect(classifyExpression('LicenseRef-acme-proprietary')).toMatchObject({ class: 'unclear', decisive: [{ unclear: 'ref' }] });
    expect(classifyExpression('DocumentRef-x:LicenseRef-y')).toMatchObject({ class: 'unclear', decisive: [{ unclear: 'ref' }] });
    expect(classifyExpression('Ecme-Public-1.0')).toMatchObject({ class: 'unclear', decisive: [{ unclear: 'unlisted' }] });
    expect(classifyExpression('MIT License')).toMatchObject({ class: 'unclear', form: 'text', decisive: [], decisiveCount: 0 });
  });

  it('reads a missing value, NONE and NOASSERTION as no statement', () => {
    for (const value of [undefined, '', '  ', 'NONE', 'NOASSERTION']) {
      expect(classifyExpression(value)).toMatchObject({ class: 'none', form: 'none', decisiveCount: 0 });
    }
  });

  it('matches identifiers case-insensitively and strips the or-later plus for the lookup only', () => {
    expect(classifyExpression('apache-2.0').class).toBe('permissive');
    expect(classifyExpression('GPL-2.0+')).toMatchObject({ class: 'copyleft', decisive: [{ text: 'GPL-2.0+', category: 'Copyleft' }] });
    expect(classifyExpression('LGPL-2.1+').class).toBe('limited-copyleft');
  });
});

describe('classifyExpression: operators', () => {
  it('takes the mildest class under OR and the strictest under AND', () => {
    expect(cls('MIT OR GPL-3.0-only')).toBe('permissive');
    expect(cls('MIT AND GPL-3.0-only')).toBe('copyleft');
    expect(cls('MPL-2.0 OR SSPL-1.0')).toBe('limited-copyleft');
    expect(cls('MPL-2.0 AND SSPL-1.0')).toBe('restricted');
  });

  it('ranks unclear between permissive and limited copyleft', () => {
    expect(cls('MIT AND LicenseRef-x')).toBe('unclear');
    expect(cls('LicenseRef-x OR MPL-2.0')).toBe('unclear');
    expect(cls('LicenseRef-x AND MPL-2.0')).toBe('limited-copyleft');
    expect(cls('LicenseRef-x OR MIT')).toBe('permissive');
  });

  it('binds WITH before AND before OR, and parentheses before all', () => {
    expect(cls('MIT OR GPL-2.0-only AND SSPL-1.0')).toBe('permissive');
    expect(cls('(MIT OR GPL-2.0-only) AND SSPL-1.0')).toBe('restricted');
    expect(cls('SSPL-1.0 AND MIT OR GPL-3.0-only')).toBe('copyleft');
    expect(cls('GPL-2.0-only WITH Classpath-exception-2.0 AND MIT')).toBe('limited-copyleft');
    expect(cls('MIT OR GPL-2.0-only WITH Classpath-exception-2.0')).toBe('permissive');
  });

  it('lets an exception filed as Copyleft Limited limit a copyleft licence', () => {
    expect(cls('GPL-2.0-only WITH Classpath-exception-2.0')).toBe('limited-copyleft');
    expect(cls('GPL-3.0-only WITH GCC-exception-3.1')).toBe('limited-copyleft');
    expect(classifyExpression('GPL-2.0-only WITH Classpath-exception-2.0').decisive).toEqual([
      { text: 'GPL-2.0-only WITH Classpath-exception-2.0', category: 'Copyleft Limited' },
    ]);
  });

  it('keeps the class of the licence under every other WITH', () => {
    expect(cls('Apache-2.0 WITH LLVM-exception')).toBe('permissive');
    expect(cls('MIT WITH Classpath-exception-2.0')).toBe('permissive');
    expect(cls('LGPL-2.1-only WITH Classpath-exception-2.0')).toBe('limited-copyleft');
    // An exception adds to a licence; it does not make one the list lacks any clearer.
    expect(cls('LicenseRef-x WITH LLVM-exception')).toBe('unclear');
  });

  it('never lets an exception lift a licence: no permissive class out of a WITH', () => {
    // The LicenseDB files eight exceptions as Permissive. They are written for
    // permissive licences; on any other licence they change nothing.
    expect(cls('SSPL-1.0 WITH LLVM-exception')).toBe('restricted');
    expect(cls('CC-BY-NC-4.0 WITH Classpath-exception-2.0')).toBe('restricted');
    expect(cls('GPL-3.0-only WITH LLVM-exception')).toBe('copyleft');
    expect(cls('GPL-2.0-or-later WITH GStreamer-exception-2008')).toBe('copyleft');
    expect(cls('AGPL-3.0-only WITH Swift-exception')).toBe('copyleft');
    expect(cls('LGPL-2.1-only WITH LLVM-exception')).toBe('limited-copyleft');
    expect(cls('CC-BY-SA-3.0 WITH GNOME-examples-exception')).toBe('limited-copyleft');
    expect(cls('(GPL-3.0-only OR SSPL-1.0) WITH fmt-exception')).toBe('copyleft');
    // The category in the reason is the one the class rests on: the licence's.
    expect(classifyExpression('GPL-3.0-only WITH LLVM-exception').decisive).toEqual([
      { text: 'GPL-3.0-only WITH LLVM-exception', category: 'Copyleft' },
    ]);
    expect(classifyExpression('SSPL-1.0 WITH LLVM-exception').decisive).toEqual([
      { text: 'SSPL-1.0 WITH LLVM-exception', category: 'Source-available' },
    ]);
  });

  it('holds for every listed exception on every class of licence', () => {
    const licences = { permissive: 'MIT', 'limited-copyleft': 'MPL-2.0', copyleft: 'GPL-3.0-only', restricted: 'SSPL-1.0' } as const;
    for (const exception of listedExceptions()) {
      const limited = exceptionCategory(exception) === 'Copyleft Limited';
      expect(cls(`${licences.permissive} WITH ${exception}`), exception).toBe('permissive');
      expect(cls(`${licences['limited-copyleft']} WITH ${exception}`), exception).toBe('limited-copyleft');
      expect(cls(`${licences.copyleft} WITH ${exception}`), exception).toBe(limited ? 'limited-copyleft' : 'copyleft');
      expect(cls(`${licences.restricted} WITH ${exception}`), exception).toBe('restricted');
    }
  });

  it('reads an exception it does not know as unclear at least, because it may also restrict', () => {
    expect(classifyExpression('Apache-2.0 WITH Ecme-exception')).toMatchObject({
      class: 'unclear',
      decisive: [{ text: 'Apache-2.0 WITH Ecme-exception', unclear: 'exception' }],
    });
    expect(cls('GPL-3.0-only WITH Ecme-exception')).toBe('copyleft');
    expect(cls('Apache-2.0 WITH AdditionRef-acme-extra', true)).toBe('unclear');
    expect(cls('Apache-2.0 WITH DocumentRef-x:AdditionRef-acme-extra', true)).toBe('unclear');
    // In SPDX 2.3 the same name is an idstring like any other exception the list lacks.
    expect(classifyExpression('Apache-2.0 WITH AdditionRef-acme-extra')).toMatchObject({ class: 'unclear', form: 'expression' });
  });

  it('reads the SPDX 3 lower-case operators only in SPDX 3', () => {
    expect(cls('mit or gpl-3.0-only', true)).toBe('permissive');
    expect(cls('gpl-2.0-only with classpath-exception-2.0', true)).toBe('limited-copyleft');
    expect(classifyExpression('mit or gpl-3.0-only')).toMatchObject({ class: 'unclear', form: 'text' });
  });
});

describe('classifyExpression: the identifiers that decide', () => {
  it('names the terms of the deciding class only, in order, each once', () => {
    expect(texts('GPL-2.0-only AND (MIT OR LGPL-2.1-only) AND GPL-3.0-only')).toEqual(['GPL-2.0-only', 'GPL-3.0-only']);
    expect(texts('(MIT AND LGPL-2.1-only) OR (BSD-3-Clause AND MPL-2.0 AND GPL-3.0-only)')).toEqual(['LGPL-2.1-only']);
    expect(texts('MIT OR Apache-2.0')).toEqual(['MIT', 'Apache-2.0']);
    expect(classifyExpression('MIT OR mit OR MIT').decisiveCount).toBe(1);
  });

  it('describes them in a few words', () => {
    expect(describeDecisive(classifyExpression('MIT'))).toBe('names MIT');
    expect(describeDecisive(classifyExpression('GPL-2.0-only AND GPL-3.0-only'))).toBe('names GPL-2.0-only and GPL-3.0-only');
    const many = Array.from({ length: 15 }, (_, i) => `LicenseRef-a${i}`).join(' AND ');
    expect(describeDecisive(classifyExpression(many))).toBe('names LicenseRef-a0 and 14 more');
    expect(describeDecisive(classifyExpression('NOASSERTION'))).toBe('');
  });

  it('keeps a bounded sample and counts the rest', () => {
    const expression = Array.from({ length: 50 }, (_, i) => `LicenseRef-a${i}`).join(' OR ');
    const verdict = classifyExpression(expression);
    expect(verdict.decisive).toHaveLength(DECISIVE_SAMPLE);
    expect(verdict.decisiveCount).toBe(50);
  });

  it('lists the classes of the licences an expression names, exceptions aside', () => {
    expect(classifyExpression('MIT OR GPL-2.0-only').named).toEqual(['permissive', 'copyleft']);
    expect(classifyExpression('GPL-2.0-only WITH Classpath-exception-2.0').named).toEqual(['copyleft']);
    expect(classifyExpression('NOASSERTION').named).toEqual([]);
  });
});

describe('classifyExpression: hostile input', () => {
  it('reads 100,000 nested parentheses without recursion', { timeout: 30_000 }, () => {
    const depth = 100_000;
    const expression = `${'('.repeat(depth)}MIT AND GPL-3.0-only${')'.repeat(depth)}`;
    expect(classifyExpression(expression)).toMatchObject({ class: 'copyleft', decisiveCount: 1 });
    expect(classifyExpression(`${'('.repeat(depth)}MIT`)).toMatchObject({ class: 'unclear', form: 'text' });
  });

  it('reads a 1 MB expression in one pass and keeps its sample bounded', { timeout: 30_000 }, () => {
    const terms: string[] = [];
    for (let i = 0, length = 0; length < 1_000_000; i++) {
      const term = i % 3 === 0 ? `LicenseRef-x${i}` : i % 3 === 1 ? 'MIT' : 'GPL-2.0-only WITH Classpath-exception-2.0';
      terms.push(term);
      length += term.length + 5;
    }
    const expression = terms.join(' AND ');
    expect(expression.length).toBeGreaterThanOrEqual(1_000_000);
    const verdict = classifyExpression(expression);
    expect(verdict.class).toBe('limited-copyleft');
    expect(verdict.decisive).toHaveLength(1);
    expect(verdict.decisiveCount).toBe(1);
    expect(classifyExpression(terms.join(' OR ')).decisive.length).toBeLessThanOrEqual(DECISIVE_SAMPLE);
  });

  it('builds one node per operand and operator', () => {
    expect(parseExpressionTree('MIT AND (Apache-2.0 OR GPL-2.0-only WITH Classpath-exception-2.0)')!.nodes).toHaveLength(6);
    expect(parseExpressionTree('NOASSERTION')).toBeUndefined();
    expect(parseExpressionTree('MIT AND')).toBeUndefined();
  });
});

describe('createExpressionClassifier', () => {
  it('evaluates each expression once per dialect', () => {
    const classifier = createExpressionClassifier();
    for (let i = 0; i < 1000; i++) classifier.classify('MIT OR GPL-3.0-only', { spdx3: false });
    classifier.classify('MIT OR GPL-3.0-only', { spdx3: true });
    classifier.classify(' MIT OR GPL-3.0-only ', { spdx3: false });
    classifier.classify('NOASSERTION', { spdx3: false });
    expect(classifier.evaluated).toBe(2);
    expect(classifier.classify('MIT OR GPL-3.0-only', { spdx3: false }).class).toBe('permissive');
  });
});

describe('classifyExpression: WITH over a group', () => {
  it('lets the WITH decide when it changes the class of its group, and names it with the group', () => {
    expect(classifyExpression('(MIT OR Apache-2.0) WITH Ecme-exception')).toMatchObject({
      class: 'unclear',
      decisive: [{ text: '(MIT OR Apache-2.0) WITH Ecme-exception', unclear: 'exception' }],
      decisiveCount: 1,
    });
    expect(classifyExpression('(GPL-2.0-only OR GPL-3.0-only) WITH Classpath-exception-2.0')).toMatchObject({
      class: 'limited-copyleft',
      decisive: [{ text: '(GPL-2.0-only OR GPL-3.0-only) WITH Classpath-exception-2.0', category: 'Copyleft Limited' }],
    });
    expect(texts('MIT AND (GPL-2.0-only OR GPL-3.0-only) WITH Classpath-exception-2.0')).toEqual([
      '(GPL-2.0-only OR GPL-3.0-only) WITH Classpath-exception-2.0',
    ]);
  });

  it('hands the decision to the group when the WITH leaves its class as it is', () => {
    expect(classifyExpression('(GPL-3.0-only OR SSPL-1.0) WITH Ecme-exception')).toMatchObject({
      class: 'copyleft',
      decisive: [{ text: 'GPL-3.0-only', category: 'Copyleft' }],
    });
    // A single identifier in parentheses is a term like any other.
    expect(texts('(GPL-2.0-only) WITH Classpath-exception-2.0')).toEqual(['GPL-2.0-only WITH Classpath-exception-2.0']);
  });

  it('cuts a long group in the name of the term, not in its class', { timeout: 30_000 }, () => {
    const group = `(${Array.from({ length: 20_000 }, (_, i) => (i % 2 === 0 ? 'MIT' : 'ISC')).join(' OR ')})`;
    const verdict = classifyExpression(`${group} WITH Classpath-exception-2.0 AND GPL-3.0-only`);
    expect(verdict.class).toBe('copyleft');
    const unclear = classifyExpression(`${group} WITH Ecme-exception`);
    expect(unclear.class).toBe('unclear');
    expect(unclear.decisive[0]!.text.length).toBeLessThanOrEqual(256);
    expect(unclear.decisive[0]!.text.endsWith('...')).toBe(true);
  });

  it('stays linear on groups nested in WITH over and over', { timeout: 30_000 }, () => {
    let expression = 'MIT';
    for (let i = 0; i < 5_000; i++) expression = `(${expression} OR ISC) WITH Ecme-exception`;
    const verdict = classifyExpression(expression);
    expect(verdict.class).toBe('unclear');
    expect(verdict.decisive[0]!.text.length).toBeLessThanOrEqual(256);
  });
});

describe('classifyExpression: single terms and every deciding term', () => {
  it('says when one term is the whole expression', () => {
    expect(classifyExpression('MIT').single).toBe(true);
    expect(classifyExpression('(GPL-2.0-only WITH Classpath-exception-2.0)').single).toBe(true);
    expect(classifyExpression('(MIT OR ISC) WITH Ecme-exception').single).toBe(true);
    expect(classifyExpression('MIT OR GPL-3.0-only').single).toBe(false);
    expect(classifyExpression('NOASSERTION').single).toBe(false);
  });

  it('lists every distinct deciding term, past the sample', () => {
    const expression = Array.from({ length: 50 }, (_, i) => `LicenseRef-a${i}`).join(' OR ');
    const verdict = classifyExpression(`${expression} OR LicenseRef-a0`);
    expect(verdict.decidingTerms).toHaveLength(50);
    expect(classifyExpression('MIT OR GPL-3.0-only').decidingTerms).toEqual(['MIT']);
    expect(classifyExpression('Apache-2.0 WITH LLVM-exception AND MIT').decidingTerms).toEqual(['Apache-2.0 WITH LLVM-exception', 'MIT']);
  });
});
