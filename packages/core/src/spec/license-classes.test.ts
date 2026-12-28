import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { describe, expect, it } from 'vitest';
import {
  EXCEPTION_CLASS_COUNT,
  LICENSE_CLASSES,
  LICENSE_CLASS_COUNT,
  LICENSE_CLASS_LABEL,
  LICENSE_CLASS_SOURCE,
  SCANCODE_CATEGORY_CLASS,
  classOfCategory,
  exceptionCategory,
  licenseCategory,
} from './license-classes';

/**
 * The class table: one ScanCode LicenseDB category per identifier and
 * exception of the vendored SPDX License List, and the six classes of the
 * licence review. Pinned: every identifier has a category, the categories map
 * onto the classes as the plan's table says, the one identifier the
 * LicenseDB lacks is derived from its successor, and the snapshot names its
 * source, date, digest and licence.
 */

const require = createRequire(import.meta.url);
const snapshot = JSON.parse(
  readFileSync(new URL('../../scripts/data/scancode-licensedb/licenses.json', import.meta.url), 'utf8'),
) as Record<string, unknown>;

describe('licence classes', () => {
  it('gives every SPDX identifier and exception of the vendored list a category', () => {
    const ids = [...(require('spdx-license-ids') as string[]), ...(require('spdx-license-ids/deprecated.json') as string[])];
    const exceptions = [...(require('spdx-exceptions') as string[]), ...(require('spdx-exceptions/deprecated.json') as string[])];
    expect(ids.filter((id) => licenseCategory(id) === undefined)).toEqual([]);
    expect(exceptions.filter((id) => exceptionCategory(id) === undefined)).toEqual([]);
    expect(LICENSE_CLASS_COUNT).toBe(new Set(ids).size);
    expect(EXCEPTION_CLASS_COUNT).toBe(new Set(exceptions).size);
  });

  it('maps the ScanCode categories onto six classes', () => {
    expect(SCANCODE_CATEGORY_CLASS).toEqual({
      Permissive: 'permissive',
      'Public Domain': 'permissive',
      'Copyleft Limited': 'limited-copyleft',
      Copyleft: 'copyleft',
      'Non-Commercial': 'restricted',
      'Source-available': 'restricted',
      'Free Restricted': 'restricted',
      'Proprietary Free': 'restricted',
      Commercial: 'restricted',
      'Patent License': 'restricted',
      CLA: 'restricted',
      'Unstated License': 'unclear',
    });
    expect(LICENSE_CLASSES.map((c) => LICENSE_CLASS_LABEL[c])).toEqual([
      'Permissive',
      'Limited copyleft',
      'Copyleft',
      'Restricted use',
      'Unclear',
      'No statement',
    ]);
  });

  it.each([
    ['MIT', 'Permissive', 'permissive'],
    ['CC0-1.0', 'Public Domain', 'permissive'],
    ['MPL-2.0', 'Copyleft Limited', 'limited-copyleft'],
    ['GPL-3.0-only', 'Copyleft', 'copyleft'],
    ['AGPL-3.0-or-later', 'Copyleft', 'copyleft'],
    ['CC-BY-NC-4.0', 'Non-Commercial', 'restricted'],
    ['SSPL-1.0', 'Source-available', 'restricted'],
    // OSI-approved, yet Proprietary Free in the LicenseDB: the class says restricted use, never "not open source".
    ['SISSL', 'Proprietary Free', 'restricted'],
    ['Watcom-1.0', 'Proprietary Free', 'restricted'],
    ['any-OSI', 'Unstated License', 'unclear'],
  ])('reads %s as %s, class %s', (id, category, cls) => {
    expect(licenseCategory(id)).toBe(category);
    expect(classOfCategory(licenseCategory(id)!)).toBe(cls);
  });

  it('matches identifiers case-insensitively and knows exceptions apart from licences', () => {
    expect(licenseCategory('apache-2.0')).toBe('Permissive');
    expect(licenseCategory('Classpath-exception-2.0')).toBeUndefined();
    expect(exceptionCategory('classpath-exception-2.0')).toBe('Copyleft Limited');
    expect(exceptionCategory('LLVM-exception')).toBe('Permissive');
    expect(exceptionCategory('MIT')).toBeUndefined();
    expect(licenseCategory('LicenseRef-acme-proprietary')).toBeUndefined();
    expect(licenseCategory('Ecme-Public-1.0')).toBeUndefined();
  });

  it('takes deprecated identifiers from deprecated entries, and derives the one without any entry', () => {
    expect(licenseCategory('GPL-2.0')).toBe('Copyleft');
    // `+` is the or-later operator, not part of an identifier; the expression reader strips it.
    expect(licenseCategory('GPL-2.0+')).toBeUndefined();
    expect(licenseCategory('GPL-2.0-with-classpath-exception')).toBe('Copyleft Limited');
    expect(snapshot.fromDeprecatedEntries).toContain('GPL-2.0-with-classpath-exception');
    // The successor GPL-2.0 WITH Bison-exception-2.2: a copyleft licence, limited by an exception filed as Copyleft Limited.
    expect(licenseCategory('GPL-2.0-with-bison-exception')).toBe('Copyleft Limited');
    expect(Object.keys(snapshot.derived as object)).toEqual(['GPL-2.0-with-bison-exception']);
  });

  it('names the source, the date, the digest of the index and its licence', () => {
    expect(LICENSE_CLASS_SOURCE).toMatchObject({
      name: 'ScanCode LicenseDB',
      index: 'https://scancode-licensedb.aboutcode.org/index.json',
      license: 'CC-BY-4.0',
    });
    expect(LICENSE_CLASS_SOURCE.retrieved).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(LICENSE_CLASS_SOURCE.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(snapshot).toMatchObject({
      source: LICENSE_CLASS_SOURCE.index,
      retrieved: LICENSE_CLASS_SOURCE.retrieved,
      sha256: LICENSE_CLASS_SOURCE.sha256,
      license: 'CC-BY-4.0',
    });
  });
});
