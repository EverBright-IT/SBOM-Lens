import { describe, expect, it } from 'vitest';
import { splitPurl } from './purl';
import { loadFixtureDocument } from '../test-fixtures';

/**
 * The synthetic licence fixtures (fixtures/licenses/): an image SBOM in SPDX
 * 2.3 JSON and one in CycloneDX 1.6 JSON, each with the image itself,
 * application packages and system packages, and licence statements of every
 * shape the licence review has to sort. All names are made up (ACME, ECME).
 */

const purlTypes = (name: string) => {
  const counts: Record<string, number> = {};
  for (const element of loadFixtureDocument(name).document.elements) {
    if (element.kind !== 'package') continue;
    const type = element.purl ? (splitPurl(element.purl)?.segments[0] ?? 'unparsed') : 'none';
    counts[type] = (counts[type] ?? 0) + 1;
  }
  return counts;
};

describe('licence fixtures', () => {
  it('reads the SPDX image: the image, its OS, application and Debian packages', () => {
    const { document } = loadFixtureDocument('licenses/acme-shop-image.spdx.json');
    expect(document.spec.model).toBe('spdx-2');
    expect(document.elements.filter((e) => e.kind === 'package')).toHaveLength(34);
    expect(purlTypes('licenses/acme-shop-image.spdx.json')).toEqual({ oci: 1, none: 1, npm: 19, maven: 2, pypi: 1, golang: 1, cargo: 1, deb: 8 });
    const byName = (name: string) => document.elements.find((e) => e.name === name)!;
    expect(byName('acme-shop-image').purpose).toBe('CONTAINER');
    expect(byName('debian').purpose).toBe('OPERATING-SYSTEM');
    expect(byName('ecme-mixed')).toMatchObject({ licenseDeclared: 'GPL-2.0-only', licenseConcluded: 'MIT' });
    expect(byName('ecme-named').licenseDeclared).toBe('MIT License');
    expect(document.elements.filter((e) => e.name === 'ecme-gpl')).toHaveLength(2);
  });

  it('reads the CycloneDX image: two licences without an expression are joined, acknowledgements split the fields', () => {
    const { document } = loadFixtureDocument('licenses/acme-api-image.cdx.json');
    expect(document.spec.model).toBe('cyclonedx');
    expect(purlTypes('licenses/acme-api-image.cdx.json')).toEqual({ docker: 1, none: 1, npm: 5, pypi: 1, golang: 1, maven: 1, rpm: 2, apk: 1 });
    const byName = (name: string) => document.elements.find((e) => e.name === name)!;
    expect(byName('ecme-two-licences').licenseDeclared).toBe('MIT AND GPL-2.0-only');
    expect(byName('ecme-concluded')).toMatchObject({ licenseDeclared: 'GPL-3.0-only', licenseConcluded: 'MIT' });
    expect(byName('ecme-named').licenseDeclared).toBe('Apache License 2.0');
    expect(byName('ecme-none').licenseDeclared).toBeUndefined();
    expect(byName('ecme-linux').purpose).toBe('OPERATING-SYSTEM');
    expect(byName('acme-api-image').purpose).toBe('CONTAINER');
  });
});
