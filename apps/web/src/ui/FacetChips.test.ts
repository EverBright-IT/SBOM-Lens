import type { LoadedDocument, SearchFacets } from '@sbomlens/core';
import { buildIndexes, inventoryRows, parseDocument } from '@sbomlens/core';
import type { ReactElement, ReactNode } from 'react';
import { createElement, isValidElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { useAppStore } from '../app/store';
import { FacetChips } from './FacetChips';

/**
 * A facet chip shows at most 64 characters of its value, so a licence
 * expression or a document name as long as a document makes it cannot make
 * the Inventory toolbar, and with it the whole app, wider than the window.
 * The whole value stays in the tooltip and is still what the chip filters by.
 */

// The server renderer reads a zustand store's initial state; here the chips
// render from the state each test sets up.
vi.mock('../app/store', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../app/store')>();
  const store = actual.useAppStore;
  const live = (selector: (state: ReturnType<typeof store.getState>) => unknown) =>
    selector(store.getState());
  return { ...actual, useAppStore: Object.assign(live, store) };
});

/** 239 characters, the kind of expression a distribution package states. */
const LONG_LICENCE = [
  'BSD-2-Clause',
  'BSD-3-Clause',
  'BSD-4-Clause',
  'GPL-2.0-only',
  'GPL-2.0-or-later',
  'GPL-3.0-only',
  'GPL-3.0-or-later',
  'LGPL-2.0-or-later',
  'LGPL-2.1-only',
  'LGPL-2.1-or-later',
  'LGPL-3.0-or-later',
  'LicenseRef-public-domain',
  'MIT',
  'Zlib',
].join(' OR ');
const LONG_NAME = `registry.example.org/acme/search/${'appliance-'.repeat(12)}image@sha256:${'4b1f0c6c'.repeat(8)}`;
const LONG_PURPOSE = `${'VENDOR-SPECIFIC-PURPOSE-'.repeat(5)}END`;
const LONG_ID = `LicenseRef-${'scancode-unknown-licence-text-'.repeat(4)}end`;
const LONG_SUPPLIER = `Organization: ${'ACME Search Appliances International '.repeat(4)}GmbH`;

interface Pkg {
  name: string;
  declared: string;
  purpose?: string;
}

function spdx(key: string, name: string, packages: Pkg[]): LoadedDocument {
  const lines = [
    'SPDXVersion: SPDX-2.3',
    'DataLicense: CC0-1.0',
    'SPDXID: SPDXRef-DOCUMENT',
    `DocumentName: ${name}`,
    `DocumentNamespace: https://example.org/spdxdocs/${key}`,
    'Creator: Tool: test',
    'Created: 2026-12-20T00:00:00Z',
  ];
  packages.forEach((pkg, i) => {
    lines.push(
      `PackageName: ${pkg.name}`,
      `SPDXID: SPDXRef-P${i}`,
      'PackageVersion: 1.0.0',
      'PackageDownloadLocation: NOASSERTION',
      'PackageLicenseConcluded: NOASSERTION',
      `PackageLicenseDeclared: ${pkg.declared}`,
    );
    if (pkg.purpose) lines.push(`PrimaryPackagePurpose: ${pkg.purpose}`);
  });
  const text = `${lines.join('\n')}\n`;
  const sha1 = key.padEnd(40, '0');
  const { document } = parseDocument({
    fileName: `${key}.spdx`,
    text,
    sha1,
    byteSize: text.length,
  });
  if (!document) throw new Error('fixture did not parse');
  return {
    document,
    indexes: buildIndexes(document),
    source: { fileName: `${key}.spdx`, byteSize: text.length, sha1, text },
  };
}

/** An image SBOM with a long name and one package with a long declared licence, next to a short document. */
function load(): { image: LoadedDocument; api: LoadedDocument } {
  const image = spdx('image', LONG_NAME, [
    { name: 'libsemanage', declared: LONG_LICENCE, purpose: LONG_PURPOSE },
    { name: 'zlib', declared: 'Zlib' },
  ]);
  const api = spdx('api', 'acme-api', [{ name: 'express', declared: 'MIT' }]);
  useAppStore.getState().actions.addLoadedBatch([image, api]);
  return { image, api };
}

type ButtonProps = {
  className?: string;
  title?: string;
  onClick?: () => void;
  children?: ReactNode;
};

/** Renders the chips once: their markup, and the button elements with their handlers. */
function render(): {
  html: string;
  container: ReactElement<{ className?: string }>;
  chips: ReactElement<ButtonProps>[];
} {
  let tree: ReactNode = null;
  function Probe() {
    tree = FacetChips();
    return tree;
  }
  const html = renderToStaticMarkup(createElement(Probe));
  if (!isValidElement<{ className?: string }>(tree)) throw new Error('FacetChips rendered nothing');
  return { html, container: tree, chips: buttons(tree) };
}

function buttons(node: ReactNode): ReactElement<ButtonProps>[] {
  if (Array.isArray(node)) return node.flatMap(buttons);
  if (!isValidElement<ButtonProps>(node)) return [];
  return [...(node.type === 'button' ? [node] : []), ...buttons(node.props.children)];
}

function label(node: ReactNode): string {
  if (Array.isArray(node)) return node.map(label).join('');
  if (typeof node === 'string' || typeof node === 'number') return String(node);
  if (isValidElement<{ children?: ReactNode }>(node)) return label(node.props.children);
  return '';
}

function chip(chips: ReactElement<ButtonProps>[], title: string): ReactElement<ButtonProps> {
  const found = chips.find((c) => c.props.title === title);
  if (!found) throw new Error(`no chip with the tooltip "${title.slice(0, 40)}..."`);
  return found;
}

function facets(): SearchFacets {
  const s = useAppStore.getState();
  return {
    docs: s.facetDocs,
    kinds: s.facetKinds,
    purposes: s.facetPurposes,
    licenses: s.facetLicenses,
    licenseIds: s.facetLicenseIds,
    suppliers: s.facetSuppliers,
  };
}

const shown = (value: string) => `${value.slice(0, 64)}...`;

describe('facet chips with long values', () => {
  beforeEach(() => useAppStore.getState().actions.clearAll());

  it('show 64 characters of a long licence expression, keep all of it in the tooltip and filter by all of it', () => {
    load();
    expect(LONG_LICENCE.length).toBeGreaterThan(200);
    const { html, chips } = render();
    const licence = chip(chips, `license: ${LONG_LICENCE}`);
    expect(label(licence.props.children)).toBe(shown(LONG_LICENCE));
    expect(html).not.toContain(`>${LONG_LICENCE}<`);

    licence.props.onClick!();
    expect(useAppStore.getState().facetLicenses).toEqual(new Set([LONG_LICENCE]));
    const rows = inventoryRows(useAppStore.getState().ws, '', facets());
    expect(rows.map((row) => row.element.name)).toEqual(['libsemanage']);
  });

  it('show 64 characters of a long document name, keep all of it in the tooltip and filter by the document', () => {
    const { image } = load();
    const { chips } = render();
    const doc = chip(chips, `document: ${LONG_NAME}`);
    expect(label(doc.props.children)).toBe(shown(LONG_NAME));
    expect(label(chip(chips, 'document: acme-api').props.children)).toBe('acme-api');

    doc.props.onClick!();
    expect(useAppStore.getState().facetDocs).toEqual(new Set([image.document.id]));
    const rows = inventoryRows(useAppStore.getState().ws, '', facets());
    expect(rows.map((row) => row.element.name).sort()).toEqual(['libsemanage', 'zlib']);
  });

  it('shorten a purpose, a licence identifier and a supplier the same way', () => {
    load();
    const { actions } = useAppStore.getState();
    actions.setFacetLicenseIds(new Set([LONG_ID]));
    actions.setFacetSuppliers({ role: 'supplier', names: new Set([LONG_SUPPLIER]) });
    const { chips } = render();
    const purpose = chip(chips, `purpose: ${LONG_PURPOSE.toLowerCase()}`);
    expect(label(purpose.props.children)).toBe(shown(LONG_PURPOSE.toLowerCase()));
    const id = chips.find((c) => c.props.title?.startsWith(`licence identifier ${LONG_ID} `));
    expect(label(id?.props.children)).toBe(`id: ${shown(LONG_ID)}`);
    const supplier = chips.find((c) => c.props.title?.startsWith('Packages whose supplier is '));
    expect(label(supplier?.props.children)).toBe(`supplier: ${shown(LONG_SUPPLIER)}`);

    purpose.props.onClick!();
    expect(useAppStore.getState().facetPurposes).toEqual(new Set([LONG_PURPOSE]));
  });

  it('never grow wider than the row they sit in', () => {
    load();
    const { container, chips } = render();
    // The row may shrink below its widest chip, and each chip ends in an
    // ellipsis instead of pushing past the row (a VS Code panel is narrow).
    expect(container.props.className).toContain('min-w-0');
    const valueChips = chips.filter((c) => label(c.props.children) !== 'clear');
    expect(valueChips.length).toBeGreaterThan(5);
    for (const c of valueChips) {
      expect(c.props.className).toContain('max-w-full');
      expect(c.props.className).toContain('truncate');
    }
  });
});
