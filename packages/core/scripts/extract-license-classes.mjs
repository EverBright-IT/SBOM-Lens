#!/usr/bin/env node
/**
 * Generates ../src/spec/license-classes.ts: one ScanCode LicenseDB category
 * per identifier and per exception of the SPDX License List this build ships
 * (spdx-license-ids, spdx-exceptions), and the six classes the licence review
 * sorts by.
 *
 * The categories come from a reduced snapshot of the LicenseDB index,
 * scripts/data/scancode-licensedb/licenses.json (CC-BY-4.0, see NOTICE): only
 * the identifiers of the SPDX list, each with its category, plus the source,
 * the retrieval date, the SHA-256 of the index they were read from and its
 * licence. ScanCode says its categories "are not legally precise": they sort,
 * they interpret nothing.
 *
 *   node packages/core/scripts/extract-license-classes.mjs            write the module from the snapshot
 *   node packages/core/scripts/extract-license-classes.mjs --check    CI drift gate, no network
 *   node packages/core/scripts/extract-license-classes.mjs --refresh  fetch the index anew, rewrite snapshot and module
 *
 * Every mode stops when an identifier of the SPDX list has no category, so a
 * bump of spdx-license-ids cannot ship identifiers the review cannot sort.
 */
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const here = dirname(fileURLToPath(import.meta.url));
const snapshotPath = resolve(here, 'data/scancode-licensedb/licenses.json');
const target = resolve(here, '../src/spec/license-classes.ts');

const INDEX_URL = 'https://scancode-licensedb.aboutcode.org/index.json';

/** ScanCode category -> licence class (the plan's table S2). Every category must be here, or the run stops. */
const CATEGORY_CLASS = {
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
};
const CATEGORIES = Object.keys(CATEGORY_CLASS);
/**
 * Identifiers the LicenseDB holds no entry for, live or deprecated, with the
 * expression whose class they take.
 *
 * GPL-2.0-with-bison-exception: SPDX deprecated it in favour of an expression
 * with Bison-exception-2.2, and ScanCode keeps nothing under the old
 * identifier. It takes the class of that expression, read as the licence
 * review reads a WITH: an exception filed as Copyleft Limited limits a
 * copyleft licence, and every other WITH keeps the category of the licence.
 * GPL-2.0-only and GPL-2.0-or-later share the category Copyleft, so the
 * result does not depend on which of the two the successor names; the run
 * checks that they agree.
 */
const DERIVED = {
  'GPL-2.0-with-bison-exception': { licenses: ['GPL-2.0-only', 'GPL-2.0-or-later'], exception: 'Bison-exception-2.2' },
};

const ids = require('spdx-license-ids');
const deprecatedIds = require('spdx-license-ids/deprecated.json');
const exceptionIds = require('spdx-exceptions');
const deprecatedExceptionIds = require('spdx-exceptions/deprecated.json');
const idsVersion = require('spdx-license-ids/package.json').version;
const exceptionsVersion = require('spdx-exceptions/package.json').version;

const sorted = (list) => [...new Set(list)].sort((a, b) => a.localeCompare(b, 'en'));
const licenseList = sorted([...ids, ...deprecatedIds]);
const exceptionList = sorted([...exceptionIds, ...deprecatedExceptionIds]);

function fail(message) {
  console.error(message);
  process.exit(1);
}

/** Own string keys of a parsed JSON object, never inherited ones. */
const own = (object, key) => (Object.prototype.hasOwnProperty.call(object, key) ? object[key] : undefined);

async function refresh() {
  const response = await fetch(INDEX_URL);
  if (!response.ok) fail(`${INDEX_URL}: HTTP ${response.status}`);
  const bytes = Buffer.from(await response.arrayBuffer());
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  const index = JSON.parse(bytes.toString('utf8'));
  if (!Array.isArray(index)) fail(`${INDEX_URL}: expected a list of licence entries`);

  // Lower-cased SPDX key -> categories of the live and of the deprecated entries naming it.
  const live = new Map();
  const dead = new Map();
  for (const entry of index) {
    if (typeof entry !== 'object' || entry === null) continue;
    const category = own(entry, 'category');
    if (typeof category !== 'string') continue;
    const others = own(entry, 'other_spdx_license_keys');
    const keys = [own(entry, 'spdx_license_key'), ...(Array.isArray(others) ? others : [])].filter((k) => typeof k === 'string' && k !== '');
    const into = own(entry, 'is_deprecated') === true ? dead : live;
    for (const key of keys) {
      const lower = key.toLowerCase();
      if (!into.has(lower)) into.set(lower, new Set());
      into.get(lower).add(category);
    }
  }

  const fromDeprecatedEntries = [];
  const lookup = (id) => {
    for (const [map, deprecated] of [
      [live, false],
      [dead, true],
    ]) {
      const categories = map.get(id.toLowerCase());
      if (!categories) continue;
      if (categories.size > 1) fail(`${id}: the LicenseDB names it under several categories (${[...categories].join(', ')})`);
      if (deprecated) fromDeprecatedEntries.push(id);
      return [...categories][0];
    }
    return undefined;
  };

  const licenses = {};
  const exceptions = {};
  const derived = {};
  const missing = [];
  for (const id of exceptionList) {
    const category = lookup(id);
    if (category === undefined) missing.push(id);
    else exceptions[id] = category;
  }
  for (const id of licenseList) {
    const category = lookup(id);
    if (category !== undefined) {
      licenses[id] = category;
      continue;
    }
    const rule = DERIVED[id];
    if (!rule) {
      missing.push(id);
      continue;
    }
    const licenseCategories = new Set(rule.licenses.map((l) => lookup(l)));
    const exceptionCategory = lookup(rule.exception);
    if (licenseCategories.size !== 1 || licenseCategories.has(undefined) || exceptionCategory === undefined) {
      fail(`${id}: the successor expression cannot be classified from the index`);
    }
    const licenseCategory = [...licenseCategories][0];
    const limits = CATEGORY_CLASS[licenseCategory] === 'copyleft' && CATEGORY_CLASS[exceptionCategory] === 'limited-copyleft';
    licenses[id] = limits ? exceptionCategory : licenseCategory;
    derived[id] = { successors: rule.licenses.map((l) => `${l} WITH ${rule.exception}`), licenseCategory, exceptionCategory };
  }
  if (missing.length > 0) fail(`no LicenseDB category for: ${missing.join(', ')}`);

  const snapshot = {
    source: INDEX_URL,
    retrieved: new Date().toISOString().slice(0, 10),
    sha256,
    license: 'CC-BY-4.0',
    copyright: 'Copyright (c) nexB Inc. and others',
    note: 'Categories of the SPDX License List identifiers and exceptions only; ScanCode says its categories are not legally precise.',
    spdxLicenseIds: idsVersion,
    spdxExceptions: exceptionsVersion,
    licenses,
    exceptions,
    fromDeprecatedEntries: sorted(fromDeprecatedEntries),
    derived,
  };
  writeFileSync(snapshotPath, JSON.stringify(snapshot, null, 2) + '\n');
  console.log(`wrote ${snapshotPath}: ${Object.keys(licenses).length} licences, ${Object.keys(exceptions).length} exceptions, index sha256 ${sha256}`);
}

function render(snapshot) {
  const licenses = own(snapshot, 'licenses') ?? {};
  const exceptions = own(snapshot, 'exceptions') ?? {};
  const missing = [
    ...licenseList.filter((id) => typeof own(licenses, id) !== 'string'),
    ...exceptionList.filter((id) => typeof own(exceptions, id) !== 'string'),
  ];
  if (missing.length > 0) {
    fail(`no LicenseDB category for: ${missing.join(', ')}. Run with --refresh after bumping spdx-license-ids or spdx-exceptions.`);
  }
  for (const category of [...Object.values(licenses), ...Object.values(exceptions)]) {
    if (!Object.prototype.hasOwnProperty.call(CATEGORY_CLASS, category)) fail(`unknown LicenseDB category "${category}": map it to a class first`);
  }
  const q = JSON.stringify;
  const entries = (list, table) => list.map((id) => `  [${q(id)}, ${CATEGORIES.indexOf(own(table, id))}],`).join('\n');
  const derived = own(snapshot, 'derived') ?? {};
  const derivedNote = Object.entries(derived)
    .map(([id, d]) =>
      [
        ` * ${id} has no entry in the LicenseDB, live or deprecated: it takes the`,
        ' * class its successor expressions share,',
        ...d.successors.map((s, i) => ` * ${s}${i === d.successors.length - 1 ? '.' : ' and'}`),
      ].join('\n'),
    )
    .join('\n');

  return `/**
 * Licence classes. GENERATED by scripts/extract-license-classes.mjs from
 * scripts/data/scancode-licensedb/licenses.json, a reduced snapshot of the
 * ScanCode LicenseDB index (retrieved ${snapshot.retrieved}, SHA-256
 * ${snapshot.sha256};
 * ${snapshot.license}, ${snapshot.copyright}, see NOTICE), for the
 * identifiers of spdx-license-ids@${idsVersion} and spdx-exceptions@${exceptionsVersion}.
 * Do not edit by hand.
 *
 * One ScanCode category per identifier and exception, and the six classes
 * the licence review sorts by. ScanCode says its categories "are not legally
 * precise". The review sorts by them, or by a policy its user loads; it
 * interprets no obligations and no compatibility.
 *
 * Deprecated SPDX identifiers without a live LicenseDB entry take the
 * category of the deprecated entry.
${derivedNote}
 */

export type LicenseClass = 'permissive' | 'limited-copyleft' | 'copyleft' | 'restricted' | 'unclear' | 'none';

/** The six classes, in the order the review lists them. */
export const LICENSE_CLASSES: readonly LicenseClass[] = ['permissive', 'limited-copyleft', 'copyleft', 'restricted', 'unclear', 'none'];

export const LICENSE_CLASS_LABEL: Readonly<Record<LicenseClass, string>> = {
  permissive: 'Permissive',
  'limited-copyleft': 'Limited copyleft',
  copyleft: 'Copyleft',
  restricted: 'Restricted use',
  unclear: 'Unclear',
  none: 'No statement',
};

export type ScanCodeCategory =
${CATEGORIES.map((c) => `  | ${q(c)}`).join('\n')};

/**
 * ScanCode category -> class. Restricted use gathers every category that
 * limits use or redistribution in the LicenseDB's own words; it says nothing
 * about whether a licence is open source (SISSL and Watcom-1.0, for one, are
 * Proprietary Free there and OSI-approved).
 */
export const SCANCODE_CATEGORY_CLASS: Readonly<Record<ScanCodeCategory, LicenseClass>> = {
${Object.entries(CATEGORY_CLASS)
  .map(([category, cls]) => `  ${/^[A-Za-z]+$/.test(category) ? category : q(category)}: ${q(cls)},`)
  .join('\n')}
};

export const LICENSE_CLASS_SOURCE = {
  name: 'ScanCode LicenseDB',
  url: 'https://scancode-licensedb.aboutcode.org/',
  index: ${q(snapshot.source)},
  retrieved: ${q(snapshot.retrieved)},
  sha256: ${q(snapshot.sha256)},
  license: ${q(snapshot.license)},
} as const;

const CATEGORIES: readonly ScanCodeCategory[] = [${CATEGORIES.map(q).join(', ')}];

/** SPDX licence identifier (current and deprecated) -> index into CATEGORIES. */
const LICENSES: ReadonlyMap<string, number> = new Map([
${entries(licenseList, licenses)}
]);

/** SPDX exception identifier -> index into CATEGORIES. */
const EXCEPTIONS: ReadonlyMap<string, number> = new Map([
${entries(exceptionList, exceptions)}
]);

/** SPDX Annex D.2 matches identifiers case-insensitively; the lower-cased lookups are built on first use. */
let lowerIndex: { licenses: Map<string, number>; exceptions: Map<string, number> } | undefined;
function lower(): NonNullable<typeof lowerIndex> {
  lowerIndex ??= {
    licenses: new Map([...LICENSES].map(([id, category]) => [id.toLowerCase(), category])),
    exceptions: new Map([...EXCEPTIONS].map(([id, category]) => [id.toLowerCase(), category])),
  };
  return lowerIndex;
}

/** The LicenseDB category of an SPDX licence identifier, matched case-insensitively; undefined when the list has no such identifier. */
export function licenseCategory(id: string): ScanCodeCategory | undefined {
  const index = LICENSES.get(id) ?? lower().licenses.get(id.toLowerCase());
  return index === undefined ? undefined : CATEGORIES[index];
}

/** The LicenseDB category of an SPDX exception identifier (the operand of WITH), matched case-insensitively. */
export function exceptionCategory(id: string): ScanCodeCategory | undefined {
  const index = EXCEPTIONS.get(id) ?? lower().exceptions.get(id.toLowerCase());
  return index === undefined ? undefined : CATEGORIES[index];
}

export function classOfCategory(category: ScanCodeCategory): LicenseClass {
  return SCANCODE_CATEGORY_CLASS[category];
}

export const LICENSE_CLASS_COUNT = ${licenseList.length};
export const EXCEPTION_CLASS_COUNT = ${exceptionList.length};
`;
}

if (process.argv.includes('--refresh')) await refresh();
const out = render(JSON.parse(readFileSync(snapshotPath, 'utf8')));
if (process.argv.includes('--check')) {
  // CI drift gate: the committed module must be what the snapshot and the
  // SPDX list yield. A comparison here needs no git and no network.
  if (readFileSync(target, 'utf8') !== out) {
    fail(`${target} is out of date: run "npm run generate:license-classes -w @sbomlens/core" and commit the result`);
  }
  console.log(`${target} matches its snapshot`);
} else {
  writeFileSync(target, out);
  console.log(`wrote ${target}: ${licenseList.length} licence identifiers, ${exceptionList.length} exceptions`);
}
