import type { SbomElement } from '../model/document';
import type { DocumentId } from '../model/ids';
import { licenseExpressionError, licenseIdsInExpression } from '../parse/spec-lint';
import { csvCell } from '../util/csv';
import type { WorkspaceState } from '../workspace/workspace';

/**
 * The supplier list across the loaded documents: per supplier, as the
 * documents state it, how many packages, which countries and licences those
 * packages state, and in how many documents they appear. The same list by
 * originator (the creator TR-03183-2 asks for, CycloneDX manufacturer or
 * authors, SPDX PackageOriginator) on request.
 *
 * It is the skeleton of the supplier list with countries that BSI C3A
 * (SOV-5-01), the ZenDiS sovereignty check and the Austrian ÖFdS ask for,
 * filled with what the documents say and nothing else:
 * - a name is grouped as written, minus SPDX's "Organization: " prefix and
 *   the contact in parentheses after it (the "(email)" of the SPDX syntax;
 *   after each name of a creator list the CycloneDX reader joined).
 *   Names that differ in letter case, spacing or trailing punctuation stay
 *   apart (merging them would guess an identity) and point at each other;
 * - a country is the address country a CycloneDX 1.6+ supplier or
 *   manufacturer states, verbatim, never derived. SPDX has no field for it;
 * - nothing here rates an origin.
 *
 * Packages only (files carry no supplier the frameworks ask about); a
 * package counts once per document it appears in.
 */

export type SupplierRole = 'supplier' | 'originator';

/** The name of the row that collects packages stating no supplier (or originator). */
export const NO_SUPPLIER = '';

export interface SupplierLimits {
  /** Distinct countries and licence identifiers listed per row; packages stating others are counted. */
  valuesPerRow: number;
}

export const SUPPLIER_LIMITS: SupplierLimits = { valuesPerRow: 256 };

export interface CountedValue {
  value: string;
  packages: number;
}

export interface SupplierRow {
  /** As stated, minus "Organization: " and the contact after each name; NO_SUPPLIER for the packages that state none. */
  name: string;
  packages: number;
  /** Of them, packages a document describes (its primary component). */
  described: number;
  documents: number;
  /** Countries as stated, most packages first. */
  countries: CountedValue[];
  withoutCountry: number;
  /** Packages stating a country past the per-row bound. */
  countriesLeftOut?: number;
  /** Licence identifiers in the declared or concluded expression, most packages first. */
  licenses: CountedValue[];
  /** Packages with no parsable licence identifier (missing, NONE, NOASSERTION, or not an expression). */
  withoutLicense: number;
  /** Packages naming an identifier past the per-row bound. */
  licensesLeftOut?: number;
  /** Other rows whose name differs only in letter case, spacing or trailing punctuation; the first SPELLINGS_PER_ROW. */
  alsoWrittenAs?: string[];
  /** Other spellings past the ones listed. */
  alsoWrittenAsLeftOut?: number;
}

export interface SupplierList {
  role: SupplierRole;
  rows: SupplierRow[];
  packagesTotal: number;
  /** Packages that name a supplier (or originator). */
  withName: number;
  /** Packages whose value is NOASSERTION or NONE; they are counted in the NO_SUPPLIER row. */
  noAssertion: number;
  /** Packages that state a country for it. */
  withCountry: number;
  /** Documents considered. */
  documents: number;
  /** Of them, documents whose format has no field for a country (SPDX 2 and 3, OCM). */
  documentsWithoutCountryField: number;
  /** The formats of those documents, each once, `spdx` before `ocm`. */
  formatsWithoutCountryField: FormatWithoutCountryField[];
}

/** A document format that has no field for a country: SPDX 2 and 3, or an OCM component descriptor. */
export type FormatWithoutCountryField = 'spdx' | 'ocm';

export interface SupplierListOptions {
  role?: SupplierRole;
  /** Only these documents; null or absent for all. */
  docs?: ReadonlySet<DocumentId> | null;
  limits?: SupplierLimits;
}

const EMPTYISH = new Set(['NOASSERTION', 'NONE']);
const ORGANIZATION_PREFIX = /^Organization:\s*/;
/**
 * The name without a trailing contact in parentheses: SPDX writes a supplier
 * or originator as "Organization: name (email)", and the CycloneDX reader
 * writes a creator as "name (email or url)". Only a contact (an e-mail
 * address or a URL) is that part; "ACME Corp (DE)" keeps its parenthesis.
 * String operations only, linear in the length of a value the document wrote.
 */
function withoutContact(name: string): string {
  if (!name.endsWith(')')) return name;
  const open = name.lastIndexOf('(');
  if (open <= 0) return name;
  const inner = name.slice(open + 1, -1);
  if (inner.includes(')')) return name;
  const lower = inner.trimStart().toLowerCase();
  const contact = inner.includes('@') || lower.startsWith('http://') || lower.startsWith('https://');
  const before = name.slice(0, open).trim();
  return contact && before !== '' ? before : name;
}

/**
 * The contact after each name of a joined list: the CycloneDX reader joins a
 * manufacturer list and the authors as "name (contact), name (contact)". A
 * part without a contact stays as it is, so "ACME, Inc. (email)" reads as
 * "ACME, Inc.". Linear: one split and one pass per part.
 */
function withoutContacts(name: string): string {
  return name.includes(', ') ? name.split(', ').map(withoutContact).join(', ') : withoutContact(name);
}

/** The value without surrounding white space and without SPDX's "Organization: " prefix. */
function bare(value: string): string {
  return value.trim().replace(ORGANIZATION_PREFIX, '').trim();
}

/** None stated: blank, NONE or NOASSERTION, also behind the "Organization: " prefix. */
function statesNone(value: string): boolean {
  const name = bare(value);
  return name === '' || EMPTYISH.has(name);
}

function stated(value: string | undefined): string | undefined {
  if (value === undefined || statesNone(value)) return undefined;
  const name = withoutContacts(bare(value));
  return name === '' ? undefined : name;
}

/** The supplier a package states, as the list groups it; undefined for none, NONE or NOASSERTION. */
export function statedSupplier(element: SbomElement): string | undefined {
  return stated(element.supplier);
}

/** The originator a package states, as the list groups it; undefined for none, NONE or NOASSERTION. */
export function statedOriginator(element: SbomElement): string | undefined {
  return stated(element.originator);
}

/** The name a package states for the role. */
export function statedName(element: SbomElement, role: SupplierRole): string | undefined {
  return role === 'supplier' ? statedSupplier(element) : statedOriginator(element);
}

interface RowBuilder {
  packages: number;
  described: number;
  documents: Set<DocumentId>;
  countries: Map<string, number>;
  withoutCountry: number;
  countriesLeftOut: number;
  licenses: Map<string, number>;
  withoutLicense: number;
  licensesLeftOut: number;
}

export function supplierList(ws: WorkspaceState, options: SupplierListOptions = {}): SupplierList {
  const role = options.role ?? 'supplier';
  const limits = options.limits ?? SUPPLIER_LIMITS;
  const rows = new Map<string, RowBuilder>();
  let packagesTotal = 0;
  let withName = 0;
  let noAssertion = 0;
  let withCountry = 0;
  let documents = 0;
  let documentsWithoutCountryField = 0;
  const formatsWithout = new Set<FormatWithoutCountryField>();

  const rowFor = (name: string): RowBuilder => {
    let row = rows.get(name);
    if (!row) {
      row = {
        packages: 0,
        described: 0,
        documents: new Set(),
        countries: new Map(),
        withoutCountry: 0,
        countriesLeftOut: 0,
        licenses: new Map(),
        withoutLicense: 0,
        licensesLeftOut: 0,
      };
      rows.set(name, row);
    }
    return row;
  };

  for (const docId of ws.order) {
    if (options.docs && !options.docs.has(docId)) continue;
    const loaded = ws.documents.get(docId);
    if (!loaded) continue;
    const doc = loaded.document;
    documents++;
    if (doc.spec.model !== 'cyclonedx') {
      documentsWithoutCountryField++;
      formatsWithout.add(doc.spec.model === 'ocm' ? 'ocm' : 'spdx');
    }
    const described = new Set(doc.describes);
    const dialect = { spdx3: doc.spec.model === 'spdx-3' };
    for (const element of doc.elements) {
      if (element.kind !== 'package') continue;
      packagesTotal++;
      const raw = role === 'supplier' ? element.supplier : element.originator;
      const name = statedName(element, role);
      if (name === undefined && raw !== undefined && EMPTYISH.has(bare(raw))) noAssertion++;
      if (name !== undefined) withName++;
      const row = rowFor(name ?? NO_SUPPLIER);
      row.packages++;
      if (described.has(element.spdxId)) row.described++;
      row.documents.add(docId);

      const country = name === undefined ? undefined : role === 'supplier' ? element.supplierCountry : element.originatorCountry;
      if (country === undefined) row.withoutCountry++;
      else {
        withCountry++;
        if (!count(row.countries, country, limits.valuesPerRow)) row.countriesLeftOut++;
      }

      const ids = new Set<string>();
      for (const value of [element.licenseDeclared, element.licenseConcluded]) {
        if (value === undefined || value.trim() === '' || EMPTYISH.has(value.trim())) continue;
        if (licenseExpressionError(value, dialect) !== undefined) continue;
        for (const id of licenseIdsInExpression(value, dialect)) ids.add(id);
      }
      if (ids.size === 0) row.withoutLicense++;
      let leftOut = false;
      for (const id of ids) if (!count(row.licenses, id, limits.valuesPerRow)) leftOut = true;
      if (leftOut) row.licensesLeftOut++;
    }
  }

  const spellings = alternativeSpellings([...rows.keys()].filter((name) => name !== NO_SUPPLIER));
  const built: SupplierRow[] = [...rows.entries()].map(([name, row]) => ({
    name,
    packages: row.packages,
    described: row.described,
    documents: row.documents.size,
    countries: counted(row.countries),
    withoutCountry: row.withoutCountry,
    ...(row.countriesLeftOut > 0 ? { countriesLeftOut: row.countriesLeftOut } : {}),
    licenses: counted(row.licenses),
    withoutLicense: row.withoutLicense,
    ...(row.licensesLeftOut > 0 ? { licensesLeftOut: row.licensesLeftOut } : {}),
    ...spellingFields(spellings.get(name)),
  }));
  built.sort((a, b) => {
    if ((a.name === NO_SUPPLIER) !== (b.name === NO_SUPPLIER)) return a.name === NO_SUPPLIER ? 1 : -1;
    return b.packages - a.packages || compareText(a.name, b.name);
  });
  const formatsWithoutCountryField = (['spdx', 'ocm'] as const).filter((format) => formatsWithout.has(format));
  return {
    role,
    rows: built,
    packagesTotal,
    withName,
    noAssertion,
    withCountry,
    documents,
    documentsWithoutCountryField,
    formatsWithoutCountryField,
  };
}

/** Counts a value; false when it is new and the map already holds the bound. */
function count(map: Map<string, number>, value: string, bound: number): boolean {
  const known = map.get(value);
  if (known !== undefined) {
    map.set(value, known + 1);
    return true;
  }
  if (map.size >= bound) return false;
  map.set(value, 1);
  return true;
}

function counted(map: Map<string, number>): CountedValue[] {
  return [...map.entries()]
    .map(([value, packages]) => ({ value, packages }))
    .sort((a, b) => b.packages - a.packages || compareText(a.value, b.value));
}

const TRAILING_FOLD = new Set([' ', '\t', '\n', '\r', '.', ',', ';', ':']);

/**
 * Letter case, runs of white space and trailing punctuation folded: a hint
 * between rows, never a merge. One pass each way; no pattern that could
 * backtrack over a long run of separators.
 */
function spellingKey(name: string): string {
  let out = '';
  let space = false;
  for (const char of name.toLowerCase()) {
    if (char === ' ' || char === '\t' || char === '\n' || char === '\r') space = true;
    else {
      if (space && out !== '') out += ' ';
      space = false;
      out += char;
    }
  }
  let end = out.length;
  while (end > 0 && TRAILING_FOLD.has(out[end - 1]!)) end--;
  return out.slice(0, end);
}

export const SPELLINGS_PER_ROW = 8;
/**
 * Characters the listed spellings of one row may hold together. The head of
 * a group goes into every row of the group, so a long name listed there
 * would be copied once per row: a spelling that does not fit is counted,
 * not listed.
 */
export const SPELLING_CHARS_PER_ROW = 256;

interface Spellings {
  names: string[];
  leftOut: number;
}

/**
 * Per name, the first SPELLINGS_PER_ROW other names with its spelling key
 * that fit SPELLING_CHARS_PER_ROW together, and how many more there are.
 * Each row looks at the head of its sorted group only, so a group of many
 * spellings costs its sort, not its square, and a row holds a bounded text.
 */
function alternativeSpellings(names: readonly string[]): Map<string, Spellings> {
  const byKey = new Map<string, string[]>();
  for (const name of names) {
    const key = spellingKey(name);
    const group = byKey.get(key);
    if (group) group.push(name);
    else byKey.set(key, [name]);
  }
  const out = new Map<string, Spellings>();
  for (const group of byKey.values()) {
    if (group.length < 2) continue;
    const head = [...group].sort(compareText).slice(0, SPELLINGS_PER_ROW + 1);
    for (const name of group) {
      const listed: string[] = [];
      let chars = 0;
      for (const other of head) {
        if (other === name || listed.length >= SPELLINGS_PER_ROW || chars + other.length > SPELLING_CHARS_PER_ROW) continue;
        listed.push(other);
        chars += other.length;
      }
      out.set(name, { names: listed, leftOut: group.length - 1 - listed.length });
    }
  }
  return out;
}

function spellingFields(spellings: Spellings | undefined): Pick<SupplierRow, 'alsoWrittenAs' | 'alsoWrittenAsLeftOut'> {
  if (!spellings) return {};
  return { alsoWrittenAs: spellings.names, ...(spellings.leftOut > 0 ? { alsoWrittenAsLeftOut: spellings.leftOut } : {}) };
}

const collator = new Intl.Collator('en');

/** Locale order, then code units, so equal-looking names keep one stable order. */
function compareText(a: string, b: string): number {
  return collator.compare(a, b) || (a < b ? -1 : a > b ? 1 : 0);
}

function sharePercent(packages: number, total: number): number {
  return total === 0 ? 0 : Math.round((packages * 100) / total);
}

function valuesCell(values: readonly CountedValue[], leftOut: number | undefined): string {
  const listed = values.map((v) => `${v.value} (${v.packages})`);
  if (leftOut) listed.push(`and ${leftOut} more`);
  return listed.join('; ');
}

/** One row per supplier (or originator); every text cell through csvCell, CRLF line ends. */
export function supplierListToCsv(list: SupplierList): string {
  const lines = [
    [
      list.role,
      'packages',
      'share_percent',
      'described',
      'countries',
      'packages_without_country',
      'licenses',
      'packages_without_license',
      'documents',
      'also_written_as',
    ].join(','),
  ];
  for (const row of list.rows) {
    lines.push(
      [
        csvCell(row.name),
        String(row.packages),
        String(sharePercent(row.packages, list.packagesTotal)),
        String(row.described),
        csvCell(valuesCell(row.countries, row.countriesLeftOut)),
        String(row.withoutCountry),
        csvCell(valuesCell(row.licenses, row.licensesLeftOut)),
        String(row.withoutLicense),
        String(row.documents),
        csvCell([...(row.alsoWrittenAs ?? []), ...(row.alsoWrittenAsLeftOut ? [`and ${row.alsoWrittenAsLeftOut} more`] : [])].join('; ')),
      ].join(','),
    );
  }
  return lines.join('\r\n') + '\r\n';
}

export interface SupplierListJsonMeta {
  generatedAt: string;
  /** The application writing the file; the core names none. */
  tool?: { name: string; version: string };
}

/** `sbomlens-supplier-list/v1`: totals and one entry per row, the NO_SUPPLIER row with a null name. */
export function supplierListToJson(list: SupplierList, meta: SupplierListJsonMeta): string {
  return (
    JSON.stringify(
      {
        schema: 'sbomlens-supplier-list/v1',
        generatedAt: meta.generatedAt,
        ...(meta.tool ? { tool: meta.tool } : {}),
        role: list.role,
        totals: {
          packages: list.packagesTotal,
          withName: list.withName,
          noAssertion: list.noAssertion,
          withCountry: list.withCountry,
          documents: list.documents,
          documentsWithoutCountryField: list.documentsWithoutCountryField,
        },
        suppliers: list.rows.map((row) => ({
          name: row.name === NO_SUPPLIER ? null : row.name,
          packages: row.packages,
          sharePercent: sharePercent(row.packages, list.packagesTotal),
          described: row.described,
          documents: row.documents,
          countries: row.countries,
          withoutCountry: row.withoutCountry,
          ...(row.countriesLeftOut !== undefined ? { countriesLeftOut: row.countriesLeftOut } : {}),
          licenses: row.licenses,
          withoutLicense: row.withoutLicense,
          ...(row.licensesLeftOut !== undefined ? { licensesLeftOut: row.licensesLeftOut } : {}),
          ...(row.alsoWrittenAs ? { alsoWrittenAs: row.alsoWrittenAs } : {}),
          ...(row.alsoWrittenAsLeftOut !== undefined ? { alsoWrittenAsLeftOut: row.alsoWrittenAsLeftOut } : {}),
        })),
      },
      null,
      2,
    ) + '\n'
  );
}
