import { useVirtualizer } from '@tanstack/react-virtual';
import clsx from 'clsx';
import { useMemo, useRef, useState } from 'react';
import type { CountedValue, SupplierRole, SupplierRow } from '@sbomlens/core';
import { NO_SUPPLIER, compareText, supplierList, supplierListToCsv, supplierListToJson } from '@sbomlens/core';
import { version } from '../../../package.json';
import { BRAND } from '../../app/brand';
import { useAppStore } from '../../app/store';
import { host } from '../../host/adapter';
import { formatCount } from '../nodeInfo';

/**
 * The supplier list: per supplier as the loaded documents state it, how many
 * packages, which countries and licences those packages state, and in how
 * many documents they appear; switchable to the originator (the creator
 * TR-03183-2 asks for). Counts and statements only. A country is shown as
 * the document writes it and never derived; SPDX and OCM have no field for one.
 * Names that differ in letter case or punctuation are not merged.
 */

const ROW_HEIGHT = 30;
const GRID =
  'grid grid-cols-[minmax(14rem,2fr)_minmax(5rem,0.6fr)_minmax(4.5rem,0.5fr)_minmax(9rem,1.3fr)_minmax(9rem,1.3fr)_minmax(5.5rem,0.6fr)] gap-x-3';

type SortKey = 'name' | 'packages' | 'documents';

const COLUMNS: { key: SortKey | null; label: string; numeric?: boolean }[] = [
  { key: 'name', label: '' },
  { key: 'packages', label: 'Packages', numeric: true },
  { key: null, label: 'Share', numeric: true },
  { key: null, label: 'Countries' },
  { key: null, label: 'Licences' },
  { key: 'documents', label: 'Documents', numeric: true },
];

const ROLE_LABEL: Record<SupplierRole, { column: string; none: string; plural: string }> = {
  supplier: { column: 'Supplier', none: 'No supplier stated', plural: 'suppliers' },
  originator: { column: 'Originator', none: 'No originator stated', plural: 'originators' },
};

function values(list: readonly CountedValue[], leftOut: number | undefined): string {
  const shown = list.map((v) => (list.length === 1 ? v.value : `${v.value} (${formatCount(v.packages)})`));
  if (leftOut) shown.push(`${formatCount(leftOut)} more`);
  return shown.join(', ');
}

function spellingsLabel(count: number): string {
  return count === 1 ? 'other spelling' : `${formatCount(count)} other spellings`;
}

export function SuppliersView() {
  const ws = useAppStore((s) => s.ws);
  const wsVersion = useAppStore((s) => s.wsVersion);
  const query = useAppStore((s) => s.query);
  const actions = useAppStore((s) => s.actions);
  const [role, setRole] = useState<SupplierRole>('supplier');
  const [sortKey, setSortKey] = useState<SortKey>('packages');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');

  // eslint-disable-next-line react-hooks/exhaustive-deps -- wsVersion is the memo key for everything derived from ws
  const list = useMemo(() => supplierList(ws, { role }), [wsVersion, role]);
  const labels = ROLE_LABEL[role];

  // Sorted once per list and sort order; the search box then only filters,
  // by name or country, and keeps that order. The none row stays sortable
  // like any other.
  const sorted = useMemo(() => {
    const sign = sortDir === 'asc' ? 1 : -1;
    // On a tie the named rows come first; the row of packages stating none sorts by its numbers like any other.
    const noneLast = (a: SupplierRow, b: SupplierRow) => Number(a.name === NO_SUPPLIER) - Number(b.name === NO_SUPPLIER);
    return [...list.rows]
      .sort((a, b) => {
        const cmp = sortKey === 'name' ? compareText(a.name, b.name) : a[sortKey] - b[sortKey];
        return sign * cmp || noneLast(a, b) || compareText(a.name, b.name);
      })
      .map((row) => ({
        row,
        search: [(row.name === NO_SUPPLIER ? labels.none : row.name).toLowerCase(), ...row.countries.map((c) => c.value.toLowerCase())],
      }));
  }, [list, sortKey, sortDir, labels.none]);
  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (q === '' ? sorted : sorted.filter((entry) => entry.search.some((text) => text.includes(q)))).map((entry) => entry.row);
  }, [sorted, query]);

  const scrollRef = useRef<HTMLDivElement>(null);
  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 20,
  });

  const onSort = (key: SortKey) => {
    if (key === sortKey) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    else {
      setSortKey(key);
      setSortDir(key === 'name' ? 'asc' : 'desc');
    }
  };

  // Drill-down: the supplier facet lists exactly the packages this row
  // counted (the inventory shows packages unless a kind is chosen). Other
  // facets and a subtree scope would silently shrink that set, so they are
  // cleared.
  const showPackages = (row: SupplierRow) => {
    actions.setQuery('');
    actions.clearFacets();
    actions.setInventoryScope(null);
    actions.setFacetSuppliers({ role, names: new Set([row.name]) });
    actions.setView('inventory');
  };

  const stamp = () => new Date().toISOString().slice(0, 10);
  const button =
    'rounded border border-slate-200 px-2 py-1 text-[11px] font-medium text-slate-600 hover:border-accent-300 hover:text-accent-700 dark:border-slate-700 dark:text-slate-300 dark:hover:border-accent-700 dark:hover:text-accent-400';
  const named = list.rows.filter((row) => row.name !== NO_SUPPLIER).length;

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 px-4 py-2 text-xs dark:border-slate-800">
        <div className="flex overflow-hidden rounded border border-slate-200 dark:border-slate-700" role="group" aria-label="List by">
          {(['supplier', 'originator'] as const).map((value) => (
            <button
              key={value}
              type="button"
              aria-pressed={role === value}
              onClick={() => setRole(value)}
              className={clsx(
                'px-2 py-0.5 text-[11px]',
                role === value
                  ? 'bg-accent-50 font-medium text-accent-800 dark:bg-accent-950 dark:text-accent-200'
                  : 'text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200',
              )}
            >
              {ROLE_LABEL[value].column}
            </button>
          ))}
        </div>
        <span className="text-slate-500 dark:text-slate-400">
          {formatCount(named)} {named === 1 ? labels.column.toLowerCase() : labels.plural} across{' '}
          {formatCount(list.packagesTotal)} package{list.packagesTotal === 1 ? '' : 's'}
        </span>
        <span className="text-slate-400">·</span>
        <span className="text-slate-500 dark:text-slate-400" title={`Packages that name ${role === 'originator' ? 'an originator' : 'a supplier'}`}>
          {formatCount(list.withName)} name one
        </span>
        <span className="text-slate-400">·</span>
        <span className="text-slate-500 dark:text-slate-400" title="Packages whose document states an address country for it">
          {formatCount(list.withCountry)} state a country
        </span>
        <span className="flex-1" />
        <button
          type="button"
          className={button}
          onClick={() => host().exportFile(`sbom-${labels.plural}-${stamp()}.csv`, 'text/csv', supplierListToCsv(list))}
        >
          Export CSV
        </button>
        <button
          type="button"
          className={button}
          onClick={() =>
            host().exportFile(
              `sbom-${labels.plural}-${stamp()}.json`,
              'application/json',
              supplierListToJson(list, { generatedAt: new Date().toISOString(), tool: { name: BRAND.name, version } }),
            )
          }
        >
          Export JSON
        </button>
      </div>

      <div ref={scrollRef} className="min-h-0 flex-1 overflow-auto">
        {/* Narrower than its columns, the table scrolls sideways, header and rows together. */}
        <div className="min-w-min">
          <div
            className={clsx(
              GRID,
              'sticky top-0 z-10 border-b border-slate-200 bg-white px-4 py-1.5 text-[11px] font-medium tracking-wide text-slate-400 uppercase select-none dark:border-slate-800 dark:bg-slate-950',
            )}
          >
            {COLUMNS.map((col, i) =>
              col.key === null ? (
                <span key={i} className={clsx('truncate', col.numeric && 'text-right')}>
                  {col.label}
                </span>
              ) : (
                <button
                  key={col.key}
                  type="button"
                  onClick={() => onSort(col.key!)}
                  className={clsx(
                    'flex items-center gap-1 truncate uppercase hover:text-slate-600 dark:hover:text-slate-300',
                    col.numeric ? 'justify-end text-right' : 'text-left',
                  )}
                >
                  {col.label || labels.column}
                  {sortKey === col.key && <span className="text-accent-500">{sortDir === 'asc' ? '▲' : '▼'}</span>}
                </button>
              ),
            )}
          </div>
          {rows.length === 0 ? (
            <p className="px-4 py-6 text-sm text-slate-500 dark:text-slate-400">
              {list.packagesTotal === 0 ? 'No packages in the loaded documents.' : `No ${role} matches the search box.`}
            </p>
          ) : (
            <div style={{ height: virtualizer.getTotalSize(), position: 'relative' }}>
              {virtualizer.getVirtualItems().map((item) => {
                const row = rows[item.index]!;
                const none = row.name === NO_SUPPLIER;
                const share = list.packagesTotal === 0 ? 0 : Math.round((row.packages * 100) / list.packagesTotal);
                const countries = values(row.countries, row.countriesLeftOut);
                const licenses = values(row.licenses, row.licensesLeftOut);
                return (
                  <div
                    key={item.key}
                    className={clsx(GRID, 'absolute inset-x-0 items-center border-b border-slate-100 px-4 text-xs dark:border-slate-800/60')}
                    style={{ top: item.start, height: ROW_HEIGHT }}
                  >
                    <span className="flex min-w-0 items-center gap-1.5">
                      <button
                        type="button"
                        title={`Show the packages ${none ? `that state no ${role}` : `of ${row.name}`} in the inventory`}
                        onClick={() => showPackages(row)}
                        className={clsx(
                          'min-w-0 truncate text-left hover:underline',
                          none ? 'text-slate-500 italic dark:text-slate-400' : 'text-accent-700 dark:text-accent-400',
                        )}
                      >
                        {none ? labels.none : row.name}
                      </button>
                      {row.described > 0 && (
                        <span
                          className="shrink-0 rounded bg-slate-100 px-1 text-[10px] text-slate-500 dark:bg-slate-800 dark:text-slate-400"
                          title={`${formatCount(row.described)} of these packages ${row.described === 1 ? 'is the component a document describes' : 'are components a document describes'}`}
                        >
                          primary
                        </span>
                      )}
                      {row.alsoWrittenAs && (
                        <span
                          className="shrink-0 rounded bg-amber-50 px-1 text-[10px] text-amber-800 dark:bg-amber-950 dark:text-amber-300"
                          title={`Also written as: ${row.alsoWrittenAs.join(', ')}${row.alsoWrittenAsLeftOut ? `, and ${formatCount(row.alsoWrittenAsLeftOut)} more` : ''}. Not merged: the documents spell the names differently.`}
                        >
                          {spellingsLabel(row.alsoWrittenAs.length + (row.alsoWrittenAsLeftOut ?? 0))}
                        </span>
                      )}
                    </span>
                    <span className="text-right tabular-nums">{formatCount(row.packages)}</span>
                    <span className="text-right text-slate-500 tabular-nums dark:text-slate-400">{share} %</span>
                    <span
                      className={clsx('truncate', countries === '' && 'text-slate-400 dark:text-slate-600')}
                      title={
                        countries === ''
                          ? 'No package of this row states a country'
                          : `${countries}${row.withoutCountry > 0 ? `; ${formatCount(row.withoutCountry)} without a country` : ''}`
                      }
                    >
                      {countries === '' ? 'not stated' : countries}
                      {countries !== '' && row.withoutCountry > 0 && (
                        <span className="text-slate-400 dark:text-slate-500"> · {formatCount(row.withoutCountry)} without</span>
                      )}
                    </span>
                    <span
                      className={clsx('truncate font-mono text-[11px]', licenses === '' && 'font-sans text-slate-400 dark:text-slate-600')}
                      title={licenses === '' ? 'No package of this row names a licence identifier' : licenses}
                    >
                      {licenses === '' ? 'none' : licenses}
                    </span>
                    <span className="text-right tabular-nums">{formatCount(row.documents)}</span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      <p className="border-t border-slate-200 px-4 py-1.5 text-[11px] text-slate-400 dark:border-slate-800">
        Counts what the loaded documents state. A country is shown as the document writes it (CycloneDX 1.6 and later: the
        address of a {role === 'supplier' ? 'supplier' : 'manufacturer'}) and never derived from a package URL, a registry or a
        domain.{' '}
        {list.documentsWithoutCountryField > 0 &&
          `${formatCount(list.documentsWithoutCountryField)} of ${formatCount(list.documents)} document${list.documents === 1 ? '' : 's'} ${list.documentsWithoutCountryField === 1 ? 'has' : 'have'} no field for a country (SPDX). `}
        Names are grouped without the contact after each name (an e-mail address or URL in parentheses); names that differ in letter
        case or punctuation are not merged. Files are not counted. Nothing here rates an origin.
      </p>
    </div>
  );
}
