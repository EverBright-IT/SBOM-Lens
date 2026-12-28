import { useVirtualizer } from '@tanstack/react-virtual';
import clsx from 'clsx';
import { useMemo, useRef, useState } from 'react';
import type { LicenseClass, LicensePolicyLevel, LicenseReview, LicenseReviewRow } from '@sbomlens/core';
import {
  LICENSE_CLASS_LABEL,
  LICENSE_CLASS_SOURCE,
  STARTER_LISTS,
  levelLabel,
  licenseReview,
  licenseReviewFilesLine,
  licenseReviewHeadline,
  licenseReviewToCsv,
  licenseReviewToJson,
  licenseReviewToMarkdown,
  starterList,
  starterListFile,
} from '@sbomlens/core';
import { version } from '../../../../package.json';
import { BRAND } from '../../../app/brand';
import {
  licensePolicyProfiles,
  originNote,
  removableLicensePolicy,
  removeProfile,
  setActiveLicensePolicy,
  starterListOf,
  useActiveLicensePolicy,
} from '../../../app/profiles';
import { useAppStore } from '../../../app/store';
import { host } from '../../../host/adapter';
import { clip, clipTitle } from '../../clip';
import { ChevronIcon } from '../../icons';
import { revealElement } from '../../navigate';
import { formatCount } from '../../nodeInfo';
import type { GroupId, ReviewItem } from './reviewItems';
import { classBar, facetIds, reasonParts, reviewItems, reviewSections } from './reviewItems';

/**
 * The Review tab: an answer for a person in one line, the classes as a thin
 * bar with a count each, the packages to look at, and the rest in closed
 * groups (the packages that need nothing, the system packages). Sorted by
 * the licence classes of the ScanCode LicenseDB or by a policy picked here:
 * a starter list, or a profile with a licence policy. Colour for allowed and
 * denied only with a policy someone decided, never for a class or a starter
 * list. Nothing here interprets obligations or compatibility.
 */

/**
 * One height for rows, headings and groups: the virtualizer keeps item sizes
 * while the item count stays the same, so a list whose kinds shift under a
 * new search would otherwise overlap.
 */
const ITEM_HEIGHT = 32;
const GRID = 'grid grid-cols-[minmax(11rem,1.5fr)_minmax(10rem,1.6fr)_minmax(6.5rem,0.6fr)_minmax(12rem,2fr)] gap-x-3';

/** Neutral shades: a class is not a verdict, so none of them reads as good or bad. */
const BAR_CLASS: Record<LicenseClass, string> = {
  permissive: 'bg-slate-300 dark:bg-slate-600',
  'limited-copyleft': 'bg-sky-300 dark:bg-sky-700',
  copyleft: 'bg-sky-600 dark:bg-sky-500',
  restricted: 'bg-indigo-700 dark:bg-indigo-400',
  unclear: 'bg-stone-400 dark:bg-stone-500',
  none: 'bg-stone-200 dark:bg-stone-700',
};

const NEUTRAL_CHIP = 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300';
/** Only a policy someone decided colours its levels. */
const DECIDED_CHIP: Record<LicensePolicyLevel, string> = {
  deny: 'bg-rose-100 text-rose-800 dark:bg-rose-900/50 dark:text-rose-200',
  review: NEUTRAL_CHIP,
  allow: 'bg-emerald-100 text-emerald-800 dark:bg-emerald-900/50 dark:text-emerald-200',
};

const BUTTON =
  'rounded border border-slate-200 px-2 py-1 text-[11px] font-medium text-slate-600 hover:border-accent-300 hover:text-accent-700 dark:border-slate-700 dark:text-slate-300 dark:hover:border-accent-700 dark:hover:text-accent-400';

/** Long values are cut for the tooltip only; the cell truncates by CSS. */

export function ReviewTab() {
  const ws = useAppStore((s) => s.ws);
  const wsVersion = useAppStore((s) => s.wsVersion);
  const query = useAppStore((s) => s.query);
  const profiles = useAppStore((s) => s.profiles);
  const policyId = useAppStore((s) => s.activeLicensePolicyId);
  const actions = useAppStore((s) => s.actions);
  const policy = useActiveLicensePolicy();
  const [open, setOpen] = useState<Record<GroupId, boolean>>({ fine: false, system: false });

  // eslint-disable-next-line react-hooks/exhaustive-deps -- wsVersion is the memo key for everything derived from ws
  const review = useMemo(() => licenseReview(ws, policy ? { policy } : {}), [wsVersion, policy]);
  const headline = useMemo(() => licenseReviewHeadline(review), [review]);
  const sections = useMemo(() => reviewSections(review, query), [review, query]);
  const items = useMemo(() => reviewItems(review, sections, open, query), [review, sections, open, query]);
  const policyProfiles = useMemo(() => licensePolicyProfiles(profiles), [profiles]);

  const scrollRef = useRef<HTMLDivElement>(null);
  const virtualizer = useVirtualizer({
    count: items.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ITEM_HEIGHT,
    overscan: 20,
  });

  const focus = review[review.focus];
  const bar = classBar(focus);
  const starter = starterListOf(policy ? policyId : null);
  const stored = policy ? removableLicensePolicy(policyId, profiles) : null;
  const stamp = () => new Date().toISOString().slice(0, 10);
  const meta = () => ({ generatedAt: new Date().toISOString(), tool: { name: BRAND.name, version } });

  // Drill-down as in the Identifiers tab: the identifier facet lists exactly
  // the packages naming the deciding identifiers; other facets and a subtree
  // scope would shrink that set, so they are cleared.
  const showIdentifiers = (row: LicenseReviewRow) => {
    const ids = facetIds(row);
    if (ids.length === 0) return;
    actions.setQuery('');
    actions.clearFacets();
    actions.setInventoryScope(null);
    actions.setFacetLicenseIds(new Set(ids));
    actions.setView('inventory');
  };
  const showPackage = (row: LicenseReviewRow) => {
    actions.setView('explore');
    revealElement(row.elementId);
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="border-b border-slate-200 px-4 pt-3 pb-2 dark:border-slate-800">
        <div className="flex flex-wrap items-start gap-3">
          <div className="min-w-0 flex-1">
            <p className="text-lg font-semibold text-slate-800 dark:text-slate-100">{headline.answer}</p>
            <p className="text-xs text-slate-500 dark:text-slate-400">{headline.detail}</p>
          </div>
          <div className="flex items-center gap-1">
            <select
              aria-label="Licence policy"
              value={policy ? policyId! : 'classes'}
              onChange={(e) => setActiveLicensePolicy(e.target.value === 'classes' ? null : e.target.value)}
              className="max-w-64 rounded border border-slate-200 bg-transparent px-1.5 py-1 text-xs text-slate-600 outline-none focus:border-accent-400 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
            >
              <option value="classes">Licence classes only</option>
              {STARTER_LISTS.map((list) => (
                <option key={list.id} value={`starter:${list.id}`}>
                  {list.profile.name}
                </option>
              ))}
              {policyProfiles.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.profile.name}
                  {originNote(p.origin)}
                </option>
              ))}
            </select>
            {stored && (
              <button
                type="button"
                title="Remove this licence policy"
                onClick={() => {
                  removeProfile(stored);
                  actions.toast('Licence policy removed. Back to the licence classes', 'info');
                }}
                className="rounded px-1 text-slate-400 hover:text-red-600 dark:hover:text-red-400"
              >
                ×
              </button>
            )}
          </div>
        </div>
        {focus.packages > 0 && (
          <>
            <div className="mt-2 flex h-1.5 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800" aria-hidden>
              {bar
                .filter((s) => s.packages > 0)
                .map((s) => (
                  <span key={s.cls} className={BAR_CLASS[s.cls]} style={{ width: `${s.share}%` }} title={`${s.label}: ${formatCount(s.packages)}`} />
                ))}
            </div>
            <p className="mt-1 flex flex-wrap gap-x-3 text-[11px] text-slate-500 dark:text-slate-400">
              {bar.map((s) => (
                <span key={s.cls} className="flex items-center gap-1">
                  <span className={clsx('inline-block h-2 w-2 rounded-sm', BAR_CLASS[s.cls])} aria-hidden />
                  {s.label} {formatCount(s.packages)}
                </span>
              ))}
              {review.images.packages > 0 && (
                <span title={clipTitle(`Left out: ${review.images.names.join(', ')}${review.images.packages > review.images.names.length ? ', and more' : ''}`)}>
                  {formatCount(review.images.packages)} {review.images.packages === 1 ? 'image' : 'images'} left out: no licence stated
                </span>
              )}
            </p>
            {review.files.look > 0 && (
              <p
                className="mt-1 text-[11px] text-slate-600 dark:text-slate-300"
                title={clipTitle(`${review.files.names.join(', ')}${review.files.look > review.files.names.length ? ', and more' : ''}`)}
              >
                {licenseReviewFilesLine(review)}.
              </p>
            )}
          </>
        )}
      </div>

      <div ref={scrollRef} className="min-h-0 flex-1 overflow-auto">
        {review.rows.length === 0 ? (
          <p className="px-4 py-6 text-sm text-slate-500 dark:text-slate-400">
            {review.images.packages > 0
              ? 'The loaded documents list only images, which state no licence of their own.'
              : 'No packages in the loaded documents.'}
          </p>
        ) : (
          <div style={{ height: virtualizer.getTotalSize(), position: 'relative' }}>
            {virtualizer.getVirtualItems().map((virtual) => (
              <div key={virtual.key} className="absolute inset-x-0" style={{ top: virtual.start, height: virtual.size }}>
                <Item
                  item={items[virtual.index]!}
                  review={review}
                  onToggle={(id) => setOpen((o) => ({ ...o, [id]: !o[id] }))}
                  onPackage={showPackage}
                  onIdentifiers={showIdentifiers}
                />
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-2 border-t border-slate-200 px-4 py-2 text-xs dark:border-slate-800">
        <span className="text-slate-500 dark:text-slate-400">Export review</span>
        <button
          type="button"
          className={BUTTON}
          onClick={() => host().exportFile(`sbom-license-review-${stamp()}.md`, 'text/markdown', licenseReviewToMarkdown(review, meta()))}
        >
          Markdown
        </button>
        <button type="button" className={BUTTON} onClick={() => host().exportFile(`sbom-license-review-${stamp()}.csv`, 'text/csv', licenseReviewToCsv(review))}>
          CSV
        </button>
        <button
          type="button"
          className={BUTTON}
          onClick={() =>
            host().exportFile(`sbom-license-review-${stamp()}.json`, 'application/json', licenseReviewToJson(review, meta(), policy?.policy))
          }
        >
          JSON
        </button>
        <span className="flex-1" />
        {starter && (
          <button
            type="button"
            className={BUTTON}
            title="Save this starter list as a profile file to edit; load the file again to use it as your policy"
            onClick={() => host().exportFile(starterList(starter).fileName, 'application/json', starterListFile(starter))}
          >
            Save starter list as file
          </button>
        )}
      </div>

      <p className="border-t border-slate-200 px-4 py-1.5 text-[11px] text-slate-400 dark:border-slate-800">
        Classes from the {LICENSE_CLASS_SOURCE.name} (index of {LICENSE_CLASS_SOURCE.retrieved}, {LICENSE_CLASS_SOURCE.license}),
        whose categories are, in its own words, &quot;not legally precise&quot;. {BRAND.name} sorts packages by them or by your
        policy and reads the concluded licence, else the declared one. It interprets no obligations and no compatibility. Not
        legal advice.
      </p>
    </div>
  );
}

function Item({
  item,
  review,
  onToggle,
  onPackage,
  onIdentifiers,
}: {
  item: ReviewItem;
  review: LicenseReview;
  onToggle: (id: GroupId) => void;
  onPackage: (row: LicenseReviewRow) => void;
  onIdentifiers: (row: LicenseReviewRow) => void;
}) {
  if (item.kind === 'heading') {
    return <p className="flex h-full items-end px-4 pb-1 text-[11px] font-medium tracking-wide text-slate-400 uppercase">{item.text}</p>;
  }
  if (item.kind === 'note') {
    return <p className="flex h-full items-center px-4 text-xs text-slate-500 dark:text-slate-400">{item.text}</p>;
  }
  if (item.kind === 'group') {
    const chips = item.id === 'fine' && !item.open ? review.frequentIds : [];
    return (
      <button
        type="button"
        onClick={() => onToggle(item.id)}
        aria-expanded={item.open}
        className="flex h-full w-full items-center gap-2 border-t border-slate-200 px-4 text-left text-xs hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-900"
      >
        <ChevronIcon className={clsx('shrink-0 text-slate-400 transition-transform duration-75', item.open && 'rotate-90')} />
        <span className="font-medium text-slate-700 dark:text-slate-200">{item.title}</span>
        <span className="shrink-0 text-slate-500 dark:text-slate-400">{item.detail}</span>
        <span className="flex min-w-0 gap-1 overflow-hidden">
          {chips.map((id) => (
            <span key={id.value} className={clsx('shrink-0 rounded px-1.5 py-0.5 font-mono text-[10px]', NEUTRAL_CHIP)}>
              {id.value} {formatCount(id.packages)}
            </span>
          ))}
        </span>
      </button>
    );
  }
  return <Row row={item.row} review={review} onPackage={onPackage} onIdentifiers={onIdentifiers} />;
}

function Row({
  row,
  review,
  onPackage,
  onIdentifiers,
}: {
  row: LicenseReviewRow;
  review: LicenseReview;
  onPackage: (row: LicenseReviewRow) => void;
  onIdentifiers: (row: LicenseReviewRow) => void;
}) {
  const origin = review.policy?.origin;
  const label = row.level && origin ? levelLabel(row.level, origin) : LICENSE_CLASS_LABEL[row.class];
  const decided = row.level && origin !== 'starter';
  const categories = [...new Set(row.decisive.flatMap((t) => (t.category ? [t.category] : [])))];
  const chipTitle =
    `Class: ${LICENSE_CLASS_LABEL[row.class]}` +
    (categories.length > 0 ? `. ScanCode LicenseDB category: ${categories.join(', ')}` : '') +
    (row.level && origin ? `. ${review.policy!.name}: ${levelLabel(row.level, origin)}` : '');
  const ids = facetIds(row);
  const reason = reasonParts(row);
  return (
    <div className={clsx(GRID, 'h-full items-center border-b border-slate-100 px-4 text-xs dark:border-slate-800/60')}>
      <button
        type="button"
        title={`Open ${clipTitle(row.name)}${row.version ? ` ${clipTitle(row.version)}` : ''} in Explore`}
        onClick={() => onPackage(row)}
        className="flex min-w-0 items-baseline gap-1.5 overflow-hidden text-left hover:underline"
      >
        {/* Name and version come from the document: neither may push the other out, or run into the next column. */}
        <span className="min-w-16 truncate text-accent-700 dark:text-accent-400">{clip(row.name)}</span>
        {row.version && <span className="max-w-[50%] shrink-0 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">{clip(row.version)}</span>}
        {row.packages > 1 && <span className="shrink-0 text-[10px] text-slate-400 tabular-nums">×{formatCount(row.packages)}</span>}
      </button>
      {ids.length > 0 ? (
        <button
          type="button"
          title={`${clipTitle(row.license ?? '')}\nShow the packages naming ${ids.join(', ')} in the inventory`}
          onClick={() => onIdentifiers(row)}
          className="min-w-0 truncate text-left font-mono text-[11px] text-slate-700 hover:underline dark:text-slate-300"
        >
          {clip(row.license ?? '')}
        </button>
      ) : (
        <span
          className={clsx('min-w-0 truncate font-mono text-[11px]', row.license ? 'text-slate-700 dark:text-slate-300' : 'font-sans text-slate-400 italic')}
          title={row.license ? clipTitle(row.license) : undefined}
        >
          {row.license !== undefined ? clip(row.license) : row.readFrom ? 'not readable' : 'none stated'}
        </span>
      )}
      <span>
        <span title={chipTitle} className={clsx('rounded px-1.5 py-0.5 text-[10px] font-medium whitespace-nowrap', decided ? DECIDED_CHIP[row.level!] : NEUTRAL_CHIP)}>
          {label}
        </span>
      </span>
      <span className="min-w-0 truncate" title={reason.secondary ? `${reason.primary}\n${reason.secondary}` : reason.primary}>
        {reason.secondary !== undefined ? (
          <>
            <span className="text-slate-700 italic dark:text-slate-300">{reason.primary}</span>
            <span className="text-slate-400 dark:text-slate-500"> · {reason.secondary}</span>
          </>
        ) : (
          <span className="text-slate-500 dark:text-slate-400">{reason.primary}</span>
        )}
      </span>
    </div>
  );
}
