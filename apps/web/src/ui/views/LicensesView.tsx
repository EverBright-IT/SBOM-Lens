import clsx from 'clsx';
import { useState } from 'react';
import { IdentifiersTab } from './licenses/IdentifiersTab';
import { ReviewTab } from './licenses/ReviewTab';

/**
 * The Licenses view, in two tabs. Review (the default) sorts every package
 * for a person to look at, by the licence classes of the ScanCode LicenseDB
 * or by a policy picked there. Identifiers lists every SPDX identifier the
 * documents name, with counts and whether the SPDX License List has it.
 * Neither interprets obligations or compatibility.
 */

type Tab = 'review' | 'identifiers';

const TABS: { key: Tab; label: string }[] = [
  { key: 'review', label: 'Review' },
  { key: 'identifiers', label: 'Identifiers' },
];

export function LicensesView() {
  const [tab, setTab] = useState<Tab>('review');
  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex items-center gap-1 border-b border-slate-200 px-4 pt-2 dark:border-slate-800" role="tablist" aria-label="Licenses">
        {TABS.map(({ key, label }) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={tab === key}
            onClick={() => setTab(key)}
            className={clsx(
              '-mb-px border-b-2 px-2 pb-1.5 text-xs font-medium',
              tab === key
                ? 'border-accent-500 text-accent-700 dark:text-accent-300'
                : 'border-transparent text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200',
            )}
          >
            {label}
          </button>
        ))}
      </div>
      {tab === 'review' ? <ReviewTab /> : <IdentifiersTab />}
    </div>
  );
}
