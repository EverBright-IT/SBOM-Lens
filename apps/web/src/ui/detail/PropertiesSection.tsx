import type { Property } from '@sbomlens/core';
import { PROPERTY_LIMITS, groupProperties } from '@sbomlens/core';
import { formatCount } from '../nodeInfo';
import { Section } from './FieldRow';

/** Characters of a value shown in the pane; the rest is counted. The exports carry the whole value. */
const VALUE_SHOWN = 512;

/**
 * CycloneDX properties as the BOM states them, grouped by the namespace
 * before the first colon (cdx, syft, aquasecurity, bsi, or a convention such
 * as sovbom). Names and values are text, never links: they come from the
 * document. `stated` is set when the BOM states more than the reader kept,
 * which may be none of them; the section then still says how many.
 */
export function PropertiesSection({
  title,
  properties,
  stated,
}: {
  title: string;
  properties: readonly Property[];
  stated: number | undefined;
}) {
  const { groups } = groupProperties(properties);
  const count = stated !== undefined ? `${formatCount(properties.length)} of ${formatCount(stated)}` : formatCount(properties.length);
  return (
    <Section title={`${title} (${count})`}>
      {groups.length > 0 && (
        <div className="max-h-80 space-y-2 overflow-auto">
          {groups.map((group) => (
            <div key={group.namespace}>
              <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                {group.namespace === '' ? 'without a namespace' : group.namespace}
              </div>
              {group.properties.map((property, i) => {
                const name = group.namespace === '' ? property.name : property.name.slice(group.namespace.length + 1);
                const cut = property.value.length > VALUE_SHOWN;
                return (
                  <div key={i} className="flex items-baseline gap-2 py-px text-xs">
                    <span
                      className="w-44 shrink-0 truncate font-mono text-[11px] text-slate-400 dark:text-slate-500"
                      title={property.name}
                    >
                      {name}
                    </span>
                    <span className="min-w-0 break-words whitespace-pre-wrap text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300">
                      {property.value === '' ? <span className="text-slate-400 dark:text-slate-600">(empty)</span> : property.value.slice(0, VALUE_SHOWN)}
                      {cut && (
                        <span className="text-slate-400 dark:text-slate-500">
                          {' '}
                          [{formatCount(property.value.length - VALUE_SHOWN)} more characters in the exports]
                        </span>
                      )}
                    </span>
                  </div>
                );
              })}
            </div>
          ))}
        </div>
      )}
      {stated !== undefined && (
        <p className="pt-1 text-xs text-slate-400">
          The BOM states {formatCount(stated)}; {properties.length === 0 ? 'none is' : `${formatCount(properties.length)} ${properties.length === 1 ? 'is' : 'are'}`}{' '}
          shown. The reader keeps at most {formatCount(PROPERTY_LIMITS.perList)} per list and {formatCount(PROPERTY_LIMITS.perDocument)} per
          document, and leaves out a name longer than {formatCount(PROPERTY_LIMITS.nameMax)} or a value longer than{' '}
          {formatCount(PROPERTY_LIMITS.valueMax)} characters. A profile row that reads properties is not evaluated while such a
          component is in scope.
        </p>
      )}
    </Section>
  );
}
