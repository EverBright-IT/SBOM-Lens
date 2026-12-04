import type { CompositionStatement } from '../../model/document';
import { asString, isRecord } from '../../util/narrow';

/**
 * CycloneDX compositions[] (TR-03183-2 5.2.2, appendix 8.2 table 9): which
 * enumerations of assemblies or dependencies are complete, incomplete or of
 * unknown completeness. Read from own keys only, resolved through the
 * bom-refs of this BOM, and bounded: past a bound the read stops and says it
 * is incomplete, because completeness read from part of the list would be a
 * guess.
 */

export interface CompositionLimits {
  compositions: number;
  refs: number;
}

/** Far above any real BOM; they bound memory and the copy to the page. */
export const COMPOSITION_LIMITS: CompositionLimits = { compositions: 100_000, refs: 1_000_000 };

export interface CompositionsRead {
  compositions: CompositionStatement[];
  /** 'malformed': the value is not a list. 'capped': a bound was reached. */
  unread?: 'capped' | 'malformed';
  /** References that name no component of this BOM, over all compositions. */
  unresolved: number;
  /** List entries that are not objects. */
  skipped: number;
}

/** A bom-ref to the spdxId of the one component that carries it; 'ambiguous' when several do. */
export type BomRefResolver = (ref: string) => string | 'ambiguous' | undefined;

const own = (record: Record<string, unknown>, key: string): unknown => (Object.hasOwn(record, key) ? record[key] : undefined);

export function readCompositions(value: unknown, resolve: BomRefResolver, limits: CompositionLimits = COMPOSITION_LIMITS): CompositionsRead {
  const read: CompositionsRead = { compositions: [], unresolved: 0, skipped: 0 };
  if (value === undefined || value === null) return read;
  if (!Array.isArray(value)) return { ...read, unread: 'malformed' };

  let refs = 0;
  const resolveList = (list: unknown): { ids: string[]; unresolved: number } | 'capped' => {
    const ids = new Set<string>();
    let unresolved = 0;
    for (const ref of Array.isArray(list) ? list : []) {
      if (++refs > limits.refs) return 'capped';
      // BOM-Links (urn:cdx:) name a component of another BOM.
      const id = typeof ref === 'string' && !ref.toLowerCase().startsWith('urn:cdx:') ? resolve(ref) : undefined;
      if (id === undefined || id === 'ambiguous') unresolved++;
      else ids.add(id);
    }
    return { ids: [...ids], unresolved };
  };

  for (let index = 0; index < value.length; index++) {
    // Entries count against the bound whether they are read or skipped.
    if (index >= limits.compositions) return { ...read, unread: 'capped' };
    const entry: unknown = value[index];
    if (!isRecord(entry)) {
      read.skipped++;
      continue;
    }
    const assemblies = resolveList(own(entry, 'assemblies'));
    const dependencies = resolveList(own(entry, 'dependencies'));
    if (assemblies === 'capped' || dependencies === 'capped') return { ...read, unread: 'capped' };
    const aggregate = asString(own(entry, 'aggregate'));
    const bomRef = asString(own(entry, 'bom-ref')) ?? asString(own(entry, 'ref'));
    const unresolved = assemblies.unresolved + dependencies.unresolved;
    read.unresolved += unresolved;
    read.compositions.push({
      ...(aggregate !== undefined ? { aggregate } : {}),
      ...(bomRef !== undefined ? { bomRef } : {}),
      assemblies: assemblies.ids,
      dependencies: dependencies.ids,
      unresolved,
    });
  }
  return read;
}
