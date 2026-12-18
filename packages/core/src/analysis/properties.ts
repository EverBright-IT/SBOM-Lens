import type { Property } from '../model/document';

/**
 * Properties as a detail pane lists them: grouped by the namespace before
 * the first colon (the top level of the CycloneDX property taxonomy: cdx,
 * syft, aquasecurity, bsi, or a convention such as sovbom), in the order the
 * namespaces first appear, each group in document order. A name without a
 * colon falls into the group with the empty namespace. Bounded: at most
 * `maxShown` properties over all groups, the rest counted.
 */

export interface PropertyGroup {
  /** The text before the first colon; '' for a name without one. */
  namespace: string;
  properties: Property[];
}

export interface GroupedProperties {
  groups: PropertyGroup[];
  shown: number;
  total: number;
}

export function groupProperties(properties: readonly Property[], maxShown = Number.MAX_SAFE_INTEGER): GroupedProperties {
  const groups: PropertyGroup[] = [];
  const byNamespace = new Map<string, PropertyGroup>();
  let shown = 0;
  for (const property of properties) {
    if (shown >= maxShown) break;
    const colon = property.name.indexOf(':');
    const namespace = colon > 0 ? property.name.slice(0, colon) : '';
    let group = byNamespace.get(namespace);
    if (!group) {
      group = { namespace, properties: [] };
      byNamespace.set(namespace, group);
      groups.push(group);
    }
    group.properties.push(property);
    shown++;
  }
  return { groups, shown, total: properties.length };
}
