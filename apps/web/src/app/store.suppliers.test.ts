import { NO_SUPPLIER } from '@sbomlens/core';
import { beforeEach, describe, expect, it } from 'vitest';
import { useAppStore } from './store';

/**
 * The Suppliers view drills down with a supplier facet: set wholesale,
 * emptied to null, cleared with the other facets and on a reset.
 */

describe('supplier facet', () => {
  beforeEach(() => useAppStore.getState().actions.clearAll());

  it('is set wholesale and an empty set clears it', () => {
    const { actions } = useAppStore.getState();
    actions.setFacetSuppliers({ role: 'originator', names: new Set(['ECME Labs AG', NO_SUPPLIER]) });
    expect(useAppStore.getState().facetSuppliers).toEqual({ role: 'originator', names: new Set(['ECME Labs AG', NO_SUPPLIER]) });
    actions.setFacetSuppliers({ role: 'supplier', names: new Set() });
    expect(useAppStore.getState().facetSuppliers).toBeNull();
  });

  it('is cleared with the other facets and by a reset', () => {
    const { actions } = useAppStore.getState();
    actions.setFacetSuppliers({ role: 'supplier', names: new Set(['ACME Corp']) });
    actions.clearFacets();
    expect(useAppStore.getState().facetSuppliers).toBeNull();
    actions.setFacetSuppliers({ role: 'supplier', names: new Set(['ACME Corp']) });
    actions.clearAll();
    expect(useAppStore.getState().facetSuppliers).toBeNull();
  });
});
