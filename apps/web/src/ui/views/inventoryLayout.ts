/**
 * Column templates of the Inventory table, without and with the VEX column.
 *
 * The column minimums, the gaps and the row padding (px-4 in InventoryView)
 * add up to no more than a 1024 px window less a 17 px scrollbar, so the
 * table never makes the app wider than such a window; inventoryLayout.test.ts
 * holds both templates to that. Above their minimums the columns share the
 * width by their fr values. Name, supplier and package URL give way first
 * with the VEX column: the rows cut them off and show them whole on hover.
 */
export const INVENTORY_GRID =
  'grid grid-cols-[minmax(10rem,1.7fr)_minmax(5rem,0.7fr)_minmax(7rem,1fr)_minmax(8rem,1fr)_minmax(5.5rem,0.7fr)_minmax(10rem,1.7fr)_minmax(7rem,1fr)] gap-x-3';

export const INVENTORY_GRID_VEX =
  'grid grid-cols-[minmax(9rem,1.7fr)_minmax(5rem,0.7fr)_minmax(7rem,1fr)_minmax(7.5rem,1fr)_minmax(5.5rem,0.7fr)_minmax(8rem,1.5fr)_minmax(6.5rem,0.8fr)_minmax(7rem,1fr)] gap-x-3';
