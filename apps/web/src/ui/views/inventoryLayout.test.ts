import { describe, expect, it } from 'vitest';
import { INVENTORY_GRID, INVENTORY_GRID_VEX } from './inventoryLayout';

/**
 * The Inventory table must fit a 1024 px window. Its header row sits in the
 * page, so a template that needs more widens the whole app, header included;
 * its rows sit in a scroll pane, so they also leave room for a classic 17 px
 * scrollbar.
 */

const ROW_PADDING_REM = 2; // px-4 on the header row and on every row
const REM_PX = 16;

/** The narrowest a template lays out: every column at its minimum, plus gaps and row padding. */
function narrowestPx(template: string): number {
  const columns = template.match(/grid-cols-\[([^\]]+)\]/)?.[1]?.split('_') ?? [];
  const minimums = columns.map((column) => Number(column.match(/^minmax\(([\d.]+)rem,/)?.[1]));
  expect(columns.length).toBeGreaterThan(0);
  expect(minimums.every(Number.isFinite)).toBe(true); // every column has a rem minimum
  const gapRem = Number(template.match(/\bgap-x-([\d.]+)\b/)?.[1]) * 0.25;
  expect(Number.isFinite(gapRem)).toBe(true);
  const rem =
    minimums.reduce((sum, value) => sum + value, 0) +
    gapRem * (columns.length - 1) +
    ROW_PADDING_REM;
  return rem * REM_PX;
}

describe('inventory columns', () => {
  it('fit a 1024 px window with a 17 px scrollbar', () => {
    expect(narrowestPx(INVENTORY_GRID)).toBe(944);
    expect(narrowestPx(INVENTORY_GRID)).toBeLessThanOrEqual(1024 - 17);
  });

  it('fit it with the VEX column too', () => {
    expect(narrowestPx(INVENTORY_GRID_VEX)).toBe(1004);
    expect(narrowestPx(INVENTORY_GRID_VEX)).toBeLessThanOrEqual(1024 - 17);
  });
});
