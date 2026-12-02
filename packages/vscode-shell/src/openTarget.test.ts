import { describe, expect, it } from 'vitest';
import { localPathRoute, pickOpenTargets } from './openTarget';

/**
 * What "Open with ..." acts on. The explorer hands over its selection; the
 * command palette hands over nothing, and the command then takes the file of
 * the active editor, whatever that file is called.
 */
describe('pickOpenTargets', () => {
  it('takes the explorer multi-selection as it is', () => {
    expect(pickOpenTargets('a', ['a', 'b'], { textEditor: 'x', tab: 'y' })).toEqual(['a', 'b']);
  });

  it('takes the single explorer resource when there is no multi-selection', () => {
    expect(pickOpenTargets('a', undefined, { textEditor: 'x' })).toEqual(['a']);
    expect(pickOpenTargets('a', [], { textEditor: 'x' })).toEqual(['a']);
  });

  it('falls back to the active text editor, then to the active tab', () => {
    expect(pickOpenTargets(undefined, undefined, { textEditor: 'x', tab: 'y' })).toEqual(['x']);
    expect(pickOpenTargets(undefined, undefined, { tab: 'y' })).toEqual(['y']);
  });

  it('has nothing to open when no file is active', () => {
    expect(pickOpenTargets(undefined, undefined, {})).toEqual([]);
  });
});

describe('localPathRoute', () => {
  const LIMIT = 32 * 1024 * 1024;

  it('pushes a small file, hands a large one to the editor, and refuses what is no file', () => {
    expect(localPathRoute({ isFile: true, size: 0 }, LIMIT)).toBe('push');
    expect(localPathRoute({ isFile: true, size: LIMIT }, LIMIT)).toBe('push');
    expect(localPathRoute({ isFile: true, size: LIMIT + 1 }, LIMIT)).toBe('editor');
    expect(localPathRoute({ isFile: true, size: 40 * 1024 * 1024 * 1024 }, LIMIT)).toBe('editor');
    // A directory, or a device such as /dev/zero: no size says how much a read returns.
    expect(localPathRoute({ isFile: false, size: 0 }, LIMIT)).toBe('refuse');
    expect(localPathRoute({ isFile: true, size: Number.NaN }, LIMIT)).toBe('refuse');
  });
});

