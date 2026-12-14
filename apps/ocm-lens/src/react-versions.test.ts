import { version as reactVersion } from 'react';
import { version as reactDomVersion } from 'react-dom';
import { describe, expect, it } from 'vitest';

/**
 * React 19 stops with an error when react and react-dom differ in version
 * ("Incompatible React versions", minified error #527): the page stays
 * blank, in the browser and in the VS Code panel. 0.31.0 shipped that way
 * after a dependency update moved react alone; builds and the other tests
 * passed, because none of them renders the app.
 */
describe('react and react-dom', () => {
  it('are the same version', () => {
    expect(reactDomVersion).toBe(reactVersion);
  });
});
