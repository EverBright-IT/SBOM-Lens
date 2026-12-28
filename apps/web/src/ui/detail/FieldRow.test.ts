import type { ReactElement } from 'react';
import { SPDX23_DOCS } from '@sbomlens/core';
import { describe, expect, it } from 'vitest';
import { SpecInfo } from './FieldRow';

describe('SpecInfo', () => {
  it('is a plain link, so that VS Code sees the click', () => {
    // VS Code opens the links of a webview from a click listener on its
    // window. A handler here that stops the click leaves the link dead there,
    // while it works in a browser.
    const doc = SPDX23_DOCS.package.versionInfo!;
    const link = SpecInfo({ doc }) as ReactElement<Record<string, unknown>>;
    expect(link.type).toBe('a');
    expect(link.props).toMatchObject({ href: doc.specUrl, target: '_blank' });
    expect(Object.keys(link.props).filter((name) => /^on[A-Z]/.test(name))).toEqual([]);
  });
});
