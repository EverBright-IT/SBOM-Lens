import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { SEARCH_INPUT_ID, SearchBar } from './SearchBar';

/**
 * The search field fills what the header leaves, and claims no width of its
 * own. A text input otherwise asks for about 20 characters, the header adds
 * that to its minimum, and the app grid makes every view at least that wide:
 * in a 1024 px window the page came out 1025 px wide in every view.
 */

describe('search field', () => {
  it('claims no width of its own and takes the room the header leaves', () => {
    const html = renderToStaticMarkup(createElement(SearchBar));
    const input = html.match(new RegExp(`<input[^>]*id="${SEARCH_INPUT_ID}"[^>]*>`))?.[0] ?? '';
    const classes = input.match(/class="([^"]*)"/)?.[1]?.split(' ') ?? [];
    expect(classes).toEqual(expect.arrayContaining(['w-0', 'min-w-0', 'flex-1']));
  });
});
