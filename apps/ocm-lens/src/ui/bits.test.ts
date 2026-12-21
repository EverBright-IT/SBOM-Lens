import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { KV } from './bits';
import { LabelRows } from './ComponentsView';

/**
 * A key/value row keeps a long key inside its 10rem column. Node has no
 * layout engine, so these tests pin what makes the browser wrap the key (the
 * cell may shrink, breaks anywhere, and gets a break opportunity after each
 * separator) and that nothing of the key or the value is cut. Before the fix,
 * `cloud.gardener.cnudie/responsibles` on gardener/etcd-druid v0.39.2 ran
 * 29 px over its value in Chromium.
 */

interface Cell {
  classes: string[];
  html: string;
  text: string;
}

const ENTITIES: Record<string, string> = {
  '&quot;': '"',
  '&#x27;': "'",
  '&lt;': '<',
  '&gt;': '>',
  '&amp;': '&',
};

/** The innermost divs of the markup, in order: for a KV row, its key cell and its value cell. */
function cells(markup: string): Cell[] {
  return [...markup.matchAll(/<div class="([^"]*)">((?:(?!<div).)*?)<\/div>/g)].map((match) => {
    const html = match[2] ?? '';
    return {
      classes: (match[1] ?? '').split(' '),
      html,
      text: html
        .replace(/<[^>]*>/g, '')
        .replace(/&(?:quot|#x27|lt|gt|amp);/g, (entity) => ENTITIES[entity] ?? entity),
    };
  });
}

/** One KV row, rendered: its key cell and its value cell. */
function row(label: string, value: string, mono = true): [Cell, Cell] {
  const [key, val, ...rest] = cells(
    renderToStaticMarkup(createElement(KV, { label, mono, children: value })),
  );
  if (!key || !val || rest.length > 0)
    throw new Error('a KV row renders a key cell and a value cell');
  return [key, val];
}

// A label of Gardener's sources (59 characters, no space), with a value of its shape.
const LONG_LABEL = 'cloud.gardener.cnudie/dso/scanning-hints/source_analysis/v1';
const VALUE = '{"comment":"we use gosec for SAST scanning. See attached log.","policy":"skip"}';

describe('KV', () => {
  it('wraps a label name over 40 characters inside its own column, at its separators first', () => {
    expect(LONG_LABEL.length).toBeGreaterThan(40);
    expect(LONG_LABEL).not.toMatch(/\s/);
    const [key, value] = row(LONG_LABEL, VALUE);

    // The cell may shrink below its content and breaks the name rather than
    // letting it run into the value column.
    expect(key.classes).toEqual(expect.arrayContaining(['min-w-0', '[overflow-wrap:anywhere]']));
    // Break opportunities after each slash and dot; the name itself is whole.
    expect(key.html).toBe(
      'cloud.<wbr/>gardener.<wbr/>cnudie/<wbr/>dso/<wbr/>scanning-hints/<wbr/>source_analysis/<wbr/>v1',
    );
    expect(key.text).toBe(LONG_LABEL);

    // The value is complete and wraps in its own column.
    expect(value.text).toBe(VALUE);
    expect(value.classes).toEqual(expect.arrayContaining(['min-w-0', 'break-words']));
  });

  it('breaks a long name without any separator anywhere, still inside its column', () => {
    const name = 'averyveryverylonglabelnamewithoutanyseparatorsatall';
    expect(name.length).toBeGreaterThan(40);
    const [key, value] = row(name, 'v');
    expect(key.html).toBe(name);
    expect(key.classes).toEqual(expect.arrayContaining(['min-w-0', '[overflow-wrap:anywhere]']));
    expect(value.text).toBe('v');
  });

  it('renders a short key as plain text, as before', () => {
    for (const label of [
      'Identity',
      'Provider',
      'Creation time',
      'Media type',
      'extraIdentity os',
    ]) {
      const [key] = row(label, 'x', false);
      expect(key.html).toBe(label);
    }
  });
});

describe('LabelRows', () => {
  it('shows a Gardener label name and its whole value, each in its own cell', () => {
    const markup = renderToStaticMarkup(
      createElement(LabelRows, {
        labels: [
          {
            name: 'cloud.gardener.cnudie/responsibles',
            value: [{ teamname: 'gardener/etcd-druid-maintainers', type: 'githubTeam' }],
          },
          { name: LONG_LABEL, value: 'plain string value' },
        ],
      }),
    );
    const all = cells(markup);
    // Key, value, key, value: both names and both values whole.
    expect(all.map((cell) => cell.text)).toEqual([
      'cloud.gardener.cnudie/responsibles',
      '[{"teamname":"gardener/etcd-druid-maintainers","type":"githubTeam"}]',
      LONG_LABEL,
      'plain string value',
    ]);
    expect(all[0]?.html).toBe('cloud.<wbr/>gardener.<wbr/>cnudie/<wbr/>responsibles');
    for (const key of [all[0], all[2]]) {
      expect(key?.classes).toEqual(expect.arrayContaining(['min-w-0', '[overflow-wrap:anywhere]']));
    }
  });
});
