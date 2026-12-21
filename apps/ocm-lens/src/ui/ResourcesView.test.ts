import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import type { OcmArtifact } from '@sbomlens/core/ocm';
import { ArtifactChips } from './ResourcesView';

/**
 * The chips under the name in the Resources detail, rendered to static
 * markup (Node has no DOM). The version chip of every Gardener resource read
 * `vv0.39.2`: the descriptor writes `v0.39.2`, and the chip put a `v` of its
 * own in front.
 */

function artifact(version?: string): OcmArtifact {
  return {
    role: 'resource',
    name: 'etcd-druid',
    type: 'ociImage',
    relation: 'external',
    transport: 'transported',
    raw: {},
    ...(version === undefined ? {} : { version }),
  };
}

/** The text of each chip, in order. */
function chips(a: OcmArtifact): string[] {
  const markup = renderToStaticMarkup(createElement(ArtifactChips, { artifact: a }));
  return [...markup.matchAll(/<span[^>]*>([^<]*)<\/span>/g)].map((match) => match[1] ?? '');
}

describe('ArtifactChips', () => {
  it('shows a version that starts with v as written, without a second v', () => {
    expect(chips(artifact('v0.39.2'))).toEqual(['transported', 'ociImage', 'external', 'v0.39.2']);
  });

  it('shows a version without a v as written', () => {
    expect(chips(artifact('0.39.2'))).toEqual(['transported', 'ociImage', 'external', '0.39.2']);
  });

  it('shows no version chip when the artifact has no version', () => {
    expect(chips(artifact())).toEqual(['transported', 'ociImage', 'external']);
  });
});
