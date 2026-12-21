import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { readOcmBundle } from '@sbomlens/core/ocm';
import { nodeFetchBytes } from './bridge';
import { createOcmRegistryClient } from './ocmRegistry';
import { readBounded } from './redirects';

/**
 * What a server may do to the extension host: answer with more bytes than
 * it announced, or without end; hand out other bytes than the manifest
 * names; point an index at itself; put text of its choosing into tags and
 * digests. The host is shared by every extension, so each of these has to
 * end in a refusal, never in memory, requests or messages without bound.
 */

const CD_MEDIA = 'application/vnd.ocm.software.component-descriptor.v2+yaml';
const HOST = 'registry.example';
const REPO = 'acme/component-descriptors/acme.org/app';

const bytesOf = (text: string) => new TextEncoder().encode(text);
const sha256 = (bytes: Uint8Array | string) => createHash('sha256').update(bytes).digest('hex');

/** A body that streams `total` bytes in chunks and counts what was pulled. */
function streamed(total: number, chunk = 64 * 1024) {
  const state = { pulled: 0, cancelled: false };
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (state.pulled >= total) return controller.close();
      const size = Math.min(chunk, total - state.pulled);
      state.pulled += size;
      controller.enqueue(new Uint8Array(size));
    },
    cancel() {
      state.cancelled = true;
    },
  });
  return { body, state };
}

const CD_TEXT = [
  'meta:',
  '  schemaVersion: v2',
  'component:',
  '  name: acme.org/app',
  '  version: 1.0.0',
  '  provider: ACME',
  '  componentReferences: []',
  '  sources: []',
  '  resources: []',
].join('\n');

interface Layer {
  digest: string;
  size: number;
  mediaType: string;
  /** What the blob endpoint answers; defaults to 404. */
  respond?: () => Response;
}

/** A registry serving one manifest and whatever each layer says it serves. */
function registry(layers: Layer[], extra?: (url: string) => Response | undefined) {
  const calls: string[] = [];
  const manifest = {
    schemaVersion: 2,
    mediaType: 'application/vnd.oci.image.manifest.v1+json',
    layers: layers.map(({ digest, size, mediaType }) => ({ digest, size, mediaType })),
  };
  const fetchFn = (async (input: Parameters<typeof fetch>[0]) => {
    const url = String(input);
    calls.push(url);
    const answer = extra?.(url);
    if (answer) return answer;
    if (url.includes('/manifests/')) return Response.json(manifest);
    const layer = layers.find((l) => url.endsWith(`/blobs/${l.digest}`));
    return layer?.respond?.() ?? new Response('not found', { status: 404 });
  }) as typeof fetch;
  return { fetchFn, calls };
}

const descriptor = (): Layer => {
  const bytes = bytesOf(CD_TEXT);
  return { digest: `sha256:${sha256(bytes)}`, size: bytes.byteLength, mediaType: CD_MEDIA, respond: () => new Response(bytes) };
};

describe('readBounded', () => {
  it('returns a body within the limit', async () => {
    const result = await readBounded(new Response(bytesOf('hello')), 5);
    expect(result).toEqual({ ok: true, bytes: bytesOf('hello') });
  });

  it('stops reading a body that runs past the limit, however long it is', async () => {
    const { body, state } = streamed(512 * 1024 * 1024);
    const result = await readBounded(new Response(body), 1024 * 1024);
    expect(result).toEqual({ ok: false, reason: 'too-large' });
    expect(state.cancelled).toBe(true);
    expect(state.pulled).toBeLessThan(4 * 1024 * 1024);
  });

  it('refuses on the announced length alone, and does not trust a short announcement', async () => {
    const announcedLong = streamed(10);
    const long = await readBounded(
      new Response(announcedLong.body, { headers: { 'content-length': String(8 * 1024 * 1024) } }),
      1024,
    );
    expect(long).toEqual({ ok: false, reason: 'too-large' });
    expect(announcedLong.state.pulled).toBe(0);

    const announcedShort = streamed(2 * 1024 * 1024);
    const short = await readBounded(new Response(announcedShort.body, { headers: { 'content-length': '10' } }), 1024);
    expect(short).toEqual({ ok: false, reason: 'too-large' });
  });
});

describe('nodeFetchBytes', () => {
  it('gives up on an answer larger than its limit instead of holding it', async () => {
    const { body, state } = streamed(512 * 1024 * 1024);
    const fetchFn = (async () => new Response(body)) as typeof fetch;
    const result = await nodeFetchBytes('https://files.example/sbom.json', {}, fetchFn, 1024 * 1024);
    expect(result.ok).toBe(false);
    expect(result.bytes).toBeUndefined();
    expect(result.status).toBe(200);
    expect(result.statusText).toContain('1 MB');
    expect(state.pulled).toBeLessThan(4 * 1024 * 1024);
  });
});

describe('registry answers larger than allowed', () => {
  it('skips a layer that announces 10 bytes and sends 2 MiB', async () => {
    const lying = streamed(2 * 1024 * 1024);
    const { fetchFn } = registry([
      descriptor(),
      {
        digest: `sha256:${'1'.repeat(64)}`,
        size: 10,
        mediaType: 'application/octet-stream',
        respond: () => new Response(lying.body),
      },
    ]);
    const client = createOcmRegistryClient({ fetchFn, layerMaxBytes: 1024 });
    const result = await client.fetchComponentVersion(`${HOST}/acme`, 'acme.org/app', '1.0.0');
    expect(result).toMatchObject({ ok: true, skippedLayers: 1 });
    expect(lying.state.pulled).toBeLessThan(1024 * 1024);
    if (!result.ok) throw new Error('unreachable');
    expect(result.ctf.byteLength).toBeLessThan(64 * 1024);
    const delivery = await readOcmBundle('app.ctf', result.ctf);
    expect(delivery.bundle!.componentVersions.map((cv) => cv.name)).toEqual(['acme.org/app']);
  });

  it('refuses a descriptor layer that runs past its limit', async () => {
    const endless = streamed(512 * 1024 * 1024);
    const { fetchFn } = registry([{ ...descriptor(), respond: () => new Response(endless.body) }]);
    const client = createOcmRegistryClient({ fetchFn, descriptorMaxBytes: 4096 });
    const result = await client.fetchComponentVersion(`${HOST}/acme`, 'acme.org/app', '1.0.0');
    expect(result.ok).toBe(false);
    expect(endless.state.pulled).toBeLessThan(1024 * 1024);
  });

  it('refuses a manifest, a tag list and a token answer without end', async () => {
    const manifestBody = streamed(512 * 1024 * 1024);
    const viaManifest = registry([descriptor()], (url) =>
      url.includes('/manifests/') ? new Response(manifestBody.body) : undefined,
    );
    const manifestResult = await createOcmRegistryClient({ fetchFn: viaManifest.fetchFn }).fetchComponentVersion(
      `${HOST}/acme`,
      'acme.org/app',
      '1.0.0',
    );
    expect(manifestResult.ok).toBe(false);
    expect(manifestBody.state.pulled).toBeLessThan(16 * 1024 * 1024);

    const tagsBody = streamed(512 * 1024 * 1024);
    const viaTags = registry([], (url) => (url.endsWith('/tags/list') ? new Response(tagsBody.body) : undefined));
    const tagsResult = await createOcmRegistryClient({ fetchFn: viaTags.fetchFn }).listVersions(`${HOST}/acme`, 'acme.org/app');
    expect(tagsResult.ok).toBe(false);
    expect(tagsBody.state.pulled).toBeLessThan(64 * 1024 * 1024);

    const tokenBody = streamed(512 * 1024 * 1024);
    const viaToken = registry([], (url) => {
      if (url.startsWith(`https://${HOST}/token`)) return new Response(tokenBody.body);
      if (url.endsWith('/tags/list')) {
        return new Response('unauthorized', {
          status: 401,
          headers: { 'www-authenticate': `Bearer realm="https://${HOST}/token",service="registry"` },
        });
      }
      return undefined;
    });
    const tokenResult = await createOcmRegistryClient({ fetchFn: viaToken.fetchFn }).listVersions(`${HOST}/acme`, 'acme.org/app');
    expect(tokenResult.ok).toBe(false);
    expect(tokenBody.state.pulled).toBeLessThan(8 * 1024 * 1024);
  });
});

describe('registry answers that are not what the manifest names', () => {
  it('leaves out a layer whose bytes do not match its digest', async () => {
    const real = bytesOf('the real layer');
    const { fetchFn } = registry([
      descriptor(),
      {
        digest: `sha256:${sha256(real)}`,
        size: real.byteLength,
        mediaType: 'text/plain',
        respond: () => new Response(bytesOf('other bytes!!!')),
      },
    ]);
    const result = await createOcmRegistryClient({ fetchFn }).fetchComponentVersion(`${HOST}/acme`, 'acme.org/app', '1.0.0');
    expect(result).toMatchObject({ ok: true, skippedLayers: 1 });
  });

  it('refuses a descriptor whose bytes do not match its digest', async () => {
    const { fetchFn } = registry([{ ...descriptor(), respond: () => new Response(bytesOf(`${CD_TEXT}\n# changed`)) }]);
    const result = await createOcmRegistryClient({ fetchFn }).fetchComponentVersion(`${HOST}/acme`, 'acme.org/app', '1.0.0');
    expect(result.ok).toBe(false);
  });

  it('never requests a digest that is not one', async () => {
    const { fetchFn, calls } = registry([
      descriptor(),
      { digest: '../../../v2/other/repo/blobs/sha256:abc', size: 1, mediaType: 'text/plain' },
      { digest: 'sha256:abc?x=1#y', size: 1, mediaType: 'text/plain' },
    ]);
    const result = await createOcmRegistryClient({ fetchFn }).fetchComponentVersion(`${HOST}/acme`, 'acme.org/app', '1.0.0');
    expect(result).toMatchObject({ ok: true, skippedLayers: 2 });
    expect(calls.filter((url) => url.includes('..') || url.includes('?') || url.includes('other/repo'))).toEqual([]);
  });
});

describe('an image index', () => {
  const indexOf = (digest: string) => ({
    schemaVersion: 2,
    mediaType: 'application/vnd.oci.image.index.v1+json',
    manifests: [{ mediaType: 'application/vnd.oci.image.index.v1+json', digest, size: 1 }],
  });

  it('that points at itself ends after at most three requests', async () => {
    const self = `sha256:${'a'.repeat(64)}`;
    const { fetchFn, calls } = registry([], (url) => (url.includes('/manifests/') ? Response.json(indexOf(self)) : undefined));
    const result = await createOcmRegistryClient({ fetchFn }).fetchComponentVersion(`${HOST}/acme`, 'acme.org/app', '1.0.0');
    expect(result.ok).toBe(false);
    expect(calls.length).toBeLessThanOrEqual(3);
  });

  it('with a digest that is not one is not followed', async () => {
    const { fetchFn, calls } = registry([], (url) =>
      url.includes('/manifests/') ? Response.json(indexOf('../../../v2/other/repo/manifests/latest')) : undefined,
    );
    const result = await createOcmRegistryClient({ fetchFn }).fetchComponentVersion(`${HOST}/acme`, 'acme.org/app', '1.0.0');
    expect(result.ok).toBe(false);
    expect(calls).toEqual([`https://${HOST}/v2/${REPO}/manifests/1.0.0`]);
  });

  it('whose manifest does not match the digest it names is refused', async () => {
    const cd = descriptor();
    const manifest = JSON.stringify({ schemaVersion: 2, layers: [{ digest: cd.digest, size: cd.size, mediaType: cd.mediaType }] });
    const named = `sha256:${sha256(manifest)}`;
    const serve = (child: string) => (url: string) => {
      if (url.endsWith('/manifests/1.0.0')) return Response.json(indexOf(named));
      if (url.endsWith(`/manifests/${named}`)) return new Response(child);
      if (url.endsWith(`/blobs/${cd.digest}`)) return cd.respond!();
      return undefined;
    };
    const honest = await createOcmRegistryClient({ fetchFn: registry([], serve(manifest)).fetchFn }).fetchComponentVersion(
      `${HOST}/acme`,
      'acme.org/app',
      '1.0.0',
    );
    expect(honest.ok).toBe(true);
    const swapped = await createOcmRegistryClient({
      fetchFn: registry([], serve(manifest.replace('"schemaVersion":2', '"schemaVersion":2,"x":1'))).fetchFn,
    }).fetchComponentVersion(`${HOST}/acme`, 'acme.org/app', '1.0.0');
    expect(swapped.ok).toBe(false);
  });
});

describe('text a registry chooses', () => {
  it('lists only tags that are tags', async () => {
    const { fetchFn } = registry([], (url) =>
      url.endsWith('/tags/list')
        ? Response.json({ tags: ['1.0', '[x](command:y)', 'a b', '', 'ok_tag-1.2', '.hidden', 'v'.repeat(129), 7] })
        : undefined,
    );
    const result = await createOcmRegistryClient({ fetchFn }).listVersions(`${HOST}/acme`, 'acme.org/app');
    expect(result).toEqual({ ok: true, versions: ['1.0', 'ok_tag-1.2'] });
  });

  it('does not request a version that is not a tag, and does not repeat it', async () => {
    const { fetchFn, calls } = registry([descriptor()]);
    const result = await createOcmRegistryClient({ fetchFn }).fetchComponentVersion(
      `${HOST}/acme`,
      'acme.org/app',
      '[open](command:workbench.action.terminal.new)',
    );
    expect(result.ok).toBe(false);
    expect(calls).toEqual([]);
    if (result.ok) throw new Error('unreachable');
    expect(result.error).not.toMatch(/[[\]]/);
  });
});
