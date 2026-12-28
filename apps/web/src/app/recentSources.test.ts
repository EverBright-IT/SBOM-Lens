import { parseDocument, sha1Hex } from '@sbomlens/core';
import { loadFixture } from '@sbomlens/core/test-fixtures';
import { beforeEach, describe, expect, it } from 'vitest';
import type { FetchDocumentResult, HostAdapter } from '../host/adapter';
import { setHost } from '../host/adapter';
import type { ParseJobRequest, ParseJobResponse } from '../worker/protocol';
import { ingestUrl } from './ingest';
import {
  clearRecentSources,
  MAX_RECENT_SOURCES,
  openFromDialog,
  readRecentSources,
  rememberableAddress,
  rememberSource,
  setRecentSourcesEnabled,
} from './recentSources';
import { useAppStore } from './store';

/**
 * The addresses the From URL dialog loaded last. They stay on the device, but
 * they stay: what must never get in (access data) and what must really leave
 * (a cleared or switched-off list) is pinned here.
 */

const KEY = 'sbomlens.recentSources';
const prefs = new Map<string, string>();
let answer: FetchDocumentResult;

/** Stands in for the parse worker: same protocol, real core parser. */
class FakeWorker {
  onmessage: ((event: { data: ParseJobResponse }) => void) | null = null;
  onerror: ((event: unknown) => void) | null = null;
  postMessage(request: ParseJobRequest): void {
    void (async () => {
      const buffer = request.buffer!;
      const sha1 = await sha1Hex(buffer);
      const text = new TextDecoder().decode(buffer);
      const { document, diagnostics } = parseDocument({
        fileName: request.fileName,
        text,
        sha1,
        byteSize: buffer.byteLength,
      });
      this.onmessage?.({
        data: {
          id: request.id,
          ok: true,
          kind: 'document',
          fileName: request.fileName,
          sha1,
          byteSize: buffer.byteLength,
          text,
          document,
          diagnostics,
        },
      });
    })();
  }
  terminate(): void {}
}

const fakeHost: HostAdapter = {
  kind: 'web',
  caps: { catalog: false },
  fetchDocument: async () => answer,
  readPref: (key) => prefs.get(key) ?? null,
  persistPref: (key, value) => void prefs.set(key, value),
  secretGet: async () => null,
  secretSet: async () => {},
  exportFile: () => {},
  openExternal: () => {},
  createWorker: () => new FakeWorker() as unknown as Worker,
  onIngestMessage: () => {},
};

const bytesOf = (text: string) => new TextEncoder().encode(text).buffer as ArrayBuffer;
const addresses = () => readRecentSources().addresses;

beforeEach(() => {
  prefs.clear();
  setHost(fakeHost);
  useAppStore.getState().actions.clearAll();
  answer = { ok: false, status: 404, statusText: 'Not Found' };
});

describe('which address may be remembered', () => {
  it('takes a plain address and the harmless parameters of GitLab links', () => {
    for (const address of [
      'https://example.com/acme/app.spdx.json',
      'http://registry.example.com:8080/app.cdx.json',
      'https://gitlab.example.com/api/v4/projects/7/repository/files/sbom%2Fapp.cdx.json/raw?ref=main',
      'https://gitlab.example.com/acme/app/-/raw/main/app.spdx?ref_type=heads&inline=false',
      'https://gitlab.example.com/acme/app/-/jobs/artifacts/main/raw/app.spdx?job=sbom',
    ]) {
      expect(rememberableAddress(address), address).toBe(address);
    }
  });

  it('keeps the parsed address without its fragment', () => {
    expect(rememberableAddress('  HTTPS://Example.com/a/../app.spdx#token=abc ')).toBe(
      'https://example.com/app.spdx',
    );
  });

  it('leaves out every address that can carry access data', () => {
    for (const address of [
      'https://user:secret@example.com/app.spdx',
      'https://token@example.com/app.spdx',
      'https://example.com/app.spdx?private_token=glpat-1',
      'https://raw.example.com/acme/app.spdx?token=abc',
      'https://bucket.example.com/app.spdx?X-Amz-Signature=abc&X-Amz-Expires=60',
      'https://blob.example.com/app.spdx?sv=2024&sig=abc',
      'https://example.com/app.spdx?ref=main&access_token=abc',
      // A value is no place for a second parameter in older servers' syntax.
      'https://example.com/app.spdx?ref=main;token=abc',
      'https://example.com/app.spdx?ref=main%26token%3Dabc',
      // A bare query is a name without a value.
      'https://example.com/app.spdx?abcdef0123456789',
      // Parameters inside the path, as Java servers write a session.
      'https://example.com/app.spdx;jsessionid=ABC123',
      'https://example.com/app.spdx%3Bjsessionid=ABC123',
    ]) {
      expect(rememberableAddress(address), address).toBeUndefined();
    }
  });

  it('leaves out an address that holds another one, however it is escaped', () => {
    for (const address of [
      'https://relay.example/https%3A%2F%2Fgitlab.example%2Fa.spdx%3Fprivate_token%3Ddummy',
      'https://relay.example/https%253A%252F%252Fgitlab.example%252Fa.spdx%253Fprivate_token%253Ddummy',
      'https://relay.example/https://user:dummy@gitlab.example/a.spdx',
      'https://relay.example//user:dummy@gitlab.example/a.spdx',
      'https://relay.example/proxy/token=dummy/a.spdx',
    ]) {
      expect(rememberableAddress(address), address).toBeUndefined();
    }
    // Escaped slashes and scopes are part of ordinary registry paths.
    for (const address of ['https://gitlab.example/api/v4/projects/group%2Fproject/packages/generic/sbom/1.0/a.spdx', 'https://registry.example/@acme/lib/-/sbom.cdx.json', 'https://a.example/100%25.spdx']) {
      expect(rememberableAddress(address), address).toBe(address);
    }
  });

  it('leaves out what is no http(s) address, and what is far too long', () => {
    for (const address of ['', 'app.spdx', '/app.spdx', 'file:///tmp/a.spdx', 'data:,x', 'javascript:alert(1)']) {
      expect(rememberableAddress(address), address).toBeUndefined();
    }
    expect(rememberableAddress(`https://example.com/${'a'.repeat(2048)}`)).toBeUndefined();
  });
});

describe('the list', () => {
  it('holds the newest first, each address once, and no more than its limit', () => {
    for (let i = 0; i < MAX_RECENT_SOURCES + 3; i++) rememberSource(`https://example.com/${i}.spdx`);
    expect(addresses()).toHaveLength(MAX_RECENT_SOURCES);
    expect(addresses()[0]).toBe(`https://example.com/${MAX_RECENT_SOURCES + 2}.spdx`);

    rememberSource('https://example.com/5.spdx#part');
    expect(addresses()[0]).toBe('https://example.com/5.spdx');
    expect(addresses()).toHaveLength(MAX_RECENT_SOURCES);
    expect(new Set(addresses()).size).toBe(MAX_RECENT_SOURCES);
  });

  it('stores nothing for an address with access data', () => {
    rememberSource('https://example.com/app.spdx?private_token=glpat-1');
    expect(prefs.size).toBe(0);
  });

  it('is empty after clearing, and goes on remembering', () => {
    rememberSource('https://example.com/a.spdx');
    clearRecentSources();
    expect(addresses()).toEqual([]);
    expect(prefs.get(KEY)).not.toContain('example.com');
    rememberSource('https://example.com/b.spdx');
    expect(addresses()).toEqual(['https://example.com/b.spdx']);
  });

  it('drops its addresses when switched off, and writes none until switched on', () => {
    rememberSource('https://example.com/a.spdx');
    setRecentSourcesEnabled(false);
    expect(readRecentSources()).toEqual({ enabled: false, addresses: [] });
    expect(prefs.get(KEY)).not.toContain('example.com');

    const off = prefs.get(KEY);
    rememberSource('https://example.com/b.spdx');
    clearRecentSources();
    expect(prefs.get(KEY)).toBe(off);

    setRecentSourcesEnabled(true);
    expect(readRecentSources()).toEqual({ enabled: true, addresses: [] });
    rememberSource('https://example.com/b.spdx');
    setRecentSourcesEnabled(true);
    expect(addresses()).toEqual(['https://example.com/b.spdx']);
  });

  it('checks stored entries again before it shows them', () => {
    prefs.set(
      KEY,
      JSON.stringify({
        enabled: true,
        addresses: [
          'https://example.com/a.spdx?token=abc',
          'javascript:alert(1)',
          42,
          'https://example.com/a.spdx',
          'https://example.com/a.spdx',
        ],
      }),
    );
    expect(addresses()).toEqual(['https://example.com/a.spdx']);
  });

  it('reads a value it cannot make sense of as switched off', () => {
    for (const raw of ['', 'nonsense', '[]', 'null', '"on"', '{"addresses":["https://example.com/a.spdx"]}']) {
      prefs.set(KEY, raw);
      expect(readRecentSources(), raw).toEqual({ enabled: false, addresses: [] });
      rememberSource('https://example.com/b.spdx');
      expect(prefs.get(KEY), raw).toBe(raw);
    }
  });
});

describe('loading from the dialog', () => {
  const address = 'https://example.com/release.spdx.json';

  it('remembers the address once the document is loaded', async () => {
    answer = { ok: true, bytes: bytesOf(loadFixture('minimal.spdx')) };
    const result = await openFromDialog(address);
    expect(result.ok).toBe(true);
    expect(addresses()).toEqual([address]);
  });

  it('remembers nothing when the load fails', async () => {
    expect((await openFromDialog(address)).ok).toBe(false);
    answer = { ok: false };
    expect((await openFromDialog(address)).ok).toBe(false);
    expect(prefs.size).toBe(0);
  });

  it('is the only way in: a deep link or a reference fetch leaves no trace', async () => {
    answer = { ok: true, bytes: bytesOf(loadFixture('minimal.spdx')) };
    expect((await ingestUrl(address)).ok).toBe(true);
    expect((await ingestUrl(address, { useStoredToken: false })).ok).toBe(true);
    expect(prefs.size).toBe(0);
  });
});
