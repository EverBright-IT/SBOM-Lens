import { createHash } from 'node:crypto';
import type { HostToWebviewMessage, WebviewToHostMessage } from './protocol';
import { fetchFollowing, readBounded } from './redirects';
import { writeTar } from './tar';

/**
 * OCI-distribution client for OCM component versions, running in the
 * extension host (Node fetch, no CORS). It downloads a component version's
 * OCI manifest and layers and packs them into a CTF-shaped tar — exactly
 * the artifact-set layout the delivery walker already reads, so descriptor
 * mapping, SBOM extraction, digest verdicts, and signature verification all
 * come for free downstream. Dependency-injected fetch and credentials keep
 * it testable without vscode and without a network.
 */

export interface RegistryCredential {
  /** Sent as Basic auth to the token endpoint (`user:password` / `user:PAT`). */
  username: string;
  password: string;
}

export interface RegistryClientOptions {
  fetchFn?: typeof fetch;
  /** Credential for a registry host, e.g. from VS Code secrets. */
  credentialFor?: (host: string) => Promise<RegistryCredential | undefined>;
  /** Layers above this are skipped (the resource shows without content). */
  layerMaxBytes?: number;
  /** Abort once the packed download exceeds this. */
  totalMaxBytes?: number;
  /** The component descriptor layer may be this large; past it the fetch fails. */
  descriptorMaxBytes?: number;
}

export type VersionsResult = { ok: true; versions: string[] } | { ok: false; error: string };
export type ResolveResult =
  | { ok: true; fileName: string; ctf: Uint8Array; skippedLayers: number }
  | { ok: false; error: string };

export const LAYER_MAX_BYTES = 50 * 1024 * 1024;
export const TOTAL_MAX_BYTES = 256 * 1024 * 1024;
export const DESCRIPTOR_MAX_BYTES = 64 * 1024 * 1024;
/**
 * Every answer of a registry is read up to a limit (see readBounded): what a
 * manifest declares about sizes is the registry's word, and the body is the
 * registry's too.
 */
const MANIFEST_MAX_BYTES = 4 * 1024 * 1024;
const TAGS_MAX_BYTES = 16 * 1024 * 1024;
const TOKEN_MAX_BYTES = 1024 * 1024;
/** An index may point at a manifest, or at an index that does; no further. */
const INDEX_DEPTH_MAX = 2;
/**
 * The OCI grammars for a digest and a tag. Both come from the registry and
 * go into request paths, tar entry names and messages, so nothing else is
 * taken for one: no path segments, no query, no brackets.
 */
const DIGEST = /^[a-z0-9]+(?:[+._-][a-z0-9]+)*:[A-Za-z0-9=_-]+$/;
const TAG = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$/;

const CD_MEDIA_PREFIX = 'application/vnd.ocm.software.component-descriptor';
const MANIFEST_ACCEPT = [
  'application/vnd.oci.image.manifest.v1+json',
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.docker.distribution.manifest.v2+json',
].join(', ');
/** Request headers a blob store may see; Authorization stays with the registry. */
const PORTABLE = ['Accept'];

export interface OcmRegistryClient {
  listVersions(registry: string, component: string): Promise<VersionsResult>;
  fetchComponentVersion(registry: string, component: string, version: string): Promise<ResolveResult>;
}

export function createOcmRegistryClient(options?: RegistryClientOptions): OcmRegistryClient {
  const fetchFn = options?.fetchFn ?? fetch;
  const credentialFor = options?.credentialFor ?? (() => Promise.resolve(undefined));
  const layerMax = options?.layerMaxBytes ?? LAYER_MAX_BYTES;
  const totalMax = options?.totalMaxBytes ?? TOTAL_MAX_BYTES;
  const descriptorMax = options?.descriptorMaxBytes ?? DESCRIPTOR_MAX_BYTES;
  /** Bearer tokens per `${host} ${scope}` — one auth round-trip per repo. */
  const tokens = new Map<string, string>();

  async function authorizedGet(
    host: string,
    url: string,
    accept: string | undefined,
    scopeHint: string,
  ): Promise<Response> {
    const headers: Record<string, string> = accept ? { Accept: accept } : {};
    const cached = tokens.get(`${host} ${scopeHint}`);
    if (cached) headers.Authorization = `Bearer ${cached}`;
    // Redirects are followed by hand: only to https, and Authorization stays
    // with the registry's origin. Only an answer of that origin counts as the
    // registry's challenge; a 401 of a blob store does not.
    const { response, own } = await fetchFollowing(fetchFn, url, headers, PORTABLE);
    if (response.status !== 401 || !own) return response;

    // Bearer challenge: fetch a token from the advertised realm (anonymous
    // works for public registries; a stored credential rides along as Basic).
    const challenge = parseBearerChallenge(response.headers.get('www-authenticate'));
    if (!challenge) return response;
    const tokenUrl = tokenUrlFor(challenge.realm, url);
    if (!tokenUrl) return response;
    if (challenge.service) tokenUrl.searchParams.set('service', challenge.service);
    tokenUrl.searchParams.set('scope', challenge.scope ?? scopeHint);
    const tokenHeaders: Record<string, string> = {};
    const credential = await credentialFor(host);
    if (credential) {
      const basic = Buffer.from(`${credential.username}:${credential.password}`).toString('base64');
      tokenHeaders.Authorization = `Basic ${basic}`;
    }
    // No redirects: a realm that passed the check must not hand the request on.
    const tokenResponse = await fetchFn(tokenUrl.href, { headers: tokenHeaders, redirect: 'manual' });
    if (!tokenResponse.ok) return response;
    const body = await readJson(tokenResponse, TOKEN_MAX_BYTES);
    const token =
      body && typeof body === 'object'
        ? ((body as Record<string, unknown>).token ?? (body as Record<string, unknown>).access_token)
        : undefined;
    if (typeof token !== 'string' || token === '') return response;
    tokens.set(`${host} ${challenge.scope ?? scopeHint}`, token);

    const authorized = { ...headers, Authorization: `Bearer ${token}` };
    return (await fetchFollowing(fetchFn, url, authorized, PORTABLE)).response;
  }

  /** `reference` is a tag or a digest the caller has checked against the grammar. */
  async function getManifest(
    host: string,
    repo: string,
    reference: string,
    depth = 0,
  ): Promise<{ manifest: Record<string, unknown>; bytes: Uint8Array } | { error: string }> {
    const scope = `repository:${repo}:pull`;
    const response = await authorizedGet(
      host,
      `https://${host}/v2/${repo}/manifests/${reference}`,
      MANIFEST_ACCEPT,
      scope,
    );
    if (!response.ok) return { error: `manifest ${reference}: HTTP ${response.status}` };
    const body = await readBounded(response, MANIFEST_MAX_BYTES);
    if (!body.ok) return { error: `manifest ${reference}: larger than ${megabytes(MANIFEST_MAX_BYTES)} MB` };
    const bytes = body.bytes;
    // Asked for by digest (an index named it): the answer has to be those bytes.
    if (reference.includes(':') && !matchesDigest(bytes, reference)) {
      return { error: `manifest ${reference}: the answer does not match this digest` };
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder().decode(bytes));
    } catch {
      return { error: `manifest ${reference}: not valid JSON` };
    }
    if (parsed === null || typeof parsed !== 'object') return { error: `manifest ${reference}: not an object` };
    const manifest = parsed as Record<string, unknown>;

    // An image index points at the actual manifest; follow the first entry
    // (component-descriptor repositories publish exactly one).
    if (!Array.isArray(manifest.layers) && Array.isArray(manifest.manifests)) {
      const first = manifest.manifests[0] as Record<string, unknown> | undefined;
      const digest = typeof first?.digest === 'string' ? first.digest : undefined;
      if (!digest) return { error: `manifest ${reference}: index without manifests` };
      if (!DIGEST.test(digest)) return { error: `manifest ${reference}: the index names no valid digest` };
      if (depth >= INDEX_DEPTH_MAX) return { error: `manifest ${reference}: indexes nested too deep` };
      return getManifest(host, repo, digest, depth + 1);
    }
    return { manifest, bytes };
  }

  return {
    async listVersions(registry, component) {
      try {
        const { host, repo } = repoFor(registry, component);
        const scope = `repository:${repo}:pull`;
        const response = await authorizedGet(host, `https://${host}/v2/${repo}/tags/list`, undefined, scope);
        if (!response.ok) {
          return { ok: false, error: `${host}: HTTP ${response.status} for ${repo} tags` };
        }
        const answer = await readBounded(response, TAGS_MAX_BYTES);
        if (!answer.ok) {
          return { ok: false, error: `${host}: the tag list of ${repo} is larger than ${megabytes(TAGS_MAX_BYTES)} MB` };
        }
        const body = parseJson(answer.bytes);
        // Only what is a tag by the OCI grammar: a tag is shown in pickers and
        // messages and goes back into request paths.
        const tags =
          body && typeof body === 'object' && Array.isArray((body as Record<string, unknown>).tags)
            ? ((body as Record<string, unknown>).tags as unknown[]).filter(
                (t): t is string => typeof t === 'string' && TAG.test(t),
              )
            : [];
        return { ok: true, versions: tags.map(versionFromTag).sort() };
      } catch (error) {
        return { ok: false, error: String(error) };
      }
    },

    async fetchComponentVersion(registry, component, version) {
      try {
        const { host, repo } = repoFor(registry, component);
        const scope = `repository:${repo}:pull`;
        if (!TAG.test(tagFromVersion(version))) return { ok: false, error: `${host}/${repo}: not a valid version` };
        const manifestResult = await getManifest(host, repo, tagFromVersion(version));
        if ('error' in manifestResult) return { ok: false, error: `${host}/${repo}: ${manifestResult.error}` };
        const { manifest, bytes: manifestBytes } = manifestResult;

        const layers = (Array.isArray(manifest.layers) ? manifest.layers : []) as Record<string, unknown>[];
        const cdLayer = layers.find(
          (l) => typeof l.mediaType === 'string' && l.mediaType.startsWith(CD_MEDIA_PREFIX),
        );
        if (!cdLayer) return { ok: false, error: `${repo}:${version}: no component-descriptor layer in the manifest` };

        // Download every layer that fits the caps; the component descriptor
        // is mandatory, everything else degrades to "not transported". The
        // caps hold for the bytes that arrive, not for the size the manifest
        // declares, and a layer counts only when it is the blob its digest
        // names.
        const setEntries: { name: string; bytes: Uint8Array }[] = [];
        let total = manifestBytes.byteLength;
        let skippedLayers = 0;
        for (const layer of layers) {
          const digest = typeof layer.digest === 'string' ? layer.digest : undefined;
          if (!digest) continue;
          const size = typeof layer.size === 'number' ? layer.size : 0;
          const isCd = layer === cdLayer;
          if (!DIGEST.test(digest)) {
            if (isCd) return { ok: false, error: `${repo}:${version}: the descriptor layer has no valid digest` };
            skippedLayers++;
            continue;
          }
          if (!isCd && (size > layerMax || total + size > totalMax)) {
            skippedLayers++;
            continue;
          }
          const blobResponse = await authorizedGet(host, `https://${host}/v2/${repo}/blobs/${digest}`, undefined, scope);
          if (!blobResponse.ok) {
            if (isCd) return { ok: false, error: `${repo}:${version}: descriptor layer HTTP ${blobResponse.status}` };
            skippedLayers++;
            continue;
          }
          const blob = await readBounded(blobResponse, isCd ? descriptorMax : Math.min(layerMax, totalMax - total));
          if (!blob.ok) {
            if (isCd) {
              return { ok: false, error: `${repo}:${version}: the descriptor layer is larger than ${megabytes(descriptorMax)} MB` };
            }
            skippedLayers++;
            continue;
          }
          if (!matchesDigest(blob.bytes, digest)) {
            if (isCd) return { ok: false, error: `${repo}:${version}: the descriptor layer does not match its digest` };
            skippedLayers++;
            continue;
          }
          total += blob.bytes.byteLength;
          setEntries.push({ name: `blobs/${digest.replace(':', '.')}`, bytes: blob.bytes });
        }

        // CTF shape: artifact-index.json -> artifact-set tar (the manifest
        // plus its layer blobs) — byte-compatible with what `ocm transfer`
        // writes, so the existing walker does the rest.
        const setTar = writeTar([
          { name: 'artifact-set-descriptor.json', bytes: manifestBytes },
          ...setEntries,
        ]);
        const setDigest = createHash('sha256').update(setTar).digest('hex');
        const index = JSON.stringify({
          schemaVersion: 1,
          artifacts: [{ repository: repo, tag: tagFromVersion(version), digest: `sha256:${setDigest}` }],
        });
        const ctf = writeTar([
          { name: 'artifact-index.json', bytes: index },
          { name: `blobs/sha256.${setDigest}`, bytes: setTar },
        ]);
        return { ok: true, fileName: `${host}/${component}@${version}.ctf`, ctf, skippedLayers };
      } catch (error) {
        return { ok: false, error: String(error) };
      }
    },
  };
}

/**
 * The webview-facing half: claims the ocm* bridge messages and answers them
 * through the given post function. The resolved CTF rides the same
 * ingestFiles push as documents opened from disk, so the webview's ingest
 * pipeline stays one code path.
 */
export function createOcmBridgeHandler(
  client: OcmRegistryClient,
  post: (message: HostToWebviewMessage) => void,
): (message: WebviewToHostMessage) => Promise<boolean> {
  return async (message) => {
    if (message.type === 'ocmListVersions') {
      const result = await client.listVersions(message.registry, message.component);
      post(
        result.ok
          ? { type: 'ocmVersions', id: message.id, ok: true, versions: result.versions }
          : { type: 'ocmVersions', id: message.id, ok: false, error: result.error },
      );
      return true;
    }
    if (message.type === 'ocmResolve') {
      const result = await client.fetchComponentVersion(message.registry, message.component, message.version);
      if (result.ok) {
        post({ type: 'ingestFiles', files: [{ fileName: result.fileName, bytes: result.ctf }] });
        post({ type: 'ocmResolved', id: message.id, ok: true, skippedLayers: result.skippedLayers });
      } else {
        post({ type: 'ocmResolved', id: message.id, ok: false, error: result.error });
      }
      return true;
    }
    return false;
  };
}

/**
 * OCM's OCI mapping: the component version lives in
 * `<registry-path>/component-descriptors/<component-name>`. The registry
 * value may carry a base path (`ghcr.io/acme/ocm`).
 */
export function repoFor(registry: string, component: string): { host: string; repo: string } {
  const trimmed = registry.replace(/^oci:\/\/|^https:\/\//, '').replace(/\/+$/, '');
  const slash = trimmed.indexOf('/');
  const host = slash === -1 ? trimmed : trimmed.slice(0, slash);
  const base = slash === -1 ? '' : trimmed.slice(slash + 1);
  const repo = `${base ? `${base}/` : ''}component-descriptors/${component}`;
  return { host, repo };
}

/** A JSON answer read up to `max` bytes; null for anything else. */
async function readJson(response: Response, max: number): Promise<unknown> {
  const body = await readBounded(response, max);
  return body.ok ? parseJson(body.bytes) : null;
}

function parseJson(bytes: Uint8Array): unknown {
  try {
    return JSON.parse(new TextDecoder().decode(bytes)) as unknown;
  } catch {
    return null;
  }
}

/** Whether the bytes are the blob a `sha256:` or `sha512:` digest names; other algorithms never match. */
function matchesDigest(bytes: Uint8Array, digest: string): boolean {
  const [algorithm, hex] = digest.split(':');
  if (algorithm !== 'sha256' && algorithm !== 'sha512') return false;
  return createHash(algorithm).update(bytes).digest('hex') === hex?.toLowerCase();
}

function megabytes(bytes: number): number {
  return Math.round(bytes / (1024 * 1024));
}

/** OCI tags cannot contain `+`; the ocm CLI maps build metadata to `.build-`. */
export function tagFromVersion(version: string): string {
  return version.replace('+', '.build-');
}

export function versionFromTag(tag: string): string {
  return tag.replace('.build-', '+');
}

function parseBearerChallenge(
  header: string | null,
): { realm: string; service?: string; scope?: string } | null {
  if (!header || !/^bearer /i.test(header)) return null;
  const params = new Map<string, string>();
  for (const match of header.slice('bearer '.length).matchAll(/(\w+)="([^"]*)"/g)) {
    params.set(match[1]!.toLowerCase(), match[2]!);
  }
  const realm = params.get('realm');
  if (!realm) return null;
  return { realm, service: params.get('service'), scope: params.get('scope') };
}

/** Token services that live on another host than their registry. */
const TOKEN_HOSTS = new Map([
  ['registry-1.docker.io', 'auth.docker.io'],
  ['index.docker.io', 'auth.docker.io'],
  ['registry.gitlab.com', 'gitlab.com'],
]);

/**
 * The realm is the registry's word, so it only counts as a token endpoint
 * over https on the registry's own host (any port) or on the token host known
 * for that registry. Anything else would let a registry send the extension
 * host, and a stored credential, to a URL of its choosing: localhost, the
 * intranet, a metadata endpoint.
 */
function tokenUrlFor(realm: string, registryUrl: string): URL | null {
  try {
    const url = new URL(realm);
    const registryHost = new URL(registryUrl).hostname;
    const trusted = url.hostname === registryHost || url.hostname === TOKEN_HOSTS.get(registryHost);
    return url.protocol === 'https:' && trusted ? url : null;
  } catch {
    return null;
  }
}
