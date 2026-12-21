import type { OcmOciLayerInfo } from '../../model/ocm';
import { gunzipBudget, gunzipToBlob, sniffContainer } from '../../util/binary';
import type { ByteSource } from '../../util/bytesource';
import { blobSource } from '../../util/bytesource';
import { asRecordArray, asString, isRecord } from '../../util/narrow';
import { hashHex } from '../../util/sha1';
import { sha256SourceHex } from '../../util/sha256';
import type { TarEntry } from '../../util/tar';
import { readTarFrom } from '../../util/tar';
import { declaresDigest } from './declared-digest';
import type { OciContent, OciPart, PartRead } from './oci';
import { OCI_EMPTY_DIGEST, OCI_MANIFEST_MAX, ociContent, storedArtifactParts } from './oci';

/**
 * An image or chart stored as one blob: an artifact set, the tar (gzip
 * compressed as a rule) that the legacy ocm CLI writes for an artifact
 * transported by value. Its index, `index.json` or in older output
 * `artifact-set-descriptor.json`, names the main artifact in the annotation
 * `software.ocm/main`; its blobs sit under `blobs/<alg>.<hex>` or, in an OCI
 * image layout, `blobs/<alg>/<hex>`.
 *
 * ociArtifactDigest/v1 is the digest of the main artifact, a manifest or an
 * index. It vouches for nothing below it: every manifest, config and layer
 * the main artifact names, at any depth, must be in the set with the bytes
 * its digest records. The same reading serves a set the walk loaded into
 * memory and one read in pieces off the archive.
 */

/** One file of an artifact set's tar. */
export interface SetEntry {
  name: string;
  size: number;
  /** The entry's bytes. Read only for an entry small enough to be a manifest. */
  read(): Promise<Uint8Array>;
  /** Lower-case hex digest of the entry, or undefined when this algorithm is not computable here. */
  hash(algorithm: 'sha256' | 'sha512'): Promise<string | undefined>;
}

/** The main artifact of a set: the bytes ociArtifactDigest/v1 hashes. */
export interface SetMain {
  name: string;
  bytes: Uint8Array;
  /** Further entries under the main artifact's name: each must be the same bytes. */
  alternatives: Uint8Array[];
  /** The manifest or index these bytes are; undefined when they are neither. */
  content?: OciContent;
}

export interface ArtifactSet {
  /** Undefined when the index names no single main artifact or its entry cannot be read. */
  main?: SetMain;
  /** Every blob below the main artifact, each once. */
  parts: OciPart[];
  /** Nested manifests that could not be read as one: what they name is unknown. */
  opaque: number;
}

/** intact: every named blob present and matching; altered: one does not match; incomplete: one is missing or not checkable. */
export type ArtifactPartsState = 'intact' | 'altered' | 'incomplete';

export interface SetPartsVerdict {
  state: ArtifactPartsState;
  /** Named blobs with no copy in the set (the empty descriptor aside). */
  missing: number;
}

const INDEX_NAMES = new Set(['artifact-set-descriptor.json', 'index.json']);
/** Current and legacy (gardener) spelling of the main-artifact annotation. */
const MAIN_ANNOTATIONS = ['software.ocm/main', 'cloud.gardener.ocm/main'];
const DIGEST = /^(sha256|sha512):([0-9a-f]+)$/;

/** The set's index entry, if these entries carry one. */
export function setIndexEntry<T extends { name: string }>(entries: T[]): T | undefined {
  return entries.find((entry) => INDEX_NAMES.has(entry.name));
}

/**
 * The set these entries form, or undefined without an index. The main
 * artifact is the one the annotation names, else the only manifest the
 * index lists; an index listing several without the annotation names no
 * main artifact, and nothing is guessed. Older sets carry the main manifest
 * itself as their index file.
 */
export async function readArtifactSet(entries: SetEntry[]): Promise<ArtifactSet | undefined> {
  const indexEntries = entries.filter((entry) => INDEX_NAMES.has(entry.name));
  if (indexEntries.length === 0) return undefined;
  const set: ArtifactSet = { parts: [], opaque: 0 };
  // A reader takes one index file, and which one is not for this reading to
  // decide: index files that differ name no main artifact.
  const indexCopies = await readAll(indexEntries);
  if (!indexCopies || indexCopies.some((bytes) => !sameBytes(bytes, indexCopies[0]!))) return set;
  const indexBytes = indexCopies[0]!;
  const index = parseJson(indexBytes);
  if (!isRecord(index)) return set;

  let mainCopies: SetEntry[];
  if (Array.isArray(index.layers)) {
    mainCopies = [indexEntries[0]!];
  } else {
    const annotations = isRecord(index.annotations) ? index.annotations : {};
    const annotated = MAIN_ANNOTATIONS.map((key) => asString(annotations[key])).find((value) => value !== undefined);
    const listed = asRecordArray(index.manifests);
    const digest = annotated ?? (listed.length === 1 ? asString(listed[0]!.digest) : undefined);
    mainCopies = digest ? copiesOf(entries, digest) : [];
  }
  const mainBytes = mainCopies.length > 0 ? await readAll(mainCopies) : undefined;
  if (!mainBytes) return set;

  const content = ociContent(mainBytes[0]!);
  set.main = {
    name: mainCopies[0]!.name,
    bytes: mainBytes[0]!,
    alternatives: mainBytes.slice(1),
    ...(content ? { content } : {}),
  };
  if (!content) {
    // A manifest without a config, as older sets carry: a registry refuses
    // one, but every blob it names is checked all the same. Anything else
    // names what nobody can tell.
    const listed = configlessParts(set.main.bytes);
    if (listed) set.parts = listed;
    else set.opaque = 1;
    return set;
  }
  const { parts, opaque } = await storedArtifactParts(content, async (digest): Promise<PartRead> => {
    const copy = copiesOf(entries, digest)[0];
    if (!copy) return 'absent';
    if (copy.size > OCI_MANIFEST_MAX) return 'unreadable';
    return (await readSafely(copy)) ?? 'unreadable';
  });
  set.parts = parts;
  set.opaque = opaque;
  return set;
}

/**
 * Every blob below the main artifact held against the digest recorded for
 * it, every copy of it in the set. A blob with no copy leaves the set
 * incomplete (the empty descriptor excepted: its bytes follow from its
 * digest), and so does one whose algorithm is not computable here.
 */
export async function artifactSetParts(set: ArtifactSet, entries: SetEntry[]): Promise<SetPartsVerdict> {
  if (!set.main) return { state: 'incomplete', missing: 0 };
  // A second entry under the main artifact's name with other bytes: one of
  // them is not what the declaration names, whichever a reader takes.
  if (set.main.alternatives.some((bytes) => !sameBytes(bytes, set.main!.bytes))) return { state: 'altered', missing: 0 };
  let state: ArtifactPartsState = set.opaque > 0 ? 'incomplete' : 'intact';
  let missing = 0;
  for (const part of set.parts) {
    const named = DIGEST.exec(part.digest.toLowerCase());
    if (!named) {
      state = 'incomplete';
      continue;
    }
    const [, algorithm, hex] = named as unknown as [string, 'sha256' | 'sha512', string];
    const copies = copiesOf(entries, part.digest);
    if (copies.length === 0) {
      if (part.digest.toLowerCase() !== OCI_EMPTY_DIGEST) {
        missing++;
        state = 'incomplete';
      }
      continue;
    }
    for (const copy of copies) {
      const actual = await copy.hash(algorithm);
      if (actual === undefined) state = 'incomplete';
      else if (actual !== hex) return { state: 'altered', missing };
    }
  }
  return { state, missing };
}

/** The verdict of an ociArtifactDigest/v1 declaration on a set: its main artifact first, then every blob below it. */
export async function artifactSetDigest(
  set: ArtifactSet,
  parts: SetPartsVerdict,
  declared: Record<string, unknown>,
): Promise<'match' | 'mismatch' | 'unchecked'> {
  const algorithm = webCryptoName(asString(declared.hashAlgorithm));
  const value = asString(declared.value);
  if (!declaresDigest(declared) || !algorithm || !value || !set.main) return 'unchecked';
  const expected = value.toLowerCase().replace(/^sha\d+:/, '');
  if ((await hashHex(algorithm, set.main.bytes)) !== expected) return 'mismatch';
  if (parts.state === 'altered') return 'mismatch';
  return parts.state === 'incomplete' ? 'unchecked' : 'match';
}

/** Entries of a set the walk loaded into memory. */
export function memorySetEntries(entries: TarEntry[]): SetEntry[] {
  return entries.map((entry) => ({
    name: entry.name.replace(/^\.\//, ''),
    size: entry.bytes.byteLength,
    read: async () => entry.bytes,
    hash: async (algorithm) => hashHex(algorithm === 'sha256' ? 'SHA-256' : 'SHA-512', entry.bytes),
  }));
}

/** A set read off a source, and how its blobs came out. */
export interface SourceSet {
  set: ArtifactSet;
  entries: SetEntry[];
  parts: SetPartsVerdict;
  compressed: boolean;
}

/**
 * A set read in pieces off a source: a gzip-compressed set unpacks into a
 * Blob, its tar is indexed by headers, a manifest is read when it is named,
 * and every other blob is hashed in constant memory. Undefined when the
 * bytes are not a set, do not unpack within the budget, or do not read as a
 * tar. Only SHA-256 is computable for a blob too large to be a manifest.
 */
export async function readSourceSet(source: ByteSource, unpackMax = gunzipBudget(source.size)): Promise<SourceSet | undefined> {
  try {
    let tar = source;
    const compressed = sniffContainer(await source.read(0, Math.min(source.size, 512))) === 'gzip';
    // A compressed blob that does not begin with a tar header is no set:
    // known from its first unpacked bytes, before it is unpacked whole.
    if (compressed && sniffContainer(await gunzipHead(source, 512)) !== 'tar') return undefined;
    if (compressed) tar = blobSource(await gunzipToBlob(source, unpackMax));
    if (sniffContainer(await tar.read(0, Math.min(tar.size, 512))) !== 'tar') return undefined;
    const { entries: indexed } = await readTarFrom(tar, { materializeEntryMax: 0, materializeTotalMax: 0 });
    const entries: SetEntry[] = indexed.map((entry) => ({
      name: entry.name.replace(/^\.\//, ''),
      size: entry.size,
      read: () => tar.read(entry.offset, entry.size),
      hash: async (algorithm) => {
        if (algorithm === 'sha256') return sha256SourceHex(tar, entry.offset, entry.size);
        return entry.size <= OCI_MANIFEST_MAX ? hashHex('SHA-512', await tar.read(entry.offset, entry.size)) : undefined;
      },
    }));
    const set = await readArtifactSet(entries);
    if (!set) return undefined;
    return { set, entries, parts: await artifactSetParts(set, entries), compressed };
  } catch {
    // Past the unpack budget, truncated or corrupt: not a set this reading can vouch for.
    return undefined;
  }
}

/** What the inspection shows of a set: the layers below its main artifact, and its config if that is an image manifest. */
export function setOciInfo(set: ArtifactSet): { layers: OcmOciLayerInfo[]; config?: OcmOciLayerInfo } {
  const summary = ({ digest, size, mediaType }: OciPart): OcmOciLayerInfo => ({ digest, size, mediaType });
  const content = set.main?.content;
  if (!content) return { layers: set.main ? listedLayers(set.main.bytes) : [] };
  return {
    layers: set.parts.filter((part) => part.role === 'layer').map(summary),
    ...(content.kind === 'manifest' ? { config: summary(content.config) } : {}),
  };
}

/** The layers a main artifact lists, read loosely: for display only, never for a verdict. */
function listedLayers(bytes: Uint8Array): OcmOciLayerInfo[] {
  const parsed = parseJson(bytes);
  if (!isRecord(parsed)) return [];
  return asRecordArray(parsed.layers).map((layer) => ({
    digest: asString(layer.digest),
    size: typeof layer.size === 'number' ? layer.size : undefined,
    mediaType: asString(layer.mediaType),
  }));
}

/** The blobs a manifest without a config names, or undefined if the bytes are not one. */
function configlessParts(bytes: Uint8Array): OciPart[] | undefined {
  const parsed = parseJson(bytes);
  if (!isRecord(parsed) || parsed.schemaVersion !== 2 || !Array.isArray(parsed.layers) || parsed.manifests !== undefined)
    return undefined;
  const parts: OciPart[] = [];
  for (const layer of parsed.layers) {
    const digest = isRecord(layer) ? asString(layer.digest) : undefined;
    if (!digest) return undefined;
    const size = isRecord(layer) && typeof layer.size === 'number' && Number.isSafeInteger(layer.size) && layer.size >= 0 ? layer.size : 0;
    const mediaType = isRecord(layer) ? asString(layer.mediaType) : undefined;
    parts.push(mediaType ? { digest, size, mediaType, role: 'layer' } : { digest, size, role: 'layer' });
  }
  return parts;
}

/** The first `size` unpacked bytes of a gzip stream (fewer if it is shorter). */
async function gunzipHead(source: ByteSource, size: number): Promise<Uint8Array> {
  const window = await source.read(0, Math.min(source.size, 64 * 1024));
  const reader = new Blob([new Uint8Array(window)]).stream().pipeThrough(new DecompressionStream('gzip')).getReader();
  const head = new Uint8Array(size);
  let filled = 0;
  try {
    while (filled < size) {
      const { done, value } = await reader.read();
      if (done) break;
      const take = Math.min(value.byteLength, size - filled);
      head.set(value.subarray(0, take), filled);
      filled += take;
    }
  } catch {
    // The window ends mid-stream: what came out so far is all the sniff needs.
  } finally {
    await reader.cancel().catch(() => undefined);
  }
  return head.subarray(0, filled);
}

/** Every entry under a digest, in the spellings set layouts use. */
function copiesOf(entries: SetEntry[], digest: string): SetEntry[] {
  const named = /^([a-z0-9]+):(.+)$/.exec(digest.toLowerCase());
  if (!named) return [];
  const [, algorithm, encoded] = named;
  const spellings = new Set([
    `blobs/${algorithm}.${encoded}`,
    `blobs/${algorithm}/${encoded}`,
    `blobs/${algorithm}:${encoded}`,
  ]);
  return entries.filter((entry) => spellings.has(entry.name.toLowerCase()));
}

async function readSafely(entry: SetEntry): Promise<Uint8Array | undefined> {
  try {
    return await entry.read();
  } catch {
    return undefined;
  }
}

/** Every entry's bytes, or undefined if one is too large to be a manifest or cannot be read. */
async function readAll(entries: SetEntry[]): Promise<Uint8Array[] | undefined> {
  const all: Uint8Array[] = [];
  for (const entry of entries) {
    if (entry.size > OCI_MANIFEST_MAX) return undefined;
    const bytes = await readSafely(entry);
    if (!bytes) return undefined;
    all.push(bytes);
  }
  return all;
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i++) if (a[i] !== b[i]) return false;
  return true;
}

function parseJson(bytes: Uint8Array): unknown {
  try {
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return undefined;
  }
}

function webCryptoName(hashAlgorithm: string | undefined): 'SHA-256' | 'SHA-512' | undefined {
  const normalized = (hashAlgorithm ?? '').toLowerCase().replace(/-/g, '');
  if (normalized === 'sha256') return 'SHA-256';
  if (normalized === 'sha512') return 'SHA-512';
  return undefined;
}
