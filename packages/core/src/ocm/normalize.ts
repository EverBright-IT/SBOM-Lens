import { isRecord } from '../util/narrow';

/**
 * OCM component-descriptor normalisation for signature verification.
 *
 * The signed payload is the descriptor put through a canonical form and
 * hashed; the signature covers that hash. We reimplement the OCM
 * `jsonNormalisation/*` algorithms: a subset of RFC 8785 (JCS), recursively
 * sorted keys and minimal JSON, over the descriptor as the ocm CLI models it
 * (its v2 structure), from which the parts a signature does not cover are
 * excluded. The algorithms differ only in how they treat labels and null
 * values; see RULES. Every algorithm is pinned byte for byte against
 * descriptors the ocm CLIs signed (fixtures/ocm/normalisation): the SHA-256
 * of our output equals the digest the CLI recorded.
 *
 * Deliberately conservative: a value we cannot canonicalise exactly (a
 * non-integer or non-finite number, an identity that is not a string map)
 * throws `NormalizationError`, so the caller reports "unverifiable" instead
 * of risking a wrong verdict.
 */

export class NormalizationError extends Error {}

export type NormalisationAlgorithm =
  | 'jsonNormalisation/v4alpha3'
  | 'jsonNormalisation/v4alpha2'
  | 'jsonNormalisation/v4alpha1'
  | 'jsonNormalisation/v3'
  | 'jsonNormalisation/v2';

type LabelField = 'name' | 'version' | 'value' | 'signing';

interface Rules {
  /** The fields of a signed label that are hashed. */
  labelFields: readonly LabelField[];
  /**
   * The labels of a component reference: every label without its version
   * (v4alpha1), every label as it is (v4alpha2 and legacy v3), or only the
   * signed ones like everywhere else (v4alpha3).
   */
  referenceLabels: 'all-without-version' | 'all' | 'signed';
  /** Legacy OCM keeps a null-valued entry such as `"value": null`; the current CLI drops it. */
  keepNulls: boolean;
  /** Legacy v2 sets the version into the extra identity of resources whose identities clash. */
  identityDefaulting: boolean;
}

const WITH_VERSION: readonly LabelField[] = ['name', 'version', 'value', 'signing'];

/**
 * Sources: the ocm CLI's `bindings/go/descriptor/normalisation/json/*` and
 * `algorithms/algorithms.go` (v4alpha1 to v4alpha3, and legacy v3 verified
 * as v4alpha2 with null entries kept), and the legacy CLI's
 * `api/ocm/compdesc/normalizations/{jsonv2,jsonv3}`.
 */
const RULES: Record<NormalisationAlgorithm, Rules> = {
  'jsonNormalisation/v4alpha3': { labelFields: WITH_VERSION, referenceLabels: 'signed', keepNulls: false, identityDefaulting: false },
  'jsonNormalisation/v4alpha2': { labelFields: WITH_VERSION, referenceLabels: 'all', keepNulls: false, identityDefaulting: false },
  'jsonNormalisation/v4alpha1': {
    labelFields: ['name', 'value', 'signing'],
    referenceLabels: 'all-without-version',
    keepNulls: false,
    identityDefaulting: false,
  },
  'jsonNormalisation/v3': { labelFields: WITH_VERSION, referenceLabels: 'all', keepNulls: true, identityDefaulting: false },
  'jsonNormalisation/v2': { labelFields: WITH_VERSION, referenceLabels: 'all', keepNulls: true, identityDefaulting: true },
};

export const SUPPORTED_NORMALISATIONS: readonly string[] = Object.keys(RULES);

/** Why an algorithm is not computed: the legacy v1 gets its own words. */
export function unsupportedNormalisation(algorithm: string): string {
  return algorithm === 'jsonNormalisation/v1'
    ? 'legacy normalisation "jsonNormalisation/v1" is not computed by OCM Lens'
    : `unsupported normalisation "${algorithm || 'none'}"`;
}

/**
 * Normalise a full component descriptor (`{ meta?, component }`, or a
 * v3alpha1 `{ metadata, spec }` already mapped by the caller) into the
 * canonical bytes the signature digest is computed over.
 */
export function normalizeDescriptor(root: Record<string, unknown>, algorithm: string): Uint8Array {
  const rules = RULES[algorithm as NormalisationAlgorithm];
  if (!rules) throw new NormalizationError(unsupportedNormalisation(algorithm));
  const component = isRecord(root.component) ? root.component : null;
  if (!component) {
    throw new NormalizationError('descriptor has no v2 component node (v3alpha1 signing is not supported)');
  }
  return new TextEncoder().encode(serialize({ component: normalizeComponent(component, rules) }, rules.keepNulls));
}

/**
 * The component as the CLI hashes it: only the fields of its v2 structure
 * (anything else in the stored descriptor is not part of it), with the
 * exclusions every algorithm shares (`meta`, `repositoryContexts`,
 * `signatures`, `nestedDigests`; access and srcRefs of artifacts) and the
 * empty lists present as [].
 */
function normalizeComponent(component: Record<string, unknown>, rules: Rules): Record<string, unknown> {
  const out = plainMap();
  out.name = goString(component.name);
  out.version = goString(component.version);
  setLabels(out, signedLabels(component.labels, rules));
  if (typeof component.creationTime === 'string' && component.creationTime !== '') {
    out.creationTime = component.creationTime;
  }
  out.provider = normalizeProvider(component.provider, rules);
  const resources = listOf(component.resources).map(elementView);
  if (rules.identityDefaulting) defaultVersionIntoIdentity(resources);
  out.resources = resources.map((r) => normalizeResource(r, rules));
  out.sources = listOf(component.sources).map((s) => normalizeSource(s, rules));
  out.componentReferences = listOf(component.componentReferences).map((r) => normalizeReference(r, rules));
  return out;
}

/** An artifact or reference reduced to the identity fields of the CLI's v2 structure, plus the node itself. */
interface ElementView {
  node: Record<string, unknown>;
  name: string;
  version: string;
  extraIdentity: Record<string, string> | undefined;
}

function elementView(value: unknown): ElementView {
  const node = isRecord(value) ? value : {};
  return {
    node,
    name: goString(node.name),
    version: goString(node.version),
    extraIdentity: identity(node.extraIdentity),
  };
}

function elementMeta(element: ElementView, labels: unknown[] | undefined): Record<string, unknown> {
  const out = plainMap();
  out.name = element.name;
  out.version = element.version;
  setLabels(out, labels);
  if (element.extraIdentity && Object.keys(element.extraIdentity).length > 0) out.extraIdentity = element.extraIdentity;
  return out;
}

function normalizeResource(element: ElementView, rules: Rules): Record<string, unknown> {
  const { node } = element;
  const out = elementMeta(element, signedLabels(node.labels, rules));
  out.type = goString(node.type);
  out.relation = goString(node.relation);
  // A resource without access (type "none") has no content a digest could
  // describe; every algorithm drops its digest.
  const access = isRecord(node.access) ? node.access : undefined;
  const none = access?.type === 'none' || access?.type === 'None';
  if (!none && isRecord(node.digest)) out.digest = digestView(node.digest);
  return out;
}

function normalizeSource(value: unknown, rules: Rules): Record<string, unknown> {
  const element = elementView(value);
  const out = elementMeta(element, signedLabels(element.node.labels, rules));
  out.type = goString(element.node.type);
  return out;
}

function normalizeReference(value: unknown, rules: Rules): Record<string, unknown> {
  const element = elementView(value);
  const { node } = element;
  const labels =
    rules.referenceLabels === 'signed'
      ? signedLabels(node.labels, rules)
      : listOf(node.labels).map((label) => labelView(label, rules.referenceLabels === 'all' ? WITH_VERSION : ['name', 'value', 'signing']));
  const out = elementMeta(element, labels);
  out.componentName = goString(node.componentName);
  if (isRecord(node.digest)) {
    const digest = digestView(node.digest);
    // The reference digest is a value, omitted only when all of it is empty.
    if (digest.hashAlgorithm !== '' || digest.normalisationAlgorithm !== '' || digest.value !== '') out.digest = digest;
  }
  return out;
}

function digestView(node: Record<string, unknown>): Record<string, string> {
  const out = plainMap() as Record<string, string>;
  out.hashAlgorithm = goString(node.hashAlgorithm);
  out.normalisationAlgorithm = goString(node.normalisationAlgorithm);
  out.value = goString(node.value);
  return out;
}

/**
 * The provider is one string in the v2 structure: the name, or, when it has
 * labels, the provider object written as JSON. It is hashed as a map, its
 * labels filtered like every other signed label.
 */
function normalizeProvider(value: unknown, rules: Rules): Record<string, unknown> {
  let provider: Record<string, unknown> | undefined;
  if (typeof value === 'string') {
    try {
      const parsed: unknown = JSON.parse(value);
      if (isRecord(parsed)) provider = parsed;
    } catch {
      // A plain name.
    }
    provider ??= { name: value };
  } else if (isRecord(value)) {
    provider = value;
  } else {
    provider = { name: value ?? '' };
  }
  const out = plainMap();
  for (const [key, entry] of Object.entries(provider)) {
    if (key === 'labels') setLabels(out, signedLabels(entry, rules));
    else out[key] = entry;
  }
  return out;
}

/** Only labels marked `signing: true` are hashed, with the fields the algorithm covers. */
function signedLabels(value: unknown, rules: Rules): unknown[] {
  return listOf(value)
    .filter((label) => isRecord(label) && isSigning(label.signing))
    .map((label) => labelView(label, rules.labelFields));
}

/**
 * One label as the CLI's v2 structure writes it, reduced to `fields`: the
 * value is always there (null when absent), `signing` only when true, the
 * version only when not empty. A field such as `merge` is not part of it.
 */
function labelView(value: unknown, fields: readonly LabelField[]): Record<string, unknown> {
  const label = isRecord(value) ? value : {};
  const out = plainMap();
  for (const field of fields) {
    if (field === 'name') out.name = goString(label.name);
    else if (field === 'value') out.value = label.value === undefined ? null : label.value;
    else if (field === 'signing') {
      if (isSigning(label.signing)) out.signing = true;
    } else if (typeof label.version === 'string' && label.version !== '') {
      out.version = label.version;
    }
  }
  return out;
}

/** An empty label list is no list at all (ExcludeEmpty, omitempty). */
function setLabels(out: Record<string, unknown>, labels: unknown[] | undefined): void {
  if (labels && labels.length > 0) out.labels = labels;
}

/**
 * Legacy jsonNormalisation/v2 only: a resource that shares name and extra
 * identity with another one gets its version into its extra identity,
 * in list order, and the comparison sees identities changed earlier (the
 * last of a clashing group is then unique and stays as it is).
 */
function defaultVersionIntoIdentity(resources: ElementView[]): void {
  for (let i = 0; i < resources.length; i++) {
    for (let j = 0; j < resources.length; j++) {
      if (i === j || resources[j]!.name !== resources[i]!.name) continue;
      if (!sameIdentity(resources[j]!.extraIdentity, resources[i]!.extraIdentity)) continue;
      resources[i]!.extraIdentity = { ...resources[i]!.extraIdentity, version: resources[i]!.version };
      break;
    }
  }
}

function sameIdentity(a: Record<string, string> | undefined, b: Record<string, string> | undefined): boolean {
  const left = Object.entries(a ?? {});
  const right = b ?? {};
  return left.length === Object.keys(right).length && left.every(([key, value]) => right[key] === value);
}

/** An extra identity is a map of strings; anything else the CLI could not read. */
function identity(value: unknown): Record<string, string> | undefined {
  if (value === undefined || value === null) return undefined;
  if (!isRecord(value)) throw new NormalizationError('an extra identity is not a map of strings');
  const out = plainMap() as Record<string, string>;
  for (const [key, entry] of Object.entries(value)) {
    if (typeof entry !== 'string') throw new NormalizationError('an extra identity is not a map of strings');
    out[key] = entry;
  }
  return out;
}

/** A string field of the CLI's structure: absent is the empty string. */
function goString(value: unknown): string {
  if (value === undefined || value === null) return '';
  if (typeof value === 'string') return value;
  throw new NormalizationError('a descriptor field that is a string in OCM is not one here');
}

function listOf(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function isSigning(v: unknown): boolean {
  return v === true || v === 'true';
}

/**
 * An object without a prototype: every key the descriptor carries, `__proto__`
 * included, lands as its own property and is hashed as the CLI hashes it.
 * With a plain literal, assigning `__proto__` would set the prototype instead
 * and drop the key and everything under it from the signed bytes.
 */
function plainMap(): Record<string, unknown> {
  return Object.create(null) as Record<string, unknown>;
}

/**
 * Minimal JCS serialisation: recursively key-sorted, no whitespace, and
 * null-valued map entries dropped unless the algorithm keeps them.
 * `JSON.stringify` already emits RFC 8785-conformant string escaping and
 * number formatting; we only add stable key ordering and the number guard.
 */
function serialize(value: unknown, keepNulls: boolean): string {
  return JSON.stringify(canonical(value, keepNulls));
}

function canonical(value: unknown, keepNulls: boolean): unknown {
  if (Array.isArray(value)) return value.map((entry) => canonical(entry, keepNulls));
  if (isRecord(value)) {
    const out = plainMap();
    for (const key of Object.keys(value).sort()) {
      const entry = value[key];
      if (entry === null && !keepNulls) continue;
      out[key] = canonical(entry, keepNulls);
    }
    return out;
  }
  if (typeof value === 'number' && !Number.isInteger(value)) {
    // Non-integer numbers risk a formatting mismatch with the signer's
    // canonicalisation; refuse rather than emit a maybe-wrong byte string.
    throw new NormalizationError('non-integer number in signed payload');
  }
  return value;
}
