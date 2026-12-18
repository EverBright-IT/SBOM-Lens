import type { Diagnostic } from '../../model/diagnostics';
import { canonicalCurve, cryptoFamily, isKnownCurve, resolveCryptoFamily } from '../../spec/cdx-crypto-registry';
import { asRecordArray, asString, asStringArray, isRecord } from '../../util/narrow';
import { checksumProblem, createLint, createTally, licenseExpressionError } from '../spec-lint';
import { COMPOSITION_LIMITS } from './compositions';
import { CDX_MAX_NESTING } from './limits';
import { XML_UNMAPPED_ELEMENTS } from './xml-unmapped';

/**
 * Spec lint for CycloneDX BOMs, the counterpart to the SPDX and OCM ones. The
 * CDX parser is deliberately version-agnostic (it maps 1.x without insisting
 * on a version), so the lint carries the version expectations instead: an
 * unknown specVersion, a serial number that is not a URN, component types
 * outside the vocabulary, digests that cannot be digests.
 */

/** Known CycloneDX specification versions (1.0 through 1.7). */
const SPEC_VERSIONS = new Set(['1.0', '1.1', '1.2', '1.3', '1.4', '1.5', '1.6', '1.7']);

/** component.type vocabulary as of CycloneDX 1.6. */
const COMPONENT_TYPES = new Set([
  'application',
  'framework',
  'library',
  'container',
  'platform',
  'operating-system',
  'device',
  'device-driver',
  'firmware',
  'file',
  'machine-learning-model',
  'data',
  'cryptographic-asset',
]);

const URN_UUID = /^urn:uuid:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

/**
 * cryptoProperties vocabularies as of CycloneDX 1.7 (the 1.6 values are a
 * subset). The registry-backed ones (algorithmFamily, ellipticCurve) live in
 * spec/cdx-crypto-registry.ts.
 */
const CRYPTO_VOCAB: Record<string, ReadonlySet<string>> = {
  assetType: new Set(['algorithm', 'certificate', 'protocol', 'related-crypto-material']),
  primitive: new Set([
    'drbg', 'mac', 'block-cipher', 'stream-cipher', 'signature', 'hash', 'pke', 'xof', 'kdf', 'key-agree', 'kem', 'ae',
    'combiner', 'key-wrap', 'other', 'unknown',
  ]),
  executionEnvironment: new Set(['software-plain-ram', 'software-encrypted-ram', 'software-tee', 'hardware', 'other', 'unknown']),
  implementationPlatform: new Set([
    'generic', 'x86_32', 'x86_64', 'armv7-a', 'armv7-m', 'armv8-a', 'armv8-m', 'armv9-a', 'armv9-m', 's390x', 'ppc64',
    'ppc64le', 'other', 'unknown',
  ]),
  mode: new Set(['cbc', 'ecb', 'ccm', 'gcm', 'cfb', 'ofb', 'ctr', 'other', 'unknown']),
  padding: new Set(['pkcs5', 'pkcs7', 'pkcs1v15', 'oaep', 'raw', 'other', 'unknown']),
  cryptoFunctions: new Set([
    'generate', 'keygen', 'encrypt', 'decrypt', 'digest', 'tag', 'keyderive', 'sign', 'verify', 'encapsulate', 'decapsulate',
    'other', 'unknown',
  ]),
  materialType: new Set([
    'private-key', 'public-key', 'secret-key', 'key', 'ciphertext', 'signature', 'digest', 'initialization-vector', 'nonce',
    'seed', 'salt', 'shared-secret', 'tag', 'additional-data', 'password', 'credential', 'token', 'other', 'unknown',
  ]),
  materialState: new Set(['pre-activation', 'active', 'suspended', 'deactivated', 'compromised', 'destroyed']),
  protocolType: new Set(['tls', 'ssh', 'ipsec', 'ike', 'sstp', 'wpa', 'dtls', 'quic', 'eap-aka', 'eap-aka-prime', 'prins', '5g-aka', 'other', 'unknown']),
};

/** Fields 1.7 deprecated and what replaced them; a finding only on 1.7+ BOMs, where they are legal in 1.6. */
const CRYPTO_DEPRECATED: ReadonlyArray<readonly [block: string, field: string, replacement: string]> = [
  ['algorithmProperties', 'curve', 'ellipticCurve'],
  ['certificateProperties', 'signatureAlgorithmRef', 'relatedCryptographicAssets'],
  ['certificateProperties', 'subjectPublicKeyRef', 'relatedCryptographicAssets'],
  ['certificateProperties', 'certificateExtension', 'certificateFileExtension'],
  ['relatedCryptoMaterialProperties', 'algorithmRef', 'relatedCryptographicAssets'],
  ['protocolProperties', 'cryptoRefArray', 'relatedCryptographicAssets'],
];

function specAtLeast(specVersion: string | undefined, major: number, minor: number): boolean {
  const match = /^(\d+)\.(\d+)/.exec(specVersion ?? '');
  if (!match) return false;
  const [, a, b] = match;
  return Number(a) > major || (Number(a) === major && Number(b) >= minor);
}

/**
 * The top-level keys of a CycloneDX BOM: the union of the 1.6 and 1.7 JSON
 * schemas (earlier versions define a subset). Both declare the root with
 * `additionalProperties: false`, so a validator that follows the schema
 * rejects a BOM carrying any other key.
 */
const ROOT_KEYS = new Set([
  '$schema',
  'bomFormat',
  'specVersion',
  'serialNumber',
  'version',
  'metadata',
  'components',
  'services',
  'externalReferences',
  'dependencies',
  'compositions',
  'vulnerabilities',
  'annotations',
  'formulation',
  'declarations',
  'definitions',
  'citations',
  'properties',
  'signature',
]);

/** licenseAcknowledgementEnumeration, CycloneDX 1.6. */
const ACKNOWLEDGEMENTS = new Set(['declared', 'concluded']);

/** aggregateType, CycloneDX 1.6 and 1.7. */
const AGGREGATE_TYPES = new Set([
  'complete',
  'incomplete',
  'incomplete_first_party_only',
  'incomplete_first_party_proprietary_only',
  'incomplete_first_party_opensource_only',
  'incomplete_third_party_only',
  'incomplete_third_party_proprietary_only',
  'incomplete_third_party_opensource_only',
  'unknown',
  'not_specified',
]);

export function validateCdxStructure(root: Record<string, unknown>): Diagnostic[] {
  const lint = createLint();
  const { warn } = lint;

  // The parser accepts any specVersion so a future BOM still opens; the lint
  // is where that tolerance gets a voice.
  const specVersion = asString(root.specVersion);
  if (specVersion !== undefined && !SPEC_VERSIONS.has(specVersion)) {
    warn('CDX_SCHEMA_UNKNOWN_SPEC_VERSION', `specVersion "${specVersion}" is not a known CycloneDX version; it was read as 1.x.`);
  }

  // serialNumber is the BOM's identity and the anchor of every BOM-Link, so a
  // malformed one breaks cross-document references.
  const serialNumber = asString(root.serialNumber);
  if (serialNumber !== undefined && !URN_UUID.test(serialNumber)) {
    warn('CDX_SCHEMA_BAD_SERIAL_NUMBER', `serialNumber "${serialNumber}" is not a urn:uuid: URN.`);
  }

  // A key the schema does not define at the top level (an x- extension
  // block, a typo): the BOM loads, the key's content is read into nothing.
  const unknownRootKey = createTally();
  for (const key of Object.keys(root)) {
    if (!ROOT_KEYS.has(key)) unknownRootKey.add(key.length > 64 ? `${key.slice(0, 64)}...` : key);
  }
  // XML elements of the BOM's namespace named like a key only JSON has.
  const unmappedXml = (root as Record<PropertyKey, unknown>)[XML_UNMAPPED_ELEMENTS];
  if (Array.isArray(unmappedXml)) for (const name of unmappedXml) if (typeof name === 'string') unknownRootKey.add(name);

  // version counts the revisions of one serialNumber; it is a positive integer.
  const version = root.version;
  if (version !== undefined && (typeof version !== 'number' || !Number.isInteger(version) || version < 1)) {
    warn('CDX_SCHEMA_BAD_VERSION', `version ${JSON.stringify(version)} is not a positive integer.`);
  }

  const badType = createTally();
  const badHash = createTally();
  const badPurl = createTally();
  const badLicense = createTally();
  const badAcknowledgement = createTally();
  const duplicateRef = createTally({ unique: true });
  const seenRefs = new Set<string>();
  const cryptoMissingAssetType = createTally();
  const cryptoBadVocabulary = createTally();
  const cryptoUnknownFamily = createTally();
  const cryptoUnknownCurve = createTally();
  const cryptoDeprecated = createTally();
  const deprecationApplies = specAtLeast(specVersion, 1, 7);
  const nonstandardShape = createTally();
  const occurrenceWithoutLocation = createTally();
  const badProperty = createTally();

  // properties[]: the schema requires a name and types the value as a
  // string. The reader skips an entry it cannot list; the lint names it.
  const visitProperties = (owner: string, value: unknown) => {
    if (value === undefined) return;
    if (!Array.isArray(value)) {
      badProperty.add(`${owner}: not a list`);
      return;
    }
    for (const entry of value) {
      if (!isRecord(entry)) {
        badProperty.add(`${owner}: an entry that is not an object`);
        continue;
      }
      const name = Object.hasOwn(entry, 'name') ? entry.name : undefined;
      const propertyValue = Object.hasOwn(entry, 'value') ? entry.value : undefined;
      if (typeof name !== 'string' || name === '') badProperty.add(`${owner}: no name`);
      else if (propertyValue !== undefined && typeof propertyValue !== 'string') {
        badProperty.add(`${owner}: ${name.length > 64 ? `${name.slice(0, 64)}...` : name} has a value that is not a string`);
      }
    }
  };
  if (isRecord(root.metadata)) visitProperties('metadata', root.metadata.properties);
  visitProperties('BOM', root.properties);

  // TR-03183-2 appendix 8.2 prints the manufacturer as a list and its url
  // as a string (tables 8 and 9); the format has one object and a list. The
  // parser reads both shapes; the lint names them.
  const visitManufacturer = (owner: string, value: unknown) => {
    if (value === undefined) return;
    if (Array.isArray(value)) nonstandardShape.add(`${owner}: a list, where the format has one object`);
    for (const entity of asRecordArray(Array.isArray(value) ? value : [value])) {
      if (typeof entity.url === 'string') {
        nonstandardShape.add(`${asString(entity.name) ?? owner}: url as a string, where the format has a list`);
      }
    }
  };
  if (isRecord(root.metadata)) visitManufacturer('metadata.manufacturer', root.metadata.manufacturer);

  // CBOM: the asset kind is mandatory, the closed vocabularies are checked as
  // such, and the two registry-backed names against the registry. 1.6 fields
  // that 1.7 deprecated count only on 1.7+ BOMs.
  const visitCrypto = (name: string, cp: Record<string, unknown> | undefined) => {
    // cryptoProperties is optional on every component type (a
    // cryptographic-asset without it is legal and gets a parser note); once
    // present, assetType is required.
    if (!cp) return;
    const assetType = asString(cp.assetType);
    if (assetType === undefined) cryptoMissingAssetType.add(name);
    else if (!CRYPTO_VOCAB.assetType!.has(assetType)) cryptoBadVocabulary.add(`${name}: assetType=${assetType}`);
    const vocab = (block: Record<string, unknown> | undefined, field: string, set: string) => {
      if (!block) return;
      const values = Array.isArray(block[field]) ? asStringArray(block[field]) : asString(block[field]) !== undefined ? [asString(block[field])!] : [];
      for (const value of values) if (!CRYPTO_VOCAB[set]!.has(value)) cryptoBadVocabulary.add(`${name}: ${field}=${value}`);
    };
    const ap = isRecord(cp.algorithmProperties) ? cp.algorithmProperties : undefined;
    vocab(ap, 'primitive', 'primitive');
    vocab(ap, 'executionEnvironment', 'executionEnvironment');
    vocab(ap, 'implementationPlatform', 'implementationPlatform');
    vocab(ap, 'mode', 'mode');
    vocab(ap, 'padding', 'padding');
    vocab(ap, 'cryptoFunctions', 'cryptoFunctions');
    const family = ap ? asString(ap.algorithmFamily) : undefined;
    if (family !== undefined) {
      const exact = cryptoFamily(family);
      if (!exact) {
        const known = resolveCryptoFamily(family);
        cryptoUnknownFamily.add(`${name}: ${family}${known ? ` (registry spells it ${known.family})` : ''}`);
      } else if (!exact.inEnum) {
        // The registry lists it, the 1.7 JSON schema's enum does not (yet):
        // a schema validator rejects such a BOM, so it is worth a line.
        cryptoUnknownFamily.add(`${name}: ${family} (in the registry, not in the 1.7 JSON-schema enum)`);
      }
    }
    const curve = ap ? asString(ap.ellipticCurve) : undefined;
    if (curve !== undefined && !isKnownCurve(curve)) {
      const canonical = canonicalCurve(curve);
      cryptoUnknownCurve.add(`${name}: ${curve}${canonical ? ` (registry: ${canonical})` : ''}`);
    }
    const mat = isRecord(cp.relatedCryptoMaterialProperties) ? cp.relatedCryptoMaterialProperties : undefined;
    vocab(mat, 'type', 'materialType');
    vocab(mat, 'state', 'materialState');
    const proto = isRecord(cp.protocolProperties) ? cp.protocolProperties : undefined;
    vocab(proto, 'type', 'protocolType');
    if (deprecationApplies) {
      for (const [block, field, replacement] of CRYPTO_DEPRECATED) {
        const node = isRecord(cp[block]) ? cp[block] : undefined;
        if (node && node[field] !== undefined) cryptoDeprecated.add(`${name}: ${block}.${field} (use ${replacement})`);
      }
    }
  };

  // bom-refs address components (and services) from dependencies and
  // BOM-Links; a duplicate makes those references ambiguous.
  const noteRef = (node: Record<string, unknown>) => {
    const bomRef = asString(node['bom-ref']);
    if (bomRef === undefined) return;
    if (seenRefs.has(bomRef)) duplicateRef.add(bomRef);
    else seenRefs.add(bomRef);
  };

  const visit = (component: Record<string, unknown>) => {
    const name = asString(component.name) ?? '(unnamed component)';
    visitManufacturer(`${name}: manufacturer`, component.manufacturer);

    const type = asString(component.type);
    if (type !== undefined && !COMPONENT_TYPES.has(type)) badType.add(`${name} (${type})`);

    noteRef(component);

    for (const entry of asRecordArray(component.hashes)) {
      const algorithm = asString(entry.alg);
      const content = asString(entry.content);
      if (algorithm === undefined || content === undefined) continue;
      const problem = checksumProblem(algorithm, content);
      if (problem) badHash.add(`${name}: ${problem}`);
    }

    const purl = asString(component.purl);
    if (purl !== undefined && !purl.startsWith('pkg:')) badPurl.add(`${name} (${purl})`);

    visitCrypto(name, isRecord(component.cryptoProperties) ? component.cryptoProperties : undefined);
    visitProperties(name, component.properties);

    // evidence.occurrences: location is the one required field of an
    // occurrence; the reader keeps nothing of an entry without it.
    const evidence = isRecord(component.evidence) ? component.evidence : undefined;
    const occurrences = evidence && Array.isArray(evidence.occurrences) ? evidence.occurrences : [];
    let withoutLocation = 0;
    for (const occurrence of occurrences) {
      const location = isRecord(occurrence) ? asString(occurrence.location) : undefined;
      if (location === undefined || location === '') withoutLocation++;
    }
    if (withoutLocation > 0) occurrenceWithoutLocation.add(`${name} (${withoutLocation})`);

    for (const entry of asRecordArray(component.licenses)) {
      const expression = asString(entry.expression);
      if (expression !== undefined) {
        const problem = licenseExpressionError(expression);
        if (problem) badLicense.add(`${name}: ${problem}`);
      }
      // license is either an id or a name, never both (the schema says oneOf).
      const license = isRecord(entry.license) ? entry.license : undefined;
      if (license && asString(license.id) && asString(license.name)) {
        badLicense.add(`${name}: license carries both id and name`);
      }
      // 1.6: acknowledgement says whether the entry is declared or concluded.
      // It sits on the license object, or next to an expression; the parser
      // reads both places, so the lint checks both.
      const acknowledgement = asString(entry.acknowledgement) ?? (license ? asString(license.acknowledgement) : undefined);
      if (acknowledgement !== undefined && !ACKNOWLEDGEMENTS.has(acknowledgement)) {
        badAcknowledgement.add(`${name} (${acknowledgement})`);
      }
    }
  };

  // Components and services in document order, without recursion and no
  // deeper than the parser reads: a BOM nested thousands of levels deep
  // used to overflow the stack here and not load at all.
  const walk = (roots: Record<string, unknown>[], children: string, inspect: (node: Record<string, unknown>) => void) => {
    const stack: [Record<string, unknown>, number][] = [];
    for (let i = roots.length - 1; i >= 0; i--) stack.push([roots[i]!, 0]);
    while (stack.length > 0) {
      const [node, depth] = stack.pop()!;
      inspect(node);
      if (depth >= CDX_MAX_NESTING) continue;
      const nested = asRecordArray(node[children]);
      for (let i = nested.length - 1; i >= 0; i--) stack.push([nested[i]!, depth + 1]);
    }
  };
  const metadataComponent = isRecord(root.metadata) ? root.metadata.component : undefined;
  walk([...(isRecord(metadataComponent) ? [metadataComponent] : []), ...asRecordArray(root.components)], 'components', visit);
  // Services are not read as elements, but their bom-refs share the BOM's
  // one namespace with the components'.
  walk(asRecordArray(root.services), 'services', noteRef);

  // Compositions (TR-03183-2 5.2.2): the aggregate from the vocabulary, and
  // references that name a component or service of this BOM. BOM-Links name
  // another BOM and never dangle here. Bounded as the parser's read is.
  const badAggregate = createTally();
  const danglingCompositionRef = createTally({ unique: true });
  const compositionsValue = Object.hasOwn(root, 'compositions') ? root.compositions : undefined;
  if (Array.isArray(compositionsValue)) {
    let refs = 0;
    const entries = compositionsValue.slice(0, COMPOSITION_LIMITS.compositions);
    entries.forEach((entry: unknown, index) => {
      if (!isRecord(entry) || refs > COMPOSITION_LIMITS.refs) return;
      const own = (key: string): unknown => (Object.hasOwn(entry, key) ? entry[key] : undefined);
      const label = asString(own('bom-ref')) ?? asString(own('ref')) ?? `composition ${index + 1}`;
      const aggregate = asString(own('aggregate'));
      if (aggregate === undefined || !AGGREGATE_TYPES.has(aggregate)) badAggregate.add(`${label} (${aggregate ?? 'no aggregate'})`);
      if (Object.hasOwn(entry, 'ref')) {
        const shadowed = Object.hasOwn(entry, 'bom-ref');
        nonstandardShape.add(`${label}: ref, where the format has bom-ref${shadowed ? ' (not read, bom-ref is present)' : ''}`);
      }
      for (const key of ['assemblies', 'dependencies']) {
        const list = own(key);
        for (const ref of Array.isArray(list) ? list : []) {
          if (++refs > COMPOSITION_LIMITS.refs) return;
          if (typeof ref !== 'string' || ref.toLowerCase().startsWith('urn:cdx:')) continue;
          if (!seenRefs.has(ref)) danglingCompositionRef.add(ref);
        }
      }
    });
  }

  lint.warnTally(
    'CDX_SCHEMA_UNKNOWN_ROOT_KEY',
    unknownRootKey,
    (count, list) =>
      `${count} top-level key(s) that CycloneDX does not define: ${list}. A validator that follows the schema rejects such a BOM. ${count === 1 ? 'Its' : 'Their'} content is not copied into a field or export; the Source tab shows the file as written.`,
  );
  lint.warnTally('CDX_SCHEMA_BAD_COMPONENT_TYPE', badType, (count, list) => `${count} component(s) with a type outside the CycloneDX vocabulary: ${list}.`);
  lint.warnTally('CDX_SCHEMA_DUPLICATE_BOM_REF', duplicateRef, (count, list) => `${count} bom-ref(s) are used more than once, which makes references ambiguous: ${list}.`);
  lint.warnTally('CDX_SCHEMA_BAD_HASH', badHash, (count, list) => `${count} hash(es) do not match their algorithm: ${list}.`);
  lint.warnTally('CDX_SCHEMA_BAD_PURL', badPurl, (count, list) => `${count} purl(s) do not start with "pkg:": ${list}.`);
  lint.warnTally('CDX_SCHEMA_BAD_LICENSE_EXPRESSION', badLicense, (count, list) => `${count} license ${count === 1 ? 'entry is' : 'entries are'} malformed: ${list}.`);
  lint.warnTally(
    'CDX_SCHEMA_BAD_ACKNOWLEDGEMENT',
    badAcknowledgement,
    (count, list) => `${count} license acknowledgement(s) outside the CycloneDX 1.6 vocabulary (declared, concluded): ${list}.`,
  );
  lint.warnTally(
    'CDX_SCHEMA_OCCURRENCE_NO_LOCATION',
    occurrenceWithoutLocation,
    (count, list) => `${count} component(s) list occurrences without the required location: ${list}.`,
  );
  lint.warnTally(
    'CDX_SCHEMA_BAD_PROPERTY',
    badProperty,
    (count, list) =>
      `${count} property entr${count === 1 ? 'y' : 'ies'} the reader cannot list (without the required name, with a value that is not a string, or a properties value that is not a list): ${list}. ${count === 1 ? 'It is' : 'They are'} not listed.`,
  );
  lint.warnTally(
    'CDX_SCHEMA_COMPOSITION_BAD_AGGREGATE',
    badAggregate,
    (count, list) => `${count} composition(s) without an aggregate from the CycloneDX vocabulary: ${list}.`,
  );
  lint.warnTally(
    'CDX_SCHEMA_COMPOSITION_DANGLING_REF',
    danglingCompositionRef,
    (count, list) => `${count} composition reference(s) name a bom-ref that no component or service of this BOM carries: ${list}.`,
  );
  lint.warnTally(
    'CDX_SCHEMA_NONSTANDARD_SHAPE',
    nonstandardShape,
    (count, list) =>
      `${count} value(s) shaped as BSI TR-03183-2 appendix 8.2 prints them, not as CycloneDX 1.6 defines them (read here; tools that follow the schema may not): ${list}.`,
  );
  lint.warnTally(
    'CDX_SCHEMA_CRYPTO_MISSING_ASSET_TYPE',
    cryptoMissingAssetType,
    (count, list) => `${count} cryptoProperties block(s) without the required assetType (algorithm, certificate, protocol, related-crypto-material): ${list}.`,
  );
  lint.warnTally(
    'CDX_SCHEMA_CRYPTO_BAD_VOCABULARY',
    cryptoBadVocabulary,
    (count, list) => `${count} cryptoProperties value(s) outside the CycloneDX vocabulary: ${list}.`,
  );
  lint.warnTally(
    'CDX_SCHEMA_CRYPTO_UNKNOWN_FAMILY',
    cryptoUnknownFamily,
    (count, list) => `${count} algorithmFamily value(s) outside the CycloneDX Cryptography Registry vocabulary: ${list}.`,
  );
  lint.warnTally(
    'CDX_SCHEMA_CRYPTO_UNKNOWN_CURVE',
    cryptoUnknownCurve,
    (count, list) => `${count} ellipticCurve value(s) not in the CycloneDX Cryptography Registry (expected category/name, e.g. nist/P-256): ${list}.`,
  );
  lint.warnTally(
    'CDX_SCHEMA_CRYPTO_DEPRECATED_FIELD',
    cryptoDeprecated,
    (count, list) => `${count} cryptoProperties field(s) that CycloneDX 1.7 deprecates (still valid in 1.7, removed in a later version): ${list}.`,
  );

  return lint.diagnostics;
}
