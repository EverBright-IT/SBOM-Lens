import type { XmlElement } from '../xml/tokenizer';
import { JSON_ONLY_ROOT_KEYS, XML_UNMAPPED_ELEMENTS } from './xml-unmapped';

/**
 * CycloneDX XML → the JSON-shaped object `parseCdxJson` already reads.
 *
 * The two serializations describe the same model, so rather than a second
 * mapper the XML is turned into the JSON form and handed to the existing
 * one; the spec lint then covers both for free. The conversion has to know
 * the schema, though: XML puts `type`, `bom-ref`, `alg`, `acknowledgement`
 * and friends in attributes, wraps every list in a container element
 * (`<components><component>`), and nests dependencies as elements instead
 * of a `dependsOn` array. A generic xml2json would get all of that wrong.
 *
 * `bomFormat` and `specVersion` do not exist in XML; both come from the
 * schema namespace `http://cyclonedx.org/schema/bom/<version>`. Unknown
 * 1.x versions are passed through on purpose so the lint's
 * UNKNOWN_SPEC_VERSION can report them instead of the detector hiding them.
 */

const NAMESPACE = /^http:\/\/cyclonedx\.org\/schema\/bom\/(\d+\.\d+)$/;

/** Returns null when the root is not a CycloneDX `<bom>` in a CycloneDX namespace. */
export function bomObjectFromXml(root: XmlElement): Record<string, unknown> | null {
  if (root.name !== 'bom') return null;
  const xmlns = root.prefix ? root.attrs[`xmlns:${root.prefix}`] : root.attrs.xmlns;
  const version = xmlns ? NAMESPACE.exec(xmlns)?.[1] : undefined;
  if (!version) return null;

  const bom: Record<string, unknown> = { bomFormat: 'CycloneDX', specVersion: version };
  setIf(bom, 'serialNumber', root.attrs.serialNumber);
  if (root.attrs.version !== undefined) {
    // Numeric when it is one; anything else is left for the lint to flag.
    bom.version = /^\d+$/.test(root.attrs.version) ? Number(root.attrs.version) : root.attrs.version;
  }

  const unmapped: string[] = [];
  for (const child of ownChildren(root)) {
    switch (child.name) {
      case 'metadata':
        bom.metadata = readMetadata(child);
        break;
      case 'components':
        appendSection(bom, 'components', ownChildren(child).filter((c) => c.name === 'component').map(readComponent));
        break;
      case 'dependencies':
        appendSection(bom, 'dependencies', readDependencies(child));
        break;
      case 'externalReferences':
        appendSection(bom, 'externalReferences', readExternalReferences(child));
        break;
      case 'properties':
        appendSection(bom, 'properties', readProperties(child));
        break;
      case 'services':
        appendSection(bom, 'services', readServices(child));
        break;
      case 'compositions':
        appendSection(bom, 'compositions', readCompositionElements(child));
        break;
      case 'vulnerabilities':
        appendSection(bom, 'vulnerabilities', readVulnerabilities(child));
        break;
      default:
        // A key only JSON has must not replace what the namespace and the
        // attributes state; the lint names the element instead.
        if (JSON_ONLY_ROOT_KEYS.has(child.name)) {
          unmapped.push(child.name);
          break;
        }
        // Anything else (annotations, formulation, ...) is converted
        // generically so it stays visible in the source view.
        setOwn(bom, child.name, generic(child));
    }
  }
  if (unmapped.length > 0) (bom as Record<PropertyKey, unknown>)[XML_UNMAPPED_ELEMENTS] = unmapped;
  return bom;
}

/**
 * A top-level list the schema allows once. A document that repeats it keeps
 * every entry: the last section used to replace the others without a word,
 * and a trailing empty <vulnerabilities/> read the BOM's vulnerability data
 * as none. Two lists join; anything else cannot be joined and is kept in a
 * form the mapper reads as unreadable, never as empty.
 */
function appendSection(bom: Record<string, unknown>, key: string, value: unknown): void {
  if (!Object.hasOwn(bom, key)) {
    setOwn(bom, key, value);
    return;
  }
  const prior = bom[key];
  if (Array.isArray(prior) && Array.isArray(value)) {
    // In place: copying what came before for every repeated section would
    // cost the square of their number.
    for (const entry of value as unknown[]) prior.push(entry);
    return;
  }
  setOwn(bom, key, { repeated: [prior, value] });
}

/**
 * Element and attribute names come from the document. Assigned with
 * `obj[name] = value`, an element named __proto__ sets the object's
 * prototype instead of a key, and the JSON mapper then reads data the
 * document never put there (a primary component, a serial number) through
 * it; a repeated one made the generic conversion fail outright. Every key
 * taken from the document is defined as an own property.
 */
function setOwn(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, { value, enumerable: true, writable: true, configurable: true });
}

/**
 * `<vulnerabilities>` holding only `<vulnerability>` children becomes a list
 * in the JSON shape (each entry in the generic form). Anything else in it,
 * text or other elements, keeps the generic form, which the mapper reads as
 * unreadable vulnerability data, never as none.
 */
function readVulnerabilities(el: XmlElement): unknown {
  const children = ownChildren(el);
  const clean = el.text === '' && children.every((c) => c.name === 'vulnerability');
  return clean ? children.map((c) => generic(c)) : generic(el);
}

/**
 * `<compositions><composition bom-ref=".."><aggregate>..</aggregate>
 * <assemblies><assembly ref=".."/></assemblies><dependencies><dependency
 * ref=".."/></dependencies></composition></compositions>` in the JSON shape,
 * so both serializations reach the same reader (parse/cdx/compositions.ts).
 */
function readCompositionElements(el: XmlElement): Record<string, unknown>[] {
  const refsOf = (list: XmlElement, item: string): string[] =>
    ownChildren(list)
      .filter((c) => c.name === item)
      .map((c) => c.attrs.ref)
      .filter((ref): ref is string => typeof ref === 'string' && ref !== '');
  return ownChildren(el)
    .filter((c) => c.name === 'composition')
    .map((composition) => {
      const out: Record<string, unknown> = {};
      setIf(out, 'bom-ref', composition.attrs['bom-ref']);
      for (const child of ownChildren(composition)) {
        if (child.name === 'aggregate') setIf(out, 'aggregate', child.text);
        else if (child.name === 'assemblies') out.assemblies = refsOf(child, 'assembly');
        else if (child.name === 'dependencies') out.dependencies = refsOf(child, 'dependency');
      }
      return out;
    });
}

/**
 * `<services><service bom-ref="..">..<services>..</services></service></services>`
 * in the JSON shape: a list of services, each with its nested services as a
 * list. Services are not read as elements; their bom-refs are references the
 * lint and the compositions reader must know. The rest of a service stays in
 * its generic form for the source view.
 */
function readServices(el: XmlElement): Record<string, unknown>[] {
  return ownChildren(el)
    .filter((c) => c.name === 'service')
    .map((service) => {
      // A service may list its nested services in several blocks: they are
      // one list, each block read once. The rest takes the generic form.
      const isBlock = (c: XmlElement) => c.name === 'services' && isOwnChild(service, c);
      const blocks = service.children.filter(isBlock);
      const rest = generic({ ...service, children: service.children.filter((c) => !isBlock(c)) });
      const value: Record<string, unknown> = isPlainObject(rest) ? rest : {};
      if (blocks.length > 0) setOwn(value, 'services', blocks.flatMap((block) => readServices(block)));
      return value;
    });
}

function readMetadata(el: XmlElement): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const child of ownChildren(el)) {
    switch (child.name) {
      case 'timestamp':
        setIf(out, 'timestamp', child.text);
        break;
      case 'component':
        out.component = readComponent(child);
        break;
      case 'tools': {
        // 1.5+: <tools><components><component>...; legacy: <tools><tool>...
        const components = ownChildren(child).find((c) => c.name === 'components');
        if (components) {
          out.tools = { components: ownChildren(components).filter((c) => c.name === 'component').map(readComponent) };
        } else {
          out.tools = ownChildren(child)
            .filter((c) => c.name === 'tool')
            .map((tool) => readNamed(tool, ['vendor', 'name', 'version']));
        }
        break;
      }
      case 'authors':
        out.authors = ownChildren(child)
          .filter((c) => c.name === 'author')
          .map((a) => readNamed(a, ['name', 'email', 'phone']));
        break;
      case 'supplier':
        out.supplier = readEntity(child);
        break;
      case 'manufacturer':
      case 'manufacture':
        addEntity(out, child.name, readEntity(child));
        break;
      case 'lifecycles':
        out.lifecycles = ownChildren(child)
          .filter((c) => c.name === 'lifecycle')
          .map((l) => readNamed(l, ['phase', 'name', 'description']));
        break;
      case 'properties':
        out.properties = readProperties(child);
        break;
      default:
        setOwn(out, child.name, generic(child));
    }
  }
  return out;
}

function readComponent(el: XmlElement): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  setIf(out, 'type', el.attrs.type);
  setIf(out, 'bom-ref', el.attrs['bom-ref']);
  for (const child of ownChildren(el)) {
    switch (child.name) {
      case 'supplier':
        out.supplier = readEntity(child);
        break;
      case 'manufacturer':
        addEntity(out, 'manufacturer', readEntity(child));
        break;
      case 'authors':
        // <authors><author><name>..</name></author></authors>, the 1.6 list
        // the JSON mapper reads as the originator.
        out.authors = ownChildren(child)
          .filter((c) => c.name === 'author')
          .map((a) => readNamed(a, ['name', 'email']));
        break;
      case 'hashes':
        out.hashes = ownChildren(child)
          .filter((c) => c.name === 'hash')
          .map((h) => ({ alg: h.attrs.alg, content: h.text }));
        break;
      case 'licenses':
        out.licenses = readLicenses(child);
        break;
      case 'externalReferences':
        out.externalReferences = readExternalReferences(child);
        break;
      case 'properties':
        out.properties = readProperties(child);
        break;
      case 'components':
        out.components = ownChildren(child).filter((c) => c.name === 'component').map(readComponent);
        break;
      case 'cryptoProperties':
        out.cryptoProperties = readCryptoProperties(child);
        break;
      case 'evidence':
        out.evidence = readEvidence(child);
        break;
      case 'omniborId':
      case 'swhid':
        // Repeated without a wrapper (XSD 1.6), a list in JSON: a second
        // element must not replace the first.
        appendText(out, child.name, child.text);
        break;
      case 'name':
      case 'version':
      case 'description':
      case 'purl':
      case 'cpe':
      case 'copyright':
      case 'publisher':
      case 'author':
      case 'group':
      case 'scope':
      case 'mime-type':
        setIf(out, child.name, child.text);
        break;
      default:
        setOwn(out, child.name, generic(child));
    }
  }
  return out;
}

/**
 * `<licenses>` holds either `<license>` entries (id or name, optional text)
 * or `<expression>` entries; `acknowledgement` is an attribute on either.
 * Shaped exactly like the JSON form so the declared/concluded split works.
 */
function readLicenses(el: XmlElement): Record<string, unknown>[] {
  const out: Record<string, unknown>[] = [];
  for (const entry of ownChildren(el)) {
    if (entry.name === 'expression') {
      const item: Record<string, unknown> = { expression: entry.text };
      setIf(item, 'acknowledgement', entry.attrs.acknowledgement);
      out.push(item);
    } else if (entry.name === 'license') {
      const license: Record<string, unknown> = {};
      for (const field of ownChildren(entry)) {
        if (field.name === 'id' || field.name === 'name' || field.name === 'url') setIf(license, field.name, field.text);
        else if (field.name === 'text') license.text = { content: field.text, ...attrsOf(field) };
      }
      setIf(license, 'acknowledgement', entry.attrs.acknowledgement);
      setIf(license, 'bom-ref', entry.attrs['bom-ref']);
      out.push({ license });
    }
  }
  return out;
}

function readExternalReferences(el: XmlElement): Record<string, unknown>[] {
  return ownChildren(el)
    .filter((c) => c.name === 'reference')
    .map((ref) => {
      const out: Record<string, unknown> = {};
      setIf(out, 'type', ref.attrs.type);
      for (const field of ownChildren(ref)) {
        if (field.name === 'url' || field.name === 'comment') setIf(out, field.name, field.text);
        else if (field.name === 'hashes') {
          out.hashes = ownChildren(field)
            .filter((c) => c.name === 'hash')
            .map((h) => ({ alg: h.attrs.alg, content: h.text }));
        }
      }
      return out;
    });
}

function readProperties(el: XmlElement): Record<string, unknown>[] {
  return ownChildren(el)
    .filter((c) => c.name === 'property')
    .map((p) => ({ name: p.attrs.name, value: p.text }));
}

/** Text of an element the XSD repeats without a wrapper, collected into the list the JSON form has. */
function appendText(out: Record<string, unknown>, key: 'omniborId' | 'swhid', text: string): void {
  if (text === '') return;
  const prior = Object.hasOwn(out, key) ? out[key] : undefined;
  if (Array.isArray(prior)) prior.push(text);
  else out[key] = [text];
}

/**
 * A repeated `<manufacturer>` becomes a list, the shape TR-03183-2 appendix
 * 8.2 prints for JSON, instead of the last one silently winning; the JSON
 * mapper reads every entry and the lint names the list.
 */
function addEntity(out: Record<string, unknown>, key: 'manufacturer' | 'manufacture', entity: Record<string, unknown>): void {
  const prior = out[key];
  if (prior === undefined) out[key] = entity;
  else if (Array.isArray(prior)) prior.push(entity);
  else out[key] = [prior, entity];
}

/**
 * An organizationalEntity (supplier, manufacturer): `<name>`, the 1.6
 * `<address>` (a postalAddress), repeated `<url>` elements and `<contact>`
 * children with name/email/phone, in the JSON shape, so the mapper reads the
 * contact the TR-03183-2 mapping names and the address country. Every
 * address field is mapped, so the raw node holds the address as written.
 */
function readEntity(el: XmlElement): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  setIf(out, 'bom-ref', el.attrs['bom-ref']);
  const urls: string[] = [];
  const contacts: Record<string, unknown>[] = [];
  for (const child of ownChildren(el)) {
    if (child.name === 'name') setIf(out, 'name', child.text);
    else if (child.name === 'address') {
      const address = readNamed(child, ['country', 'region', 'locality', 'postOfficeBoxNumber', 'postalCode', 'streetAddress']);
      setIf(address, 'bom-ref', child.attrs['bom-ref']);
      out.address = address;
    } else if (child.name === 'url') {
      if (child.text) urls.push(child.text);
    } else if (child.name === 'contact') contacts.push(readNamed(child, ['name', 'email', 'phone']));
  }
  if (urls.length > 0) out.url = urls;
  if (contacts.length > 0) out.contact = contacts;
  return out;
}

/** `<dependency ref="a"><dependency ref="b"/></dependency>` → { ref: a, dependsOn: [b] }. */
/**
 * `<dependency ref="a"><dependency ref="b"><dependency ref="c"/></dependency></dependency>`:
 * the XSD nests dependencies recursively, the JSON form lists them flat, so
 * every nested element with children of its own becomes an entry too.
 */
function readDependencies(el: XmlElement): Record<string, unknown>[] {
  // One entry per ref: a ref nested in several places merges its dependsOn
  // and provides sets instead of yielding duplicate edges.
  const entries = new Map<string, { dependsOn: Set<string>; provides: Set<string> }>();
  const refOf = (node: XmlElement): string | undefined =>
    typeof node.attrs.ref === 'string' && node.attrs.ref.length > 0 ? node.attrs.ref : undefined;
  const stack = ownChildren(el).filter((c) => c.name === 'dependency');
  // A cursor rather than shift(), which moves the whole list every time.
  for (let next = 0; next < stack.length; next++) {
    const node = stack[next]!;
    const ref = refOf(node);
    if (ref === undefined) continue;
    let entry = entries.get(ref);
    if (!entry) {
      entry = { dependsOn: new Set(), provides: new Set() };
      entries.set(ref, entry);
    }
    const children = ownChildren(node).filter((c) => c.name === 'dependency');
    for (const child of children) {
      const childRef = refOf(child);
      if (childRef !== undefined) entry.dependsOn.add(childRef);
    }
    for (const provided of ownChildren(node).filter((c) => c.name === 'provides')) {
      const providedRef = refOf(provided);
      if (providedRef !== undefined) entry.provides.add(providedRef);
    }
    for (const child of children) if (ownChildren(child).length > 0) stack.push(child);
  }
  return [...entries].map(([ref, entry]) => ({
    ref,
    dependsOn: [...entry.dependsOn],
    ...(entry.provides.size > 0 ? { provides: [...entry.provides] } : {}),
  }));
}

/**
 * `<evidence>` in the JSON shape: `<occurrences><occurrence>` becomes the
 * occurrences list the JSON reader takes (an occurrence's bom-ref attribute
 * rides along unread); identity, callstack, licenses and copyright keep the
 * generic form for the source view.
 */
function readEvidence(el: XmlElement): Record<string, unknown> {
  const value = generic(el);
  const out: Record<string, unknown> = isPlainObject(value) ? value : {};
  const wrapper = Object.hasOwn(out, 'occurrences') ? out.occurrences : undefined;
  if (isPlainObject(wrapper) && Object.hasOwn(wrapper, 'occurrence')) {
    const inner = wrapper.occurrence;
    setOwn(out, 'occurrences', Array.isArray(inner) ? inner : [inner]);
  }
  return out;
}

/**
 * `<cryptoProperties>` into the JSON shape: the generic reader, with the
 * XML list wrappers (`<cryptoFunctions><cryptoFunction>`, `<cipherSuites>
 * <cipherSuite>`, `<relatedCryptographicAssets><relatedCryptographicAsset>`,
 * ...) unwrapped into the arrays the JSON schema uses, so one reader in the
 * JSON mapper serves both serializations.
 */
function readCryptoProperties(el: XmlElement): Record<string, unknown> {
  const value = generic(el);
  const out = isPlainObject(value) ? value : {};
  // <wrapper><item>..</item></wrapper> lists (XSD 1.6/1.7).
  const listWrappers: Record<string, string> = {
    cryptoFunctions: 'cryptoFunction',
    certificateExtensions: 'certificateExtension',
    relatedCryptographicAssets: 'relatedCryptographicAsset',
    cipherSuites: 'cipherSuite',
    algorithms: 'algorithm',
    identifiers: 'identifier',
    tlsGroups: 'group',
    tlsSignatureSchemes: 'signatureScheme',
  };
  // Elements the XSD repeats directly, without a wrapper; one occurrence
  // must read as a one-element list.
  const repeated = new Set(['certificationLevel', 'certificateState', 'cryptoRef']);
  // <fingerprint alg="..">hex</fingerprint> is a hashType, like <hash>.
  const hashLike = new Set(['fingerprint']);
  const unwrap = (node: unknown): unknown => {
    if (Array.isArray(node)) return node.map(unwrap);
    if (!isPlainObject(node)) return node;
    const result: Record<string, unknown> = {};
    for (const [key, child] of Object.entries(node)) {
      const item = Object.hasOwn(listWrappers, key) ? listWrappers[key] : undefined;
      if (item !== undefined && isPlainObject(child) && Object.hasOwn(child, item)) {
        const inner = child[item];
        setOwn(result, key, (Array.isArray(inner) ? inner : [inner]).map(unwrap));
      } else if (repeated.has(key)) {
        const list = (Array.isArray(child) ? child : [child]).map(unwrap);
        // 1.6 XML spells the protocol references <cryptoRef>; the JSON field
        // (and the 1.7 deprecation) is cryptoRefArray.
        setOwn(result, key === 'cryptoRef' ? 'cryptoRefArray' : key, list);
      } else if (hashLike.has(key) && isPlainObject(child)) {
        setOwn(result, key, { alg: child.alg, content: child['#text'] });
      } else {
        setOwn(result, key, unwrap(child));
      }
    }
    return result;
  };
  return unwrap(out) as Record<string, unknown>;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Simple `<name>`, `<version>`, ... children into an object. */
function readNamed(el: XmlElement, fields: string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const child of ownChildren(el)) {
    if (fields.includes(child.name)) setIf(out, child.name, child.text);
  }
  return out;
}

/**
 * Generic fallback for subtrees the mapper does not model: leaf → text,
 * attributes as keys, repeated sibling names → array. Good enough for the
 * source view and for a later reader (e.g. cryptoProperties) to build on.
 */
/**
 * An element in a JSON-like shape: attributes and children as own keys, a
 * repeated child as a list. `override` lets a caller map chosen children
 * itself (nested services); it answers undefined for the rest.
 */
function generic(el: XmlElement, override?: (child: XmlElement) => unknown): unknown {
  const children = ownChildren(el);
  if (children.length === 0) {
    const attrs = attrsOf(el);
    return Object.keys(attrs).length === 0 ? el.text : { ...attrs, ...(el.text ? { '#text': el.text } : {}) };
  }
  const out: Record<string, unknown> = attrsOf(el);
  const counts = new Map<string, number>();
  for (const child of children) counts.set(child.name, (counts.get(child.name) ?? 0) + 1);
  for (const child of children) {
    const value = override?.(child) ?? generic(child);
    if ((counts.get(child.name) ?? 0) > 1) {
      const prior = Object.hasOwn(out, child.name) ? out[child.name] : undefined;
      if (Array.isArray(prior)) prior.push(value);
      else setOwn(out, child.name, [value]);
    } else {
      setOwn(out, child.name, value);
    }
  }
  return out;
}

/**
 * Children in the BOM's own namespace: foreign-namespace elements (xmldsig
 * etc.) are skipped, which the schema allows (xs:any namespace="##other").
 * A child is in another namespace when its prefix differs, or when it
 * declares its own prefix (or the default namespace, xmlns="...") anew for a
 * namespace that is not a CycloneDX one: the unprefixed XML signature .NET
 * and Java signers write.
 */
function ownChildren(el: XmlElement): XmlElement[] {
  return el.children.filter((c) => isOwnChild(el, c));
}

/** Whether a child stays in its parent's (the BOM's) namespace; see ownChildren. */
function isOwnChild(parent: XmlElement, child: XmlElement): boolean {
  if ((child.prefix ?? '') !== (parent.prefix ?? '')) return false;
  const key = child.prefix ? `xmlns:${child.prefix}` : 'xmlns';
  const declared = Object.hasOwn(child.attrs, key) ? child.attrs[key] : undefined;
  return declared === undefined || NAMESPACE.test(declared);
}

function attrsOf(el: XmlElement): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(el.attrs)) {
    if (key === 'xmlns' || key.startsWith('xmlns:')) continue;
    setOwn(out, key, value);
  }
  return out;
}

function setIf(target: Record<string, unknown>, key: string, value: string | undefined): void {
  if (value !== undefined && value !== '') target[key] = value;
}
