/**
 * Elements of an XML BOM that the mapper does not copy because their names
 * are keys only the JSON form has: XML states the format through the
 * namespace and the serial number and version through attributes of
 * <bom>, and signs with an XML signature in its own namespace. An element
 * of the BOM's namespace with such a name would otherwise replace what the
 * namespace and the attributes state. The lint names it like any top-level
 * key CycloneDX does not define.
 *
 * The names travel to the lint under a symbol, which no JSON or YAML
 * document can set.
 */
export const XML_UNMAPPED_ELEMENTS: unique symbol = Symbol('cdx-xml-unmapped-elements');

export const JSON_ONLY_ROOT_KEYS: ReadonlySet<string> = new Set(['bomFormat', 'specVersion', 'serialNumber', 'version', 'signature']);
