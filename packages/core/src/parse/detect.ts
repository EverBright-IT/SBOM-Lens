import { contextText } from '../util/jsonld-context';
import { isRecord } from '../util/narrow';
import { isStandaloneCdxVex } from './cdx/vex-shape';
import { bomObjectFromXml } from './cdx/xml';
import { XmlError, parseXml } from './xml/tokenizer';

export type Detection =
  | { format: 'spdx2-json'; parsed: Record<string, unknown>; serialization: 'json' | 'yaml' }
  | { format: 'spdx2-tag-value' }
  | { format: 'spdx3-json'; parsed: Record<string, unknown>; serialization: 'json' | 'yaml' }
  | { format: 'ocm-cd'; parsed: Record<string, unknown>; serialization: 'json' | 'yaml' }
  | { format: 'cdx-json'; parsed: Record<string, unknown>; serialization: 'json' | 'yaml' | 'xml' }
  | { format: 'unsupported'; code: string; reason: string };

/**
 * YAML support is injected by the caller (the parse worker) so the yaml
 * library never weighs down the main bundle: only the worker parses. The
 * parser to register is `parseYaml` of `@sbomlens/core/yaml`, never the
 * library's own `parse`, whose time grows with the square of a map's keys.
 */
type YamlParser = (text: string) => unknown;
let yamlParser: YamlParser | null = null;

export function registerYamlParser(parser: YamlParser): void {
  yamlParser = parser;
}

/**
 * Content-based only: files named `*.spdx.json` are sometimes Trivy-native
 * reports, so extensions are never trusted. JSON and YAML feed the same
 * normalizer; recognized-but-unsupported formats get a precise message.
 */
export function detect(text: string): Detection {
  const head = text.slice(0, 65536);
  const trimmed = head.trimStart();

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch (e) {
      return unsupported('JSON_INVALID', `Not valid JSON: ${(e as Error).message}`);
    }
    return classifyObject(parsed, 'json');
  }

  // XML: CycloneDX only. SPDX RDF/XML is recognized just far enough to say
  // so; the XML is turned into the JSON shape and shares the JSON mapper.
  if (trimmed.startsWith('<')) {
    if (/<rdf:RDF[\s>]/.test(head)) {
      return unsupported(
        'RDF_NOT_SUPPORTED',
        'SPDX RDF/XML is not supported: convert the document to SPDX JSON or tag-value.',
      );
    }
    let root;
    try {
      root = parseXml(text);
    } catch (e) {
      return e instanceof XmlError
        ? unsupported(e.code, e.message)
        : unsupported('XML_INVALID', `Not valid XML: ${(e as Error).message}`);
    }
    const bom = bomObjectFromXml(root);
    if (!bom) {
      return unsupported(
        'XML_NOT_CYCLONEDX',
        'XML document is not a CycloneDX BOM: expected <bom xmlns="http://cyclonedx.org/schema/bom/1.x">.',
      );
    }
    if (isStandaloneCdxVex(bom)) return cdxVexNotSupported();
    return { format: 'cdx-json', parsed: bom, serialization: 'xml' };
  }

  // Tag-value uses `SPDXVersion:` (capital S); YAML serialization uses
  // `spdxVersion:` — the case difference keeps the two unambiguous.
  if (/(^|\n)[ \t]*SPDXVersion:[ \t]*SPDX-/.test(head)) {
    return { format: 'spdx2-tag-value' };
  }

  if (looksLikeYamlSpdx(head, text) || looksLikeYamlCd(head, text)) {
    if (!yamlParser) {
      return unsupported('YAML_SUPPORT_UNAVAILABLE', 'YAML support is not loaded in this context.');
    }
    let parsed: unknown;
    try {
      parsed = yamlParser(text);
    } catch (e) {
      return unsupported('YAML_INVALID', `Not valid YAML: ${(e as Error).message}`);
    }
    return classifyObject(parsed, 'yaml');
  }

  return unsupported(
    'UNRECOGNIZED_FORMAT',
    'Unrecognized file format: expected SPDX as tag-value (*.spdx), JSON, or YAML, or CycloneDX as JSON or XML.',
  );
}

/** The key SPDX 2 YAML names its version with. */
const YAML_SPDX_VERSION = /(^|\n)[ \t]*(['"]?)spdxVersion\2[ \t]*:/;

/**
 * Whether a YAML text is worth parsing as an SPDX 2 document, under the same
 * contract as looksLikeYamlCd: a gate for the parser, not the verdict.
 *
 * Written by hand or in the order of the spec, `spdxVersion:` comes first.
 * Writers that sort keys alphabetically, such as spdx/tools-golang (through
 * sigs.k8s.io/yaml), put the document's `SPDXID:` first, because capitals
 * sort first, and `spdxVersion:` last, after every file, package and
 * relationship. So a top-level `SPDXID:` in the head opens a search of the
 * whole text for `spdxVersion:`. `SPDXID` is a required field of every SPDX
 * 2 document; elements carry theirs indented or after a list dash, never at
 * the start of a line. Any other text costs the head scan alone.
 */
function looksLikeYamlSpdx(head: string, text: string): boolean {
  if (YAML_SPDX_VERSION.test(head)) return true;
  return /(^|\n)(['"]?)SPDXID\2[ \t]*:/.test(head) && YAML_SPDX_VERSION.test(text);
}

/**
 * Whether a YAML text is worth parsing as an OCM component descriptor. This
 * only gates the parser: classifyObject decides on the parsed structure, so
 * a false alarm costs a parse, not a wrong format.
 *
 * v3alpha1 opens with `apiVersion: ocm.software/...`. A v2 descriptor has
 * two top-level keys, `meta` (holding `schemaVersion`) and `component`, and
 * their order is up to the writer. Written by hand, `meta:` comes first.
 * The legacy ocm CLI (0.56) and Gardener's release tooling write YAML with
 * the keys in alphabetical order, so `component:` opens the file and
 * `meta:` comes after every reference and resource, followed only by
 * `nestedDigests` and `signatures`: in gardener/gardener v1.156.0 (199,185
 * bytes) it starts at byte 199,126. (The current ocm CLI writes JSON, which
 * is parsed whole.) A window at the end would not catch every file either,
 * because signatures with certificates or time stamps and the nested
 * digests of many references can fill it. So a top-level `meta:` or
 * `component:` in the head opens the gate, and only then is the whole text
 * searched for both keys and `schemaVersion`. Any other text costs the head
 * scan alone, and every pattern here runs in linear time.
 */
function looksLikeYamlCd(head: string, text: string): boolean {
  if (/(^|\n)apiVersion:[ \t]*(['"]?)ocm\.software\//.test(head)) return true;
  if (!/(^|\n)(?:meta|component):/.test(head)) return false;
  return /(^|\n)meta:/.test(text) && /(^|\n)component:/.test(text) && /schemaVersion/.test(text);
}

function classifyObject(parsed: unknown, serialization: 'json' | 'yaml'): Detection {
  const label = serialization.toUpperCase();
  if (!isRecord(parsed)) {
    return unsupported(`${label}_NOT_OBJECT`, `${label} root is not an object: not an SPDX document.`);
  }

  // The context may be a string, an array, or an object (inline or @import).
  if (contextText(parsed['@context']).includes('spdx.org/rdf/3.')) {
    return { format: 'spdx3-json', parsed, serialization };
  }

  const spdxVersion = parsed.spdxVersion;
  if (typeof spdxVersion === 'string') {
    if (spdxVersion.startsWith('SPDX-2')) return { format: 'spdx2-json', parsed, serialization };
    return unsupported(
      'SPDX_UNSUPPORTED_VERSION',
      `Unsupported SPDX version "${spdxVersion}": SPDX 2.x is supported today.`,
    );
  }

  // OCM component descriptor v2: meta.schemaVersion + component{...}.
  if (
    isRecord(parsed.meta) &&
    typeof parsed.meta.schemaVersion === 'string' &&
    isRecord(parsed.component)
  ) {
    return { format: 'ocm-cd', parsed, serialization };
  }
  // OCM v3alpha1: apiVersion ocm.software/... + kind ComponentVersion.
  if (
    typeof parsed.apiVersion === 'string' &&
    parsed.apiVersion.startsWith('ocm.software/') &&
    parsed.kind === 'ComponentVersion'
  ) {
    return { format: 'ocm-cd', parsed, serialization };
  }

  if (typeof parsed.schema === 'string' && parsed.schema.startsWith('sbomlens-profile/')) {
    return unsupported(
      'SBOMLENS_PROFILE',
      'This is a compliance profile, not an SBOM. Drop it into the app to import it as a quality profile.',
    );
  }

  if (parsed.bomFormat === 'CycloneDX') {
    if (isStandaloneCdxVex(parsed)) return cdxVexNotSupported();
    return { format: 'cdx-json', parsed, serialization };
  }

  if ('SchemaVersion' in parsed && ('Results' in parsed || 'ArtifactName' in parsed)) {
    return unsupported(
      'TRIVY_NATIVE_NOT_SUPPORTED',
      'This is a Trivy-native report, not SPDX. Re-run trivy with `--format spdx-json`.',
    );
  }

  return unsupported(
    `${label}_NOT_SPDX`,
    `${label} document is not a recognized SBOM: expected SPDX 2.x ("spdxVersion"), SPDX 3 (an spdx.org/rdf/3 "@context"), or CycloneDX ("bomFormat").`,
  );
}

function cdxVexNotSupported(): Detection {
  return unsupported(
    'CDX_VEX_NOT_SUPPORTED',
    'This is a CycloneDX VEX document: it lists vulnerabilities but no components. Vulnerability status is read from OpenVEX and CSAF documents; CycloneDX VEX is not read.',
  );
}

function unsupported(code: string, reason: string): Detection {
  return { format: 'unsupported', code, reason };
}
