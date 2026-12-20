import type { SpecFieldDoc } from './spdx23-field-docs';

/**
 * Hand-curated field documentation for CycloneDX BOMs, paraphrased from the
 * descriptions in the CycloneDX JSON schemas 1.2 to 1.7
 * (https://github.com/CycloneDX/specification, Apache License 2.0, see
 * NOTICE). The keys mirror the SPDX doc lookups the detail views use, but
 * every text names the CycloneDX field behind the row and says where the
 * viewer folds several fields into one. parse/cdx/json.ts decides what fills
 * a row, for JSON and XML alike: a change there needs its text changed here.
 * The keys it never sets (dataLicense, comment, downloadLocation) have no
 * entry.
 *
 * The links follow the specVersion of the loaded BOM instead of pinning one
 * version: fields arrive between versions (manufacturer, authors and address
 * in 1.6), and the definition that applies to a BOM is the one of the
 * version it is written to. cyclonedx.org has a JSON reference for 1.2 to
 * 1.7. An older BOM links to the oldest of them, any other version to the
 * newest, and a field its version does not define to the first that does;
 * the tooltip names the version it opens.
 */

/** Minor versions of the oldest and the newest JSON reference; 1.0 and 1.1 were XML only. */
const OLDEST = 2;
const NEWEST = 7;

export interface CdxFieldDoc extends SpecFieldDoc {
  /** Rendered in the ⓘ tooltip: "Open this field in the CycloneDX 1.6 specification". */
  specName: `CycloneDX 1.${number}`;
}

export interface CdxDocs {
  document: Record<string, CdxFieldDoc>;
  package: Record<string, CdxFieldDoc>;
  file: Record<string, CdxFieldDoc>;
  relationshipType: CdxFieldDoc;
}

/**
 * Where a reference page documents the fields of a component. It prints a
 * shared definition only where that first occurs: under metadata.component
 * up to 1.4, and since 1.5 under the components metadata.tools may list. No
 * page has the #components_items_<field> one would expect.
 */
const componentAnchor = (minor: number): string =>
  minor < 5 ? 'metadata_component' : 'metadata_tools_oneOf_i0_components_items';

const entry = (minor: number, anchor: string, description: string): CdxFieldDoc => ({
  description,
  specUrl: `https://cyclonedx.org/docs/1.${minor}/json/#${anchor}`,
  specName: `CycloneDX 1.${minor}`,
});

function buildDocs(minor: number): CdxDocs {
  /** A field of the BOM or its metadata; all of these exist in every documented version. */
  const bom = (anchor: string, description: string) => entry(minor, anchor, description);
  /** A field of a component, and the minor version that introduced it. */
  const component = (field: string, description: string, since = OLDEST) => {
    const page = Math.max(minor, since);
    return entry(page, `${componentAnchor(page)}_${field}`, description);
  };
  // Every organization shares one definition, printed under the component supplier.
  const country = (description: string) =>
    component(
      'supplier_address_country',
      `${description}: a country name or a two-letter ISO 3166-1 code, as the BOM writes it. The viewer never derives one.`,
      6,
    );

  const licenseConcluded = component(
    'licenses',
    'Entries of licenses with the acknowledgement concluded (1.6 and later): licenses that an analysis of the code confirmed, which may differ from the declared ones. The viewer joins several entries with AND.',
  );
  const originator =
    'manufacturer (1.6 and later): the organization that created the component, with its contact email or URL if the BOM states one. Where it is missing, the viewer shows the authors (1.6 and later), else author, the field earlier versions have.';

  return {
    document: {
      documentNamespace: bom(
        'serialNumber',
        'The BOM-Link by which other BOMs refer to this one (urn:cdx:serial/version), built by the viewer from serialNumber and version. Every generated BOM should have a serial number of its own; version starts at 1 and goes up when the same BOM is changed.',
      ),
      spdxVersion: bom(
        'specVersion',
        'specVersion: the version of the CycloneDX specification the BOM says it is written to. In XML it is part of the namespace of the bom element. The format in parentheses is the one the viewer read.',
      ),
      created: bom(
        'metadata_timestamp',
        'metadata.timestamp: the date and time when the BOM was created.',
      ),
      creators: bom(
        'metadata_tools',
        'Three fields in one row: metadata.tools (the tools used to create the BOM), metadata.manufacturer (the organization that created it, 1.6 and later) and metadata.authors (the persons who created it). Without a manufacturer the viewer shows metadata.manufacture, which CycloneDX defines as the manufacturer of the component the BOM describes.',
      ),
      supplier: bom(
        'metadata_supplier',
        'metadata.supplier: the organization that supplied the component the BOM describes, often its manufacturer but possibly a distributor or repackager. It does not say who wrote the BOM.',
      ),
      supplierCountry: country('metadata.supplier.address.country (1.6 and later)'),
      externalDocumentRefs: bom(
        'externalReferences',
        'BOM-Links to other BOMs (urn:cdx:serial/version): external references of type bom, on the BOM or on a component, and targets named in dependencies. A link resolves once the BOM it names is loaded.',
      ),
    },
    package: {
      versionInfo: component(
        'version',
        'version: the version of the component. CycloneDX recommends semantic versioning but does not enforce it.',
      ),
      primaryPackagePurpose: component(
        'type',
        'type: what kind of component this is, from the list CycloneDX defines (application, framework, library, container, operating-system, firmware and others). The viewer shows it in capitals, and machine-learning-model as MODEL.',
      ),
      supplier: component(
        'supplier',
        'supplier: the organization that supplied the component, often its manufacturer but possibly a distributor or repackager. Where it is missing, the viewer shows metadata.supplier if this is the component the BOM describes, else the publisher.',
      ),
      supplierCountry: country('address.country of the supplier above (1.6 and later)'),
      originator:
        minor < 6 ? component('author', originator) : component('manufacturer', originator),
      originatorCountry: country('manufacturer.address.country (1.6 and later)'),
      licenseConcluded,
      licenseDeclared: component(
        'licenses',
        'Entries of licenses with the acknowledgement declared (1.6 and later): the licensing terms the authors intend for their code. The viewer also counts entries without an acknowledgement as declared, the only kind before 1.6, and joins several entries with AND.',
      ),
      copyrightText: component(
        'copyright',
        'copyright: the notice that informs about claims to copyright ownership in the component.',
      ),
      description: component(
        'description',
        'description: the description the BOM gives for the component.',
      ),
      SPDXID: component(
        'bom-ref',
        'bom-ref: the identifier by which the rest of the BOM, and BOM-Links from other BOMs, refer to this component. It is unique within the BOM only. Where the BOM states none, or uses one twice, the viewer generates an id, which is not in the file.',
      ),
      externalRefs: component(
        'externalReferences',
        'externalReferences: addresses of systems, sites and information that may be relevant but are not part of the BOM, each with a type such as website, vcs or distribution. The viewer lists the cpe, the SWID tag id and the omniborId and swhid entries (1.6 and later) of the component here as well.',
      ),
      checksums: component(
        'hashes',
        'hashes: the digests of the component, each with an algorithm (alg) and a value (content). The viewer writes the algorithm without hyphens, SHA256 for SHA-256.',
      ),
    },
    // CycloneDX has no separate file object: a file is a component of type file.
    file: {
      licenseConcluded,
      copyrightText: component(
        'copyright',
        'copyright: the notice that informs about claims to copyright ownership in the file. CycloneDX lists a file as a component of type file.',
      ),
      checksums: component(
        'hashes',
        'hashes: the digests of the file, each with an algorithm (alg) and a value (content). CycloneDX lists a file as a component of type file. The viewer writes the algorithm without hyphens, SHA256 for SHA-256.',
      ),
    },
    relationshipType: bom(
      'dependencies',
      "Derived by the viewer: DESCRIBES from metadata.component, CONTAINS from nested components, DEPENDS_ON from dependsOn in dependencies and from BOM-Links in external references, PROVIDES from provides in dependencies (1.6 and later). An entry in dependencies that names no targets states that the component has no dependencies and shows as DEPENDS_ON NONE. The components list shows as CONTAINS under the described component; that is the viewer's reading, not a statement of the BOM.",
    ),
  };
}

const cache = new Map<number, CdxDocs>();

/**
 * The field documentation for a BOM, by `SbomDocument.spec.version` as the
 * parser writes it ("CycloneDX-1.6"). That string comes from the file, so it
 * only ever picks one of the documented versions and never enters a link.
 */
export function cdxDocsFor(specVersion: string): CdxDocs {
  const stated = /^CycloneDX-1\.(\d{1,3})$/.exec(specVersion)?.[1];
  const minor = stated === undefined ? NEWEST : Math.min(Math.max(Number(stated), OLDEST), NEWEST);
  let docs = cache.get(minor);
  if (!docs) {
    docs = buildDocs(minor);
    cache.set(minor, docs);
  }
  return docs;
}
