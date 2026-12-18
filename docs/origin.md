# What an SBOM states about origin

Three frameworks published in 2026 ask a software supplier for the same
evidence: an SBOM, the countries its components come from, and a list of
suppliers with their countries. This page says what they ask for, where an
SBOM can state an origin at all, and what SBOM Lens reads and shows.

SBOM Lens reads and counts what a document states. It does not rate an
origin, does not compute a sovereignty level or score, and never derives a
country from anything the document does not say.

## What the frameworks ask for

As of December 2026:

| Framework | Published | Asks for | Format |
| --- | --- | --- | --- |
| [BSI C3A](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/CloudComputing/C3A_Cloud_Computing_Autonomy.pdf) (Criteria enabling Cloud Computing Autonomy) v1.0, criterion SOV-5-01 | 2026-04-27 | For each cloud service, the software components and their countries of origin, and a list of the relevant software suppliers with their countries, available to customers on request. It covers the software the provider uses to deliver the service; components under widely used open-source licences may be left out of origin reporting where their licence terms restrict passing that information on. | The identification should rest on an SBOM (TR-03183-2, for example) or reach a comparable quality. |
| [ZenDiS sovereignty check](https://souvcheck.gov.de/), criteria catalogue V1.0, criterion "Herkunft der Software" (EU CSF SOV-5.4) | 2026-11-24 | How transparent the origin of the software and its essential components is. An SBOM is the evidence from SEAL 2 on, plus proof of EU development for essential components from SEAL 3. The criterion "Technologische Abhängigkeit" asks for a documented list of providers. | An SBOM; no format named. |
| [Austrian Framework for Digital Sovereignty](https://sovereigntyframework.at/framework-downloads/) (ÖFdS) 1.0, VÖSI | 2026-11-24 | A complete, machine-readable SBOM naming the countries of origin of all components, and a supplier list with countries. Its SovBOM records sovereignty facts per component and supplier. | SPDX or CycloneDX; the SovBOM is CycloneDX 1.6 with its own properties (proof of concept, schema v0.4). |

Each framework computes its own levels or scores from questionnaires and
evidence. An SBOM is one piece of that evidence; none of the three makes it a
certificate.

## Where an SBOM can state a country

- **CycloneDX 1.6 and later.** An organization (`organizationalEntity`) can
  carry an `address` whose `country` is "the country name or the two-letter
  ISO 3166-1 country code"; the schema does not restrict it further. A
  component's `supplier` and `manufacturer` are such organizations, and so
  are `metadata.supplier` and `metadata.manufacturer`. CycloneDX 1.5 and
  earlier have no address.
- **SPDX 2.x and 3.0.** No field for a country. `PackageSupplier` and
  `PackageOriginator` (SPDX 3: `suppliedBy`, `originatedBy`) name an
  organization or person, with an e-mail address at most.
- **Properties.** A CycloneDX property can carry anything, a country
  included, but its meaning is a convention of whoever wrote it. SBOM Lens
  shows properties; it does not read a country out of one.

Few generators fill the address today. A supplier list built from real SBOMs
will often show names and an empty country column: that is the finding the
frameworks want surfaced, not a gap in the list.

## What SBOM Lens reads and where it shows it

| Fact | Read from | Shown | Exported |
| --- | --- | --- | --- |
| Supplier country | CycloneDX `supplier.address.country`, with the supplier's name | Element detail, Inventory supplier cell, Suppliers view | Inventory CSV `supplier_country`, JSON `supplierCountry`; supplier list |
| Originator country | CycloneDX `manufacturer.address.country`, with the manufacturer's name; a manufacturer list gives its distinct countries in order | Element detail, Suppliers view by originator | Inventory CSV `originator_country`, JSON `originatorCountry`; supplier list |
| Supplier of the described component | `metadata.supplier`, name and country | Document detail; the described component takes it as its supplier when it names none of its own | As a supplier |
| Properties | `properties` on components, `metadata.properties`, top-level `properties` | Element and document detail, grouped by namespace | Inventory JSON (the list), Inventory CSV (a count) |

- **Verbatim.** A country is read as written, apart from surrounding white
  space: `DE`, `de`, `Germany` and `DE-BY` stay four different values. Nothing
  is mapped to an ISO code.
- **Bound to a name.** A country counts only together with the name of the
  organization it belongs to; a blank name, `NONE` or `NOASSERTION`, also
  behind SPDX's `Organization: ` prefix, names no one, so its address gives
  no country. A publisher string and the
  authors carry none.
- **Never derived.** Not from a package URL, a package registry, a domain, an
  e-mail address or anything else outside the document.
- **Bounded.** A country longer than 128 characters is not copied into a
  field or export; `CDX_COUNTRY_CAPPED` says so and the Source tab shows the
  file as written. A manufacturer list is read up to its first 16
  organizations, for a component and for the BOM's own creators: their names
  make the creator and only their addresses give a country
  (`CDX_MANUFACTURERS_CAPPED`).
- **The BOM's own creator.** The address of `metadata.manufacturer`, the
  organization that created the BOM, is not copied into a field: it says who
  wrote the document, not where a component comes from.

## The supplier list

The **Suppliers** view lists, per supplier as the documents write it:

- packages, and their share of all packages loaded;
- how many of them are the component a document describes (marked
  "primary");
- the countries those packages state, with counts, and how many state none;
- the licence identifiers they name, with counts, and how many name none;
- the documents they appear in.

A switch lists originators instead: the creator BSI TR-03183-2 asks for,
CycloneDX `manufacturer` or `authors`, SPDX `PackageOriginator`. A BOM written
to the TR names its creators rather than its suppliers.

How it counts:

- A name is grouped as written, minus SPDX's `Organization: ` prefix and the
  contact in parentheses after it (an e-mail address or a URL, the contact
  part of the SPDX syntax), so an SPDX and a CycloneDX spelling of one name
  share a row. A creator list the CycloneDX reader joined loses the contact
  after each name: `A (a@acme.example), B (b@acme.example)` groups as
  `A, B`. A parenthesis that holds no contact stays: `ACME Corp (DE)` is its
  own name.
- Names that differ only in letter case, spacing or trailing punctuation are
  **not merged**, because that would guess an identity. Each such row names
  up to eight other spellings, at most 256 characters together, and counts
  the rest.
- Packages that state no supplier, `NONE` or `NOASSERTION` (also behind the
  `Organization: ` prefix) form one row of their own.
- Packages only; files are not counted. A package counts once per document it
  appears in.
- At most 256 distinct countries and 256 licence identifiers are listed per
  row; packages stating others are counted.

Click a name to open the Inventory with exactly the packages the row counts.

**CSV export**, one row per supplier (every text cell guarded against
spreadsheet formulas):

```
supplier,packages,share_percent,described,countries,packages_without_country,licenses,packages_without_license,documents,also_written_as
ACME Corp,2,25,1,"DE (1); Germany (1)",0,Apache-2.0 (2),0,1,Acme Corp
```

With originators chosen, the first column is `originator`. The row of
packages that state no supplier (or no originator) has an empty first cell.

**JSON export**, `sbomlens-supplier-list/v1`:

```json
{
  "schema": "sbomlens-supplier-list/v1",
  "generatedAt": "2026-12-09T12:00:00.000Z",
  "tool": { "name": "SBOM Lens", "version": "0.32.0" },
  "role": "supplier",
  "totals": { "packages": 8, "withName": 6, "noAssertion": 0, "withCountry": 4, "documents": 1, "documentsWithoutCountryField": 0 },
  "suppliers": [
    {
      "name": "ACME Corp",
      "packages": 2,
      "sharePercent": 25,
      "described": 1,
      "documents": 1,
      "countries": [{ "value": "DE", "packages": 1 }, { "value": "Germany", "packages": 1 }],
      "withoutCountry": 0,
      "licenses": [{ "value": "Apache-2.0", "packages": 2 }],
      "withoutLicense": 0,
      "alsoWrittenAs": ["Acme Corp"]
    }
  ]
}
```

The row of packages that state no supplier has `"name": null`.

## Properties

- **Bounded.** At most 1,024 per list (a component, the metadata, the BOM)
  and 1,000,000 per document; a name longer than 256 or a value longer than
  8,192 characters is left out, not cut. What is left out is counted, the
  detail says "1,024 of 5,000", and `CDX_PROPERTIES_CAPPED` names the bounds.
  A profile row that reads properties (the properties field, the file name,
  support level and end of support, the three BSI properties) is not
  evaluated while a component in scope lost some and does not answer the
  row with the properties it kept, so a bound never turns "states it" into
  "does not".
- **Grouped** by the namespace before the first colon: `cdx`, `syft`,
  `aquasecurity`, `bsi`, or a convention such as `sovbom`. Repeated names are
  kept; the schema allows them.
- **Malformed entries.** A property without a value reads as empty (the XML
  form `<property name="x"/>` reads that way too). One without a name, or
  with a value that is not a string, is not listed and is named by
  `CDX_SCHEMA_BAD_PROPERTY`.
- Property values are text, never links, and are not searched. They are
  shown as the document writes them; the XML form trims surrounding white
  space.

## A SovBOM in SBOM Lens

A SovBOM of the ÖFdS opens as the CycloneDX 1.6 file it is:

- each component shows its `sovbom:*` facts (jurisdiction, data location,
  key management, portability, exit, evidence) under `sovbom` in its
  Properties; the metadata properties show the schema version and the
  validity dates;
- its suppliers appear in the Suppliers view by name. Their country column
  stays empty: a SovBOM states jurisdictions in properties and in a vendor
  table of its own, not in the CycloneDX address;
- the vendor table is not read. A top-level key that CycloneDX does not
  define is named by the spec lint (`CDX_SCHEMA_UNKNOWN_ROOT_KEY`); its
  content is copied into no field or export, and the Source tab shows it.

There is no SovBOM-specific check, level or score.

## What SBOM Lens does not do

- Rate an origin, compute a sovereignty level, score or SEAL, or call
  anything sovereign.
- Derive a country from a package URL, a registry, a domain, an e-mail
  address or a network lookup. Nothing leaves your machine.
- Merge supplier names, or look a supplier up in any register.
- Say whether a list meets BSI C3A, the ZenDiS check or the ÖFdS. That is for
  whoever assesses, with the evidence those frameworks name.

## Try it

- Open the demo catalog entry **ACME portal: suppliers and origin (CycloneDX
  1.6)**, then the **Suppliers** view. Switch to originators, click a name,
  open a component to see its properties.
- Open your own SBOMs, then **Suppliers**, **Export CSV**.
