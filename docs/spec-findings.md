# Spec findings

SBOM Lens parses tolerantly: a document that breaks a rule still loads, and
what could not be read becomes a diagnostic instead of a refusal. That answers
"can I look at this?" but not "is this document actually correct?".

Spec findings answer the second question. They are structural checks against
the specification a document claims to follow, reported next to the document
rather than instead of it.

## What you see

The document detail shows two separate rows, because they mean different
things:

- **Spec findings**: the document violates its own specification. A
  relationship type outside the vocabulary, a digest that cannot be a digest,
  a license expression no tool can parse.
- **Parser notes**: SBOM Lens had trouble reading something, such as a
  skipped malformed entry, an unresolved reference or a capped nesting level.

Both open the diagnostics drawer, pre-filtered to what the row counted. The
drawer has a "Spec findings only" toggle and tags spec rows, so the two stay
distinguishable in a mixed list.

Every spec finding is a **warning**. Nothing in this feature can stop a
document from loading, and nothing here fails a build.

## What is checked

Findings carry a stable code with a `_SCHEMA_` infix, prefixed by the format:

| Prefix | Format |
|---|---|
| `SPDX2_SCHEMA_*` | SPDX 2.x (JSON, YAML, tag-value) |
| `SPDX3_SCHEMA_*` | SPDX 3.0.x (JSON-LD) |
| `CDX_SCHEMA_*` | CycloneDX 1.x (JSON, XML) |
| `CSAF_SCHEMA_*` | CSAF 2.0 and 2.1 advisories (the overlay, not the SBOM) |
| `OCM_SCHEMA_*` | OCM component descriptors (in OCM Lens) |

**SPDX 2.x**: the version literal, `dataLicense` (the spec mandates CC0-1.0),
the `SPDXRef-<idstring>` identifier grammar, `documentNamespace` as an absolute
URI without a fragment, the UTC form of `created`, the
`Person:`/`Organization:`/`Tool:` creator prefix, the mandatory
`downloadLocation`, checksum algorithms and their hex lengths, package
verification codes, purl-typed external references, `primaryPackagePurpose`,
the 45-value relationship vocabulary, license expression grammar, and
`LicenseRef-` identifiers that the document uses but never defines in its
other licensing information (`hasExtractedLicensingInfos`, or a `LicenseID`
block in tag-value; section 10; identifiers compare case-insensitively).
References into another document (`DocumentRef-x:LicenseRef-y`) are that
document's business and stay silent.

Both serializations run the same rules. Tag-value documents are checked on the
parser's intermediates, with two exceptions that the parser reports better
itself: checksums (`TV_BAD_CHECKSUM`) and external document references
(`EXTREF_*`) already come with a line number there.

**SPDX 3.0.x**: nodes without a type, identifiers that are neither an absolute
IRI nor a blank node, elements without `creationInfo`, `specVersion`, hash
shape, relationships without `from`/`relationshipType`, relationship ends
pointing at an id that is neither in the graph nor imported through an
ExternalMap (the SPDX License List IRIs and the vocabulary individuals such as
`NoAssertionLicense` count as known), `LicenseExpression` elements whose
expression does not parse in the 3.0.1 dialect (lower-case operators and
`AdditionRef-` after WITH are legal there and are mapped to the 2.x
spelling), a relationship `completeness` outside the vocabulary
(`complete`, `incomplete`, `noAssertion`), and nodes of the abstract class
`software_SoftwareArtifact`.

**CycloneDX 1.x**: unknown `specVersion`, `serialNumber` that is not a
`urn:uuid:`, non-positive `version`, component types outside the vocabulary,
duplicate `bom-ref`s, hash shape, purls without a `pkg:` scheme, license
entries that are malformed or carry both an `id` and a `name`, and a license
`acknowledgement` outside the 1.6 vocabulary (`declared`, `concluded`), a
composition without an `aggregate` from the vocabulary, and a composition
reference to a `bom-ref` that no component or service of the BOM carries. The
XML serialization is mapped onto the JSON shape first, so both run the same
rules.

**Spellings from BSI TR-03183-2.** The mapping tables of the TR's appendix
8.2 print some terms and shapes differently from the formats. SBOM Lens reads
them where the meaning is unambiguous, so a document written from the tables
keeps its creator contacts, identifiers and licences, and names each one,
because a tool that follows the format may not find them:

- `SPDX3_SCHEMA_NONSTANDARD_TERM`: `externalIdentifiers` (or the TR's
  `externalIdentifers`) for `externalIdentifier`, `packageURL` for
  `packageUrl`, a licensing profile prefix in another case
  (`simpleLicensing_`) for `simplelicensing_`, `licenseExpression` for
  `simplelicensing_licenseExpression` (when both are present and differ,
  neither is read), a `binaryArtifact` property for an external reference of
  that type, and `SourceArtifact` for `sourceArtifact`;
- `SPDX3_SCHEMA_NONSTANDARD_SHAPE`: `rootElement` as one string where the
  schema has a list;
- `SPDX3_SCHEMA_ABSTRACT_TYPE`: a node of the abstract class
  `software_SoftwareArtifact`, as the TR prints the source artifact. Such a
  node is neither a package nor a file; it is read only as the artifact of
  the package a relationship ties it to, and the finding says how many were
  read that way;
- `CDX_SCHEMA_NONSTANDARD_SHAPE`: `manufacturer` as a list where the format
  has one object, an entity `url` as a string where the format has a list,
  and `ref` where a composition has `bom-ref`.

**CycloneDX CBOM** (`cryptoProperties`): a cryptographic asset without
`assetType`, values outside the closed vocabularies (primitive, mode,
padding, execution environment, platform, functions, material type and
state, protocol type), an `algorithmFamily` or `ellipticCurve` the
[CycloneDX Cryptography Registry](https://cyclonedx.org/registry/cryptography/)
does not list (curves are `category/name`, e.g. `nist/P-256`; a bare
`P-256` is reported with the registry spelling), and the 1.6 fields that 1.7
deprecated (`curve`, the per-field refs, `certificateExtension`,
`cryptoRefArray`) when they appear in a 1.7 or later BOM, where they are
still valid. A `cryptographic-asset` component without any
`cryptoProperties` is legal and gets a parser note, not a finding; the
finding is for a block without the required `assetType`. The registry is a
vocabulary and is used as one: a family it does not list yet (FrodoKEM,
Classic McEliece) is reported as unknown, not as wrong, and the crypto
profiles still count such assets by name; a family the registry lists but
the 1.7 JSON-schema enum does not (a few key-derivation families) is named
as such, because a schema validator would reject it.

**CycloneDX evidence**: an occurrence (`evidence.occurrences`) without its
required `location`, on any component (`CDX_SCHEMA_OCCURRENCE_NO_LOCATION`).
The reader keeps nothing of such an entry.

**CycloneDX properties and top-level keys**: a property entry without the
required `name` (or with an empty one), or with a `value` that is not a
string, and a `properties` value that is not a list, on a component, in the
metadata or at the top level (`CDX_SCHEMA_BAD_PROPERTY`); the reader does not
list it. A top-level key that neither the 1.6 nor the 1.7 schema defines
(`CDX_SCHEMA_UNKNOWN_ROOT_KEY`), such as an `x-` extension block: both
schemas close the root with `additionalProperties: false`, so a validator
that follows them rejects such a BOM. It still loads here; the key's content
is copied into no field or export, and the Source tab shows it as written.
In XML the rule names an element in the BOM's own namespace; an element in
another namespace, such as an XML signature, is allowed by the schema
(`xs:any namespace="##other"`) and named by nothing. An element named like a
key only the JSON form has (`bomFormat`, `specVersion`, `serialNumber`,
`version`, `signature`) is named too and does not replace what the namespace
and the attributes of `<bom>` state.

Findings of one kind are aggregated into a single entry per rule, with a count
and the first three subjects, so a BOM with thousands of components stays
readable and the cost of checking does not grow with the number of offenders.

## What is deliberately not checked

- **License identifiers.** Expressions are checked for *grammar* only
  (operators, parentheses, `LicenseRef-` shape). Whether `MIT` is on the SPDX
  License List is not a spec finding: the list grows with every SPDX release,
  and a document may legitimately use an id newer than the snapshot a build
  carries, so a warning here would age into a false positive. Identifier
  validity is measured by the compliance profiles (`licenseIds` modifier,
  schema v4) and the Licenses view, both backed by a generated list of ids
  and deprecation flags only, matched case-insensitively as Annex D.2 asks;
  the Licenses view and its Markdown export name the list version they used. No
  license texts and no obligations are vendored. The licence review sorts
  packages by the classes of the ScanCode LicenseDB or by a policy its user
  loads ([licenses.md](licenses.md)); it interprets no obligations and no
  compatibility.
- **SPDX 3 relationship types.** SPDX 3 defines its own vocabulary, no list is
  vendored, and reusing the 2.3 one would flag legal types like
  `hasDeclaredLicense`. A wrong warning is worse than a missing one.
- **Field presence for a policy.** That is what the compliance profiles
  measure (see [compliance-profiles.md](compliance-profiles.md)). Spec findings
  cover spec legality; the only presence checks here are fields the
  specification itself declares mandatory.
- **Anything detection rejects.** Content detection needs an `SPDX-2*` version
  literal or an `spdx.org/rdf/3.x` context before a document is treated as
  SPDX at all. A file failing that never reaches the lint; it surfaces as an
  unsupported-format message instead.

## Stability

Two things are a contract, not an implementation detail:

- **`isSpecFinding(code)`**, exported from `@sbomlens/core`. The viewer splits
  its diagnostics rows on it, and any consumer of the core can make the same
  split.
- **The `_SCHEMA_` infix.** Every lint code carries it (`SPDX2_SCHEMA_*`,
  `SPDX3_SCHEMA_*`, `CDX_SCHEMA_*`, `CSAF_SCHEMA_*`, `OCM_SCHEMA_*`), and no
  parser code may. The TR-03191 measurement on CSAF documents is neither: it
  is a list of facts with clause numbers, kept apart from both.
  A test pins that partition over every code the fixtures emit, so an
  accidental collision fails CI instead of silently mislabelling a note as a
  spec violation.

Individual codes are additive: new ones may appear in a minor release,
existing ones do not change meaning. A rule that turns out to produce false
positives is removed rather than quietly loosened, and the removal is noted in
the changelog.

## When you need authoritative verification

These findings are a high-signal subset for reading a document, not a
conformance verdict. For an authoritative check, use the SPDX project's own
reference implementation:

- [spdx/tools-java](https://github.com/spdx/tools-java): its `Verify`
  command validates against the full typed SPDX model (2.x and 3.x) via
  [Spdx-Java-Library](https://github.com/spdx/Spdx-Java-Library), covers every
  serialization including RDF/XML and spreadsheets, and validates license
  identifiers against the official SPDX license list, which the library
  bundles and can refresh from spdx.org.
- [tools.spdx.org](https://tools.spdx.org/): the same validation online.

The two are complementary, and the split mirrors how the compliance profiles
relate to sbomqs: the reference tool owns breadth and authority, SBOM Lens
owns immediacy. Spec findings appear while you read the document, need no
install, work offline, and cover CycloneDX (and, in OCM Lens, OCM) in the
same idiom. When a
finding matters for a contract or an audit, confirm it with tools-java.
