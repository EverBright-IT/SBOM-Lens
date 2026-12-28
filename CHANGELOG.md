# Changelog

All notable changes to SBOM Lens. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[SemVer](https://semver.org) (0.x: the API surface is the app itself). OCM
Lens 2.x keeps its own changelog in
[apps/ocm-lens/CHANGELOG.md](apps/ocm-lens/CHANGELOG.md).

## [Unreleased]

### Removed
- **The GitLab jobs that published to the VS Code Marketplace with a stored
  token.** `publish-vsce-sbomlens` and `publish-vsce-ocmlens` uploaded their
  last versions with SBOM Lens 0.33.0 and OCM Lens 2.5.1. Both extensions now
  go there through `publish-marketplace.yml` on GitHub only.

## [0.33.0] - 2026-12-28

### Added
- **A licence review.** The Licenses view opens on a Review tab that
  says in one line how many application packages need a look ("5 of 200
  application packages need a look"; with a policy "Of 200 application
  packages: 2 denied, 2 to review, 196 allowed"), with a bar and a count
  per licence class, the packages to look at first with their licence
  value, a chip and a short reason that says what the sorting rests on,
  and the packages that need nothing and the system packages in closed
  groups. Packages are sorted by six classes taken from the categories
  of the ScanCode LicenseDB (Permissive, Limited copyleft, Copyleft,
  Restricted use, Unclear, No statement), which the LicenseDB itself
  calls not legally precise; an expression is read with OR as the
  mildest and AND as the strictest of its classes, and WITH keeps the
  class of the licence, except that an exception filed as Copyleft Limited
  limits a copyleft licence. The concluded licence counts, else the declared
  one; a declared licence that ranks stricter asks for a look, and under
  a policy one the policy does not allow holds an allowed concluded one
  at review. Several statements about one package all count, each read on
  its own, and what cannot be read is unclear, never missing. A package whose
  purl type is deb, rpm, apk, alpm or qpkg is a system package; an image
  (oci or docker, purpose CONTAINER or OPERATING-SYSTEM) that states no
  licence is left out and named, and the files that state a licence to look
  at are counted. A package opens in Explore, its identifiers in the Inventory.
  [docs/licenses.md](docs/licenses.md) has the rules.
- **Two starter lists**, for software you ship and for a hosted service,
  selectable in the review and savable as a profile file to edit. They are
  a starting point, not legal advice: copyleft is denied for shipped
  software and reviewed for a service, limited copyleft reviewed or
  allowed, restricted use denied. Single entries only add to what gets a
  look. For a service, a licence whose text names use over a network or
  deployment sits one step above its class: AGPL, OSL, NPOSL-3.0,
  CPAL-1.0, TGPPL-1.0, CAL-1.0 and Parity are denied; EUPL-1.1, EUPL-1.2,
  APSL, RPSL-1.0, RPL, UCL-1.0 and CeCILL 1.1 to 2.1 are reviewed. For
  shipped software, the OFL and Sendmail identifiers and five more that
  the LicenseDB files as Permissive, although their text keeps derived
  works under the same licence, are reviewed. JSON is reviewed in both.
  [docs/licenses.md](docs/licenses.md#starter-lists-the-evidence) names
  the clause behind every entry.
- **Profile schema v8 with a licence policy.** `licensePolicy` gives
  allow, review or deny per class and per identifier, identifier WITH
  exception or prefix ending in `*`, with an optional note; what it does
  not name is review. A profile may carry checks, a policy or both. A
  policy you import becomes the active one in the Licenses view, apart from
  the quality profile; catalog policies are offered, never activated. SBOM
  Lens before 0.33.0 rejects a v8 profile outright.
- The review exports as Markdown (summary and the rows to look at), CSV
  (every row) and JSON (`sbomlens-license-review/v1`), each naming the
  policy, the source with its date and the documents with their SHA-1.
- **A licence demo** in the catalog: two image SBOMs, SPDX 2.3 and
  CycloneDX 1.6, and the ACME licence policy.
- **Two real examples in the demo catalog.** The release and the source SBOM
  Kubernetes publishes for v1.38.0 (SPDX 2.3, 26 MB, loaded from dl.k8s.io
  when you click the entry), and PHP 8.5.14 for Windows: the SPDX 2.3 SBOM
  with the OpenVEX document the PHP Group publishes for the same build, whose
  51 statements meet 7 packages. A catalog source that loads from another
  host says which one, and the status bar counts a download from its start.
- **Recently loaded addresses.** The From URL dialog lists the ten addresses
  it loaded last, newest first; a click loads one again, with the token
  stored for its host. Only addresses are kept, in the browser's storage or
  the editor's state, where every open SBOM Lens tab shares the list: no
  contents, no tokens, and no address with user information or with query
  parameters other than `ref`, `ref_type`, `job` and `inline`, where signed
  links carry their secret. The dialog clears the list and switches it off.
- **Field documentation for CycloneDX.** The info icon next to a field
  appears for CycloneDX BOMs too, JSON and XML. Each text names the
  CycloneDX field behind the row and says where SBOM Lens folds several
  fields into one, as it does for creators, suppliers and licences; a click
  opens that field in the JSON reference on cyclonedx.org, in the version
  the BOM is written to (1.2 to 1.7). A field newer than that version, such
  as the address country of 1.6, opens the first version that has it. The
  supplier and originator countries and the supplier of the described
  component carry the icon as well.

### Changed
- **A compliance profile that comes along with other files applies for the
  session and is not stored.** That is a profile in a folder with SBOMs, and
  the `.sbomlens/profile.json` of a VS Code workspace, which used to be
  stored for every workspace. It never replaces a profile of the same name
  you imported, its licence policy applies only when you have not chosen
  one, and the selects mark it "came with the files". A profile file you
  choose by itself is imported as before.
- The From URL dialog says so when a link opened it, and imports no
  compliance profile from that address. An entry of the recently loaded
  addresses that answers with a profile takes a click on Fetch.
- Lists sort in one fixed order on every machine, whatever its locale.
- The Licenses view has two tabs: Review and Identifiers, the table as
  before. Its "SPDX list" label is neutral now instead of green: being on
  the list says nothing about a licence.
- Profiles that carry only a licence policy are not offered as quality
  profiles.
- The id of a CycloneDX component is labelled `bom-ref`, its name in
  CycloneDX, instead of SPDXID. Where a BOM states none or uses one twice,
  SBOM Lens generates the id, and the label now says `Generated id`.
- **Publishing to the VS Code Marketplace moves to GitHub and needs no
  stored token.** Azure DevOps retires the tokens that cover all
  organizations on 27 January 2027, and the GitLab jobs publish with one.
  The new workflow `publish-marketplace.yml` signs in through Marketplace
  Trusted Publishing instead. For both extensions it downloads the vsix that
  GitLab built and published to Open VSX, holds it against its SHA-256 and,
  once a reviewer has approved the run, uploads it unchanged. @vscode/vsce
  moves to 4.1.1, because the sign-in needs 4.1.0 or newer.

### Removed
- **OCM Lens 1.x is no longer built from this repository.** The OCM flavor
  of the web app and of the VS Code webview (`npm run build:ocm`, the Vite
  modes `ocm` and `vscode-ocm`) is removed, and with it the mapping of OCM
  component descriptors onto the SPDX document model, its signature panel,
  registry lookup, profile and field help. OCM Lens continues as 2.x in
  `apps/ocm-lens`, with its own version line and changelog
  ([apps/ocm-lens/CHANGELOG.md](apps/ocm-lens/CHANGELOG.md)). SBOM Lens
  works as before and still says so when a file is an OCM component
  descriptor rather than an SBOM.
- **The SBOM Lens builds no longer carry OCM Lens files.** The web app, the
  container image and the VS Code extension shipped the OCM Lens demo
  delivery with its sample key and descriptor, its catalog file and its
  field help without using them, and the web app kept some of them in its
  offline cache. They are left out now.
- The Content Security Policy of the container image no longer allows scripts
  from `stats.everbright-it.de`. The allowance was meant for page statistics
  that were never set up, and nothing loaded from that host. The disabled
  snippet in the page is gone too.

### Fixed
- **All licences of an SPDX 3 package are read.** A package can have several
  concluded or declared licences, in one relationship or in more, and is
  governed by each. Only the first was read; now they are shown joined with
  AND. A licence written into the relationship itself is read as well.
- A CycloneDX licence entry that is a choice itself stands in parentheses
  when the component lists more than one: `(MIT OR Apache-2.0) AND ISC`.
- Licence fields a document states in a form that cannot be read are named
  in the diagnostics: a list where SPDX 2 wants one text, a repeated tag, a
  CycloneDX entry without identifier, name or expression.
- **A stored token stays with its address.** When you typed another address
  over one whose token the From URL dialog had filled in, the token went
  along. It is now taken back with the address, and fields you did not touch
  no longer change what is stored.
- **Closing the From URL dialog gives the download up.** The answer used to
  be opened when it arrived later.
- Two browser tabs or VS Code panels no longer overwrite each other's
  imported profiles.
- A deployment's catalog reaches returning visitors when it changes. The
  browser kept the one from the first visit until the next version.
- Very large lists and very long names no longer hold up the page: the
  Inventory sorts several hundred thousand packages at once, and the detail
  pane draws the first 500 entries of a list and counts the rest.
- YAML documents with very many keys in one map open in seconds.
- The From URL dialog opens with the cursor in the address field. It was on
  the close button, so typing went nowhere and Enter closed the dialog.
- An address whose file name carries a `%` that is no escape, such as
  `coverage-100%.spdx`, loads. The dialog stayed at "Fetching..." before.
- **A download that breaks off says so.** When the connection dropped while
  a file arrived, the status bar kept saying "Loading..." for good, and the
  rest of a catalog entry or of Fetch all was not loaded. The message now
  says that the download broke off, and the status bar moves on.
- The start page, the drop hint, the From URL dialog and the message for a
  fetched file that does not read name SBOMs, not SPDX alone.
- **The page is never wider than the window.** Below about 1070 pixels the
  header pushed every view sideways, in the browser and in VS Code. Below
  1024 the view tabs now take a line of their own, the Inventory and
  Suppliers tables scroll inside their area with the column titles in place,
  and the start page fits a phone.
- **VS Code: imported profiles survive a hidden tab.** The tab that shows a
  folder, a scan or a selection of files came back without the profiles
  imported since it was opened, and the next import, or a profile of the
  workspace on its own, then removed them from the stored list. The chosen
  profile and the theme come back as well; a profile of the workspace
  becomes the active one, as on every open.
- **CycloneDX OmniBOR and SWHID identifiers are read.** A component's
  `omniborId` and `swhid` (1.6 and later), in JSON and XML, appear among
  its external references, and a component identified only by one of them
  now counts in the unique identifier checks of every preset. The reader
  skipped both fields, so such a component counted as one without an
  identifier; that check can cover more packages of such a BOM now.
- **A long licence expression or document name no longer makes the app
  wider than the window.** A facet chip in the Inventory toolbar and in the
  search panel shows at most 64 characters of its value and ends in an
  ellipsis where its row is narrower; its tooltip holds the whole value,
  and it still filters by all of it. A licence expression of 237
  characters, as Ubuntu packages state them, made the Inventory of a
  1360 px window 1620 px wide, with the search box, Open and the icons
  outside it. The Inventory toolbar now takes the width of the view and
  never asks for more; the chip of a subtree scope ends in an ellipsis too.
- **The app fits a 1024 px window.** The search box no longer claims a
  width of its own, which made every view of such a window 1 px too wide.
  With VEX loaded, the Inventory's Name, Supplier and Package URL columns
  start narrower (9, 7.5 and 8 rem instead of 10, 8 and 9), so the table
  needs 1004 px instead of 1044 px.
- **An SPDX YAML document larger than 64 KiB opens, whatever the order of
  its keys.** SBOM Lens looked for `spdxVersion:` in the first 64 KiB only.
  Writers that sort keys alphabetically, such as spdx/tools-golang, put the
  document's `SPDXID:` first and `spdxVersion:` last, after every package,
  file and relationship, so such a document was refused as an unrecognized
  file format. Now a top-level `SPDXID:` in the first 64 KiB makes SBOM
  Lens search the whole text for `spdxVersion:`.
- **An SPDX 2 document loads when a purl in it has a malformed percent
  escape.** A package that states no version gets the one in its purl. A `%`
  there that starts no escape, as in `pkg:generic/tool@100%`, kept the whole
  document from loading ("URIError: URI malformed"), in tag-value, JSON and
  YAML alike. The version now shows as written; valid escapes are decoded as
  before.
- **The info icon opens the specification in VS Code.** In the extension a
  click on the icon next to a field did nothing; only its tooltip worked.
  VS Code opens the links of a webview itself, and the icon stopped the
  click before it got there.
- **The VS Code extension carries NOTICE.** The file names the third-party
  sources SBOM Lens uses and their licences, such as the SPDX specification
  behind the field documentation (CC-BY-3.0). The package held only the
  licence of SBOM Lens itself.
- Without a network, the demo *ACME web delivery: acceptance check* reported
  every file of the delivery as missing: two of the four files were not in
  the offline cache. They are now. Its description counts right as well: two
  files match, not one.

### Security
- Every CSV export guards formula starts wherever a field can begin, also
  behind a semicolon, a tab or a line break inside a cell, where a
  spreadsheet with another list separator splits it.
- Names stay text in every Markdown report. The quality report and the
  comparison wrote names, creators and labels as the document gives them, so
  a line break or HTML in one could change what a rendered report shows.
  They are written as plain text now, as in the export of the licence review.
- A download is read up to 256 MB, counted unpacked, in the browser as in VS
  Code, and a server that does not answer within a minute is given up.
- An SPDX tag-value document can no longer stall the reader with a long run
  of spaces in an `ExternalDocumentRef` that spans several lines. The time
  grew with the square of the run, to seconds at 100,000 spaces; it is
  linear now, and what is read stays the same.
- An address that contains another address, or a session behind `;`, is not
  kept among the recently loaded ones, however it is escaped.
- In VS Code, a page that loads again takes no answer to a request of the
  page before it.
- The review evaluates each expression once, with explicit stacks and in
  time linear in its length; a policy prefix is matched through a trie.
  Text from a document cannot create Markdown structure in the export,
  and every CSV cell is guarded against spreadsheet formulas.

## [0.32.0] - 2026-12-18

### Added
- **What an SBOM states about origin.** BSI C3A (SOV-5-01), the ZenDiS
  sovereignty check and the Austrian ÖFdS ask a supplier for an SBOM with
  the countries of its components and a list of suppliers with their
  countries. SBOM Lens reads the country a CycloneDX 1.6+ supplier or
  manufacturer states in its address, verbatim and only together with that
  organization's name, and shows it in the component detail, next to the
  supplier in the Inventory and in both inventory exports. It never derives
  a country, and nothing rates an origin. [docs/origin.md](docs/origin.md)
  has the rules.
- **A Suppliers view.** Every supplier across the loaded documents, as they
  write it, with packages, share, the countries and licence identifiers its
  packages state, and documents; switchable to originators, the creators a
  BOM written to TR-03183-2 names. A name is grouped without SPDX's
  `Organization: ` prefix and without the contact in parentheses after
  each name; names that differ only in letter case or punctuation stay
  apart and point at each other (up to eight, the rest counted); packages
  stating no supplier form a row of their own. A click lists exactly the
  counted packages in the Inventory; the list exports as CSV and as JSON
  (`sbomlens-supplier-list/v1`).
- **CycloneDX properties are shown.** The component detail lists its
  properties, grouped by the namespace before the first colon, as text; the
  document detail lists `metadata.properties` and the top-level properties,
  which are now read. A SovBOM's facts per component appear this way. The
  inventory export carries the list in JSON and a count in CSV.
- **The supplier of the described component** (`metadata.supplier`) shows
  in the document detail with its country.
- **An origin demo** in the catalog: suppliers that state a country as a
  code and as a name next to ones that state none.
- Spec findings name a property entry without a name or with a value that
  is not a string, and a top-level key that CycloneDX does not define, such
  as an `x-` extension block: a validator that follows the schema rejects
  such a BOM, while SBOM Lens loads it and copies the key's content into no
  field. In XML only elements in the BOM's own namespace count; an XML
  signature in another namespace is allowed. A `properties` value that is
  not a list and a property with an empty name are named too.

### Changed
- **`metadata.supplier` counts as the supplier of the described
  component** when that component names none of its own, as CycloneDX
  defines it, also ahead of a `publisher` it states. Supplier coverage in a
  quality report can rise by one package for such a BOM.

### Fixed
- **A CycloneDX XML element named like a key only the JSON form has**
  (`specVersion`, `serialNumber`, `version`, `bomFormat`) no longer replaces
  what the namespace and the attributes of `<bom>` state; the spec lint
  names it.
- **A nested `services` block in another XML namespace** is no longer read
  as services of the BOM.

### Security
- The property lists of a CycloneDX BOM are bounded: at most 1,024 per list
  and 1,000,000 per document, with a name over 256 or a value over 8,192
  characters left out and everything left out counted. A profile row that
  reads properties is not evaluated while a component in scope lost some
  and does not answer the row with the properties it kept.
- A CycloneDX manufacturer list is read up to its first 16 organizations:
  their names make the creator, and only their addresses give a country. It
  used to join every name. An address country is copied up to 128
  characters, and only for an organization that has a name.
- The CSV guard also quotes an npm scope whose parts read as a truth value,
  such as `@true/false`.
- **semver moves off GHSA-rfgr-cjwv-66j6**, a regular-expression denial of
  service in range parsing published on 2026-12-15, to 6.3.2 and 7.8.6
  inside the declared ranges. semver is a development dependency of the
  lint, build and packaging tools and ships in neither the web app nor the
  extensions. Nothing shipped changes.

## [0.31.1] - 2026-12-14

### Fixed
- **The web app and the VS Code extension open again.** 0.31.0 shipped
  react 19.3.1 with react-dom 19.2.7, and React stops with an error when
  the two differ: the page and the extension's panel stayed blank.
  react-dom is 19.3.1 now, and a test fails the build when the two
  versions differ.

## [0.31.0] - 2026-12-14

### Added
- **CBOMs are read the way generators write them.** Generators that still
  write CycloneDX 1.6 cannot state an algorithm family and name the
  algorithm only through its OID and its component name. SBOM Lens now
  reads the class from both: an OID only as a whole string from a table of
  98 registered OIDs, each cited; a name only when the whole name is one of
  a closed set of forms; the two must agree, and a stated primitive must
  fit the class. Parameter sets, curves and modes come only from their
  fields. The detail pane says what an algorithm is identified as and from
  where, or why it is not. [docs/cbom.md](docs/cbom.md) has the rules.
- **Where a component was found.** `evidence.occurrences` (a path with line
  and offset, or a location such as `filesystem:///...` or
  `tcp://host:port`) is read for every component, in JSON and XML, and
  shown in the component detail as text. The inventory export carries a
  count column in CSV and the list in JSON when a row has occurrences.
- **Profile schema v7.** `crypto-coverage` gains the scopes `identifiedAs`
  (the class from a stated family, the OID or the name) and
  `inCipherSuites` (the algorithms a cipher suite lists), and the fields
  `identifiedFamily`, `occurrences` and `linked`. A meter says how many of
  its assets had their class read rather than stated. SBOM Lens before
  0.31.0 rejects a v7 profile outright.
- **More of a CBOM is read**: the fingerprint of key material and the TLS
  groups and signature schemes of a cipher suite (1.7). The certificate
  extension list and the IKEv2 transform types are named in a note, not
  read.
- **The VS Code extension opens `cbom.json`**, `*.cbom.json`, `cbom.xml`
  and `*.cbom.xml` from the editor picker, the explorer menu and the
  workspace scan.
- **A CBOM demo** in the catalog: a source scanner's 1.6 output and a 1.7
  inventory with a certificate, a key and TLS cipher suites.
- A spec finding names an occurrence without its required `location`.

### Changed
- **The BSI TR-02102-1 preset reads the class of a 1.6 asset.** Its rows on
  a parameter set, mode or curve read "none in scope" on every CycloneDX
  1.6 CBOM, because they needed the 1.7 `algorithmFamily`. They now scope
  by the identified class, and a row marked "(read)" says how many classes
  it read from the OID or the name.
- **The EU PQC roadmap preset** adds rows for the identified class, for
  where each asset is used, and for whether a stated relationship ties it
  to a component. That last row replaces a document-wide relationships
  fact, which did not count PROVIDES although its label said so.
- **The PCI DSS 12.3.3 preset** counts only the algorithms a cipher suite
  lists, as its description always said; it counted every algorithm. Its
  protocols gain rows for where they are used and how they relate to a
  component.

### Security
- The lists the CycloneDX reader reads from a CBOM are bounded: at most 256
  entries per `cryptoProperties` list, and at most 256 occurrences per
  component and 250,000 per document, with over-long strings left out. The
  value of key material is copied into no field, so no detail row, report
  or export carries it; the Source tab shows the file as it was written.
- **A package name that a spreadsheet reads as arithmetic on cells gets
  the quote in CSV exports.** An npm scope kept its name unquoted in the
  inventory and licence list exports; a name such as `@a1/b1`
  has that shape too, and a spreadsheet opening the file computed it from
  other cells. A scope now keeps its name only when no part of it reads as
  a cell reference or a number, so `@types/node` stays as it is and
  `@aws-sdk/client-s3` gets the quote.

## [0.30.0] - 2026-12-04

### Added
- **The BSI preset follows TR-03183-2 on the primary component.** The TR
  asks every SBOM to describe its primary component in full (8.3): its
  dependencies, how complete their enumeration is, and its distribution
  licence now gate on the component the document describes, and stay
  meters over all components, because the TR does not require them of
  identified and referenced components. Further checks read what the
  preset could not read before: no vulnerability information in the SBOM
  (3.1, gated), the completeness of a dependency enumeration (5.2.2), the
  SHA-512 hash of the deployable form (also on the distribution artifact or
  reference), the executable, archive and structured properties in SPDX 3
  as well as CycloneDX, the source code URI and the URI of the deployable
  form (5.2.4), and the security.txt (5.2.5). The licence preset gates the
  distribution licence on the primary component the same way. The
  description of both presets names what they do not read.
- **Profile schema v6.** `subject: "described"` runs a package coverage
  check on the primary component only and fails a gate when the document
  declares none, with a note that says why. `absent: true` with the new
  document field `vulnerabilityData` passes only when a document read in
  full carries no vulnerability information. Nine package fields:
  `dependencies`, `dependencyCompleteness`, `deployableChecksum` (with
  `algorithms`), `executableProperty`, `archiveProperty`,
  `structuredProperty`, `sourceUri`, `deployableUri` and `securityTxt`.
  SBOM Lens before 0.30.0 rejects a v6 profile outright.
- **CycloneDX compositions are read**, in JSON and XML, resolved through
  the BOM's own bom-refs, and shown in a Compositions section of the
  document. Two spec findings name a composition without an aggregate from
  the vocabulary and a reference to a bom-ref that nothing carries.
- **SPDX 3 relationships carry their completeness**, shown as a badge next
  to the relationship; a value outside the vocabulary is a spec finding.
- **Whether a document carries vulnerability data**: none, how many
  entries, or present in a form that could not be read, for SPDX 3 and
  CycloneDX, shown in the document detail.
- **Distribution and source artifacts per component**: the artifacts an
  SPDX 3 package names (`hasDistributionArtifact`, the source artifact it
  is generated from) and CycloneDX `distribution` and
  `source-distribution` references, with name, locations, hashes and the
  purposes TR-03183-2 puts on them, shown in the component detail. They
  stay apart from the component's own checksums, so version comparison,
  the checksum meters and the delivery check read what they read before.
- **Per component, whether its dependencies are enumerated** and how
  complete the document says that is, shown in the component detail.
- **Spellings from the mapping tables of the TR are read and named.**
  Appendix 8.2 of TR-03183-2 prints some SPDX 3 terms and CycloneDX shapes
  differently from the formats. SBOM Lens reads them where the meaning is
  unambiguous, so a document written from the tables keeps its creator
  contacts, identifiers and licences, and reports each one as a spec
  finding, because a tool that follows the format may not find them.
- **A VEX product hash also matches the hash of a package's distribution
  artifact**, the form the package is delivered in; the first 16 such
  hashes of a package are match keys. A source archive does not match.

### Changed
- **Two BSI gates move to the primary component.** The dependency check
  was a gate on the document (any dependency relationship passed it) and
  the distribution licence a gate on every component. Both now gate on the
  primary component and are measured over all components, and a document
  that declares no primary component fails the three primary gates. The
  BSI preset no longer has the document-level `relationships` check; the
  other presets keep it unchanged.
- **The format baseline takes released version numbers only.** A
  pre-release or other suffix (`1.7-beta`, `3.1-rc1`), a padded or
  malformed number, or a version the parser could not read no longer
  satisfies the baseline of any profile with `requires`. The version read
  from an SPDX 3 `@context` used to drop such a suffix.
- **osv-scanner no longer ignores the deepmerge advisory.**
  GHSA-gcqx-w48m-w2h4 was withdrawn on 2026-11-16, the scan passes without
  the ignore, and `osv-scanner.toml` is gone. Nothing shipped changes.

### Fixed
- **The primary component of an SPDX 3 document comes from the document's
  own Sbom.** A document shaped as the TR prints it (several
  `software_Sbom` elements, `rootElement` as a single string) yielded the
  component a referenced SBOM describes. The root element of the
  document's own Sbom is now the primary component, and a choice that is
  not clear is named.
- **CycloneDX `swid.tagId` counts as a unique identifier**, as the label
  of the BSI check has always said.
- **A creator written as the TR prints it keeps its contact.** A CycloneDX
  `manufacturer` given as a list, an entity `url` given as a string and a
  repeated `manufacturer` in XML lost the contact.
- **A CycloneDX `dependsOn` that is no list of bom-refs states nothing.**
  It counted as the explicit "no dependencies" and passed the dependency
  checks. Only a missing or empty `dependsOn` states none now; a parser
  note names the others.
- **A CycloneDX XML section given twice keeps every entry.** Of two
  `components`, `dependencies` or other top-level lists only the last was
  read, without a note.
- **A primary component named by an id the document never defines no
  longer passes.** The automotive "Primary component declared" and the G7
  "System name" checks passed as soon as a document named any id as
  described. Only described ids that are elements of the document count
  now, and the check says how many did not resolve.

### Security
- **A deeply nested CycloneDX BOM loads.** The spec check walked nested
  components without a bound, while the reader stops at 64 levels: a BOM
  nested a few thousand levels deep overflowed the stack in the check and
  did not load at all. The check now walks without recursion and stops
  where the reader stops.
- **CycloneDX XML keeps element names as data.** Keys taken from element
  and attribute names were stored by plain assignment, so an element named
  `__proto__` changed how the reader stored the element around it: what it
  contained was read as if the document had stated it, and a repeated one
  stopped the document from loading. Every name from the document is now
  stored as a key of its own.

## [0.29.18] - 2026-12-02

### Fixed
- **The test suite passes on slower CI runners.** Four tests that build
  the largest inputs (the VEX index and CSAF group bounds, a random
  pattern-syntax check) ran into the default test timeout of 5 s on slower
  runners and failed the build there. They now have room, and one of them
  checks its bound instead of a wall clock.
- **The brand checks of the CI build fail on a leak.** A negated check in
  the middle of a job script could never fail the job; each check now ends
  the job when it finds the other product's name in a build.

The web app and the extension are unchanged from 0.29.17.

## [0.29.17] - 2026-12-02

### Security
- **Large workspaces no longer freeze the page.** The tree, the document
  map, the removal dialog and reveal ran on the page and repeated work per
  row, per reference and per document: children of a node cost their
  number times the references into their document, a filter that revealed
  its hits climbed through every resolution for each step, and the removal
  dialog started one search per root on every tick. In the measured cases
  a child list took 48 s, a filter 45 s and one tick 42 s; each now takes
  milliseconds, with the same result.
- **"Expand all" stops by the rows it adds.** It stopped after 2,000
  parents, however many rows they showed: parents that each reach into one
  large document added millions. It now also stops at 20,000 rows, with the
  same notice.
- **A tree row costs a short key per node.** A tree path spelled out every
  id from the root, and ids are as long as a document makes them: deep
  chains of long ids held hundreds of megabytes. Each node now has a short
  key that lives as long as its document is loaded.
- **The VEX overlay is bounded and says so.** Matching ran in full on the
  page whenever a document came or went, and its size was the documents'
  choice: 2,000 packages with 2,000 statements each made four million
  findings, and the statement index grew with every key of every product
  a statement names before any match. Matching now stops at 250,000
  statement matches and the index at 1,000,000 entries, a statement is
  filed under each key once, and the overlay says when it stopped, in the
  summary, the inventory filter and the list of VEX documents. Adding an
  SBOM matches only the new one.
- **CSAF documents and long licence expressions cost their size.** A
  product group was expanded anew by every flag, remediation and threat of
  every vulnerability, a product could be listed in a status bucket
  thousands of times, and a product could carry thousands of file hashes.
  A group is now resolved once per document and once per vulnerability to
  the products it lists, all of this work counts against 2,000,000 lookups
  and assignments per document (past that the document says so), a status
  bucket names each product once, and a product keeps at most 64 file
  hashes (the document says when it listed more). Collecting the ids of a
  licence expression no longer compares each id with all before it.

## [0.29.16] - 2026-12-02

### Security
- **VS Code: a reused panel shows only what was opened last.** The panel
  that folder open, the workspace scan and a multi-selection share kept one
  message listener per use and never removed one. From the second use on,
  every listener answered the page: the documents of earlier opens were
  loaded again next to the new ones, and exports and fetches ran once per
  listener. A panel now has one listener, and a setup that was replaced
  posts nothing into the new content.
- **VS Code: a stored setting can no longer break the page.** Settings were
  put into the page with a replacement string, in which `$'`, `$&` and
  their kin are patterns. A stored value containing them broke the start
  script: the page came up without its settings and wrote that empty state
  back. A compliance profile in the workspace reaches the stored settings
  without a click. Values are now inserted as they are.
- **VS Code: a fetch for the page is limited to 256 MB.** The extension
  host fetched a document of any size into memory, and a server that sends
  without end took the host down, with every extension in it. Past 256 MB
  the fetch is given up and the message says so; a larger file opens from
  disk.
- **VS Code: the save dialog suggests a plain file name.** The name was
  joined to the workspace folder as the page sent it, path segments
  included. The dialog now gets the last segment only, without leading
  dots, in characters that are safe in a file name.

## [0.29.15] - 2026-11-26

### Security
- **Compliance-profile patterns are matched without backtracking.** A
  pattern is input from whoever wrote the profile, and it ran through
  JavaScript's `RegExp` on the page, where a short pattern can take hours on
  a short value. The guard from 0.29.13 refused nested unbounded repetitions
  only; other shapes got through, among them a repeated group whose
  alternatives start alike (`^(a|a)+$`), a bounded repetition inside a
  repeated group (`(a+){8}$`), and rows of alternatives or repetitions that
  multiply. Judging a pattern by its shape did not hold, so patterns no
  longer reach `RegExp` at all: SBOM Lens reads a pattern and follows every
  way it can match at once, which looks at each character of a value once
  per position of the pattern. The answer is the one the language defines
  for `RegExp.test`, lookahead and lookbehind included, and no pattern runs
  long whatever its shape. Patterns that 0.29.13 and 0.29.14 refused for
  their shape, such as `([a-z]+)+`, are accepted again. Back references
  (`\1`, `\k<name>`) cannot be matched this way and are rejected on import,
  as is a pattern whose counted repetitions write out to more than 4096
  positions. One report has a fixed allowance of matching work; a check
  that would go past it is reported as not evaluated instead of holding
  the page. A pattern that cannot be matched (possible only in a profile
  stored before a gate) now matches nothing instead of counting as no
  constraint.
- **Delivery acceptance names an ambiguous file instead of picking one.**
  Delivered files were matched by their normalised path, so `lib\x.so` and
  `lib/x.so`, two files on Linux and macOS, collapsed into one: the last one
  read was checked and the other was neither checked nor listed as extra.
  Such an SBOM file now reads *mismatch* with the reason *ambiguous*, and
  the report and the detail pane name every delivered path.

## [0.29.14] - 2026-11-18

### Security
- **A token saved for an https registry no longer goes to plain http.**
  Stored access tokens were keyed by host alone, so a reference to
  `http://` on the same host received the token in clear text, in the
  browser and through the VS Code bridge alike. Tokens are now keyed by
  origin (scheme, host and port), and only http and https carry one. A
  token saved by an earlier version still serves https on its host, never
  http.
- **Crafted values no longer crash or stall the readers.** A CycloneDX
  component type or an SPDX 3 node type such as `constructor` or
  `__proto__` was looked up through the prototype chain and yielded a
  function or an object where the views expect text. The same kind of
  lookup made a CSAF advisory that names such a `csaf_version` and carries
  a TLP label fail to load, and turned an XML entity such as
  `&constructor;` into function text. Many duplicate CycloneDX bom-refs or
  component names made
  the id suffixing quadratic, and a long hyphen run in an SPDX 3 custom
  licence name made its trimming quadratic; both stalled the parse worker.
  Every such lookup now reads own keys only, and suffixing and trimming run
  in linear time.

### Fixed
- **SPDX 3 dependencies written as lifecycle-scoped relationships load.**
  `LifecycleScopedRelationship`, which build tools use for build and
  runtime dependencies, was counted as a skipped element instead of read:
  the tree showed no dependencies, and the dependency checks failed. It now
  loads as an edge that keeps its scope, shown next to the type in the
  relationship list.
- **Structured SPDX 3 licence sets read as expressions.** Conjunctive and
  disjunctive licence sets, the or-later operator and `WITH` additions left
  the licence field empty, so the licence checks failed on a licensed
  package. They now fold into one expression, members by IRI or inline. A
  structure with a part that cannot be read, one that contains itself, an
  operator applied to no licence, or one that would grow far beyond any
  real expression leaves the field empty, and a notice counts such
  statements.
- **More SPDX 3 shapes load as written.** A `NoneElement` or
  `NoAssertionElement` relationship end reads as NONE or NOASSERTION
  instead of a reference into nothing, whether it is written as an IRI or
  as the short term the SPDX context defines, and the spec lint no longer
  calls the short term a dangling reference. The licence individuals
  `NoneLicense` and `NoAssertionLicense` are read in their short form too;
  they used to land in the licence field as text. General `externalRef`
  links (vcs,
  advisories and the like) appear next to the identifiers without counting
  as one; an object-valued or nested `@context` is recognized; a
  single-value `to` is accepted, as the spec lint already did; helper nodes
  such as `ExternalMap` no longer count as skipped elements; and a creator
  of the plain `Agent` type is listed as an organization instead of a
  tool. Licence and distribution-artifact lookups no longer scan the whole
  element list for every relationship, which slowed very large documents
  down.
- **A CycloneDX component without dependencies counts as a dependency
  statement.** CycloneDX declares such a component as an entry of
  `dependencies[]` without targets, and BSI TR-03183-2 requires that form.
  The entry was dropped, so since 0.29.10 a BOM whose components have no
  dependencies failed the dependency checks. It now reads as
  `DEPENDS_ON NONE`, the way SPDX states the same fact: once per
  component, also when the entry only lists what the component provides.
- **CycloneDX says what it does not read.** A BOM that carries
  `vulnerabilities` or `compositions` gets a notice instead of silence, and
  a standalone CycloneDX VEX document, which lists vulnerabilities but no
  components, is refused with that reason instead of loading as an empty
  SBOM. A BOM that nests its components under `metadata.component` stays
  an SBOM.
- **OpenVEX matches by every identifier a product names.** A product whose
  `@id` is an IRI and whose purl sits under `identifiers` never matched,
  and of several identifiers only the first counted. Every purl and CPE of
  a product, and of each subcomponent object, now matches. An array-valued
  `@context` is recognized, and a purl whose scheme is written in capitals
  (`PKG:`) matches, as the documentation already said.
- **The VS Code extension opens files it used to pass over.** `bom.json`
  and `bom.xml`, the names the CycloneDX specification recommends, open
  from the editor picker, the explorer menu and the folder and workspace
  scans; the manifest listed only `*.bom.json` and `*.bom.xml`, which need
  a dot before `bom`. `*.spdx3.json` and `*.spdx.jsonld` open the same
  three ways. A file of any other name, such as `sbom.json` or an export
  with a name of its own, opens through *Open with SBOM Lens* in the
  command palette, which now appears there and acts on the active file.
- **The web app accepts `.jsonld` files**, and a JSON file that is no
  supported format gets a message that names all of them.

## [0.29.13] - 2026-11-13

### Security
- **"Fetch all" no longer reaches a host that a reference only disguises
  as a path.** The cascade keeps a fetched document's references on that
  document's origin, and it judged a reference by resolving it against the
  page. The request itself, since 0.29.12, parses an absolute address
  without a base. A reference written as `https:host/x` (its own scheme, no
  `//`) therefore passed the check as a path on the app's own host, while
  the request went to `host`, with the token stored for it. Whoever answered
  for one document could so make the browser contact hosts of their choosing.
  The check now reads every address the way the request does.
- **A compliance profile can no longer freeze the page.** A check's
  `pattern` runs with `RegExp.test` on the main thread against document
  fields. A pattern with nested unbounded quantifiers, such as
  `([a-z]+)+`, backtracks exponentially on an ordinary value and hung the
  tab, on every later visit too, since an imported profile stays active.
  Import now rejects such patterns with a message that names the rule, and
  evaluation never runs one that a profile saved before this release still
  carries.
- **A malformed key or certificate no longer hangs signature verification.**
  The DER reader behind "paste a key" and pinned keys built multi-byte
  lengths with 32-bit shifts, so a length that overflowed turned negative
  and the walk over the certificate never advanced. Lengths are now read
  without overflow and checked against the input; a malformed key is
  reported as such.

## [0.29.12] - 2026-11-11

### Security
- **A stored access token no longer follows a redirect to another host.** A
  token saved for a host in the `PRIVATE-TOKEN` scheme travels as a request
  header, and `fetch` repeats custom headers against whatever address a
  redirect names; only `Authorization` is dropped on the way to another
  origin. A host that answered Fetch, Fetch all, a catalog source or the URL
  dialog with a redirect could therefore hand the token to a second host. In
  the browser a fetch now ends at a redirect (a page cannot follow one by
  hand), and the message names a redirect as a possible cause. In the VS
  Code extension the host follows redirects itself: only to https, and what
  the caller sent stays with the origin the request started from, so a
  download a server hands on to its object store still arrives, without the
  token.
- **A deep link no longer reaches hosts it does not name.** A `?url=` fetch
  carried no token but followed redirects, so the host named in a link could
  send the recipient's browser on to another address when the page opened.
  The same change closes it: the browser host refuses redirects.
- **A link or a fetched answer no longer imports a compliance profile.** Any
  fetched answer that read as a compliance profile was imported, made the
  active profile and persisted, also when it arrived through a `?url=` deep
  link, a catalog source or a reference fetch, where nobody had chosen to
  import one. A link could thereby decide what the recipient's SBOMs are
  checked against, across reloads. Now only the URL dialog imports a
  profile; the other paths say that the file is a profile and was not
  imported. A shared link to a profile therefore no longer imports it.
- **A fetched document only pulls in references on its own origin.** Fetch
  all followed every http(s) reference of a loaded document, so the answer
  of one server decided which further hosts the browser contacted; with a
  catalog source that sets both `loadOnStart` and `resolveRefs`, without a
  click. The cascade now remembers where each document came from and follows
  a reference only on the same scheme, host and port. The first round of a
  Fetch all, the placeholders the user can see, is exempt. References held
  back stay placeholders and are counted in the closing message.
- **A token is only sent to the host it was looked up for.** For an address
  like `https:host/path` (the page's scheme without `//`) the token lookup
  read `host`, while the browser resolved the same string as a path on the
  origin that serves the app. After a click on Fetch the token stored for
  `host` went to that origin. The address is now parsed once, without a
  base, and that one result serves both the lookup and the request.
- **Name suggestions for unresolved references work within a budget.** Two
  crafted documents below 5 MB could block the UI for more than 20 seconds:
  the search for a matching document name grew with references, tokens and
  name length, on the UI thread. One pass now spends at most 100 million
  character comparisons; past that, the remaining references get no
  suggestion and can still be bound by hand. The search text per document is
  built once per pass.
- **OCM deliveries: a digest that does not match is a mismatch, also for
  large gzip blobs.** For blobs that are indexed instead of loaded (over
  64 MB, or past the 512 MB budget), a differing sha256 of the stored bytes
  read as *unchecked* whenever those bytes began with the gzip magic. It is
  now always *mismatch*, as the `ocm` CLI judges it.

The shared packages also carry the fixes of OCM Lens 2.3.1 (signature
closure over component references, the digest verdict, the registry client);
see [apps/ocm-lens/CHANGELOG.md](apps/ocm-lens/CHANGELOG.md).

## [0.29.11] - 2026-11-10

### Added
- **CSAF 2.1 advisories are read as the specification defines them.**
  Checked against CSAF 2.1 Committee Specification Draft 04 (21 October
  2026): the product ids in `metrics[].products` and
  `first_known_exploitation_dates[].products` count for mandatory test
  6.1.1, the vulnerability's `disclosure_date` is the statement date (2.0
  `release_date` as before), the TLP labels are CLEAR, GREEN, AMBER,
  AMBER+STRICT and RED and `distribution` is mandatory (new findings
  `CSAF_SCHEMA_BAD_TLP_LABEL` and `CSAF_SCHEMA_MISSING_DISTRIBUTION`; a 2.0
  document keeps WHITE and may omit distribution), the `fix_planned` and
  `optional_patch` remediations are shown as stated and count as neither a
  fix nor a no-fix for the TR-03191 fixing-versions row, and the withdrawn,
  superseded and deprecated security advisory profiles are placed in the
  TR-03191 profile row. A product with status `unknown` yields no
  statement, because 2.1 defines it as not investigated and possibly never
  determined; the document lists the count (`CSAF_STATUS_UNKNOWN`) and the
  package shows no statement, never an all-clear. `CSAF_SCHEMA_BAD_VERSION`
  names the versions it knows, 2.0 and 2.1, and the overview tags each CSAF
  document with its version.

### Fixed
- **Four CSAF 2.0 product status buckets produced no statement.**
  `first_affected` and `last_affected` are "known to be affected" and now
  read as affected; `first_fixed` and `recommended` "have a fix" and read
  as fixed, the same groups mandatory test 6.1.6 and the TR-03191
  fixing-versions row use.
- `docs/spec-findings.md` counted five CSAF schema findings; there were
  seven, now nine.

## [0.29.10] - 2026-11-10

### Security
- **Development dependencies move off 13 advisories, and @azure/msal-node is
  overridden to 7.x.** The osv-scanner gate had gone red on advisories
  against vite, vitest, zod, fast-uri and serialize-javascript, all
  development dependencies that ship in neither the web app nor the
  extensions. A targeted `npm update` moved exactly those (vite 8.3.5,
  vitest 4.1.12, zod 4.6.7, fast-uri 3.1.9, serialize-javascript 7.1.4) with
  unchanged manifest ranges. The fourteenth finding, GHSA-xcx6-jx8p-x3h5 in
  @azure/msal-node under @vscode/vsce, sits one major above what
  @azure/identity declares, so the root package.json carries an `overrides`
  entry to 7.x, documented with its exit condition in docs/ci-security.md;
  the temporary osv-scanner ignore is gone. Nothing shipped changes.
- **Four further development-only advisories from the end of October are
  cleared.** qs moves to 6.16.1 (GHSA-6pq8-jhm2-2vcw, inside its declared
  range). glob 14.0.2 (GHSA-3g3m-2fjr-6pw4) and minimatch 11.0.1
  (GHSA-g3hv-75wg-m249) sit above what workbox-build (`^11.0.1`) and eslint,
  @typescript-eslint/typescript-estree and @vscode/vsce (`^10.x`) declare,
  so the root package.json carries `overrides` entries scoped to exactly
  those packages, each exercised by its consumer (the PWA build, the lint
  run, the vsix packaging) and documented with its exit condition in
  docs/ci-security.md. deepmerge 4.3.1 (GHSA-gcqx-w48m-w2h4,
  prototype poisoning in mergeObject) has no fixed release; it reaches the
  tree only through @rollup/plugin-node-resolve under workbox-build, where
  the merged objects are the build's own plugin configuration, so
  osv-scanner.toml ignores it until 2026-12-31 with that reason. Nothing
  shipped changes.

### Fixed
- **The BSI TR-03183-2 preset reads the fields the way the TR's appendix
  8.2 maps them, and every check names its clause.** Checked against
  TR-03183-2 v2.1.0 (2025-08-20): the component creator is the SPDX 3
  `originatedBy` agent or the CycloneDX `manufacturer` (the model's
  originator), not the supplier, and must carry an email or URL (5.2.2,
  8.1.8); the distribution licence is the concluded licence only (5.2.2),
  as the licence preset already read it; the filename is measured (5.2.2:
  CycloneDX property `bsi:component:filename`, SPDX 3 distribution artifact
  file name); the SHA-512 hash and the filename are meters now, because the
  TR exempts logical components and what an assembly cannot provide (3.2.1,
  3.2.2); new meters for the executable, archive and structured properties
  and for the SBOM-URI (5.2.3); unique identifiers cite 5.2.4. The preset
  moves to profile schema v4; its name and its builtin id do not change.
- **The SBOM creator check can pass on CycloneDX and SPDX 3.** The parsers
  dropped the contact the TR asks for: CycloneDX creators now carry
  `metadata.manufacturer` with its contact email or url, and authors with
  their email; SPDX 3 agents carry their `email`, `urlScheme` or http(s)
  external identifier, for the SBOM creator and the component originator.
  `metadata.supplier` is not a creator. Supplier strings do not change.
- **"Dependencies enumerated" and the NTIA dependency relationships check
  count dependency statements only.** A lone DESCRIBES, or the containment
  the parser derives from a flat CycloneDX `components[]` list, no longer
  counts; CycloneDX `dependencies[]` and nested components, and SPDX
  DEPENDS_ON, CONTAINS and their variants do. A CycloneDX BOM without a
  dependency graph now fails these checks in every preset, as the TR's own
  mapping says it should; the result shows how many of the document's
  relationships are dependency statements.
- **Unique identifiers are identifiers.** The `uniqueId` field counted any
  external reference, so a website or vcs link passed as a unique ID. It now
  counts purl, CPE, SWID, SWHID and gitoid references, and any
  PACKAGE-MANAGER or PERSISTENT-ID reference; the NTIA, CISA 2026, FDA,
  Automotive, G7 and BSI meters follow, and an imported profile that gates
  on `uniqueId` can start failing on documents whose packages carry only
  links.
- **The format baseline rejects SPDX 3.0.0.** It was labelled "SPDX 3.0.1 or
  later" but accepted any SPDX 3 document; a document without a readable
  specVersion fails it too.
- The BSI licence preset reads the effective-licence property under both
  spellings, `bsi:component:effectiveLicense` (TR table 12) and
  `bsi:component:effectiveLicence` (BSI CycloneDX property taxonomy
  v0.1.2).
- `docs/compliance-profiles.md` says what `uniqueId`, `relationships` and
  `fileName` measure, and its supplier example accepts the CycloneDX form
  without the `Organization:` prefix.

### Changed
- The VS Code webview build names Rolldown's `codeSplitting: false` instead
  of the deprecated `inlineDynamicImports` option; the worker stays a single
  file.

## [0.29.9] - 2026-10-16

### Security
- **CSV exports no longer hand a spreadsheet a formula from the SBOM** (OWASP
  "CSV Injection"). The Inventory and Licenses exports wrote names, versions,
  licenses, suppliers, purls, document names and VEX findings into the cells
  as the documents stated them, so a package named
  `=HYPERLINK("http://example.org/?"&A1,"click")` became a live formula when
  the file was opened in Excel or LibreOffice Calc. A cell that starts with
  `=`, `+`, `-` or `@`, with a tab, CR or LF, or with the full-width form of
  one of the four now gets a leading single quote, which makes it text. npm
  scopes such as `@types/node` keep their name: their pattern leaves no room
  for a function call or an external reference. A value with a tab is now
  quoted like one with a comma or semicolon, so a separator inside a value
  cannot start a new cell. All other values export as before, and the JSON
  exports were not affected. The OCM Lens 1.x flavor shares both exports and
  gets the fix with its next build.

### Changed
- **OCM Lens 1.x flavor: embedded SBOMs are extracted more carefully.** The
  delivery walker is shared with OCM Lens 2.x, which reworked it for SBOM
  evidence (2.1.0, see `apps/ocm-lens/CHANGELOG.md`). The 1.x flavor gets
  the same changes with its next build: an SBOM's format, file extension
  and media type come from its content, not from the declared media type
  (extracted files are named `*.spdx.json`, `*.cdx.json`, `*.cdx.xml`
  instead of `*.spdx`); an SBOM shipped under several component versions is
  extracted once; equal resource names no longer collide; an SBOM resource
  that holds a component descriptor is reported as unsupported instead of
  being loaded; an SBOM that cannot be unpacked or decoded is reported
  (`OCM_SBOM_UNREADABLE`) instead of dropped or costing its component
  version. SBOM Lens itself is unaffected (the walker is not in its bundle).

## [0.29.8] - 2026-10-15

### Fixed
- **Search by purl matches by identity, like search by CPE since v0.29.7.**
  `docs/cra.md` said a purl works as well as a CPE for the Article 14
  question; it did not. A purl query was a substring of the raw purl, so the
  canonical form an advisory uses missed the SBOM's spelling
  (`pkg:npm/%40angular/core` never found `pkg:npm/@angular/core`, a qualifier
  in the query found nothing), and a versionless purl over-matched
  (`pkg:npm/lodash` also listed lodash-es). A query starting with `pkg:` now
  compares whole path segments after percent-decoding, ignores qualifiers and
  subpath, folds letter case and the PyPI name separators, and follows the
  version rule of the CPE search. A query that stops at a namespace
  (`pkg:apk/alpine`, `pkg:npm/@angular`) still lists everything below it, and
  without the `pkg:` scheme a purl is searched as text, as before. Search and
  the VEX overlay now share one purl parser, so search finds every element
  the overlay matches by purl or CPE.
- A purl or CPE that states no version takes the element's own version, so
  `pkg:npm/left-pad@1.3.0` finds a package whose purl is versionless but
  whose version says 1.3.0.
- Counts read "1 package", not "1 packages": Inventory, status bar, document
  details, Licenses and the Map tooltip.

### Changed
- `docs/cra.md`: the Article 14 walkthrough covers purls, calls the hit list
  what it is (the candidates to check against the affected range the
  advisory states; SBOM Lens does not evaluate ranges), and recommends
  starting versionless because versions compare as text. A test now runs the
  guide's worked example against the demo files it names.

## [0.29.7] - 2026-10-14

### Added
- **Search by CPE.** A query that parses as a CPE (2.3 formatted string or 2.2
  URI) now matches by identity instead of as text: same part, vendor and
  product after normalisation; a versionless CPE finds every version, a CPE
  with a version finds exactly that one. That answers the first question of a
  CRA Article 14 early warning (which of our products contain the exploited
  component?) for advisories that name a product only by CPE, which no
  substring search could: the advisory's `cpe:2.3:a:acme:thing:*:...` never
  occurs in an SBOM that says `...:thing:1.0:...` or uses the 2.2 form.
  Search results, the in-place tree filter and the Inventory with its CSV and
  JSON export share one search, so all three follow, under the same rule the
  VEX overlay matches CPEs with. A wildcarded vendor or product matches
  nothing rather than everything, and queries that are not a CPE search as
  before. The search box in Explore and Inventory now says name, purl or CPE.
- `docs/cra.md`: what the Cyber Resilience Act asks for and what SBOM Lens
  covers, from the Article 14 reporting that applies since 11 September 2026
  to the SBOM obligation from 11 December 2027, with a worked example on the
  demo catalog and a plain list of what SBOM Lens does not do. Linked from the
  README.

### Fixed
- README: CycloneDX is read as JSON and XML (the format list still said JSON
  only), and the roadmap no longer lists CSAF 2.0, which shipped in v0.21.0.
- `apps/vscode/DEVELOPMENT.md` still said the Marketplace CI jobs sit unused;
  `VSCE_TOKEN` is set and the jobs publish both extensions.

## [0.29.6] - 2026-10-10

### Fixed
- CI only, no product change. `semgrep-sast` and `secret_detection` inherited the
  default `npm ci` before_script and npm cache; the analyzer images carry no npm,
  so the scan never ran and the report upload failed on every pipeline. Both jobs
  now reset `before_script` and `cache` like every other foreign-image job.
- The tag-versus-manifest guard in the four publish jobs used a template literal
  inside a double-quoted shell line; Alpine `sh` rejected it ("bad substitution")
  and the guard never ran. It now concatenates strings and actually guards.
- `release-gitlab` runs only on gitlab.com, where the `release` keyword works,
  and no longer fails the tag pipelines elsewhere, as it did since v0.28.0.
  GitHub releases come from the workflow as before.

## [0.29.5] - 2026-10-10

### Security
- **@vscode/vsce 4.0.0** in both extensions. vsce 4 no longer depends on secretlint,
  which removes the whole `braces` chain (GHSA-vfj7-8cjw-p6xm) and 162 packages
  from the dev tree; `osv-scanner.toml` is gone with it, and `npm audit` reports
  zero findings for the first time since v0.28.0. vsce 4 requires Node 22, which
  every CI job already used; `engines.node` now says so (`>=22`). The CI publish
  jobs pin vsce 4.0.0. The new credential migration in vsce 4 only prompts on a
  TTY, so the `VSCE_PAT`-driven publish jobs stay non-interactive (checked in
  `out/keytarMigration.js`).

### Fixed
- v0.29.4 release notes named markdown-it 14.3.1 and undici 7.29.1; the lockfile
  actually moved to 14.3.2 and 7.30.0. The fix columns of the scanner had been
  copied instead of the lockfile.
- The deep-link example in `deepLink.ts` still pointed at the landing page root;
  it now says `/app/?url=` like the README.

### Noted
- `npm ci` warns that glob 11.1.0 is deprecated. It arrives through
  vite-plugin-pwa and workbox-build, which pin glob 11 even in their newest
  releases, and OSV lists no advisory for 11.1.0 (the one glob advisory,
  GHSA-5j98-mcp5-4vw2, is fixed in exactly that version). The warning is
  upstream deprecation noise, not a finding; nothing to override.

## [0.29.4] - 2026-10-10

### Security
- **brace-expansion 5.0.12, markdown-it 14.3.1, source-map-js 1.2.2, undici 7.29.1**
  (16 advisories, all build-time, accumulated in the 15 days since v0.29.3). Nothing
  shipped carried them. `braces` 3.0.3 (GHSA-vfj7-8cjw-p6xm) has no fixed release,
  so it enters `osv-scanner.toml` with a reason and an expiry of 2026-12-31; it is
  reached only through vsce's secretlint on repository paths.

### Fixed
- README deep-link examples pointed at the landing page root, which does not
  forward `?url=`; the app lives at `/app/`, and the examples now say so.

### Changed
- SBOM Lens extension: marketplace keywords now name what v0.28 and v0.29
  added (CBOM, CSAF, CycloneDX XML, FDA 524B, DORA, license compliance), so the
  in-editor search can find them.

## [0.29.3] - 2026-09-25

### Fixed
- CSAF: one statement that names several products of the same package (a
  component installed on two hosts, or a purl product next to a CPE product)
  was filed once per product, so the package showed a phantom superseded
  count and the match was attributed to the later product rather than to
  the first of purl, CPE, hash. One candidate per statement now. When two
  statements of one document contradict each other about a package with
  the same date (affected on host A, fixed on host B), the bucket order used
  to decide and `fixed` won; the more cautious status wins now and the
  superseded count keeps the conflict visible. Ties across documents still
  fall to the later-loaded one.
- Licenses view: the drill-down cleared facets and scope but left the search
  box query behind, which then filtered the inventory by package name. It is
  cleared too, so the inventory shows exactly the packages the row counted.
- SPDX 3: the 3.0.1 expression dialect (`WITH DocumentRef-x:AdditionRef-y`)
  passed the lint but the licence inventory, the profile `licenseIds`
  modifier and the identifier facet still parsed it with the 2.x grammar
  and treated the expression as unparseable. They read the dialect of the
  document now.
- BSI TR-02102-1 preset: the hash row cited Table 4.1 but also matched
  SHA-224 and SHA3-224, which the table does not list; the quantum-safe
  signature rows (this preset and the EU roadmap one) missed `MLDSA65`,
  `mldsa65`, `XMSSMT-SHA2_20/2_256` and `LMS_SHA256_M32_H5` because of a
  trailing word boundary, and the EU roadmap KEM row missed `hqc192`. Labels
  now say that the RSA row does not read the padding scheme, that the EC row
  reads the order off the curve name, and that the AES row also spans AEAD
  assets.
- BSI TR-03183-2 licence preset: the effective-licence meter counted
  `NOASSERTION` and `NONE`; the label, description, README and docs say it
  is a presence meter on a property, not an identifier check.
- TR-03191 measurement: a no-fix remediation counts for the fixed-versions
  row only when it addresses an affected product (group members included);
  a document without any product tree reads the hierarchy row as not
  applicable; the profile row cites 4.2 and 4.5, the clause the
  incident-response profile comes from. A product tree deeper than the walk
  cap is reported as `CSAF_TREE_CAPPED` instead of reporting its unread
  products as undefined.
- CycloneDX XML: a dependency ref nested in several places produced
  duplicate edges; entries merge by ref now.
- The status bar counted an advisory that loaded with warnings as an
  error; the TLP chip is rendered only for a label the standard defines;
  a folder drop whose files share one id says how many were displaced
  instead of counting both; `certificateSignature` matches the signature
  primitive case-insensitively; report footers and the Markdown export say
  that cryptographic assets are among the packages rather than next to
  them.

### Changed
- Since 0.29.1 the profile validator rejects `informational` on
  `crypto-coverage` (omit the key; a meter without `threshold` never gates).
  The 0.29.1 notes listed that under Fixed; it is a compatibility break for
  an imported v5 profile that carried the key.

## [0.29.2] - 2026-09-25

### Fixed
- CI: the drift check for the generated SPDX License List and Cryptography
  Registry modules called `git diff`, and the `node:22-alpine` job image
  carries no git, so the `test` job of 0.29.1 failed at its last step after
  lint, typecheck and all 692 tests had passed. The generators now compare
  in `--check` mode, on GitLab and GitHub alike. A test that counted toasts
  relative to earlier tests' auto-dismissed ones is exact now. No product
  change: 0.29.1 and 0.29.2 ship the same viewer.

## [0.29.1] - 2026-09-25

### Fixed
- **BSI TR-03183-2 licence preset mapped as the TR maps it.** Appendix 8.2
  of the TR puts the distribution licence (5.2.2, required) on SPDX 3
  `hasConcludedLicense` and the CycloneDX acknowledgement `concluded`, the
  original licence (5.2.4) on `hasDeclaredLicense` / `declared`, and the
  effective licence (5.2.5) on the property `bsi:component:effectiveLicense`.
  The preset had the first two swapped. It now gates the concluded field,
  meters the declared one as the original licence, and meters the property;
  a CycloneDX licence entry without acknowledgement counts as declared, so
  a BOM that omits the acknowledgement fails the distribution gate, which
  the description says.
- **BSI TR-02102-1 preset.** Rows that read a parameter set, mode or curve
  identify the algorithm through the CycloneDX 1.7 `algorithmFamily` and
  read none in scope on a 1.6 CBOM; the rows on the scheme itself now read
  the asset name (new crypto field `name`), so 1.6 and 1.7 BOMs both count
  and FrodoKEM and Classic McEliece, which the registry does not list,
  count too. Table attributions were checked against the PDF: MQV and
  ElGamal are not in Table 2.2 and are gone from the filters, DSA is cited
  from 5.3.2 (recommended only until 2029), AES-GCM-SIV is in Table 3.2
  but has no CycloneDX mode value, which the row says. The curve-order
  pattern no longer matches a bit length inside an OID. Verdict vocabulary
  left the labels and descriptions of all four crypto presets, and a test
  keeps it out.
- The EU PQC roadmap preset quotes the roadmap's third milestone as "as
  many systems as feasible by the end of 2035" and drops the row that every
  schema-valid BOM satisfied (asset kind stated; the schema lint reports a
  missing one); the PCI preset drops its equally tautological "protocols
  listed as assets" row. The DORA preset attributes the renewal duty to
  Article 7(5), the register to 7(4). The FDA preset lists every property
  name it reads. The Automotive preset no longer claims SPDX 2.x cannot
  express an SBOM type, only that it has no dedicated field.
- `certificateSignature` counts a related asset typed `algorithm` when it
  points at a signature primitive; `values` on `crypto-coverage` compare
  case-insensitively, like the filters. The validator rejects
  `informational` on `crypto-coverage`, crypto filters on
  `package-coverage` and package modifiers on `crypto-coverage` instead of
  dropping them silently.
- The quality report and its Markdown export list crypto-asset meters
  under their own heading with the number of cryptographic assets, mark
  informational document facts as such, and count meters with nothing in
  scope.
- CSAF: a product identified by a purl and file hashes, or by hashes alone,
  was filed once per key, so one statement counted as a superseded
  duplicate and the match was attributed to the wrong key. One candidate is
  now filed under every key; a finding names the first of purl, CPE, hash.
- CSAF: a remediation or flag without `product_ids` and `group_ids` was
  applied to every product of the vulnerability, including the ones marked
  not affected. The standard makes that a violation (mandatory tests 6.1.29
  and 6.1.32); it is now reported as `CSAF_SCHEMA_UNTARGETED_REMEDIATION`
  or `CSAF_SCHEMA_UNTARGETED_FLAG` and applied to nobody. Threats without
  a target still describe the vulnerability for every product.
- CSAF: `CSAF_SCHEMA_UNDEFINED_PRODUCT_ID` reported relationship products
  that the tree defines but that do not resolve to an identifier, and
  missed the product_groups and relationship references 6.1.1 names.
- CSAF: the TLP chip expected `TLP:RED`-style labels; the standard's labels
  are `RED`, `AMBER`, `GREEN`, `WHITE` (and `AMBER+STRICT`, `CLEAR` in 2.1).
  The demo advisory and fixtures carried the invalid spelling.
- CSAF: documents are keyed by publisher namespace plus tracking id, the
  globally unique form the standard defines; the tracking id stays
  visible.
- CSAF: a product tree nested thousands of levels deep exhausted the stack
  and lost the whole drop; the walks are bounded now, and a parser failure
  on one advisory no longer aborts the batch.
- CSAF: dropping a folder of advisories recomputed the overlay and raised a
  toast once per file; a batch now commits once with one summary.
- TR-03191 measurement: clauses with nothing to apply to (no
  vulnerabilities, no referenced products) read as not applicable instead
  of failed; `recommended` counts as a fixing version; the incident-response
  profile is accepted; the version-range count is a fact without a verdict;
  product hashes resolve through relationships like the matcher does.
- Hash matching applies to packages only: a product hash names a delivered
  artifact, and a file element with the same bytes must not carry the
  statement. Coverage keeps classifying by purl and CPE.
- CycloneDX XML: `certificationLevel`, `certificateState` and `cryptoRef`
  with a single occurrence, certificate and key `fingerprint`, component
  `authors` and dependencies nested deeper than one level were lost or
  misread; all map like their JSON twins now.
- CycloneDX: a malformed percent-escape in a BOM-Link fragment refused the
  whole document; it now stays verbatim.
- CycloneDX: `CDX_SCHEMA_CRYPTO_MISSING_ASSET_TYPE` fired for a
  cryptographic-asset component without any cryptoProperties, which the
  schema allows; that case is a parser note now, the finding stays for a
  cryptoProperties block without the required assetType. A family the
  registry lists but the 1.7 JSON-schema enum lacks is named as such.
- SPDX 3: `SPDX3_SCHEMA_BAD_LICENSE_EXPRESSION` rejected the lower-case
  operators and `AdditionRef-` additions the 3.0.1 grammar allows; mapped
  expressions now carry upper-case operators like the 2.x form.
- SPDX 2: `LicenseRef-` definitions compare case-insensitively (Annex D.2),
  and SPDX License List identifiers are matched case-insensitively wherever
  the profiles and the Licenses view check them.
- Advisory links: only http(s) URLs from a CSAF remediation become links.
- Licenses view: the click-through matched the effective licence only,
  so it could show fewer packages than the row counted; it now filters by
  identifier across both licence fields, clears other facets first, and
  the identifier chips are visible. The view filters by the search box and
  names the SPDX License List version it used.
- An advisory that loaded with a spec finding was listed as "(not loaded)"
  in the diagnostics drawer.
- A BOM whose XML nesting exceeded 64 levels was refused where the JSON
  twin degraded; the XML reader now allows 160 levels, so nested assemblies
  cap with `CDX_NESTING_CAPPED` like JSON.

### Changed
- The generated SPDX License List and Cryptography Registry modules have
  npm scripts (`generate:license-ids`, `generate:crypto-registry`), pinned
  source packages, and a CI check that the committed output is current.

## [0.29.0] - 2026-09-25

### Added
- **Profile schema v5.** A `purposes` filter on package coverage scopes a
  meter to components of a purpose (MODEL, DATA, LIBRARY, ...), with the
  total counting only what is in scope, and a `description` package field.
  Fail-closed below v5, because an older engine would drop the filter and
  measure every package where the author meant a subset.
- **G7 SBOM for AI preset** (schema v5): the machine-checkable elements of
  *Software Bill of Materials for AI: Minimum Elements* (G7 Cybersecurity
  Working Group, 12 May 2026; BSI, ACN, ANSSI, CSE, CISA, NCSC and NCO with
  the EU Commission). 17 of the 50 elements measured, 6 by construction, 27
  listed for manual review; model and dataset meters run only over their own
  components. The paper calls its elements not mandatory, and the report
  does not turn them into a verdict.
- SPDX 3 `ai_AIPackage` and `dataset_DatasetPackage` map as packages with
  purpose MODEL and DATA (their profile fields stay raw). CycloneDX
  `manufacturer`, `authors` and `author` fill the originator, which the
  CISA 2026 and G7 producer meters read.
- **CSAF advisories, measured against BSI TR-03191.** Every CSAF document
  shows the clauses of TR-03191 a file can show (CVE and CVSS per
  vulnerability, Security Advisory or VEX profile, fixing versions next to
  affected ones, TLP label, vendor/product_name/product_version tree,
  enumerated versions, product hashes, current_release_date with revision
  history) as facts with clause numbers, never as a verdict. Products
  identified by file hashes now match the loaded elements by checksum,
  remediations stay structured (category, link, date, restart requirement),
  `product_groups` resolve, the profile, title, TLP and tracking status are
  read, and the base and informational profiles load as documents without
  statements. A CSAF folder can be opened before any SBOM: the loaded
  advisories are listed with their measurement until an inventory arrives.
  Five `CSAF_SCHEMA_*` spec findings cover the mandatory pieces the reader
  relies on, including product ids a vulnerability references but the tree
  never defines (mandatory test 6.1.1).
- **CBOM.** CycloneDX `cryptoProperties` (1.6 and 1.7) map into a crypto
  extension on the element: algorithm family, primitive, parameter set,
  curve, mode, execution environment, security levels; certificate subject,
  issuer, validity, state, fingerprint; key material type, state, size,
  expiration and storage mechanism; protocol type, version and cipher
  suites; and every related-asset reference in one list. The XML
  serialization maps to the same shape. `dependencies[].provides` becomes
  a PROVIDES relationship. The element detail shows it all, with links to
  the related assets.
- **Five CBOM lint rules** against the CycloneDX vocabularies and the
  [Cryptography Registry](https://cyclonedx.org/registry/cryptography/),
  vendored as names only (98 families, 246 curves, Apache-2.0): missing
  asset type, values outside a closed vocabulary, unknown family, unknown
  curve (with the registry spelling when a bare name resolves), and the
  1.6 fields 1.7 deprecated when they appear in a 1.7 or later BOM.
- **`crypto-coverage` check type** (schema v5) and four CBOM presets:
  *EU PQC roadmap: cryptographic inventory*, *DORA RTS Article 7(4):
  certificate register*, *PCI DSS 12.3.3: cipher suite and protocol
  inventory*, and *BSI TR-02102-1 (2026-01): recommended parameters*, whose
  rows cite the TR's tables (RSA and DH moduli of at least 3000 bits, EC
  orders of at least 250 bits and the brainpool curves, FrodoKEM, Classic
  McEliece and ML-KEM parameter sets, AES key lengths and modes, SHA-2 and
  SHA-3 output lengths, ML-DSA and SLH-DSA sets) and quote its horizons
  (sole classical key agreement until the end of 2031, classical signatures
  until the end of 2035). Every check counts what the BOM states; a match is
  not a security verdict and an unmatched asset is not thereby insecure.

### Fixed
- A CSAF annotation aimed only at `group_ids` used to apply to every product
  of the vulnerability; it now applies to the group's members, and an
  unknown group to nobody.

### Changed
- A coverage meter with nothing in scope reads "none in scope" instead of
  "0/0 · 100%", in the report and in the Markdown export.

## [0.28.1] - 2026-09-25

### Changed
- The extension's store listing caught up with 0.28.0: CycloneDX as JSON or
  XML, the three sector presets, the licence inventory, and the licence
  identifier check against the SPDX License List. No code change.

## [0.28.0] - 2026-09-25

### Added
- **CycloneDX XML.** A small built-in XML reader (no dependency; document
  type declarations refused, so no entity expansion and no external
  references) turns a CycloneDX XML BOM into the JSON shape the existing
  mapper reads, so the spec lint covers both serializations. The spec
  version comes from the schema namespace. Parity is pinned by test: the XML
  and JSON twins of one BOM produce the same document. Every accept list
  takes `*.cdx.xml` / `*.bom.xml`; the extension's folder glob, which knew
  only SPDX, now matches its custom-editor selector (CycloneDX JSON was
  missing there too).
- **Profile schema v4.** New package fields `fileName`, `supportLevel`,
  `validUntil`, `licenseDeclared`, `licenseConcluded`, `properties`; new
  document fields `sbomType`, `describes`, `externalDocumentRefs`; an
  `informational` flag that lets a boolean check report without gating;
  and `licenseIds` / `allowDeprecated` on licence coverage, backed by a
  generated list of SPDX License List identifiers (ids and deprecation
  flags only, no texts, no obligations). All fail-closed below v4. The
  parsers now populate the new fields where the formats carry them (SPDX
  2.3 packageFileName / ValidUntilDate, SPDX 3.0.1 supportLevel /
  validUntilTime / sbomType / packageUrl, CycloneDX properties and
  lifecycles).
- **Three presets on v4:** *OpenChain Automotive SBOM v1.1* (the thirteen
  mandatory fields as meters; the requirement is contractual), *FDA 524B
  cybersecurity (02/2026)* (NTIA baseline plus level of support and
  end-of-support date, with the three field conventions it reads named),
  and *BSI TR-03183-2 licence fields (6.1)* (distribution licence gated at
  100 % as SPDX identifier or expression with the ScanCode LicenseRef
  fallback, effective licence as a meter, TR format baseline leading).
  None of them states conformance.
- **Licenses view.** Every licence identifier the loaded documents name,
  aggregated across the cascade: declared and concluded counts, packages
  and documents per identifier, and whether the id is on the SPDX License
  List, deprecated there, a `LicenseRef-`, or not on the list. Click an
  identifier to see its packages in the inventory; export as CSV or
  Markdown. Identifier facts and counts only: nothing here says what a
  licence obliges or whether two are compatible.
- **Three licence lint rules.** `SPDX2_SCHEMA_LICENSEREF_UNDEFINED` for a
  `LicenseRef-` used in an expression but never defined in the document's
  other licensing information (section 10; the tag-value parser now records
  `LicenseID` blocks for this), `SPDX3_SCHEMA_BAD_LICENSE_EXPRESSION` for a
  `LicenseExpression` element whose expression does not parse, and
  `CDX_SCHEMA_BAD_ACKNOWLEDGEMENT` for a licence acknowledgement outside the
  1.6 vocabulary. Grammar and definitions only; identifier validity stays a
  profile question.

### Fixed
- SPDX 3 licence targets were mapped to whatever the licence node carried,
  including the full licence text of a `CustomLicense`, which then read as
  an unparseable expression everywhere. Custom licences now map to the
  `LicenseRef-` form SPDX 2 uses, listed licences to their id, and the
  3.0.1 `NoAssertionLicense` / `NoneLicense` individuals to `NOASSERTION` /
  `NONE`. Those well-known spdx.org IRIs also no longer count as dangling
  relationship ends.
- CycloneDX 1.6 `acknowledgement` was read with a misspelling and at the
  wrong level, so real BOMs never populated the concluded licence.
- SPDX 3 `software_packageUrl` was not read; the purl came only from
  `externalIdentifier`.
- `documentQuality` counted a `NONE` supplier while the profile engine did
  not; both now treat it as absent, and the parity test covers it.

### Security
- Dev-dependency advisories cleared before tagging, so the blocking OSV gate
  stays green on the first run: fast-uri 3.1.8, js-yaml 4.3.2, qs 6.16.0,
  vitest 4.1.11, browserslist 4.29.1, baseline-browser-mapping 2.11.26. All
  build-time only; nothing shipped in the app or the extensions carried them.
  Verified with osv-scanner 2.4.0 locally: no issues found.

## [0.27.1] - 2026-08-20

### Security
- **js-yaml 4.3.1, nanoid 3.3.18** (GHSA-5p4m-2wfm-xmqj 7.5, GHSA-2v37-7h3g-55p8
  8.2). Both are transitive build-time dependencies: js-yaml arrives through
  vsce and secretlint, nanoid through vite and postcss. Nothing shipped in the
  app or the extensions carried them. `npm update` moved both, so no `overrides`
  entry was needed.
- These landed between lockfile refreshes, which is the pattern v0.27.0 set out
  to close, and they show why the fix in it was the right one: both are
  transitive, so OSV alerting would not have raised them either way. The weekly
  `lockFileMaintenance` run is the mechanism that catches this class, and it
  had not yet run when v0.27.0 was tagged.

## [0.27.0] - 2026-08-20

### Added
- **CISA 2026 minimum elements** as a selectable builtin profile. The
  *2026 Minimum Elements for a Software Bill of Materials* (CISA, NSA, FBI
  and 16 international partners including the BSI, 29 July 2026) updates and
  replaces the 2021 NTIA minimum elements. Nine checks cover eleven of the
  seventeen data fields in Appendix A. Component producer is read from the
  SPDX `originator` field rather than `supplier`, following the document's
  own reason for the rename; hash value and hash algorithm are one check.
  No format baseline, since the 2026 elements set no version floor. What the
  engine cannot read (author signature, generation context, SBOM version,
  tool version on its own) is named in the profile description.

### Changed
- The default quality report is now labelled **NTIA minimum elements (2021)**
  and carries a description pointing at its successor. The checks are
  unchanged, so existing reports keep their results.
- **Every profile report now names and links its requirement source.** Profiles
  gained an optional `specUrl`, and the report shows the profile description
  under *What this profile checks* while the Markdown export carries it as a
  blockquote. Until now the descriptions, which is where each preset states
  what it approximates and what it cannot check, existed only in the source
  file: `docs/compliance-profiles.md` promised that exported reports carry
  that caveat, and they did not.
- **Renovate: the alerting was inert on this platform.** `vulnerabilityAlerts`
  is declared `supportedPlatforms: ['github']` by Renovate and reads
  Dependabot alerts, which are off on the mirror by design, so the block never
  fired. `osvVulnerabilityAlerts` is now enabled as the platform-independent
  source. Because OSV alerts cover direct dependencies only while every
  advisory that broke a release was transitive, weekly `lockFileMaintenance`
  also got `prConcurrentLimit: 0` so the refresh cannot be starved by open
  update MRs. `docs/ci-security.md` said "monthly" in one place and "weekly"
  in another; both now say what the config does.
- SBOM Lens extension: README and marketplace keywords name the CISA 2026 and
  BSI TR-03183-2 presets, not just NTIA.

## [0.26.4] - 2026-08-04

### Security
- **brace-expansion 5.0.9, fast-uri 3.1.5, undici 7.29.0** (GHSA-rgw5-rvv9-x895,
  GHSA-7p8r-x3mc-p8w7 and five undici advisories; 7.5 down to 4.2). Build-time
  dependencies only; nothing shipped in the app or the extensions carried them.
  Every fix was already inside a declared range, so the lockfile just had to be
  moved. Feature-identical to 0.26.3.

### Changed
- **Renovate refreshes the lockfile weekly instead of monthly**, and security
  fixes are no longer held for a group slot. Three releases in a row failed the
  gate on advisories published between refreshes, each time on a fix that was
  already reachable. A few more merge requests are cheaper than a gate that
  keeps firing on a stale lockfile. Reasoning in
  [docs/ci-security.md](docs/ci-security.md).

## [0.26.3] - 2026-07-23

### Fixed
- **Both extension listings now link to a tracker that exists.** Neither
  manifest declared `bugs`, so Open VSX and the VS Marketplace derived
  "Support" from `repository` and pointed at the GitLab monorepo's issue
  list, where issues are switched off on the public mirror, so every
  support link answered 404. Both now name the GitHub tracker explicitly,
  and OCM Lens points at its own product repository rather than the one
  named after the other product. The READMEs say the same thing, so the
  listing body and the metadata agree.
- `repository` deliberately keeps pointing at the monorepo in both
  manifests: that is where the code actually is, and a viewer built to
  check supply-chain provenance should not put a repository into its own
  SBOM that does not contain its source.

## [0.26.2] - 2026-07-23

### Changed
- **Deep links are documented.** The `?url=` feature shipped in 0.26.0 with
  nothing in the README: a shareable-link feature nobody could discover, when
  discoverability was the whole reason to build it. The loading table now lists
  it, and the rules it enforces (http(s) only, eight documents, no stored
  tokens) are stated where a reader looks for them, along with the reason
  private address ranges stay allowed and a warning not to share a
  token-carrying URL as a deep link.
- **The `overrides` entries carry a reason and an exit condition.**
  [docs/ci-security.md](docs/ci-security.md) explains when to reach for an
  override at all, why each of the two exists, and what has to happen before it
  can go. Two hard-won notes ride along: the entry alone does not move the
  lockfile (`npm update` does), and a major jump through the build toolchain has
  to be exercised through its consumers, not just through the test suite.
  Renovate now raises override bumps as their own merge request instead of
  burying them in a grouped devDependency PR, so a stale entry becomes visible.

## [0.26.1] - 2026-07-23

### Security
- **postcss to 8.5.25 and brace-expansion to 5.0.8** (GHSA-r28c-9q8g-f849 and
  GHSA-mh99-v99m-4gvg, both CVSS 7.5). Build-time dependencies only, pulled
  transitively through vite and through eslint / vite-plugin-pwa; nothing
  shipped in the app or the extensions was affected. Both advisories were
  published after the 0.26.0 pipeline started, so the blocking osv-scanner
  gate caught them on the very next run. brace-expansion needed an
  `overrides` entry because the deep `minimatch@5` chain declares `^2.0.1`
  and cannot reach the fix on its own; the package ships CJS alongside ESM,
  and the PWA build, eslint and the full suite were re-run to prove the major
  jump holds. Feature-identical to 0.26.0.

## [0.26.0] - 2026-07-23

### Added
- **`?url=` deep links.** A README, a release note or a registry page can link
  to "this SBOM, rendered" instead of "download this file, then find a
  viewer": `https://sbom-lens.everbright-it.de/?url=<sbom-url>`, repeatable so
  a whole cascade travels in one link. Only http(s) reaches a fetch, at most
  eight documents per link, and stored access tokens are never attached: a
  link someone sent must not spend the recipient's credentials. When a source
  answers 401/403 the From-URL dialog opens prefilled instead.
- **[OCM Lens] Pinned signature keys verify documents automatically.** Public
  keys (or certificates, used for their key) the user decides to trust live in
  prefs; a component version whose signature verifies against a pinned key
  shows its green chip without any manual paste.
- **[OCM Lens] Multi-GB deliveries open in the extension too.** The webview
  streams large local `.ctf` and component archives in chunks instead of the
  extension host buffering them whole: the streaming path the browser has had
  since 0.16.0, now on both surfaces. This closes the chunk-bridge item left
  open in 0.18.1.
- **[OCM Lens] Compare two registry versions in one step.** Pick two versions
  of a component and the diff opens directly, without materialising both
  deliveries by hand first.

## [0.25.1] - 2026-07-23

### Changed
- **Both extension listings describe what they actually do.** The READMEs are
  the marketplace product pages, and neither mentioned spec findings; SBOM
  Lens also still told users to right-click `.spdx` files only, although the
  manifest has offered `.cdx.json` and `.bom.json` since 0.24.0. Both now name
  the feature, and SBOM Lens states the boundary next to its other non-goals:
  license expressions are checked for grammar, not against the license list.

## [0.25.0] - 2026-07-23

### Added
- **Tag-value documents are checked too.** The spec lint ran on JSON and YAML
  only, so a `.spdx` file simply showed no findings, which reads exactly like
  "this document is fine" rather than "nobody looked". The shipped demo
  cascade is tag-value, so the feature was invisible where most people meet it
  first. The serialization-independent rules now run on the parser's
  intermediates; checksums and external document references stay with the
  parser there, which reports them with a line number.

### Changed
- **One finding per rule, at a bounded cost.** Findings are collected through
  a tally that counts everything and names the first three, instead of an
  array that grew with the number of offenders: a 50k-package SBOM violating
  one rule everywhere now costs 13 MB instead of 30 to produce the same
  sentence. Package and file passes share one tally per rule, so a rule no
  longer emits two rows for one document.
- **The `isSpecFinding` contract is written down**, in the function, in the
  barrel, and in [docs/spec-findings.md](docs/spec-findings.md): the exported
  helper and the `_SCHEMA_` code convention are public surface the CLI
  consumes, and a test pins the partition over every code the fixtures emit.

### Fixed
- **The bundled example cascade no longer violates SPDX 2.3.** The generator
  pasted package names into SPDXIDs while sanitizing only `+`, so an Alpine
  name like `ssl_client` produced an identifier the idstring grammar forbids;
  two packages also carried a `primaryPackagePurpose` of `DATABASE`, which is
  not in the vocabulary. Found by the tag-value lint above on our own demo,
  which is the point of the feature. A test now keeps the examples clean.

## [0.24.1] - 2026-07-23

### Security
- **fast-uri raised to 3.1.4** (GHSA-v2hh-gcrm-f6hx, CVSS 7.5). A build-time
  dependency only, pulled transitively through ajv by vite-plugin-pwa and
  @vscode/vsce; nothing shipped in the app or the extensions was affected.
  The blocking osv-scanner gate stopped the 0.24.0 pipeline before any
  artifact was published, which is what the gate is for. An `overrides`
  entry keeps 3.1.4 as the floor. Feature-identical to 0.24.0.

## [0.24.0] - 2026-07-23

### Added
- **Spec findings: documents are checked against their own specification.**
  Beyond "can I read this?", the viewer now reports what a consumer
  downstream would trip over: a relationship type outside the SPDX
  vocabulary, a digest whose length cannot match its algorithm, a license
  expression that does not parse, an identifier off its grammar, an SPDX 3
  element without creationInfo, a relationship end pointing at an id that
  is neither in the graph nor imported, a duplicate CycloneDX bom-ref.
  28 rules across SPDX 2.x (13), SPDX 3.0.x (7) and CycloneDX 1.x (8),
  next to the 9 OCM descriptor rules that already existed. Every finding
  is a warning: nothing here can stop a document from loading.
- **Spec findings and parser notes are told apart in the UI.** The document
  detail shows them as separate rows, each linking into the diagnostics
  drawer pre-filtered to what it counted. The drawer gains a "Spec
  findings only" toggle and tags spec rows. `isSpecFinding()` is exported
  from the core package.
- **License expressions are checked for grammar** (operators, parentheses,
  `LicenseRef-` shape), deliberately without matching identifiers against
  the SPDX license list: no list is vendored and rating licenses stays a
  non-goal. [docs/spec-findings.md](docs/spec-findings.md) states the
  boundary and points at [spdx/tools-java](https://github.com/spdx/tools-java)
  for authoritative conformance verification.
- **The VS Code extension opens CycloneDX files.** `*.cdx.json` and
  `*.bom.json` join the custom-editor selectors; the core has read
  CycloneDX since 0.23.0, but the manifest never offered it. Description
  and marketplace keywords say so now too.

## [0.23.1] - 2026-07-19

### Fixed
- **BOM-Link fragments now address elements.** bom-refs become element ids
  verbatim (the SPDX 3.x IRI precedent) instead of a sanitized
  `SPDXRef-` form, so a fragment like `#jwt-lib` finds the element it names
  in the linked BOM. Before, the tree silently fell back to the linked
  BOM's root when a fragment pointed at a non-root element: plausible but
  wrong nesting. A test now pins the invariant.
- **BOM-Link URNs match case-insensitively** (namespace and link are both
  lowercased): mixed-case serial numbers no longer silently fail to
  resolve.
- A component `cpe` that is neither a 2.3 formatted string nor a 2.2 URI is
  labelled `cpe` instead of being mislabelled `cpe22Type`; a digit-string
  BOM `version` ("2") is honoured instead of defaulting to 1.

### Changed
- The parser's deliberate readings are now stated in code and docs: the
  AND-join over CycloneDX license lists, CONTAINS as a tree rendering of
  the component inventory, the uncapped breadth, and the tolerant reading
  of YAML-serialized BOMs (README limits).

## [0.23.0] - 2026-07-19

### Added
- **[SBOM Lens] CycloneDX 1.x documents load.** JSON BOMs open next to
  SPDX: components (including nested assemblies) with purl and CPE
  identity, suppliers, hashes, licenses (declared/concluded via
  acknowledgment), dependencies as DEPENDS_ON, and the full component node
  in the source view. **BOM-Links cascade**: a reference of type `bom`
  (`urn:cdx:<serial>/<version>#<bom-ref>`) becomes an external document
  reference and resolves through the same namespace matcher SPDX cascades
  use, with actionable placeholders for unresolved links (BOM-Links carry
  no document hash, so checksum resolution honestly does not apply). The
  CPE lands as a SECURITY reference, so VEX/CSAF statements match CDX
  inventories immediately. Out of scope, stated plainly: services,
  compositions, embedded VEX data, XML. The demo catalog gained a
  CycloneDX pair wired by BOM-Link.
- **BSI profile covers both format lines.** The v3 `requires` precondition
  accepts a list of baselines (`spdx-3`, `cdx-1.6`); the BSI preset now
  passes CycloneDX 1.6+ and fails 1.5, exactly as it already did for SPDX
  3.x versus 2.x. Fail-closed as before: older engines reject the list
  outright instead of under-checking.

## [0.22.0] - 2026-07-19

### Added
- **CPE matching for the VEX overlay, both products.** Statements that
  identify a product by CPE (the common case in BSI-CERT advisories) now
  match the inventory through the SECURITY `cpe22Type`/`cpe23Type` external
  references, alongside purl. CPE 2.3 formatted strings and 2.2 URIs
  normalise onto one key (case-folded, unescaped); the purl version rule
  carries over (exact version or versionless wildcard), and a wildcarded
  vendor/product never matches. CSAF CPE-only products and OpenVEX
  `identifiers.cpe23`/`.cpe22` become matchable; coverage counts CPE-only
  packages as matchable. See [docs/vex.md](docs/vex.md).

### Changed
- **Norm scoring points at sbomqs.** The BSI preset deliberately stays a
  viewer-side approximation; the compliance docs now recommend sbomqs for
  standards scores in CI and position profiles as the custom-rules,
  cascade-aware complement.

## [0.21.1] - 2026-07-18

### Fixed
- **SPDX 3.x cascades no longer show "(missing element)".** An element's
  global id is `documentId#spdxId`, decoded on the last `#`, which broke for
  SPDX 3.x, whose element ids are full IRIs carrying their own `#fragment`.
  The described root of a 3.x document then resolved to nothing and rendered
  as a missing element. Decoding now splits on the first `#` (a document
  namespace never carries a fragment), so 3.x roots resolve correctly.

## [0.21.0] - 2026-07-18

### Added
- **CSAF 2.0 as a second VEX source, both products.** Load a CSAF 2.0
  advisory (the BSI exchange format) next to your SBOMs, alongside OpenVEX.
  The product tree (full product names, a recursive branch tree, and
  relationships) is resolved to package URLs, the four `product_status`
  buckets map onto the VEX statuses, and `flags`/`remediations`/`threats`/
  notes fill justification/action/impact/description. Both formats share one
  overlay and the same time rule; each loaded document is tagged OpenVEX or
  CSAF. Matching stays purl-based for now: CPE-only products are reported,
  not matched. See [docs/vex.md](docs/vex.md).
- **Delivery acceptance: verify delivered files against the SBOM.** *Open >
  Check delivery...* hashes the files you were actually delivered and compares
  them, path by path, to the SBOM's file checksums: match, mismatch
  (tampered or corrupt), missing, or unverifiable, plus extras the SBOM
  never mentioned. Hashing runs in the worker; the delivered bytes never
  reach the UI thread. The SPDX-side counterpart to OCM Lens's blob-digest
  check. See [docs/acceptance.md](docs/acceptance.md).
- **One-click demos for every feature.** The demo catalog gained a delivery
  acceptance run (a file-level SBOM plus a delivery that hits all four
  verdicts), an SPDX 3.0.1 cascade, and, in OCM Lens, a signed component
  descriptor with its public key. A catalog source can now carry an optional
  `delivery` list of files to check against the SBOM it loads.

## [0.18.2] - 2026-07-17

### Added
- **VS Code Marketplace publishing in CI.** `publish-vsce-sbomlens` and
  `publish-vsce-ocmlens` mirror the Open VSX jobs: manual, on a tag, token
  from the masked and protected `VSCE_TOKEN` variable which vsce reads as
  `VSCE_PAT` from the environment, plus a pre-flight `verify-pat` and the
  same tag-versus-manifest guard. No `--skip-duplicate`: a republished
  version fails loudly rather than looking like a success that did nothing.
  The jobs cannot run until the `everbright-it` publisher exists; the manage
  portal's web upload publishes without any token and stays documented as an
  equal option, because an Azure DevOps PAT now requires an organization and
  a new organization requires an active Azure subscription.

## [0.20.1] - 2026-07-17

### Added
- **VEX API, verify-ready.** `vexCoverage()` classifies the package
  inventory as covered / uncovered (matchable purl, no statement) /
  unmatchable (no usable purl): one shared classification for the UI
  and report consumers. Findings carry `sourceFile` next to `source` as
  an unambiguous join key back to the VEX document, plus
  `supersededCount` for statements the time rule discarded. The
  hand-over order of VEX documents is documented as part of the
  matching contract and pinned by a determinism test.

### Fixed
- **purl matching: unencoded scopes.** A versionless purl with an
  unencoded scope (`pkg:npm/@angular/core`) no longer mis-splits at the
  scope's `@`; the wildcard form now matches, and encoded/unencoded
  spellings of the same package produce the same match key.
- **Faster drops.** The ingest sniff pre-screens VEX candidates with a
  raw byte scan instead of text-decoding every dropped file up to 4 MB
  on the UI thread; ordinary SBOM drops are never decoded just to be
  ruled out.
- **[SBOM Lens] SPDX 3.x import grouping** backfills the defining
  document's checksum when a later import entry carries the hash the
  first one lacked.
- docs/vex.md states plainly that re-loading a VEX document with the
  same `@id` replaces it (and what that means for advisories that
  share an id).

## [0.20.0] - 2026-07-17

### Added
- **[SBOM Lens] SPDX 3.x cascades: imports resolve.** A 3.x document's
  `import` entries (ExternalMap) now become external document
  references, grouped by the defining document's IRI, and relationship
  ends pointing at imported element IRIs become external references.
  The existing cascade resolution takes it from there: load both
  documents and they link up (the IRI before the fragment doubles as
  the target document's namespace), with SHA1 `verifiedUsing` hashes
  feeding the checksum resolver and other hash algorithms displayed as
  the expected value. Unresolved imports appear as the same actionable
  placeholders 2.x references get.
- **[SBOM Lens] Curated SPDX 3.0.1 field tooltips.** 3.x documents no
  longer render without field info: a hand-curated documentation set
  speaks the 3.0.1 vocabulary (packageVersion, suppliedBy,
  verifiedUsing, primaryPurpose, ...) and deep-links every field into
  the 3.0.1 model specification pages. Where the viewer folds 3.x
  structure into a 2.x-shaped field (license relationships, creators),
  the tooltip says so. The 2.3 texts stay exactly as they were for 2.x
  documents.

## [0.19.0] - 2026-07-17

### Added
- **VEX overlay (OpenVEX), both products.** Load an OpenVEX document
  next to your SBOMs (or deliveries) and the viewer shows what the
  supplier communicates about known vulnerabilities. Statements match the inventory by
  package URL (type/namespace case-folded, name and version exact,
  qualifiers ignored; versionless purls cover every version;
  subcomponent matches are labeled). Each matched package gets a
  *Vulnerability communication* section with status, justification,
  impact and action statements; the Inventory grows a VEX column with
  status filter chips, and CSV/JSON exports carry the findings. Several
  VEX documents merge by the OpenVEX time rule (newest statement per
  vulnerability and package wins), re-loading the same `@id` replaces
  it, and the overlay recomputes live as documents come and go. It is
  a communication channel, not a scanner: no CVE-database lookup, no
  version ranges, and malformed statements are skipped with
  diagnostics instead of guessed. The demo cascade ships a synthetic
  advisory so *Load example* shows the whole flow. CSAF 2.0 is a
  planned follow-up. See docs/vex.md.

## [0.18.1] - 2026-07-17

### Fixed
- **Release hygiene.** The v0.18.0 tag never produced release artifacts:
  its commit accidentally included unrelated work-in-progress files that
  failed CI everywhere. This release supersedes it with an identical
  feature set; the dead tag remains without a release.

### Added
- **[OCM Lens] Registry browsing in the VS Code extension.** Pull a
  component version straight from an OCI registry and browse it like a
  local delivery. *OCM Lens: Open component version from registry...*
  asks for registry, component, and version (from the registry's tags);
  unresolved component references gain a *Fetch from registry* button
  prefilled from the descriptor's repository contexts. The extension
  host runs the standard bearer-token flow (anonymous for public
  registries; per-host `user:token` credentials via *OCM Lens: Set
  registry credential*, kept in VS Code secret storage) and packs the
  version's manifest and layers into the same CTF shape `ocm transfer`
  writes, so SBOM extraction, digest verdicts, and signature
  verification work unchanged. Layers over 50 MB (or past a 256 MB
  total) are skipped and reported; the descriptor always arrives.
  Version tags map OCM build metadata both ways (`1.0.0+7` as
  `1.0.0.build-7`).
- **[OCM Lens] Deep link.** External tools can open a delivery in the
  extension via
  `vscode://everbright-it.ocmlens/open?path=/absolute/path/to/delivery.ctf`.

## [0.17.0] - 2026-07-17

### Added
- **[SBOM Lens] Profiles can require a format baseline.** Compliance
  profile schema `sbomlens-profile/v3` adds a profile-level `requires`
  precondition (`{ "spec": "spdx-3" }`) that evaluates as a leading
  **gated** check. The builtin BSI TR-03183-2 preset uses it: the TR
  accepts only SPDX 3.0.1+ (or CycloneDX 1.6+) as formats, and an SPDX
  2.x document now visibly fails "Format baseline: SPDX 3.0.1 or later"
  in the report and the export instead of rendering all-green with the
  caveat buried in the description. Fail-closed like schema v2: an
  older engine rejects a `requires` profile outright rather than
  silently under-checking; v3 includes v2's `algorithms` modifier.

### Fixed
- **[OCM Lens] Streaming walker hardening.** GNU-longname/PAX header
  payloads are capped at 1 MB: their size field is attacker-controlled,
  and the streaming path would have materialized gigabytes for a "file
  name". And near the 2 GiB gunzip cap a failed output allocation now
  reports the honest "repack as plain .tar" error instead of "not a
  valid gzip stream".
- The GitHub link in the app footer and the docs now points at the
  renamed `EverBright-IT` organization.

## [0.16.0] - 2026-07-17

### Added
- **[OCM Lens] Multi-GB deliveries open.** Plain `.tar`/`.ctf` deliveries
  now stream from disk instead of being buffered whole: the walker reads
  the archive through the browser's file handle, materializes only the
  small entries that matter (descriptors, indexes, SBOMs), and indexes
  large artifact blobs by offset. A full release bundle with several
  components and multi-GB images opens in seconds; nested artifact sets
  stream through source windows the same way. Indexed blobs show
  *not inspected* instead of a preview, but their declared
  `genericBlobDigest/v1` sha256 is still verified for real, hashed
  incrementally off the archive in constant memory (per-blob cached;
  gzip-stored blobs keep the either-or rule and never produce a false
  mismatch). SBOM resources past the cap are fetched in full regardless:
  they are the point of this product.

### Fixed
- **[OCM Lens] Large bundles no longer lose components.** The old
  512 MB expanded cap silently dropped every tar entry after the limit,
  and in a multi-component CTF that tail is where the descriptors live.
  The cap is gone (entries were zero-copy views; it saved no memory), and
  the real decompression-bomb guard now sits where bytes actually
  materialize: gzip decompression is capped at 2 GiB with an honest
  "repack as plain .tar" error instead of an unbounded allocation.

## [0.15.0] - 2026-07-16

### Added
- **[SBOM Lens] SPDX 3.0.x documents load.** JSON-LD serializations of
  SPDX 3.0.x (the only SPDX line BSI TR-03183-2 v2.1.0 accepts) now parse
  into the same views as 2.x: packages and files with versions, suppliers,
  purposes, hashes, and external identifiers (purl, CPE); relationships with
  multi-target expansion; `hasDeclaredLicense`/`hasConcludedLicense`
  relationships folded into the license fields they represent; *describes*
  derived from the SpdxDocument's `rootElement`. Compliance profiles
  (NTIA, BSI) evaluate on 3.x documents unchanged. Elements from profiles
  beyond core/software (AI, dataset, build) are counted in a notice instead
  of being dropped silently. SPDX 2.x support is untouched; the 2.3 field
  tooltips stay off on 3.x documents rather than linking into the wrong
  spec.

## [0.14.0] - 2026-07-16

### Added
- **Diff sees content changes, not just version strings.** The Diff view now
  compares checksum fingerprints alongside versions: a package that ships
  the same version with different bytes (a rebuild, repack, or tampering)
  appears as changed with a *digest* chip, and the tooltip carries both
  fingerprints. Judged conservatively: digests are only compared when both
  sides actually declare checksums. Works for SPDX checksums and OCM digests
  alike; the Markdown export annotates "(content changed, same version)".
- **[OCM Lens] Structural lint for component descriptors.** Every descriptor
  is checked against the spec's structural rules, reported as warnings
  (`OCM_SCHEMA_*`): missing provider, names outside the spec pattern,
  non-semver versions, bad relations, typeless access nodes, incomplete
  digest triples, duplicate artifact identities, nameless labels, and
  unparseable timestamps. The document loads regardless; the lint shows what
  a stricter consumer would trip over.

### Fixed
- Same-named OCM artifacts that differ only in `extraIdentity` (e.g. one
  config per platform) no longer merge into one identity in the Conflicts
  and Diff views.

## [0.13.0] - 2026-07-16

### Added
- **[OCM Lens] Signature verification, client-side.** A signed component
  descriptor can now be verified in the browser: paste a public key (PEM) or
  a certificate in the Signatures section, and OCM Lens recomputes the
  descriptor's normalised digest and checks the RSA signature via
  `crypto.subtle`: no server, no upload. Supports `jsonNormalisation`
  v4alpha1/v3/v2, RSASSA-PSS and RSASSA-PKCS1-v1_5, SHA-256/512. It reports
  *valid*, *invalid* (distinguishing a bad signature from a changed
  descriptor), or *unverifiable* with a reason, and never guesses a verdict:
  an unknown normalisation, an unsupported algorithm, a non-canonicalisable
  descriptor, or a key that will not import all yield *unverifiable*.
  Verified end to end against the real `ocm` CLI (v0.9.0), including the
  maximum-salt-length PSS convention the CLI uses. Certificate chains and
  trust policy are out of scope: a certificate is used only for its public
  key, stated plainly in the dialog. See `docs/ocm.md`.

## [0.12.1] - 2026-07-16

Hardening release after an internal review of 0.12.0.

### Fixed
- **[OCM Lens] Digest verdicts are now strictly per resource.** Two
  artifacts pointing at the same blob but declaring different digests got
  the first artifact's verdict, so a tampered declaration next to a correct
  one could show *digest match*. Content inspection still caches per blob;
  the verdict is computed per artifact, proven by a test with one shared
  blob and two contradicting declarations.
- **[OCM Lens] localBlob sources are inspected too**, not only resources.
- **The BSI preset's contact check can no longer be satisfied by a tool
  version.** `Creator: Tool: npm@10.1` matched the email heuristic via its
  "@"; the pattern now requires the contact on a Person or Organization
  creator.
- The profile dropdown no longer renders blank when the active selection
  does not apply to the current document (a BSI selection on a component
  descriptor, a catalog profile not yet loaded): it shows the builtin the
  report actually falls back to.

### Changed
- **[OCM Lens] Compressed blobs accept stored OR uncompressed bytes for
  `genericBlobDigest/v1`** until the exact spelling is pinned against the
  ocm CLI. A sha256 match on either cannot be forged, while a wrong
  *mismatch* verdict would break trust for nothing.
- **[OCM Lens] Large-blob memory behavior in the parse worker**: text
  previews decode only the preview window instead of the whole blob, digest
  hashing no longer copies the bytes, and SBOM blobs are not gunzipped
  twice.

### Added
- **Profile schema `sbomlens-profile/v2`: the `algorithms` modifier.**
  Checksum coverage can now require specific hash algorithms
  (`"algorithms": ["SHA512"]`). A separate schema id on purpose: older
  engines ignore unknown keys and would silently evaluate such a profile as
  a weaker presence check; the v2 id makes them reject it outright. The BSI
  preset now enforces SHA-512 as the TR demands, and the store listing
  finally mentions the digest verification.

## [0.12.0] - 2026-07-16

### Added
- **[OCM Lens] Artifact content: what the delivery physically ships.** Every
  local blob in a loaded CTF or component archive is now inspected inside the
  parse worker, and its resource shows an "Artifact content" section: helm
  charts with their file list and Chart.yaml/values.yaml previews, OCI
  artifact sets with the manifest and a layer table, JSON/YAML/text blobs
  with exportable content, binaries with a hex head. Previews are hard-capped
  (64 KB text, 500 files); the raw bytes never leave the worker.
- **[OCM Lens] Blob digests are checked, not just displayed.** Resources
  declaring `genericBlobDigest/v1` or `ociArtifactDigest/v1` get their digest
  recomputed from the actual bytes: a green *digest match* or a red *digest
  mismatch* chip, plus an `OCM_DIGEST_MISMATCH` warning. Other normalisations
  stay honestly *unchecked* rather than risking a wrong verdict; component
  and reference digests remain display-only until signature verification
  lands. The demo delivery shows all three states.
- **Builtin compliance preset: BSI TR-03183-2 field coverage
  (approximation).** The Quality dropdown now offers the machine-checkable
  field requirements of BSI TR-03183 part 2 v2.1.0 (creator with contact,
  timestamp, per-component version/creator/licence/hash at 100%, dependency
  enumeration; purl/CPE informational). Deliberately labelled an
  approximation: the TR accepts only SPDX 3.0.1+ or CycloneDX 1.6+, so these
  checks measure data completeness on SPDX 2.x, not TR conformance; what the
  engine cannot check rides in the profile description and every exported
  report.

## [0.11.3] - 2026-07-16

### Added
- **Open VSX publishing runs in CI.** Every tag pipeline now offers a manual
  `publish-sbomlens` and `publish-ocmlens` job. Manual is the feature, not a
  shortcut: a published version is immutable, so tagging must never publish
  on its own, and the two products stay independently releasable. Each job
  verifies the token against the namespace first and refuses to publish when
  the tag and the manifest version disagree, because a mislabelled version
  cannot be corrected afterwards. Setup is one masked CI variable
  (`OVSX_TOKEN`), which `ovsx` reads from the environment so it never reaches
  a command line or a job log. See `apps/vscode/DEVELOPMENT.md`.

### Fixed
- The container image builds again, and 0.11.2 was the release that proved
  it: its docker job failed with `Cannot find module '@sbomlens/vscode-shell'`.
  The image ran the root typecheck across every workspace, so it depended on
  the VS Code extensions it does not ship, and a new workspace package was
  missing from the manifests layer. The same class of break cost a release
  before, so the image now typechecks and builds only the web app it serves.
  Linting, typechecking and testing every workspace stays with the `test`
  job, which runs on the same pipeline.

### Changed
- Plain punctuation across the READMEs, the store descriptions of both
  extensions, the docs, and this changelog.

## [0.11.2] - 2026-07-15

### Changed
- **[OCM Lens]** The store listing now matches SBOM Lens': a hero screenshot
  showing what the product actually does (a delivery as one tree, with the
  OCM identity and access spec of a real artifact), the Open VSX version
  badge, an install section, a pointer to the sibling extension, and links to
  the OCM mapping docs and the hosted app. It shipped as text-only: the one
  thing a store page is for is showing the thing.

## [0.11.1] - 2026-07-15

### Fixed
- **Both extensions now ship this changelog**, so the store renders it as its
  own tab. Without it, 0.11.0 would have removed OCM deliveries from SBOM
  Lens through a silent auto-update: the reason was documented everywhere
  except where users would look.
- **[OCM Lens]** The vsix carried its own source (`src/extension.ts`), build
  config (`tsconfig.json`, `esbuild.mjs`), a source map, and the SBOM flavor's
  demo catalog: the extension had no `.vscodeignore`, so nothing was excluded.
  It now ships the same allowlist as SBOM Lens (which in turn stops shipping
  the OCM favicon).
- **[OCM Lens]** Workspace profiles are documented: the extension reads
  `.ocmlens/profile.json` (SBOM Lens keeps `.sbomlens/profile.json`), so both
  products can live in one workspace with different rules. The feature
  existed since 0.11.0 but was mentioned nowhere.

## [0.11.0] - 2026-07-14

### Added
- **[OCM Lens]** The repository now ships a second branded product: OCM Lens,
  a delivery-first viewer for Open Component Model component versions, built
  from the same codebase as a web app (`vite --mode ocm`, built to `dist-ocm`, own
  PWA manifest/favicon) and a VS Code extension (`apps/vscode-ocm`, editor
  for `component-descriptor.yaml|yml|json` and `.ctf` archives: it takes
  `*.ctf` by default; SBOM Lens keeps it under "Open With..."). Branding,
  copy, pref/secret namespaces (`ocmlens.*`), catalog path
  (`ocmlens.catalog.json`), and the bundled example are flavor-switched in
  `apps/web/src/app/brand.ts`; a CI gate fails any build that leaks the
  sibling product's name. The VS Code shell (bridge, panel lifecycle,
  commands) moved to the shared workspace package
  `@sbomlens/vscode-shell`: both extensions are thin configs around it.
  OCM Lens carries its own accent color (indigo, against SBOM Lens' sky):
  the UI now styles every affordance with a flavor-swappable `accent-*` ramp
  (`src/index.css`) instead of a fixed hue, so the products are told apart at
  a glance. Semantic colors (added/warning/error) and the per-document
  palette are untouched; SBOM Lens renders exactly as before.
- **OCM-native details**: the mapper no longer drops component-descriptor
  data: labels (with `signing` badges), structured repository contexts,
  **signatures** (name, algorithm, digest triple, truncated value),
  access specs, artifact digests (hash / normalisation / value), reference
  digests, and `extraIdentity` all surface in dedicated detail sections;
  the component root's source view now shows the full component node. The
  field info tooltips are model-aware: OCM documents link into the OCM spec
  (hand-curated `OCM_DOCS`), SPDX documents keep their SPDX 2.3 links.
  Quality defaults per model: component descriptors get a new builtin
  **"OCM component essentials"** profile (version coverage gated, digests
  and access locations as informational meters) instead of NTIA framing.

### Changed
- **Separation of concerns: OCM belongs to OCM Lens.** SBOM Lens is an SPDX
  viewer again: no component descriptors, no delivery archives, no `.ctf` in
  its extension. The split is structural rather than cosmetic: the descriptor
  mapper, the tar reader, and the gzip path moved behind a
  `@sbomlens/core/ocm` subpath and are *registered*, not imported (the seam
  `registerYamlParser` already uses), so only OCM Lens wires them in. The SBOM
  Lens bundle carries none of that code, ~20 KB smaller, and a CI gate greps
  the built assets to prove it instead of asserting it. Dropping a descriptor
  into SBOM Lens now yields one honest diagnostic ("this is an OCM component
  descriptor, not an SPDX document"); the classifier stays model-aware, so it
  can say that without any OCM code.
- OCM support is no longer flagged experimental: the `OCM_EXPERIMENTAL`
  diagnostic and the experimental badge on delivery documents is gone (documents now
  carry a "component version" chip); docs and READMEs follow. Digest
  verification stays on the roadmap (`OCM_DIGESTS_NOT_VERIFIED`).

### Removed
- **[SBOM Lens]** OCM deliveries, shipped as an experimental feature since
  0.10.0, are no longer part of SBOM Lens: they moved to OCM Lens (see
  above). Concretely: `.ctf` / `.tar` / `.tgz` and component descriptors no
  longer open, and the extension's custom editor drops its `*.ctf` selector.
  Opening one still explains where it belongs instead of failing silently.
  If you use SBOM Lens for deliveries, install **OCM Lens**: same engine,
  same views, plus the OCM-native detail that SBOM Lens never had.

## [0.10.6] - 2026-07-13

### Added
- The status bar shows the app version (links to the changelog).
- **Sub-component inventory per package**: "Show sub-components in Inventory"
  on any selected package filters the Inventory to that package and everything
  transitively below it: across resolved sub-SBOM boundaries, exactly as the
  tree splices them. A dismissible chip shows the active scope; CSV/JSON
  exports respect it.

### Changed
- The sidebar/detail divider is now visible (grip handle), keyboard-operable
  (arrow keys: Shift for larger steps, Home/End, double-click to reset),
  drag-robust via pointer capture, and allows a wider sidebar (220-800 px).
- GitLab Pages now serves the viewer directly: the Pages root IS the app,
  no landing-repo clone at deploy time (the landing page deploys to
  <https://sbom-lens.everbright-it.de/> from its own repo).

## [0.10.5] - 2026-07-13

### Changed
- **Public home**: the project now lives at
  <https://sbom-lens.everbright-it.de/> (viewer at `/app/`): canonical/OG
  tags, README links, and the package `homepage` follow. The GitLab Pages
  deployment stays available as a secondary host.
- The app declares `<meta name="robots" content="noindex">`: it is a tool,
  not a content page: search traffic belongs to the landing page. Applies to
  every deployment (GitLab Pages `/app/`, self-hosts) without server config.
- The VS Code extension README is now a proper store listing (screenshot,
  install, usage: it renders verbatim on Open VSX); build, F5 checklist,
  and publishing procedures moved to `apps/vscode/DEVELOPMENT.md`.
- The Diff view lays out its three categories side by side: version changes
  (left), added (middle), removed (right), so a large diff no longer buries
  removals below hundreds of added rows. All three columns share one scrollbar
  and stay virtualized. Narrow viewports (e.g. a VS Code split panel) keep the
  stacked list, now ordered version changes first.

## [0.10.4] - 2026-07-12

### Changed
- GitLab Pages now serves the project landing page at `/` (pulled from the
  landing page's own repository at deploy time); the viewer moved to `/app/`. A self-destroying service-worker
  stub at the root scope migrates returning visitors whose browsers still hold
  the old root-scope PWA registration.

### Added
- Production hardening: the bundled nginx config now ships security headers
  by default: a Content-Security-Policy tailored to the viewer (arbitrary
  HTTPS origins stay allowed for "From URL"), `nosniff`, `frame-ancestors
  'none'`, a strict referrer policy, and a minimal permissions policy.
- Deployment guidance: HTTPS is required for cascade resolution
  (`crypto.subtle` only exists in secure contexts), same-origin proxies must
  be access-restricted and use read-only tokens (notes in
  `deploy/nginx.conf` and the README), and the URL dialog now recommends
  read-only token scopes.

## [0.10.3] - 2026-07-11

### Added
- Open-source readiness: `SECURITY.md` (private reporting via
  tech@everbright-it.de, scope, response targets), `CODE_OF_CONDUCT.md`
  (Contributor Covenant 2.1), GitLab issue/MR templates (the GitHub mirror
  points at the canonical tracker), and a real README screenshot with a
  reproducible generator (`npm run screenshot -w @sbomlens/web`).

### Fixed
- OCM: a registry port without an image tag no longer leaks into the
  generated `pkg:oci` purl version.
- Catalog-shipped compliance profiles no longer toast on every app start.
- `CONTRIBUTING.md` paths updated to the workspace layout.

## [0.10.2] - 2026-07-11

### Changed
- **Official brand assets** adopted from the design handoff (`docs/brand/`):
  the lens-over-cascade mark replaces the provisional logo in the topbar and
  empty state, the favicon is updated, and the VS Code extension ships a
  proper Marketplace icon (`icon.png`, rasterized from the SVG).
- The extension README now documents publishing to the VS Code Marketplace
  and Open VSX step by step (publisher `everbright-it`, PAT scopes, one-line
  publish commands).

## [0.10.1] - 2026-07-11

### Changed
- OCM/SBOD support is now clearly flagged as **experimental**: delivery
  delivery documents show an experimental badge, carry an
  `OCM_EXPERIMENTAL` diagnostic, and the docs/README say so: the mapping
  and archive handling may still change between releases.

## [0.10.0] - 2026-07-11

### Added
- **OCM deliveries (Software Bill of Delivery), experimental**: open OCM component
  descriptors (v2, best-effort v3alpha1) and local CTF / component archives
  (`.tar`/`.tgz`/`.ctf`): the component hierarchy renders as the usual
  cascade, resources/sources become packages (types as purposes, digests as
  checksums, `pkg:oci` purls), `componentReferences` link loaded descriptors
  through synthetic `ocm://` namespaces, and SBOMs stored in the delivery
  are extracted and connected by byte checksum in the same batch. Both CTF
  artifact layouts (flat manifest, nested artifact set) are supported; a
  plain tar of SPDX files works too. Hand-rolled tar/gzip handling (PAX +
  GNU longnames, zip-bomb caps, links never followed): zero new runtime
  dependencies. Read-only: digests are displayed, never verified. See
  `docs/ocm.md`.
- VS Code: explorer multi-select and a new "Open folder with SBOM Lens"
  context entry load several documents into ONE shared panel: the middle
  ground between a single file and the whole-workspace scan. `.ctf`
  deliveries open from the explorer as well.

## [0.9.0] - 2026-07-11

### Added
- **Custom compliance profiles**: define your organization's own minimum
  elements as a small `sbomlens-profile/v1` JSON: document-field presence
  with regex/allow-list modifiers, relationship minimums, created-recency,
  and per-package coverage gates with thresholds. Import per drag&drop
  (content-detected), *Open > Compliance profile...*, a URL, the deployment
  catalog (`profiles` field: rolled out to every user of an instance), or
  `.sbomlens/profile.json` in a VS Code workspace. The Quality section gains
  a profile picker, threshold-aware meters (`>=N%`, amber when failing), and
  a Markdown report export for audits. The built-in NTIA report is now a
  profile in the same engine; validation is fail-closed (an unknown check
  type rejects the profile instead of silently weakening it). Imported
  profiles persist (16 profiles / 256 KB budget).
- CI supply-chain hygiene: osv-scanner gate on every push (GitLab + GitHub),
  GitLab SAST + Secret Detection, Trivy image scan on tags, a per-release
  self-SBOM artifact (`sbomlens-<tag>.spdx.json`: dogfooding), and Renovate
  as a scheduled in-project job. See `docs/ci-security.md`.

## [0.8.1] - 2026-07-11

### Added
- **Per-document accent colors**: cross-document badges in the Explore tree,
  the document column in the Inventory, and the nodes in both maps carry a
  deterministic color per document name: the same document is recognizable
  at a glance everywhere.
- **Theme switch**: a topbar toggle cycles system, light, dark (persisted
  as a preference; "system" keeps following the OS or editor theme live).
- Topbar links to the GitLab repository and the GitHub mirror.

## [0.8.0] - 2026-07-11

### Added
- **VS Code extension MVP** (`apps/vscode`): "Open with SBOM Lens" as a
  custom editor for `*.spdx` / `*.spdx.json` / `*.spdx.yaml`, plus
  "SBOM Lens: Scan workspace for SBOMs" (recursive, >50 MB skipped, one
  shared panel). The webview runs the unchanged web app; URL fetches happen
  in the extension host (no CORS), tokens live in VS Code secret storage,
  exports use the native save dialog. CI builds a `sbomlens.vsix` artifact
  on every tag; parsing stays off-thread via a Blob-instantiated worker.
- **HostAdapter seam** (`apps/web/src/host/`): network, prefs, secrets, file
  export, worker creation, and host-initiated document pushes go through one
  interface with browser and VS Code implementations. ESLint now forbids
  direct web-storage access outside the seam.

### Changed
- The repository is an npm workspace: `packages/core` (`@sbomlens/core`,
  framework-free, source-exported), `apps/web`, `apps/vscode`. Familiar root
  scripts (`dev`/`build`/`test`/`lint`/`typecheck`) delegate; releases bump
  all workspaces in lockstep.

## [0.7.0] - 2026-07-11

### Added
- **Subtree expansion**: Shift+click a chevron (or press `*`) to expand an
  entire subtree at once: across document boundaries, so a component's full
  resolved cascade unfolds in one action (capped at 2000 nodes with a notice).
- **Show cascade in Inventory**: a button in the document detail filters the
  Inventory to the document plus everything reachable through its resolved
  references: the flat, exportable answer to "all sub-elements of X".
- **Tree filter in place**: the funnel toggle next to the search box filters
  the Explore tree directly: matches stay put with their ancestor chain as
  dimmed context, siblings disappear. Expanding a filtered node zooms back out
  to the full tree at that spot; a header bar shows the match count and a
  one-click way back.
- **Spec links**: the field info tooltips now link into the rendered SPDX 2.3
  specification: click to open the exact field section (hand-curated anchors,
  verified against spdx.github.io).

### Changed
- **Map v2**: left-to-right collapsible tree layout replaces the top-down lane
  grid. Wide levels stack vertically instead of producing a 7000px row; nodes
  fold their subtree behind a `+N` badge; workspaces over 24 documents start
  with only the roots expanded; Expand/Collapse-all in the toolbar; search
  force-reveals matching documents. Readable at 70+ documents.

## [0.6.0] - 2026-07-11

### Added
- **Map view**: the document topology as a full-canvas graph with pan, wheel
  zoom-to-cursor and fit-to-view: readable at 77+ documents (compact node
  mode, fan-out edge de-emphasis, barycenter lane ordering). Nodes select
  documents (detail rail), double-click jumps into Explore, the search query
  highlights matching documents, missing references appear as clickable
  stubs. The inline sidebar minimap now hands over to the Map view above 12
  documents.
- **Cascade-aware removal**: removing a document now asks what should happen
  to documents only reachable through it: "Remove all N" or "Keep them as
  roots". A new manage-documents dialog (click the status-bar document count)
  offers multi-select bulk removal with a live orphan summary.
- Extension roadmap (VS Code + Chromium) documented in
  `docs/extension-architecture.md`.

### Fixed
- Removing a document no longer unconditionally clears the selection, and
  stale expansion state is pruned so re-added documents don't self-expand.

## [0.5.0] - 2026-07-11

### Added
- **Fetch all references**: one click in the status bar downloads every
  referenced document *recursively* (fixpoint over newly discovered
  references, 4 parallel fetches, capped): the full cascade for analysis
  without clicking each placeholder. Structural references are always
  attempted; informational ones only when their URL looks like an SPDX
  document.
- Catalog sources support `resolveRefs: true`: list only the root document
  and the whole tree assembles itself after loading.

## [0.4.0] - 2026-07-11

### Added
- **Document map**: a minimap of the cascade topology (documents as nodes,
  resolved references as edges, unresolved structural references as dashed
  stubs) at the bottom of the Explore sidebar; nodes select documents.
- **Deployment catalog**: self-hosted instances can ship
  `sbomlens.catalog.json` with curated SBOM sources (start-screen cards and
  Open-menu entries, optional `loadOnStart`). Documented same-origin
  reverse-proxy pattern for private GitLab registries in `deploy/nginx.conf`.
- **PWA/offline**: the app precaches itself (including the bundled examples
  and catalog) and keeps working without network after the first visit.

### Changed
- Accessibility: tree rows expose `aria-level`.

## [0.3.0] - 2026-07-11

### Added
- **YAML input**: the third official SPDX 2.x serialization; parsed in the
  worker only, so the main bundle stays lean.
- **Spec field docs**: info icon tooltips on detail fields carry the SPDX 2.3
  specification's own property documentation, generated at build time from the
  official JSON schema (`npm run generate:spec-docs`).
- Public repository metadata (gitlab.com canonical, GitHub mirror) and
  CC-BY-3.0 attribution for spec-derived content in `NOTICE`.

## [0.2.0] - 2026-07-11

### Added
- **Analysis views** behind a top-bar switcher:
  - *Inventory*: sortable cross-cascade package table with CSV/JSON export.
  - *Conflicts*: package identities (purl without version) appearing in more
    than one version anywhere in the workspace.
  - *Diff*: two cascades compared package-by-package (added / removed /
    version-changed), copyable as Markdown.
- **Quality report** per document (NTIA minimum elements): document checks,
  per-package coverage meters, dangling/unresolved reference counts.
- Read-only **license facet** in search and inventory.

## [0.1.0] - 2026-07-11

Initial release: SPDX 2.3 viewer (tag-value + JSON) with cascading
`externalDocumentRef` resolution (checksum, then namespace, then manual; suggestions
for drifted names), lazily derived cross-document tree with placeholders and
cycle guard, worker-based parsing, virtualized UI, ranked search with facets,
diagnostics, file/folder/URL loading with per-host session tokens, bundled
demo cascade, Docker image, GitLab CI (Pages + kaniko) and GitHub Actions.
