# OCM Lens changelog

OCM Lens 2.x versions independently of the monorepo's 0.x line. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [2.5.1] - 2026-12-28

### Fixed
- **The version chip in the Resources detail reads as the component
  descriptor writes the version.** The chip put a `v` of its own in front:
  the etcd-druid image of gardener/etcd-druid v0.39.2 read `vv0.39.2`, and
  its alpine image read `v3.23.4` next to the tag `alpine:3.23.4`. The chip
  now shows `v0.39.2` and `3.23.4`, as the rest of OCM Lens shows versions.
- **Inherited from the shared core (SBOM Lens 0.33.0).** In an SBOM of a
  delivery, every licence an SPDX 3 document relates to a package is read,
  not only the first, and a CycloneDX licence entry that is a choice itself
  stands in parentheses next to the others. An SPDX 2 licence field that
  holds a list, or repeats with another value, is a warning of that SBOM,
  and an OmniBOR id or SWHID that says NOASSERTION no longer counts as an
  identifier.
- **Inherited from the shared core (SBOM Lens 0.33.0).** An SPDX 2 SBOM of a
  delivery is read when a purl in it has a malformed percent escape, as in
  `pkg:generic/tool@100%`. It counted as unreadable ("URI malformed").
- **The VS Code extension carries NOTICE.** The file names the third-party
  sources OCM Lens uses and their licences, such as the SPDX specification
  (CC-BY-3.0). The package held only the licence of OCM Lens itself.

### Security
- **Names stay text in the acceptance report.** The Markdown report escaped
  only the pipe in what a delivery or a supplier document says, so HTML in a
  name could change what a rendered report shows. Such text is written as
  plain text now, and names no longer stand in code spans. The JSON report
  was right before.
- **A crafted delivery no longer holds up the app.** Names, versions,
  licences and vulnerability ids written for that purpose made sorting slow
  enough to freeze the page, and a component descriptor or an SBOM in YAML
  could keep its reader busy the same way. Both are bounded now. It was a
  matter of time only; nothing left the machine. A YAML document with more
  than 1,000 aliases is refused.
- **Inherited from the shared core (SBOM Lens 0.33.0).** The CSV export of
  the packages guards formula starts wherever a field can begin, also behind
  a semicolon, a tab or a line break inside a cell.
- **Inherited from the shared core (SBOM Lens 0.33.0).** An SPDX tag-value
  SBOM can no longer stall the reader with a long run of spaces in an
  `ExternalDocumentRef` that spans several lines.

## [2.5.0] - 2026-12-21

### Changed
- **OCM Lens 2.x is on the release channel.** Editors that follow the
  release channel update from OCM Lens 1.x (0.29.6), which gets no further
  updates, to this version. Keys pinned in 1.x carry over. The web app at
  ocm-lens.everbright-it.de/app/ is 2.x as well, and /beta/ forwards there.

### Added
- **PEM signatures.** A signature the ocm CLI writes with
  `signatureEncodingPolicy: PEM` is checked like any RSA signature, with
  the pinned or pasted key; a key pasted as a certificate works too. The
  certificate the signature carries is named (subject, issuer, validity)
  and never used as the key; neither it nor its chain is checked.
- **Signature forms are named.** An RFC 3161 time stamp is shown with its
  time and not checked. An OpenPGP (GPG) or Sigstore signature says why OCM
  Lens cannot check it, instead of asking for a key that would never help.
- **Recently used components.** "Open component version from registry"
  offers the five pairs of registry and component used last, newest first,
  before it asks for both. A pair is kept once its versions could be
  listed, in VS Code's storage for this extension, as names only; an entry
  can be removed from the list, and `ocmlens.rememberComponents` turns it
  off and drops what was kept.

### Fixed
- **A YAML component descriptor larger than 64 KiB opens, whatever the
  order of its keys.** Detection looked for `meta:` in the first 64 KiB
  only. The legacy ocm CLI (0.56) and Gardener's release tooling write the
  keys in alphabetical order, which puts `meta:` after every resource, so
  such a descriptor was refused as a file ("Not an OCM component
  descriptor or delivery archive") and skipped in a CTF ("A
  component-descriptor layer did not parse as an OCM CD"). The published
  descriptor of gardener/gardener v1.156.0 (199,185 bytes) is one: opened
  together with the 23 component versions it references, the root was
  missing and its references had nothing to attach to. Now the whole text
  is searched once its head shows a top-level `component:` or `meta:`, and
  the root opens with its references attached. SPDX, CycloneDX, OpenVEX
  and CSAF documents are recognized as before. The current ocm CLI writes
  descriptors as JSON, which were not affected.
- **Signatures of the current ocm CLI verify.** The CLI signs with
  `jsonNormalisation/v4alpha3` since 0.23.0 and records reference digests
  that way; OCM Lens did not compute it and called every such signature
  unverifiable. It now computes each algorithm the CLIs sign with by that
  algorithm's own rules: v4alpha1, v4alpha2 and v4alpha3 from the current
  CLI, v3 and v2 from the legacy one. Where the rules differ (signed labels
  with a version, labels on references, null values, provider labels,
  access type `none`), a genuine signature could read as invalid before.
- **VS Code: pinned keys survive a hidden tab.** The tab that shows a
  component version from a registry, a folder or a scan came back without
  the keys pinned since it was opened, and the next pin removed them from
  the stored list. A key pinned in one tab counts in the others from their
  next check on.
  A corpus of descriptors signed by ocm 0.26.0, 0.21.0 and the legacy ocm
  0.56.0 pins every algorithm. `jsonNormalisation/v1` is named as not
  computed.
- **Every blob of an image stored as an artifact set is checked.** The
  legacy ocm CLI stores an image transported by value as one artifact set.
  OCM Lens followed the first manifest of the set's index, so the layers
  below a multi-platform index were never checked, and an altered or
  missing layer still read as a match; a set past 64 MiB was not read and
  stayed unchecked. Every manifest, config and layer below the set's main
  artifact is now held against its digest, a set past the load cap is read
  in pieces off the archive (at load within the hash budget, else with
  "Check now"), and a set that lacks a blob gets the finding
  `OCM_ARTIFACT_SET_INCOMPLETE`.
- **Legacy access types.** `localOciBlob` counts as a local blob, access
  type `none` as no transport instead of an unknown access, and
  `relativeOciReference` is named as an access OCM Lens does not resolve.
- **`NO-DIGEST` and `EXCLUDE-FROM-SIGNATURE`** declare no digest: no
  verdict, nothing deferred, counted apart in the report.
- **Open component version from registry** followed the first entry of an
  OCI index; it now takes the descriptor manifest the way the delivery
  walker does, so a component version stored with images or charts next to
  its descriptor opens.
- **A descriptor without a name and version** is refused with
  `OCM_CD_MALFORMED` instead of opening as a delivery of nothing.
- **A provider with labels** reads as its name and labels. The ocm CLI
  stores such a provider as a JSON string in the descriptor; the views and
  the report showed that string as the provider's name.
- **A long label name no longer runs over its value in the detail of a
  component version.** The key of a detail row did not wrap, so a name
  without a space that is wider than its column covered the start of the
  value next to it. Every Gardener component carries one:
  `cloud.gardener.cnudie/responsibles` covered the start of
  `[{"teamname":"gardener/etcd-druid-maintainers","type":"githubTeam"}]` on
  gardener/etcd-druid v0.39.2. A key now wraps inside its column, after a
  `/` or a `.` where it can, so this one reads `cloud.gardener.cnudie/`
  over `responsibles`. The same holds for extraIdentity keys in the
  Resources detail and for repository context types. Short keys such as
  Identity or Provider look as before.
- **Inherited from the shared core.** In a CycloneDX SBOM of a delivery, a
  component that states an OmniBOR id (`omniborId`) or a SWHID (`swhid`),
  both 1.6 and later, now counts on the "purl or other ID" line of the SBOM
  fact sheet and in the unique identifier checks of its NTIA and BSI lines.
  The reader skipped both fields.
- **Inherited from the shared core.** An SPDX YAML SBOM larger than 64 KiB
  in a delivery is read whatever the order of its keys. One written with
  sorted keys, as spdx/tools-golang writes YAML, has `spdxVersion:` last
  and was skipped as neither SPDX nor CycloneDX
  (`OCM_SBOM_FORMAT_UNSUPPORTED`).

### Removed
- **The extension no longer takes registry requests from its view.** Only
  the 1.x view asked the extension to list or fetch component versions;
  the 2.x view never does. Opening a component version from a registry
  through the command palette works as before.

## [2.4.3] - pre-release

### Changed
- **Inherited from the shared core (SBOM Lens 0.32.0).** In an SBOM of a
  delivery, CycloneDX `metadata.supplier` now counts as the supplier of the
  component the SBOM describes when that component names none of its own,
  as CycloneDX defines it. The supplier line of an SBOM fact sheet can rise
  by one package for such an SBOM.

### Fixed
- **Inherited from the shared core (SBOM Lens 0.32.0).** In a CycloneDX
  XML SBOM of a delivery, an element named like a key only the JSON form
  has no longer replaces the spec version, serial number or version that
  the namespace and the attributes state.

### Security
- **Inherited from the shared core (SBOM Lens 0.32.0).** The CycloneDX
  reader bounds the property lists of an SBOM in a delivery (1,024 per
  list, 1,000,000 per document), a manufacturer list (16 organizations)
  and an address country (128 characters). A fact sheet of an SBOM that
  hits a bound shows the parser warning, and a BSI line that reads
  properties says "not evaluated" while a component that lost some does
  not answer it with the ones kept. OCM Lens shows no properties or
  countries. The CSV export of the package list also quotes a package name
  whose parts read as a truth value (`@true/false`).

## [2.4.2] - pre-release

### Fixed
- **OCM Lens opens again**, in the browser and in VS Code. 2.4.1 shipped
  react 19.3.1 with react-dom 19.2.7, and React stops with an error when
  the two differ, so the page and the panel stayed blank. react-dom is
  19.3.1 now, and a test fails the build when the two versions differ.

## [2.4.1] - pre-release

### Security
- **Inherited from the shared core (SBOM Lens 0.31.0).** The CycloneDX
  reader bounds the lists it reads from an SBOM in a delivery: at most 256
  entries per `cryptoProperties` list, and at most 256 occurrences per
  component and 250,000 per document; the value of key material is copied
  into no field. OCM Lens shows none of this, so its views and reports stay
  as they were.
- **Inherited from the shared core (SBOM Lens 0.31.0).** In the CSV export
  of the package list, a package name that a spreadsheet reads as
  arithmetic on cells (`@a1/b1`) gets the leading quote; an npm scope
  keeps its name only when no part of it reads as a cell reference or a
  number.

## [2.4.0] - pre-release

### Changed
- **SBOM fact sheets follow the BSI TR-03183-2 checks of SBOM Lens
  0.30.0.** The BSI line counts nine gated checks where it counted seven:
  the dependencies, their completeness and the distribution licence gate
  on the primary component, and the SBOM must carry no vulnerability
  information. A fact sheet shows why a primary component is missing, and
  a check that was not evaluated or has nothing to measure never shows a
  percent.
- **A VEX product hash also matches the hash of a package's distribution
  artifact**, the form the package is delivered in (the first 16 per
  package); package lists keep those hashes. Inherited from the shared
  core.

### Fixed
- **Inherited from the shared core (SBOM Lens 0.30.0).** An SPDX 3 SBOM
  shaped as TR-03183-2 prints it is bound and measured by the primary
  component of its own Sbom, not by a component it references. A
  CycloneDX SBOM in XML that repeats a top-level section keeps every
  package, and a creator written as the TR prints it keeps its contact.

### Security
- **Inherited from the shared core (SBOM Lens 0.30.0).** A CycloneDX SBOM
  nested a few thousand levels deep among a delivery's resources loads
  instead of failing in the spec check, and in CycloneDX XML an element
  named `__proto__` is read as data instead of changing how the reader
  stores the element around it.

## [2.3.5] - pre-release

### Security
- **Inherited from the shared core (SBOM Lens 0.29.17).** A CSAF document
  among a delivery's resources resolves a product group once per document
  and per vulnerability, names each product of a status bucket once and
  keeps at most 64 file hashes per product, all within a bound per
  document; licence expressions in SBOM resources are read in one pass.
  Long documents of either kind no longer hold the page.
- **VEX matching in a delivery is bounded.** Matching the statements of a
  delivery's VEX and CSAF documents to its packages had no bound: it now
  stops at 250,000 statement matches and 1,000,000 index entries, and the
  vulnerabilities tab, the report and its JSON (`vex.capped`) say so.

## [2.3.4] - pre-release

### Security
- **Registry answers are limited and checked (VS Code).** The extension
  host held whatever a registry sent: the layer limit went by the size the
  manifest declared and did not apply to the descriptor layer, and
  manifests, tag lists and token answers had no limit. Every answer is now
  read up to a limit and given up past it. A layer counts only when its
  bytes match the digest that names it, and so does a manifest an index
  names. An index is followed two levels deep; one that pointed at itself
  kept the previous client asking until memory ran out. Tags and digests
  are taken only in their OCI grammar before they reach request paths,
  pickers and messages, and a notification no longer turns text from a
  registry or a link into a clickable command.
- **Unpacking has a budget for what comes out.** A compressed delivery was
  unpacked up to 2 GiB whatever its size and then copied into one buffer:
  about 2 MB of gzip ended the worker before any message could appear.
  The budget now follows the delivery's size (200 times, at least 256 MiB,
  at most 2 GiB) and the output is never one buffer. A compressed blob
  unpacks to at most 256 MiB for its preview, all blobs of a delivery
  together to 1 GiB; past that a blob stays packed, its digest is judged on
  the stored bytes, and the findings say how many stayed packed. A
  compressed SBOM unpacks to at most 512 MB.
- **Checks of an earlier delivery stay with it.** A deferred digest check
  or a signature run that finished after another delivery was opened wrote
  its results onto the new one, and a digest result replaced any verdict,
  a mismatch included. The view could read "all match" or "valid" for a
  delivery whose own bytes or signature differ. Results now go to the
  delivery they were computed for, and a digest result replaces only a
  pending verdict.
- **A reused panel shows the delivery opened last (VS Code).** The shared
  panel kept one message listener per use, so after the second open every
  listener answered: the earlier delivery was pushed again, and registry
  requests and exports ran once per listener. A panel now has one
  listener, and the app drops an answer that arrives for a delivery opened
  earlier, so the title and the content always belong together.
- **Signature checks have a fixed cost.** The descriptor was normalised and
  the key imported once per signature and pinned key, and the number of
  signatures is the descriptor's choice. Both now happen once per
  component version and key. The first 32 signatures are checked; the rest
  is listed as one line that says it was not checked.
- **The save dialog suggests a plain file name (VS Code).** Resource names
  and registry versions were joined to the workspace folder as they came,
  so a name such as `../../.bashrc` or `.vscode/settings.json` pointed the
  dialog there. It now gets the last path segment, without leading dots.
- **The open link reads only a regular file (VS Code).** The file named by
  `vscode://everbright-it.ocmlens/open?path=` was read whole into the
  extension host, whatever it was. A file over 32 MB now opens through the
  editor, which serves it from disk, and what is no regular file is
  refused.
- **A stored setting can no longer break the page (VS Code).** Settings were
  put into the page with a replacement string, in which `$'` and `$&` are
  patterns; a stored value containing them broke the start script. Values
  are now inserted as they are.

## [2.3.3] - pre-release

### Security
- **An image, chart or artifact set matches only when every blob its
  manifest names matches.** The digest of a stored image or chart, and an
  `ociArtifactDigest/v1`, cover the manifest. The config and layers were
  checked for presence and size only, so a layer swapped for other bytes of
  the same length still read *match*, and the report said every declared
  digest matched. Each blob is now hashed against the digest the manifest
  records: a differing one is a mismatch, a missing one leaves the verdict
  unchecked. Past the hash budget the verdict is pending, and "Check now"
  judges the manifest and every layer.
- **Stored images are recognised by their bytes, also in a large
  delivery.** Whether a localBlob was an image or chart stored by value,
  and so whether its layers were checked at all, went by the media type in
  its access, which the signature does not cover: with that media type
  changed, a swapped layer read *match* again. The walk and "Check now" now
  recognise a manifest by its content. An image stored as an index (several
  platforms, or build attestations) is checked down to every manifest and
  layer the index names, where only the index itself was compared. And a
  delivery past the in-memory budget (512 MB of archive entries) keeps its
  structure: descriptors, descriptor manifests and the manifests of stored
  images that came later in the archive were skipped without a word, so
  component versions went missing and a stored image was judged by its
  manifest alone. They are now read on demand.
- **A digest mismatch shows on the dashboard and opens the report's
  verdict.** The verdict answers transport only, so a delivery whose bytes
  differ from their descriptor still read *self-contained*, and the mismatch
  appeared only in Verify and in the report's integrity section. The
  dashboard now shows the number of mismatches as a red chip that leads to
  Verify, also after a deferred check finds one, and the report's Verdict
  section names them first. The JSON keeps its shape.
- **A download or a delivery's VEX is the blob the check vouched for.** An
  archive can carry several entries under one blob name. The digest check
  judged one of them, while a download and the reading of a VEX or CSAF
  document took the first one found, which could be another. Every entry
  under the name is now held against the resource's declared digest and
  only a matching one is handed out; without a digest, differing entries
  are refused as ambiguous. Repeated archive entries are reported.
- **A reference copy that cannot be compared no longer hides one that
  differs.** When a delivery carried the referenced component version more
  than once, the first copy without artifact digests ended the comparison as
  unchecked, though a later copy provably differed from the recorded digest.
  Every copy is now compared, and a provable mismatch wins.
- **The normal form hashes a `__proto__` key like any other key.** A label
  value or an identity attribute named `__proto__` fell out of the bytes the
  signature check hashes, so content under it could change without changing
  the verdict, and the view showed it as signed. Such keys are now hashed as
  the ocm CLI hashes them.

### Fixed
- **The OCI empty config is not missing.** An artifact stored by value
  whose manifest names the empty config read incomplete when the archive
  left that blob out, though its bytes follow from its digest. And a JSON
  resource shaped a little like a manifest is no longer taken for one by
  "Check now", where it read unchecked.
- **Inherited from the shared core (SBOM Lens 0.29.14).** SPDX 3 SBOM
  resources read lifecycle-scoped dependencies and structured licence sets,
  and CycloneDX resources read a component without dependencies as such, so
  fact sheets and package lists see them. OpenVEX resources match by every
  identifier a product names. The reader hardening against crafted types,
  duplicate ids and long hyphen runs applies to SBOM resources too, and a
  CSAF resource whose `csaf_version` is a name such as `constructor` loads
  instead of failing. A CycloneDX VEX document among a delivery's resources
  is no longer taken for an SBOM. SPDX 3 resources that write `NoneElement`
  or the licence individuals as the short terms of the SPDX context are
  read as such.

## [2.3.2] - pre-release

### Security
- **A malformed key or certificate no longer hangs Verify.** The DER reader
  behind the key field and pinned keys built multi-byte lengths with 32-bit
  shifts; a length that overflowed turned negative, and the walk over the
  certificate never advanced, freezing the page or the VS Code view. Lengths
  are now read without overflow and checked against the input, and a
  malformed key is reported as such instead.

## [2.3.1] - pre-release

### Security
- **A valid signature requires the referenced component versions to match
  their recorded digests.** The signature check covered the signed
  descriptor only. The digests a signed root records for its component
  references were never compared with the component versions actually in
  the delivery, so whoever supplied the file could replace a referenced
  component version, descriptor and blobs, under a signed root: Verify
  still read *valid* where `ocm verify` rejects the delivery. Verify now
  recomputes the normalised digest of every referenced component version
  in the delivery, follows matching references on, and calls a
  cryptographically valid signature *valid* only when that closure holds.
  It reads *invalid* when a digest differs and *unverifiable*, with the
  reason, when a referenced version is not part of the delivery, carries
  no digest, or uses a normalisation or hash OCM Lens does not compute. A
  delivery that ships its references elsewhere therefore reads
  *unverifiable* where it read *valid*.
- **"All match" means every declared digest was checked and matches.** For
  blobs that are indexed instead of loaded (over 64 MB, or past the 512 MB
  budget), a differing sha256 read as *unchecked* whenever the stored bytes
  began with the gzip magic, and Verify showed "all match" as soon as no
  mismatch was counted, even when nothing had been checked. A changed large
  blob could pass as intact. A differing digest is now always a *mismatch*,
  and the summary reads "N not checked" (the acceptance report: "NOT ALL
  CHECKED") while a declared digest is unchecked or pending.
- **The registry client keeps a stored credential with its registry (VS
  Code extension).** On a 401 the client sent the credential stored for a
  registry, as Basic auth, to whatever realm the answer named: any host,
  also over http. The realm now only counts over https on the registry's
  own host (any port) or on the token host known for it (Docker Hub,
  gitlab.com), and the token request follows no redirect. A registry whose
  token service lives on another host outside that list, such as a
  self-managed GitLab with a separate registry domain, no longer
  authenticates and answers HTTP 401.
- **Registry requests no longer follow a redirect to any address (VS Code
  extension).** Redirects are followed by hand: only to https, and the
  bearer token stays with the registry's origin. A 401 of a redirect target
  is no longer taken for the registry's challenge, which had sent the
  stored credential to a realm the target named. Blob downloads a registry
  hands on to its store keep working.

### Changed
- **SBOM fact sheets follow the corrected core checks of SBOM Lens 0.29.10.**
  The NTIA dependency relationships row and the BSI "dependencies
  enumerated" row count dependency statements only (CycloneDX
  `dependencies[]` or nested components, SPDX DEPENDS_ON and CONTAINS), so
  a CycloneDX image SBOM without a dependency graph reads one document row
  fewer; "purl or other ID" counts purl, CPE, SWID, SWHID and gitoid, not
  website or vcs links; the BSI TR-03183-2 approximation measures the
  component creator via the originator with a contact, the concluded
  licence, the filename and the SHA-512 hash as the TR's appendix 8.2 maps
  them, and its format gate rejects SPDX 3.0.0.
- **CSAF 2.1 advisories in a delivery are read (SBOM Lens 0.29.11).** The
  shared reader takes the 2.1 metrics for the CVSS row, the disclosure date
  as the statement date and the first_affected, last_affected, first_fixed
  and recommended buckets (affected or fixed); a product with status
  unknown yields no statement and a note; the unreadable reason no longer
  says CSAF 2.0.

## [2.3.0] - pre-release

### Added
- **What does the supplier say about a vulnerability?** A new
  Vulnerabilities tab in the Packages view reads the OpenVEX and CSAF 2.0
  documents a delivery carries (found by resource type, media type or
  content, also in a generic JSON blob) and any the reader adds (a button,
  or drop the file onto an open delivery). Offline only: a document
  declared with an external access is named and never fetched; nothing is
  looked up, nothing is scanned.
- **Statements on the packages that ship.** They are matched to the
  delivery's packages by purl, CPE and file hash, with the OpenVEX time
  rule; a package listed by several SBOMs gets the most cautious statement
  any of them receives. Per vulnerability: the stated status, the packages
  it reaches with the image or component version they ship in, and the
  supplier's action, impact or justification. Statements that name no
  package in the list stay visible, together with the artifacts the list
  does not cover, because the product may ship there. Search by
  vulnerability id or alias; a missing statement is called one, never an
  all-clear.
- The package table gains a VEX column and filter (worst stated status, or
  no statement), the package detail lists the statements, and the CSV and
  JSON exports carry the status and the vulnerabilities when documents are
  loaded.
- **Acceptance report.** A "Vulnerability communication" line and section:
  the documents (read, not read, outside the delivery, unreadable), the
  packages by stated status, the vulnerabilities that affect or are under
  investigation, and the statements without a package; an additive `vex`
  object in the JSON (the schema stays `ocm-lens-acceptance-report/v1`).
  The export reads the delivery's VEX documents first.
- **SBOM demo.** An OpenVEX document for the whole shop, a CSAF advisory
  stored as a generic JSON blob, and one declared outside the delivery.
  Demo identifiers only.

### Changed
- Package lists keep the package checksums, so a CSAF advisory that names
  a product by its file hash reaches it.
- The Licenses tab is virtualized like the package table: real deliveries
  name hundreds of license identifiers (one LicenseRef per unrecognized
  license text).

### Fixed
- The acceptance report keeps every name and note inside its table cell or
  list item: a line break or a pipe in a delivery's names, an SBOM's
  fields or a supplier's note no longer breaks a table or adds lines the
  report never wrote.

## [2.2.0] - pre-release

### Added
- **Packages: what ships, where, and is X in it?** A new Packages view
  lists every package the delivery's SBOMs name, once per identity and
  version, with the place it ships: the image or binary its SBOM is bound
  to (by digest or reference), the component version a release SBOM names,
  or the SBOM alone when it identifies nothing. The binding strength from
  the SBOM evidence travels with every place. An SBOM's subject (the image
  or product it describes) ships too: it is listed, marked and searchable,
  so per SBOM the count matches its fact sheet. Filters by ecosystem (purl
  type), artifact and license; the table stays fast for deliveries with
  tens of thousands of packages. This is the OCM-native successor of the
  1.x Inventory, Conflicts and Licenses views announced with 2.0.
- **Search by name, purl or CPE, with an honest "not found".** A purl
  (`pkg:deb/debian/openssl`, with or without version) or a CPE matches by
  identity, so `pkg:npm/lodash` never finds lodash-es. Every answer says
  where the matches ship and which artifacts that ship software were not
  searched, and why: no SBOM, an SBOM outside the delivery, not analysed
  yet, unreadable. It also names artifacts searched only through an SBOM
  that does not identify them or that states a different digest (it may
  describe a local build), how many packages state no purl or CPE (only a
  name search finds those), and when a filter narrows the search. A search
  for a vulnerable component therefore never reads as an all-clear for an
  image nobody could look into.
- **Licenses.** The license identifiers the packages name (concluded, else
  declared), checked against the SPDX License List and counted, with the
  artifacts they ship in; packages without a license and values that are
  not SPDX expressions are counted separately. What a license obliges is
  not judged.
- **Versions.** Packages that ship in more than one version, those that
  differ between artifacts first (two images carrying different openssl
  releases); several versions inside one artifact on request.
- **Export.** CSV (one line per package and artifact) and JSON
  (`ocm-lens-packages/v1`, with what the list does not cover) of the
  current filter. The CSV follows the formula guard of the SBOM Lens
  exports (0.29.9): a cell that starts with `=`, `+`, `-` or `@`, with a
  tab, CR or LF, or with the full-width form of one of the four gets a
  leading single quote, so a spreadsheet reads it as text. npm scopes such
  as `@types/node` keep their name.
- **Acceptance report.** Key figures in a new "Packages" section (packages,
  ecosystems, license identifiers, versions that differ between artifacts,
  artifacts the list does not cover) and an additive `packages` object in
  the JSON; the schema stays `ocm-lens-acceptance-report/v1`. The export
  reads the package lists first, so the report does not depend on which
  views were open, and it waits while SBOMs are being analysed: a report
  is complete or not exported, with the reason. Its order no longer
  depends on the machine's locale.
- Links into the package list from the SBOM fact sheet and from the SBOM
  evidence of an artifact in the Resources view.

### Changed
- **Package lists reach the UI, documents still do not.** The worker hands
  over each analysed SBOM's packages (identity, version, supplier,
  licenses, CPEs) when the Packages view or the report first needs them;
  files (image scanners list thousands), the raw JSON and the
  relationships stay in the worker. Files are counted, not listed. Every
  package element is kept, also in SBOMs that name all their packages as
  described.

## [2.1.0] - pre-release

### Added
- **SBOM evidence: is the right SBOM with every artifact?** A new SBOMs
  view ties each embedded SBOM to the artifact it describes and grades the
  claim by what matched: by digest (the SBOM names a digest of the
  delivered artifact: manifest, declared or image config digest), by
  reference (same repository and tag but no shared digest, typical for an
  image scanned from a local build before the push), by component (the
  SBOM names the component version, as release and source SBOMs do), or
  not at all. Every artifact that ships software (images, executables,
  packages, extensions) shows whether it is covered, unverified, has an
  SBOM declared but not usable (external, unreadable, deferred), or has
  none.
- **SBOM fact sheets.** Format and spec version, generator, timestamp,
  package count, field coverage (version, supplier, purl or other ID,
  checksum, license), the NTIA minimum elements, and the BSI TR-03183-2
  approximation with its format gate (the TR accepts SPDX 3.0.1+ or
  CycloneDX 1.6+ only). The NTIA reading names both levels: the document
  elements and the package element with the lowest coverage ("document 4
  of 4, supplier 64 %"), so a clean document header no longer reads as a
  complete SBOM.
- **Everywhere it matters.** The dashboard's Evidence card splits into
  Signatures and SBOMs ("3 of 3 artifacts covered"); the Resources table
  shows SBOM evidence per artifact, with an "SBOM gaps" filter and an SBOM
  evidence section in the artifact detail.
- **Acceptance report.** An SBOM evidence line in the verdict summary and
  an "SBOM evidence" section (artifacts, SBOMs, binding, format,
  generator, packages, NTIA, BSI). The JSON report gains an additive
  `sbomEvidence` object; the schema stays `ocm-lens-acceptance-report/v1`.
  The transport verdict is not affected by any of it.
- **SBOM demo.** A second demo delivery next to the ECME platform: one
  shop whose SBOMs show every binding level, an external SBOM and an image
  without any ("SBOM demo" on the start screen).
- Findings `OCM_SBOM_MISSING` (a warning when the delivery carries SBOMs
  but leaves software out, a note when it carries none), `OCM_SBOM_UNBOUND`,
  `OCM_SBOM_AMBIGUOUS`, `OCM_SBOM_EXTERNAL` and
  `OCM_SBOM_ANALYSIS_DEFERRED` (info), one aggregated entry each.

### Changed
- **Embedded SBOMs are read now, not just listed.** 2.0 called them
  "evidence, not documents" and left their contents to SBOM Lens. 2.1
  parses every embedded SBOM in the background worker and keeps a summary;
  the documents never reach the UI. The delivery opens first; up to 64 MB
  of SBOM text is analysed right after, with progress, the rest on "Analyse
  now", like deferred digest checks.
- **Extracted SBOMs keep their real file type.** The format comes from the
  content (a CycloneDX file declared as `application/json` is CycloneDX),
  downloads use the matching media type and extension, an SBOM shipped
  under several component versions is extracted once, and equal resource
  names no longer collide.

### Fixed
- An SBOM that cannot be decoded no longer costs its component version:
  it is reported (`OCM_SBOM_UNREADABLE`) and the rest opens. Unpacking
  failures are reported the same way instead of dropped silently.
- A background worker that dies (for example out of memory on a huge
  SBOM) no longer leaves the app waiting: the open fails with a message,
  and the next action starts a fresh worker.

## [2.0.2] - pre-release

### Fixed
- **Air-gap deliveries written by the current ocm CLI open correctly.**
  When `ocm transfer --copy-resources` (CLI 0.13) stores images and Helm
  charts by value, it tags an OCI index around the component descriptor and
  the stored artifacts' manifests, lists those manifests untagged as well,
  and keeps the descriptor that signing replaced. 2.0.1 called the stored
  images and charts broken (so no such delivery was ever air-gap ready),
  reported every untagged manifest as unreadable, and listed a signed
  component version twice. Now the index resolves to its descriptor, stored
  images and charts count as transported with their layers in the blob
  statistics and their digest checked, and the superseded descriptor is
  skipped. Checked against CTFs the CLI writes in both variants, by
  reference and by value.
- **A stored image counts as transported only when it is complete.** Every
  blob its manifest names must be in the delivery at the declared size;
  otherwise the resource is broken and a finding (`OCM_ARTIFACT_INCOMPLETE`)
  says how many blobs are missing or cut short. That catches a copy that
  did not finish on its way to the air-gapped side.
- **A damaged delivery is called incomplete, not "needs network".** The
  dashboard and the acceptance report had two verdicts, so a delivery with
  broken resources read "needs network to deploy", although no network
  brings back a blob the delivery lost. Broken resources now give a third
  verdict, *incomplete* (report: `INCOMPLETE DELIVERY`), which outranks
  the other two. The JSON report keeps its shape (`airGapReady` plus the
  reasons); the broken reason comes first and now reads "missing from the
  archive or incomplete".

## [2.0.1] - pre-release

### Fixed
- **VS Code: a delivery the editor cannot hand over now says so.** Files
  over 32 MB reach the viewer as webview resources; when that read failed,
  2.0.0 treated the file as empty and reported a misleading parse error.
  Now the file is named with the reason (`HOST_FILE_UNREADABLE`); in a
  multi-file push the readable files still open and the unreadable ones
  are listed as findings.

### Changed
- **Internal: one webview protocol, owned by the extension shell.** The
  messages between VS Code and the viewer moved from the SBOM Lens app into
  the shared shell (`@sbomlens/vscode-shell/protocol`); OCM Lens no longer
  depends on the SBOM Lens app package. No behavior change.
- **Internal: the version lives in package.json only.** The UI reads it
  from there; a release bumps two files instead of three.

## [2.0.0] - pre-release

### Added
- **The OCM-native rebuild.** OCM Lens no longer maps deliveries onto an
  SPDX document model: a CTF opens as what it is (component versions,
  artifacts, references, a content-addressed blob store). Four views answer
  the delivery questions in order: Dashboard (what is this bundle), Components
  (how does it aggregate: roots, diamonds, cycles shown honestly, unlimited
  depth), Resources (what actually ships, with content previews and
  download-on-demand), Verify (do digests and signatures hold).
- **Transport truth.** Every resource is classified transported / external /
  broken / unknown; the air-gap verdict also requires a complete in-bundle
  reference closure, because an unresolved reference is a network dependency
  in disguise.
- **Acceptance report.** One export (Markdown + JSON,
  `ocm-lens-acceptance-report/v1`) documents verdict, components, transport
  gaps, digest integrity, signature results, and SBOM coverage,
  deterministic and golden-tested.
- **Signature verification against the current toolchain.** The demo
  delivery carries a component signed with ocm CLI v0.13.0 (RSASSA-PSS,
  jsonNormalisation/v4alpha1); pinned keys from 1.x keep working (same
  pref key).
- **Bare descriptors open too**: a single component-descriptor file becomes
  a one-CV bundle whose localBlob accesses are honestly `broken` until the
  delivery they belong to is opened.
- **Transfer-medium-sized deliveries open instantly.** Load-time digest
  hashing is budgeted (256 MB); past it, verdicts open as `pending` with a
  visible "unchecked" chip, and "Check now" in Verify (or per artifact)
  runs the deferred checks on demand with progress: identical verdict
  semantics, deferred I/O. Reports state deferred checks explicitly.
- **Entries over 8 GiB parse.** The tar reader understands GNU base-256
  sizes AND Go-style PAX size records (what the ocm CLI writes); such
  resources previously appeared 'broken'.
- **The VS Code extension runs 2.0** (`everbright-it.ocmlens` 2.0.0, published
  on the **pre-release channel**: in VS Code, choose *Switch to Pre-Release
  Version*). Component descriptors and `.ctf` archives open in the custom
  editor; *Open folder* and the workspace scan merge several descriptors
  into one bundle with one reference graph; *Open component version from
  registry* pulls a component straight from an OCI registry into the 2.0
  views; the deep link `vscode://everbright-it.ocmlens/open?path=...` still
  works. Large files stream from disk instead of passing through memory,
  and saves (reports, artifact blobs, SBOMs) go through VS Code's save
  dialog.

### Changed
- **The whole mental model.** 1.x presented a delivery as SPDX documents
  with packages; 2.0 presents it as what the spec says it is. Everything
  you select, filter, and export speaks OCM vocabulary (component version,
  resource, reference, access, transport), not SPDX vocabulary.
- **One delivery at a time.** 1.x kept a multi-document workspace; 2.0
  deliberately holds ONE delivery: the product's job is understanding
  THIS bundle. Opening another delivery replaces the current one.
- **Embedded SBOMs are evidence, not documents.** 1.x parsed embedded
  SPDX/CycloneDX files into the workspace for full analysis; 2.0 lists
  them per resource, shows coverage, and offers extraction/download; deep
  SBOM analysis is SBOM Lens' job, one download away.
- **The version line restarts at 2.x** with this changelog; 1.x history
  stays in the monorepo CHANGELOG under its 0.x releases.

### Removed (compared with the 1.x OCM flavor, on purpose)
- **Inventory, Conflicts, Licenses, Map, Diff views.** They operated on
  the SPDX mapping; their OCM-native successors are scoped for 2.x
  (delivery-to-delivery diff first). Until then the 1.x flavor remains
  available for these workflows.
- **VEX/CSAF overlay** on deliveries.
- **Compliance profiles and the quality report** (including the "OCM
  component essentials" builtin and `.ocmlens/profile.json`).
- **Open from URL with access tokens.** File open, drag&drop, bare
  descriptors, and (in VS Code) registry access are supported.
- **Spec info tooltips** (the field-level links into the OCM spec).
- **VS Code: comparing two registry versions.** The command returns with
  the 2.x delivery diff; opening a single version from the registry stays.
- **VS Code: workspace compliance profiles** (`.ocmlens/profile.json` is no
  longer read; 2.0 has no profiles yet).

### Migration notes
- **Pinned signature keys carry over automatically** (same origin, same
  pref key `ocmlens.trustedKeys`).
- **VS Code users choose the channel.** 2.0.0 ships as a pre-release: users
  on the release channel stay on 1.x (0.29.6, frozen) until 2.x goes
  stable; *Switch to Pre-Release Version* in the extension page installs
  2.0. Open VSX lists 2.0.0 as its newest version, and not every client
  honors the pre-release flag there, so some Open VSX editors may install
  2.0 directly. Pinned keys from the 1.x extension carry over (same pref
  key in the extension's storage).
- Browser prefs from 1.x other than pinned keys (sidebar width, theme) do
  not apply to the new UI and are simply unused.
- The acceptance report (`ocm-lens-acceptance-report/v1`) is new; the 1.x
  quality-report Markdown export has no 2.0 equivalent until profiles
  return.
