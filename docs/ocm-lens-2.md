# OCM Lens 2.x: the OCM-native delivery explorer

> **OCM Lens 2.x** (`apps/ocm-lens`) is a standalone app that models OCM in
> the spec's own vocabulary. It versions independently of SBOM Lens (its own
> 2.x line and changelog in `apps/ocm-lens/`). It runs as the VS Code
> extension `everbright-it.ocmlens` and on the web at
> <https://ocm-lens.everbright-it.de/app/>. It replaced OCM Lens 1.x, which
> mapped OCM onto the SPDX document model inside `apps/web`; 1.x got its last
> update with 0.29.6 and is gone from this repository since OCM Lens 2.5.0.
> The product home is <https://gitlab.com/everbrightit-group/ocm-lens>.

Open a delivery (a CTF as `.ctf`, `.tar` or `.tgz`, a component archive, or a
bare component descriptor) and see it as one picture: which component
versions it aggregates, what actually ships, whether the bytes match the
descriptor, and whether the signatures hold. Everything parses client-side
in a worker; files never leave the machine.

## The model (packages/core, framework-free)

`readOcmBundle` walks the archive once (`walkOcmDelivery`) and builds
`OcmBundle`:

- **Component versions** (`OcmCv`): identity, provider, labels, repository
  contexts, signatures, resources/sources (`OcmArtifact`), references
  (`OcmRef`), plus the verbatim parsed descriptor root: the exact shape
  signature verification normalizes.
- **The reference graph**, reconstructed from the flat archive: aggregation
  is by identity with unbounded depth (the spec sets no limit). Roots are
  CVs nothing points at; a CV referenced twice is `shared` (diamond); a
  cycle-closing edge (the spec is silent on cycles) is marked `cyclic`,
  excluded from incoming-edge counting (which provably leaves every
  strongly connected subgraph with a natural entry point), and shown broken
  in the UI.
- **Transport classification** per artifact: `transported` (localBlob with
  bytes in the archive), `external` (ociArtifact, github, s3, ...),
  `broken` (declared localBlob, bytes missing), `none` (no access, or
  access type `none`: nothing to fetch on purpose), `unknown`. Versioned
  access spellings from the current CLI (`LocalBlob/v1`) classify like their
  base type, and `localOciBlob`, the legacy access with its blob reference
  in `digest`, counts as a local blob. `relativeOciReference` (an artifact
  relative to the OCI repository the component version was stored in) is
  not resolved; it counts as `unknown` and says so in a finding. An image or Helm chart stored by value (what
  `ocm transfer --copy-resources` and `input: helm` write) is a localBlob
  whose bytes are an OCI manifest, or an index over several manifests
  (platforms, build attestations). It is recognised by those bytes, not by
  the media type its access declares, which the signature does not cover.
  It counts as `transported` only when every blob below it is in the
  archive at the declared size (the OCI empty config excepted: its bytes
  follow from its digest), otherwise it is `broken` with
  `OCM_ARTIFACT_INCOMPLETE`. An image the legacy CLI stores as one
  artifact set (a tar of an OCI layout) is read the same way, inside the
  set: see the limits below.
- **Declared digests**: the resource digest is part of the signed
  descriptor, so it decides how the delivered bytes are checked
  (`genericBlobDigest/v1` over the stored bytes, `ociArtifactDigest/v1`
  over the artifact a blob stores). `NO-DIGEST` and
  `EXCLUDE-FROM-SIGNATURE`, which the CLI writes for an artifact without a
  digest by design, declare none: no verdict, and the report counts them
  apart.
- **CLI archive layout** (ocm CLI 0.13): a component version with stored
  artifacts is tagged as an OCI index around its descriptor manifest and
  the artifacts' manifests, and those manifests are listed untagged as
  well; signing leaves the previous descriptor untagged next to the new
  one. The walk reads tagged artifacts first, resolves an index to its
  descriptor manifest, never reads an image or chart manifest as a
  component version, and skips an untagged descriptor for a component
  version a tag already delivered.
- **Completeness**: resources only (sources are provenance, not deployment
  need). `airGapReady` additionally requires a complete in-bundle reference
  closure: an unresolved reference is a network dependency in disguise.
- **Blob statistics** over the content-addressed store: unique blobs,
  sharing, dedup savings.

A bare descriptor opens as a single-CV bundle (`bundleFromDescriptor`);
its localBlob accesses are honestly `broken` until the real delivery is
opened.

## The views (apps/ocm-lens)

- **Dashboard**: the delivery at a glance: CV and root counts, archive size and
  dedup, transported vs external vs broken, digest mismatches, reference
  closure, signatures and SBOM coverage, findings. Every card jumps into the view that explains
  it.
- **Components**: the reference graph as navigation (roots first, diamonds
  badged, cycles broken visibly), with the CV detail in spec vocabulary and
  the verbatim descriptor source.
- **Resources**: every artifact of the bundle in one filterable table;
  artifact detail with access spec, digest verdict, content previews
  (helm/OCI/text/hex from the load-time inspection), SBOM download, and
  blob download-on-demand (`extractDeliveryBlob` re-reads the archive; the
  viewer never hoards blob bytes). A download, like a delivery's VEX or
  CSAF document, hands out only a blob that matches the resource's declared
  digest; an archive that carries several different blobs under the name
  without a digest to tell them apart is refused as ambiguous, and repeated
  archive entries are reported.
- **SBOMs** (2.1): every embedded SBOM tied to the artifact it describes,
  graded by what matched, with a fact sheet per SBOM (see below).
- **Packages** (2.2): every package the SBOMs list, with the artifact it
  ships in; search by name, purl or CPE; license identifiers; versions that
  differ between artifacts; CSV/JSON export (see below). Since 2.3 also
  what the supplier states about known vulnerabilities (VEX and CSAF).
- **Verify**: digests aggregated (checked at load time, mismatches linked;
  "all match" only when every declared digest was checked, otherwise the
  number not checked), signature verification against pinned keys (pref key
  `ocmlens.trustedKeys`, so keys pinned in 1.x carry over) or a pasted PEM
  key or certificate (the chain is NOT validated; the certificate is used
  only for its key), and the acceptance-report export. A PEM signature names the
  certificate it carries and an RFC 3161 time stamp its time, both shown
  and not checked; an OpenPGP or Sigstore signature says why OCM Lens
  cannot check it instead of asking for a key. A signature reads *valid* only when the component versions the
  signed descriptor references are part of the delivery and match the
  digests it records; a differing one makes it *invalid*, a missing one
  *unverifiable*. When the delivery carries a referenced component version
  more than once, every copy is compared, and one that provably differs
  wins over one that cannot be compared.

## SBOM evidence (2.1)

OCM has no formal link from an SBOM resource to the artifact it describes,
so OCM Lens reads the SBOM's own subject (SPDX `DESCRIBES`, CycloneDX
`metadata.component`; without one, at most three top-level packages stand
in) and grades the binding by what matched, strongest first:

- **digest**: a digest the SBOM states for its subject (checksum, digest
  version, `pkg:oci` purl version) is one of the artifact's: the stored
  manifest digest, the declared digest, the `@digest` of its image
  reference, or the image config digest.
- **reference**: same repository path (registry host ignored, so an image
  scanned as `localhost:5000/shop/web` and shipped as
  `registry.example.org/shop/web` matches; whole path segments only) and
  the same tag, but no shared digest. Typical for an
  image scanned from the local Docker daemon before the push: such an SBOM
  carries a local identity, not the pushed digest, and says so ("digest
  differs").
- **component**: the SBOM names the component version (normalized name and
  version, e.g. `sbomlens v0.29.8` for `.../sbom-lens 0.29.8`), as release
  and source SBOMs do. It speaks for the software of that component
  version, not for its charts or configuration.
- **none**: the subject matches nothing in the delivery.

Candidates in the SBOM's own component version come first; equal matches
are flagged as ambiguous. Coverage is graded per artifact that ships
software (`SBOM_EXPECTED_TYPES`: `ociImage`, `executable`, `npmPackage`,
`mavenArtifact`, `maven`, `wasm`, `vscodeExtension`, and an `ociArtifact`
whose stored config is an image config): bound, unverified (an analysed
SBOM sits next to it but identifies something else), declared (an SBOM is
declared but external, unreadable or not analysed yet), or missing.

The worker parses each extracted SBOM with the core parsers and keeps only
a summary (`SbomAnalysis`: spec, generator, field coverage, subject, the
NTIA minimum elements and the BSI TR-03183-2 approximation with its format
gate); parsed documents never reach the UI. The analysis is its own worker
job, started right after the delivery is open, so the dashboard never waits
for SBOM parsing; results only land in the delivery they were started for.
`sbomEvidence` grades the summaries and is pure, so the view and the
acceptance report share it. SBOM evidence never changes the transport
verdict.

The NTIA profile gates its document checks (author, timestamp, namespace,
dependency relationships) and only meters the package fields, so its gated
count alone would call an SBOM complete whose packages lack suppliers.
`ntiaSummary` reads both levels: the document checks, and the package-level
minimum element (version, supplier, unique ID) with the lowest coverage.
Checksums and licenses are measured but are not NTIA minimum elements.

`OCM_SBOM_MISSING` is a warning when the delivery carries SBOMs but leaves
software out, and a note when it carries none (most deliveries today).

## Packages (2.2)

The Packages view answers "what ships, where, and is X in it?" for the
whole delivery. Each analysed SBOM's packages are listed once per identity
and version (`packageKey`: the purl without version, else the lowercased
name; plus the version), with every place they ship: the artifact the SBOM
is bound to by digest or reference, the component version it names (by
component), or, for an SBOM that identifies nothing, that SBOM alone. The
binding strength from the SBOM evidence travels with each place. Packages
without a purl are identified by name and version only, so two of them
from different ecosystems with the same name and version share one row: a
search then names one place too many rather than one too few.

- **Search** goes through the core workspace search: a purl
  (`pkg:deb/debian/openssl`, with or without version) or a CPE matches by
  identity, anything else by name, version and purl text. Every answer
  names where the matches ship and which artifacts that ship software were
  *not* searched, with the reason (no SBOM, SBOM outside the delivery,
  unreadable, not analysed yet), plus those covered only by an SBOM that
  does not identify them or that matches by repository and tag but states
  a different digest (it may describe a local build), the packages an
  identity search cannot find (no purl, no CPE), and whether a filter
  narrows the search. A "not found" is only as good as that list;
  `searchAnswer` builds it in the core, the view only renders it.
- **Licenses**: the concluded license, else the declared one, per package;
  identifiers checked against the SPDX License List (listed, deprecated,
  LicenseRef, not on the list) and counted, plus packages without a license
  and values that are not SPDX expressions. What a license obliges is not
  judged.
- **Versions**: identities that ship in more than one version. Versions
  that differ between places come first; several versions inside one
  artifact (nested npm dependencies) are shown on request.
- **Export**: CSV with one line per package and place, or JSON
  (`ocm-lens-packages/v1`) with every place plus what the list does not
  cover. Both export the current filter. The acceptance report carries key
  figures only (an additive `packages` object in the JSON); it is exported
  only when it is complete (no SBOM analysis running, package lists read),
  otherwise the reason is shown.

The worker hands over package lists, not documents: `packageList` keeps
every package element, without files (image scanners list thousands per
image, far more than packages), without the raw JSON and the
relationships, with CPEs as the only external references. The SBOM's
subject (the image or product it describes) stays in the list, because it
ships too and a search must find it; it is marked while the SBOM names at
most three subjects, since some generators list every package as
described. The lists are read when the Packages view or
the report needs them, as their own worker job; the UI loads them into one
core workspace (`packageWorkspace`) and `deliveryPackages` joins them with
the SBOM evidence. Both are pure and shared by the view and the report.

## Vulnerability communication (2.3)

The Vulnerabilities tab of the Packages view shows what the supplier
states about known vulnerabilities in the delivered packages. The sources
are OpenVEX and CSAF 2.0 or 2.1 documents, offline only:

- **in the delivery**: a resource whose type or media type names VEX, CSAF
  or an advisory, or a JSON or text blob whose content preview carries the
  OpenVEX `@context` or the CSAF `csaf_version` (`vexResources`). Stored
  ones are read through the worker when the view or the report needs them
  (the walker stays unchanged); one declared with an
  external access is named and never fetched, and one larger than the
  core's 8 MB document limit is named as unreadable without being
  extracted (the same limit applies to added files).
- **added by the reader**: a button in the tab, or a file dropped onto an
  open delivery (a VEX or CSAF file never replaces the delivery; without
  one open, the app says to open the delivery first).

Matching is the core's `matchVex` (purl, CPE, file hash; the OpenVEX time
rule; versionless identifiers cover every version), run against the
package workspace. `deliveryVex` adds the delivery view: per package the
most cautious statement any of its SBOM elements received, per
vulnerability the packages and places it reaches, and the statements that
reach no package (`matchVex` reports which statements reached an element
through its optional `reached` set). Those stay visible with the artifacts
the package list does not cover, because the named product may ship
there. A vulnerability search that finds nothing says that no statement
was found, not that the delivery is unaffected; packages without a purl or
CPE are counted, since no statement can name them.

Exports carry `vex_status` and the vulnerabilities per package when
documents are loaded; the acceptance report gets a "Vulnerability
communication" line and section and an additive `vex` object.

## The acceptance report

`acceptanceReport` renders the delivery acceptance protocol as Markdown and
schema-stable JSON (`ocm-lens-acceptance-report/v1`): verdict with reasons,
component table, transport gaps, digest integrity, signature results, SBOM
evidence (when the SBOMs were analysed: an additive `sbomEvidence` object
in the JSON), package figures (2.2: an additive `packages` object; the
export reads the package lists first, so the report does not depend on
which views were open), findings. Deterministic by construction (timestamp and tool
version are injected), golden-tested. The verdict is one of three:
self-contained; needs network to deploy (external access, references
outside the bundle, unknown access types); or incomplete delivery (a
localBlob missing or cut short), which outranks the other two because no
network brings such a blob back. The JSON keeps `airGapReady` plus the
reasons, broken ones first. That verdict answers transport only, so when
delivered bytes differ from their descriptor the Verdict section opens with
the number of digest mismatches, ahead of the transport answer, and the
dashboard shows them as a red chip that leads to Verify; the JSON lists them
under `digests.mismatch` and keeps its shape.

## The demo delivery

`ecme-delivery.ctf.tar` (synthetic vendor "ECME Corp") exhibits every
verdict the product can give: three aggregation levels
(platform, observability, base), a diamond (base referenced twice), one
external `ociArtifact`, a deliberate digest mismatch (`obs-config`), two
embedded SPDX SBOMs, and `ecme.org/webstack`, signed with the **ocm CLI
v0.13.0 (RSASSA-PSS, jsonNormalisation/v4alpha1)** against the committed test
keypair. Paste or pin `examples/ecme-public-key.pem` in the Verify view and
the signature turns green. Fixture facts are
pinned by `bundle.demo.test.ts`; the generator guards the signed blobs'
bytes by hash.

A second demo, `ecme-sbom-delivery.ctf.tar` (generated by
`buildSbomDemoCtf`, pinned by `packages/core/src/ocm/sbom-demo.test.ts`),
shows SBOM evidence: one shop whose SBOMs bind by digest (stored manifest,
image config digest), by reference (scanned on another registry, digest
differs), and by component (a release SBOM), one SBOM outside the delivery
and one image without any. Its packages feed the Packages view: purls and
CPEs to search by, licenses, and openssl in two versions in two images.
Its VEX documents feed the Vulnerabilities tab: OpenVEX for the whole shop
(one statement names a product no SBOM lists), a CSAF advisory stored as a
generic JSON blob in the api component, and one declared outside the
delivery. Vulnerability ids are demo ids (`GHSA-demo-ecme-NNNN`).

## The VS Code extension (apps/vscode-ocm)

Since 2.0.0 the extension `everbright-it.ocmlens` bundles this app: `npm
run build:vscode -w @sbomlens/ocm-lens` builds the webview variant into
`apps/ocm-lens/dist-vscode`, and the extension's `compile` copies it into
`media/`. The shared shell (`packages/vscode-shell`) owns the custom
editor, folder open, workspace scan, registry fetch, and deep link; the
app talks to it through a small host layer (`apps/ocm-lens/src/host/`):

- **Files in:** the shell pushes small files as bytes (`ingestFiles`) and
  files over 32 MB as webview-resource URIs (`ingestUris`), which the app
  fetches into disk-backed Blobs. One file opens as itself; several
  descriptors become one bundle (`bundleFromDescriptors`); with archives
  among them, the first archive opens and the rest is named. A file the
  shell cannot hand over (the resource fetch fails) is reported by name and
  reason (`HOST_FILE_UNREADABLE`) instead of being parsed as an empty file.
- **Protocol:** the messages live in the shell
  (`packages/vscode-shell/src/protocol.ts`, subpath export
  `@sbomlens/vscode-shell/protocol`), shared by both Lens webviews; neither
  webview depends on the other's app package.
- **Worker:** the webview CSP allows `worker-src blob:` only, so the bundle
  worker is a single file (`inlineDynamicImports`) instantiated from a Blob.
- **Prefs:** the shell snapshots `ocmlens.*` keys from the extension's
  storage into the page and persists writes, so pinned keys carry over
  from the 1.x extension. `prefs` messages keep the page current: VS Code
  loads a hidden tab again from its first HTML, and another tab may have
  pinned a key since.
- **Saves:** webviews cannot download; reports, SBOMs, and artifact blobs
  go to the host as `exportBytes` and through VS Code's save dialog. The
  dialog suggests a plain file name in the workspace folder: a resource
  name or a registry version is reduced to its last path segment and to
  characters safe in a file name.
- **One delivery per panel:** the shared panel is set up again for every
  open. The setup before loses its message listener, and whatever it still
  posts is dropped, so a `ready` is answered once, with the files of the
  open the panel shows; the app drops an answer that arrives for a
  delivery opened earlier.

## Releases

OCM Lens 2.x has its own version line and tags (`ocm-lens-v<version>`) and
is on the release channel of both stores since 2.5.0 (2.0.0 to 2.4.x were
pre-releases). The two package.json files that carry the version, the
changelog and the publish jobs are described in
[apps/vscode/DEVELOPMENT.md](../apps/vscode/DEVELOPMENT.md).

## Size behavior (air-gap scale)

- **Plain `.tar`/`.ctf` has no size limit.** The walk reads 512-byte
  headers and skips blob data by offset; memory stays constant regardless
  of archive size. Entries larger than **8 GiB** are supported in both
  spellings real tools write (GNU base-256 and Go's PAX `size` records;
  the ocm CLI is Go).
- **Structure is read wherever it sits.** Entries are held in memory up to
  **512 MB** per archive. The structure past that point (the artifact
  index, descriptor manifests, descriptors, the manifests of stored
  images) is read on demand, so a large delivery keeps every component
  version and every stored image is judged with all its layers. A manifest
  larger than **4 MiB** (what registries accept) is not read as one; a
  descriptor larger than **64 MB** is reported, not read.
- **Digest checking is budgeted.** The one full-byte read the walk performs
  (hashing declared localBlobs for their verdict) stops at **256 MB** per
  open; beyond it, verdicts open as `pending` and the dashboard says so.
  "Check now" in the Verify view (or per artifact in the drawer) runs the
  deferred checks with progress: same semantics, just when you ask.
  Reports state deferred checks explicitly instead of implying a verdict.
- **SBOM analysis is budgeted too.** Up to **64 MB** of SBOM text is
  parsed while the delivery opens; the rest is marked deferred, and
  "Analyse now" in the SBOMs view parses it with progress.
- **Sorting and reading YAML stay quick on crafted files.** Lists compare at
  most eight combining marks in a row. YAML is read in one pass, and a
  document that repeats a key in a map or holds more than **1,000 aliases**
  is refused.
- **`.tgz` unpacks within a budget set by its size**: 200 times the
  compressed size, at least **256 MiB**, at most **2 GiB**
  (`DecompressionStream` has no random access, so a compressed delivery is
  unpacked whole). Past the budget the app answers `GZIP_TOO_LARGE` with a
  repack hint; a download or a deferred check on the same delivery keeps to
  the same budget. Air-gap bundles should be plain tar anyway.
- **Compressed blobs unpack within a budget too.** For kind detection and
  previews a gzip blob unpacks to at most **256 MiB**, all blobs of a
  delivery together to **1 GiB**. A blob past either stays packed: it shows
  as its stored bytes, its digest is judged on the stored bytes (what the
  ocm CLI hashes), and the findings say how many stayed packed
  (`OCM_BLOBS_NOT_UNPACKED`). A compressed SBOM unpacks to at most
  **512 MB**.
- Dev/QA hook: `?open=<same-origin path>` loads a delivery on start;
  `&budget=<bytes>`, `&mat=<bytes>` and `&sbombudget=<bytes>` override the
  eager-hash budget, the materialization cap and the SBOM analysis budget
  (e.g. `?open=examples/ecme-delivery.ctf.tar&budget=0`).
  Large local QA deliveries go in `apps/ocm-lens/qa/` (gitignored, outside
  `public/`): the dev server serves them at `?open=qa/<file>`, and no build
  ever copies them.

## Limits (deliberate, 2.x)

- Read-only; no signing, no registry writes. A component version comes from
  a registry only in the VS Code extension (*Open component version from
  registry*); the browser cannot reach registries, which answer no
  cross-origin requests.
- Registry access (VS Code extension): the token service has to live on the
  registry's own host or be one of the known token hosts (Docker Hub,
  gitlab.com); a self-managed GitLab with a separate registry domain does
  not authenticate. Redirects are followed only to https and never carry
  the credential or the token. Every answer is read up to a limit
  (manifests 4 MB, tag lists 16 MB, the descriptor layer 64 MB, other
  layers 50 MB each and 256 MB in total; a layer past its limit is
  skipped), a layer counts only when its bytes match the digest that names
  it, and tags and digests are taken only in their OCI grammar. An index is
  resolved the way the walker resolves one: the entry it types as the
  descriptor (`artifactType`), else the manifest it lists that carries a
  descriptor, looking at no more than 16, two levels deep at most.
- Signature verification: RSASSA-PSS and PKCS#1 v1.5, hex or PEM
  encoded, over `jsonNormalisation/v4alpha3`, `v4alpha2` and `v4alpha1`
  (the current ocm CLI, which signs with v4alpha3 since 0.23.0) and `v3`
  and `v2` (the legacy CLI), each by the rules of the CLI that defines it
  and pinned by a corpus of descriptors those CLIs signed
  (`packages/core/fixtures/ocm/normalisation`). The legacy `v1` is named
  as not computed. Certificate chains, trust policies and RFC 3161 time
  stamps are shown, not validated (key pinning is the honest alternative);
  OpenPGP (GPG) and Sigstore signatures are named, not checked. The first
  32 signatures of a component version are checked; the rest is listed as
  not checked.
- SBOMs are graded as evidence (binding, coverage, fact sheet), and their
  packages are listed with where they ship. Vulnerability statements come
  only from VEX and CSAF files (in the delivery or added), never from an
  online lookup; OCM Lens does not scan. Dependency graphs and cascades
  stay in SBOM Lens; files listed in SBOMs are counted, not listed, so a
  statement that names a product only by a file hash reaches a package
  with that checksum or with a distribution artifact of that hash, never a
  file entry (it then shows as a statement without a package). SBOMs and VEX
  documents attached to images as OCI referrers are not read.
- Stored images and charts are checked byte by byte: the resource digest
  covers the manifest or index, and every blob below it (the manifests an
  index names, every config and layer) is hashed against the digest
  recorded for it. A blob that differs makes the verdict a mismatch, a
  missing one makes the resource incomplete, and a manifest named by an
  index that cannot be read as one leaves the verdict unchecked. The
  layers count against the hash budget; past it the verdict is `pending`
  until "Check now". An image stored as one artifact set
  (`ociArtifactDigest/v1`) is held to the same rule: its main artifact is
  the one the `software.ocm/main` annotation names, or the only one the
  set's index lists (several without the annotation name none, and the
  verdict stays unchecked), every manifest, config and layer below it is
  hashed in the `blobs/<alg>.<hex>` and `blobs/<alg>/<hex>` layouts, a
  blob the set lacks gives `OCM_ARTIFACT_SET_INCOMPLETE`, and a set past
  the 64 MiB load cap is read in pieces off the archive. Layer digests
  other than SHA-256 leave the verdict unchecked (SHA-512 is computed for
  a blob small enough to read whole).
- Archives: up to 10,000 entries; ZIP is refused with a repack hint, and
  links inside tars are never followed. A compressed `.tgz` unpacks to at
  most 2 GiB (repack larger ones as plain `.tar`, which streams). Content
  previews are capped at 64 KB of text, 500 listed files and a 256-byte
  hex head.
- Digests and signatures need `crypto.subtle`, so the web app checks them
  only in a secure context (HTTPS or localhost).
- One delivery at a time; comparing two deliveries is not built.
