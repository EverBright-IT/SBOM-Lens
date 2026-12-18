# SBOM Lens for VS Code

[![Open VSX Version](https://img.shields.io/open-vsx/v/everbright-it/sbomlens?label=Open%20VSX)](https://open-vsx.org/extension/everbright-it/sbomlens)
[![VS Marketplace](https://img.shields.io/visual-studio-marketplace/v/everbright-it.sbomlens?label=VS%20Marketplace)](https://marketplace.visualstudio.com/items?itemName=everbright-it.sbomlens)

View SPDX and CycloneDX SBOMs and CBOMs, including cascading document
hierarchies, right in your editor. The full [SBOM Lens](https://sbom-lens.everbright-it.de/) viewer as a
custom editor: Explore tree, document map, inventory, supplier list, version
conflicts, release diff, and quality reports.

![The Explore view: a release cascade as one tree, detail pane with relationships, document map](https://sbom-lens.everbright-it.de/assets/hero-explore.png)

## Opening documents

- **Open with SBOM Lens**: right-click a `.spdx`, `.spdx.json`,
  `.spdx3.json`, `.spdx.jsonld`, `.spdx.yaml`, `.cdx.json` or `.cdx.xml`
  file, or one named `bom.json`, `bom.xml`, `cbom.json` or `cbom.xml` (also
  `*.bom.json`, `*.bom.xml`, `*.cbom.json` and `*.cbom.xml`), in the explorer
  (or use *Reopen editor with...*).
  Multi-select several files and they open together in one panel, with
  cross-document references resolved between them.
- **Any other file name**: open the file, then run *Open with SBOM Lens*
  from the command palette. It opens the active file whatever it is
  called; the content decides what it is.
- **Open folder with SBOM Lens**: right-click a folder, and every SPDX
  document under it loads into one panel.
- **SBOM Lens: Scan workspace for SBOMs**: the command-palette way to load
  the whole workspace (files over 50 MB are skipped).
- **From URL**: fetches run in the extension host, so browser CORS limits
  don't apply. Access tokens are kept in VS Code's secret storage.

## What you get

- **Cascades as one tree.** `ExternalDocumentRef` links resolve across
  everything you load, by checksum first and then namespace, and render as one
  continuous tree: release, component, sub-SBOM, package. Unresolved
  references become actionable placeholders.
- **Analysis views.** A sortable cross-cascade inventory (CSV/JSON export via
  the native save dialog), a licence inventory (every SPDX identifier across
  the cascade with its status on the SPDX License List, CSV/Markdown export),
  a supplier list (suppliers or originators with the countries and licences
  their packages state, as the SBOMs write them, CSV/JSON export),
  version-conflict detection, release-to-release diffs, and a quality report
  per document against the NTIA minimum elements (2021), the
  [CISA 2026 minimum elements](https://www.cisa.gov/resources-tools/resources/2026-minimum-elements-software-bill-materials-sbom) that replace them,
  [BSI TR-03183-2](https://www.bsi.bund.de/dok/TR-03183) (field coverage, and the
  licence fields of section 6.1), the
  [OpenChain Automotive SBOM v1.1](https://github.com/OpenChain-Project/Automotive-SBOM)
  mandatory fields, the SBOM content of the
  [FDA 524B guidance (02/2026)](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/cybersecurity-medical-devices-quality-management-system-considerations-and-content-premarket),
  the [G7 SBOM for AI minimum elements](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/KI/SBOM-for-AI_minimum-elements.html)
  (model and dataset meters scoped to those components), or, for a
  CycloneDX CBOM, the cryptographic inventory the EU PQC roadmap asks for,
  the DORA certificate register, PCI DSS 12.3.3 and the parameter tables of
  BSI TR-02102-1 (2026-01). A CycloneDX 1.6 CBOM is read the way generators
  write it: the class of an algorithm comes from its OID and its name, and
  a component shows where it was found in the code when the BOM says so.
  Each report links its requirement source; none states conformance.
- **Your own compliance rules.** Drop a `.sbomlens/profile.json` into the
  workspace and every panel picks it up as a quality profile: thresholds,
  field patterns, coverage gates. Reports export as Markdown.
- **VEX and advisory overlay.** Open an OpenVEX document or a CSAF advisory
  (or a folder of them) next to your SBOMs and see what the supplier
  communicates about known vulnerabilities: per-package statements with
  status, justification and remediations, a VEX column and status filter in
  the inventory, findings in the exports. Matched by package URL, CPE or
  file hash, newest statement wins. Each CSAF document is measured against
  the clauses of BSI TR-03191 a file can show, as facts with clause numbers.
  A communication channel, not a scanner.
- **Spec findings.** Every document is checked against the specification it
  claims to follow: relationship types outside the vocabulary, digests whose
  length cannot match their algorithm, license expressions that do not parse,
  identifiers off their grammar. They stay warnings and sit next to the
  document, told apart from parser notes so you always know which you are
  looking at. A reading aid, not a conformance verdict.
- **Private by design.** Documents are parsed locally inside the editor.
  Nothing is uploaded anywhere.
- Field info tooltips carry the SPDX 2.3 spec docs and link into the exact
  section of the specification; the theme follows your editor.

> Working with **Open Component Model** deliveries (component descriptors,
> CTF / component archives)? That is
> [OCM Lens](https://open-vsx.org/extension/everbright-it/ocmlens), the
> sibling extension built from the same codebase. SBOM Lens stays a focused
> SPDX viewer.

## Limits

- **SPDX 2.x** (tag-value / JSON / YAML) in full; **SPDX 3.0.x** as JSON-LD
  with the core/software profiles mapped; **CycloneDX 1.x** as JSON or XML,
  including BOM-Link cascades and CBOM cryptographic assets.
- The **workspace scan skips files over 50 MB** (open those by hand). A
  single large SPDX document has no hard cap; parsing runs off the UI thread.
- Compliance profiles are capped at 64 KB / 200 checks; up to 16 persist.
- No license-compliance judgement, and no vulnerability data in the core
  model (VEX and CSAF stay an overlay): license and quality fields are shown,
  counted and checked against the SPDX License List (identifiers and
  deprecation flags only), never interpreted. Spec findings
  check expression GRAMMAR, not whether an identifier is on the list; for
  authoritative conformance verification use
  [spdx/tools-java](https://github.com/spdx/tools-java).
- Documents are parsed locally and never uploaded; only preferences and
  imported profiles persist.

## Install

- **Open VSX** (VSCodium, Cursor, Gitpod, Theia):
  [`everbright-it.sbomlens`](https://open-vsx.org/extension/everbright-it/sbomlens),
  or search "SBOM Lens".
- **VS Code Marketplace**:
  [`everbright-it.sbomlens`](https://marketplace.visualstudio.com/items?itemName=everbright-it.sbomlens),
  or search "SBOM Lens" in the Extensions view.

## Links

- [Source](https://gitlab.com/everbrightit-group/sbom-lens) (GitLab,
  canonical), or the [GitHub mirror](https://github.com/EverBright-IT/SBOM-Lens)
- [Report a bug](https://github.com/EverBright-IT/SBOM-Lens/issues): GitHub is
  where the public tracker lives
- [Changelog](https://gitlab.com/everbrightit-group/sbom-lens/-/blob/main/CHANGELOG.md)
- Use it without VS Code: <https://sbom-lens.everbright-it.de/app/>
- Building, testing, publishing this extension:
  [DEVELOPMENT.md](https://gitlab.com/everbrightit-group/sbom-lens/-/blob/main/apps/vscode/DEVELOPMENT.md)

Apache-2.0 © [EverBright IT GmbH](https://everbright-it.de). We help teams
with CRA/SBOM readiness and secure AI adoption.
