# Security Policy

SBOM Lens and OCM Lens are client-only viewers: documents and deliveries are
parsed locally in the browser (or the VS Code webview) and never uploaded.
Even so, a viewer for untrusted supply-chain documents is security-relevant
software: we treat parser robustness, archive handling, and the deployment
story as part of the attack surface and want to hear about anything you find.

## Reporting a vulnerability

Please report it privately through GitHub:
<https://github.com/EverBright-IT/SBOM-Lens/security/advisories/new> (for OCM
Lens: <https://github.com/EverBright-IT/OCM-Lens/security/advisories/new>).
Or email **tech@everbright-it.de** with:

- a description of the issue and its impact,
- reproduction steps or a proof-of-concept file (crafted SBOMs or archives are
  welcome as attachments),
- the version (`git tag` or vsix version) you tested.

Please **do not** open a public issue for security reports. You will get an
acknowledgement within **3 business days** and our assessment within **14
days**. We will credit you in the release notes unless you prefer otherwise.

## Scope

In scope:

- Parsing of untrusted input: SPDX (tag-value, JSON, YAML, JSON-LD),
  CycloneDX (JSON, XML), OpenVEX and CSAF documents and compliance profiles
  in SBOM Lens; OCM deliveries in OCM Lens (tar and gzip handling,
  decompression limits, path traversal: archive entry names are never used as
  file-system paths, and links inside archives are never followed), and the
  digest and signature verdicts of OCM Lens.
- The web apps and their PWA and service-worker behavior, the deployment
  catalog (`sbomlens.catalog.json`) and its URL restrictions, deep links, and
  token handling (sessionStorage, VS Code secret storage).
- The VS Code extensions: webview CSP, the extension-host bridge (fetch,
  secrets, preferences, export, registry access), and the vsix build.
- The published container image and the CI supply chain of this repository.

Out of scope:

- Vulnerabilities in third-party SBOM *generators*.
- Issues that require a compromised host or browser.
- The content of SBOMs themselves: we display them; we do not vouch for
  them. OCM Lens checks digests and signatures against what a delivery
  declares and the key you supply; it does not vouch for a supplier.

## Supported versions

The latest release of each product receives fixes: SBOM Lens (0.x, `v*`
tags) and OCM Lens 2.x (`ocm-lens-v*` tags). There are no long-term support
branches. The OCM Lens 1.x extension (0.29.6, still the version on the
release channel of the VS Code Marketplace) is frozen and receives no fixes;
switch to the 2.x pre-release.

## Our own supply chain

Every push runs an osv-scanner gate, SAST, and secret detection; releases add
a Trivy image scan and ship their own SPDX SBOM (`sbomlens-<tag>.spdx.json`).
Details: [docs/ci-security.md](docs/ci-security.md).
