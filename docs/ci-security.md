# CI security and supply-chain hygiene

What runs, when, and what it blocks. GitLab (`.gitlab-ci.yml`) is the primary
pipeline; the GitHub workflows run the same quality gates, the osv-scanner
check, the releases of the mirrored tags, and the publish to the VS Code
Marketplace.

| Job | Pipeline | When | Blocking | What it does |
| --- | --- | --- | --- | --- |
| `test` | GitLab + GitHub | every push (GitHub: pushes to `main` and pull requests) | yes | lint, typecheck, unit tests, and the generated modules (SPDX License List, Cryptography Registry, ScanCode licence classes) must match their sources (`--check` mode of the generators) |
| `osv-scan` | GitLab + GitHub | every push (GitHub: pushes to `main` and pull requests) | yes | known vulnerabilities in `package-lock.json` via [osv-scanner](https://google.github.io/osv-scanner/) |
| `build`, `build-ocm2` | GitLab + GitHub | every push (GitHub: pushes to `main` and pull requests) | yes | production builds. `build` fails when the name OCM Lens or OCM delivery code reaches the SBOM Lens bundle; `build-ocm2` fails when that code is missing from OCM Lens, or when a bundled demo delivery differs from its test fixture |
| `semgrep-sast` | GitLab (template) | every push | findings reported as artifacts | static analysis of the TS/JS sources |
| `secret_detection` | GitLab (template) | every push | findings reported as artifacts | committed-credential scan |
| `renovate` | GitLab | scheduled pipeline only | - | opens dependency-update merge requests |
| `image-scan` | GitLab | SBOM Lens tags (`v*`) | yes | Trivy scan of the released container image (HIGH and CRITICAL, fixable); the bundled example SBOMs are left out, since Trivy would report their packages as part of the image |
| `self-sbom` | GitLab + GitHub | SBOM Lens tags (`v*`) | no | syft generates `sbomlens-<tag>.spdx.json`: every SBOM Lens release ships its own SBOM, which opens in SBOM Lens |
| `publish-marketplace` | GitHub | by hand | - | publishes the vsix GitLab built to the VS Code Marketplace, held against its SHA-256, after a reviewer's approval and without a stored token; see [DEVELOPMENT.md](../apps/vscode/DEVELOPMENT.md#publishing) |

Build outputs, fixtures, and bundled examples are excluded from SAST via
`SAST_EXCLUDED_PATHS`: the fixtures deliberately contain odd-looking data. The
throwaway signing key of the OCM test fixtures is excluded from secret
detection for the same reason (`packages/core/fixtures/ocm/keys/README.md`).

## Renovate

Renovate runs inside the GitLab project as a scheduled pipeline that sets
`RENOVATE_RUN=true`; every other job skips itself in that pipeline. It needs a
project access token in the CI variable `RENOVATE_TOKEN` (scopes `api` and
`write_repository`). Its behavior lives in [`renovate.json`](../renovate.json):
non-major devDependency bumps are grouped into one merge request, runtime
dependencies get their own, `overrides` get their own (see below), and the
lockfile is refreshed weekly.

The weekly lockfile refresh is what keeps the osv-scanner gate green. Most
advisories that reach this tree are transitive, and their fixes usually sit
inside the declared ranges: the lockfile only moves when something moves it.
OSV alerting (`osvVulnerabilityAlerts`) covers direct dependencies only, and
Renovate's `vulnerabilityAlerts` reads GitHub's Dependabot alerts, which are
off on the mirror. So the refresh runs weekly and is exempt from
`prConcurrentLimit`, so that open update requests never hold it back.

**GitHub mirror:** Dependabot stays off on purpose. The mirror is read-only,
so update requests come from the primary repository and history never
diverges.

## Suppressing findings

- **osv-scanner**: add an `osv-scanner.toml` at the repository root with
  `[[IgnoredVulns]]` entries (`id`, `reason`, and an expiry). Every ignore is
  reviewed like code. The expiry key is `ignoreUntil` for now: osv-scanner
  2.7.1 deprecates it in favour of `effectiveUntil` but still honours it,
  while releases before 2.7.1 reject `effectiveUntil` as an unknown key.
  Switch once every scanner that runs the gate, local ones included, is 2.7.1
  or newer. The repository carries no ignore today.
- **Trivy**: add a `.trivyignore` file (one CVE id per line, with a comment
  why). `--ignore-unfixed` is already set, so only fixable findings block.
  The image is pinned by digest, because the job holds the registry
  credentials; an update changes version and digest together.
- **SAST and secret detection**: prefer fixing; for a true false positive use
  a `// nosemgrep` comment with a justification.

## Forcing a transitive fix (`overrides`)

Sometimes the fix for an advisory sits behind a range a dependency cannot
reach: the vulnerable package is four levels down and its parent declares
`^2.0.1` while the fix lands in 5.0.8. Bumping the direct dependency does not
help, and ignoring the finding leaves the vulnerable code in the tree. For
those cases the root `package.json` carries an `overrides` entry.

`overrides` is a blunt instrument. It applies to every transitive occurrence,
silently, forever, and nothing warns when it goes stale, so each entry needs a
reason and an exit condition:

| Override | Why | When it can go |
|---|---|---|
| `fast-uri: ^3.1.4` | GHSA-v2hh-gcrm-f6hx (7.5); the declared ranges (`^3.0.1`) allowed the fix but npm would not re-resolve on its own | once every consumer (ajv, via vite-plugin-pwa and @vscode/vsce) requires 3.1.4 or newer on its own |
| `brace-expansion: ^5.0.8` | GHSA-mh99-v99m-4gvg (7.5); the fix is a major version and the deep `minimatch@5` chain declares `^2.0.1` | once the chain from vite-plugin-pwa via workbox-build down to minimatch ships a minimatch that depends on 5.x |
| `@azure/msal-node: ^7.1.0` | GHSA-xcx6-jx8p-x3h5 (7.5); the fix is a major version and `@azure/identity` (under `@vscode/vsce`) declares `^6.0.0`. The only breaking change in msal-node 7 is in the interactive browser flow; `@azure/identity` loads and constructs credentials with 7.x, and both extensions package with it | once `@azure/identity`, and with it `@vscode/vsce`, depends on msal-node 7 |
| `minimatch: ^11.0.1`, scoped to `eslint`, `@typescript-eslint/typescript-estree` and `@vscode/vsce` | GHSA-g3hv-75wg-m249 (6.9); the fix is a major version and the three declare `^10.x`. Scoped to those three so the `minimatch@5` chain under workbox-build is untouched; minimatch 11 is ESM-only, and all three load it on Node 22 (the lint run and the vsix packaging are the exercise) | once each of the three depends on minimatch 11 |
| `workbox-build > glob: ^14.0.2` | GHSA-3g3m-2fjr-6pw4 (6.3); the fix is three majors up and workbox-build declares `^11.0.1`. Scoped to workbox-build, the only glob in the tree; glob 14 is ESM-only and brings minimatch 11 with it, and the PWA build (generateSW) exercises it | once workbox-build depends on glob 14 |

Two practical notes:

- **Adding the entry is not enough.** `npm install` keeps an already-resolved
  version; the lockfile only moves after an explicit `npm update <package>`.
  Re-run the scanner afterwards to prove the override took.
- **A major jump has to be exercised, not assumed.** These packages sit in the
  build toolchain, so "tests pass" proves little. Run the consumers: the PWA
  build (workbox requires brace-expansion through minimatch) and eslint (same
  chain), plus `npm ci --dry-run` for lockfile consistency.

Renovate treats `overrides` as a dependency type of its own, so a stale entry
surfaces as its own merge request (see the `overrides` rule in
`renovate.json`) instead of hiding inside a grouped devDependency bump.
