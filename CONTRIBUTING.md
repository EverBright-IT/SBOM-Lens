# Contributing to SBOM Lens

Thanks for helping! The bar for this codebase is *minimal and deliberate*: every
dependency, feature, and abstraction has to earn its place.

## Issues

Bugs, ideas and questions go to the
[GitHub tracker](https://github.com/EverBright-IT/SBOM-Lens/issues); its forms
ask for what we need. Attach only synthetic examples, never SBOMs of your own
products or of customers. Security reports go privately, as
[SECURITY.md](SECURITY.md) describes.

## Setup

```sh
npm ci
npm run dev
```

Before opening a merge request:

```sh
npm run lint && npm run typecheck && npm test && npm run build
```

## How a merge request lands

Open a merge request on [gitlab.com](https://gitlab.com/everbrightit-group/sbom-lens)
or a pull request on the GitHub mirror. Its pipeline runs lint, typecheck,
the test suite and the osv-scanner check of the lockfile; GitLab adds Semgrep
SAST and secret detection. A maintainer reviews the change; once accepted, it
is applied in the primary repository and ships with the next release. `main`
carries one commit per release plus dependency and documentation commits in
between, and `CHANGELOG.md` names every change a release brings.

## Ground rules

- **Every change comes with tests.** New functionality gets tests in the
  automated suite (Vitest, `npm test`), and a fix starts with a test that
  fails without it. A merge request without tests for what it changes is not
  merged.
- **`packages/core/` stays framework-free.** No React, no state libraries, no
  DOM globals: ESLint enforces this. Core logic must be testable in plain
  Vitest without a browser. The web app talks to its host environment only
  through the adapter in `apps/web/src/host/` (ESLint blocks direct
  localStorage/sessionStorage elsewhere).
- **Parsers never throw on bad input.** Real-world SBOMs are dirty; anomalies
  become diagnostics (`{severity, code, message, line?}`) and parsing continues.
  If you find a document that breaks this rule, that document is a test fixture
  waiting to happen.
- **Fixtures are synthetic.** Never commit real customer/internal SBOMs. Distill
  the quirk into an invented fixture under `packages/core/fixtures/` and cover
  it with a test. You can validate against private data locally with
  `SBOM_CORPUS_DIR=... npm run check-corpus`. The one real pair in the tree,
  `apps/web/public/examples/php`, is what the PHP Group publishes, unmodified,
  with its origin and licences next to it.
- **Fixture and example bytes are load-bearing.** Cascade resolution matches
  SHA-1 checksums, so formatters must not touch `packages/core/fixtures/` or
  `apps/web/public/examples/` (see `.prettierignore` / `.gitattributes`).
  Regenerate the examples with `npm run generate:examples`; the binary OCM
  fixtures come from `npm run generate:ocm-fixtures -w @sbomlens/core` and are
  pinned byte-for-byte by tests.
- **Keep the UI lean.** System fonts, slate + one accent color, no component
  libraries. Large lists must be virtualized.
- **Docs move with the code.** A change that users see updates the README or
  the page under `docs/` that describes it, and `CHANGELOG.md` (OCM Lens:
  `apps/ocm-lens/CHANGELOG.md`). The still of the demo cascade in the README
  comes from `npm run screenshot -w @sbomlens/web` (set `SCREENSHOT_URL` when
  the app does not run on the dev server's port). The animation at the top of
  the README and of the extension README is filmed from the views tour on the
  project page and linked from there; it is not part of this repository.

## Commit style

Conventional-ish: `feat(core): ...`, `fix(ui): ...`, `docs: ...`. Keep subjects under
~70 characters; explain the *why* in the body when it isn't obvious.
