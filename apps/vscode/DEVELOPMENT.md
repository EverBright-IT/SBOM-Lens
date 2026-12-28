# VS Code extensions: development and publishing

Maintainer documentation for both extensions: SBOM Lens (`apps/vscode`) and
OCM Lens (`apps/vscode-ocm`). The user-facing extension pages are the READMEs
next to their manifests ([SBOM Lens](README.md),
[OCM Lens](../vscode-ocm/README.md)): they are rendered verbatim as the store
listings, so keep build and publish details out of them.

## Development

```sh
npm install                                    # repo root
npm run build:vscode -w @sbomlens/web          # SBOM Lens webview into apps/web/dist-vscode
npm run compile -w sbomlens                    # extension bundle + media copy
npm run build:vscode -w @sbomlens/ocm-lens     # OCM Lens webview into apps/ocm-lens/dist-vscode
npm run compile -w ocmlens
```

Then open the repo in VS Code and press **F5**: "Run SBOM Lens extension" or
"Run OCM Lens extension". Their pre-launch tasks run the two build steps of
that extension.

### Manual F5 checklist

- [ ] Open a multi-MB `.spdx` file via "Reopen editor with...", then pick
      "SBOM Lens": it parses off-thread (UI stays responsive), tree renders.
- [ ] Drop several files of a cascade into the panel: references resolve,
      document map fills in.
- [ ] Multi-select two cascade files, then "Open with SBOM Lens": ONE shared
      panel with both documents linked.
- [ ] A file named exactly `bom.json` (and `bom.xml`): offered in "Reopen
      editor with...", has the explorer menu entry, and is found by the
      folder and workspace scans.
- [ ] A file with a free name (`sbom.json`): open it as text, run "Open
      with SBOM Lens" from the command palette, and it opens in the viewer.
      With no editor open the command is not offered; with a non-file tab
      active it shows a hint instead of doing nothing.
- [ ] Right-click a folder, then "Open folder with SBOM Lens": only that
      folder's SBOMs load; re-running replaces the shared panel's content.
      Run it three times on different folders: the panel shows the last
      folder's documents only, each once, and an export opens one dialog.
- [ ] "SBOM Lens: Scan workspace for SBOMs": singleton panel, progress
      notification; a file over 32 MB loads as well (served from disk).
- [ ] From URL with a token: token survives a window reload
      (`context.secrets`), fetch works against a CORS-less server.
- [ ] Inventory > Export CSV: native save dialog, file lands on disk.
- [ ] Field info icon links open the specification in the external browser:
      SPDX for an SPDX document, the CycloneDX reference for a CycloneDX BOM.
- [ ] A `.sbomlens/profile.json` in the workspace shows up in the Quality
      section's profile dropdown of every panel.
- [ ] Switch editor tabs away and back: panel state is retained
      (`retainContextWhenHidden`).
- [ ] Remote/WSL window, if available: all of the above.

OCM Lens 2.x ("Run OCM Lens extension"):

- [ ] Open a `.ctf` (custom editor): the 2.0 dashboard shows the delivery;
      Components, Resources, and Verify work.
- [ ] Right-click a folder with several `component-descriptor.yaml` files
      then "Open folder with OCM Lens": ONE bundle, references resolved
      across the files.
- [ ] "OCM Lens: Open component version from registry..." against
      `ghcr.io/open-component-model/ocm` / `ocm.software/ocmcli`: tags list,
      the version opens in the 2.0 views.
- [ ] Run the same command again: the component is offered first, opens
      without further questions, and its close button removes it from the
      list. "Other component..." leads to the two questions. With
      `ocmlens.rememberComponents` off, nothing is offered.
- [ ] "OCM Lens: Set registry credential..." stores/clears a `user:token`.
- [ ] Deep link: `open 'vscode://everbright-it.ocmlens/open?path=...'`
      with an absolute `.ctf` path opens the delivery after the consent
      prompt. With a `.ctf` over 32 MB it opens in the editor (served from
      disk); with a directory as the path it is refused with a message.
- [ ] Open two deliveries from the registry one after the other: the
      panel shows the second, under the second's title.
- [ ] A `.ctf` over 32 MB opens without freezing the extension host
      (pushed as a resource URI, streamed from disk).
- [ ] A key pinned in the 1.x extension verifies the ECME demo signature
      without pasting it again.
- [ ] Export the acceptance report and download an artifact blob: both
      open VS Code's save dialog and write the file. The dialog suggests a
      plain file name in the workspace folder, also for a resource whose
      name contains `/` or `..`.
- [ ] Light and dark theme both render correctly.

## Packaging

```sh
npm run package -w sbomlens        # writes sbomlens.vsix (repo root)
npm run package -w ocmlens         # writes ocmlens.vsix (repo root)
```

The vsix ships zero runtime dependencies (`vsce --no-dependencies`; the
extension is a single esbuild bundle). `.vscodeignore` is an allowlist: new
files are excluded from the package unless explicitly added there.

## Releasing

- **SBOM Lens** releases on the 0.x line shared by the root package and the
  workspaces `@sbomlens/core`, `@sbomlens/vscode-shell`, `@sbomlens/web` and
  `sbomlens`: bump them together, date the section in `CHANGELOG.md`, run
  `npm install --package-lock-only`, and tag `v<version>`.
- **OCM Lens** has its own 2.x line: `apps/ocm-lens/package.json` and
  `apps/vscode-ocm/package.json` carry the same version (the UI reads it from
  package.json). Bump both and `apps/ocm-lens/CHANGELOG.md`, run
  `npm install --package-lock-only`, and tag `ocm-lens-v<version>`. A lockstep
  `npm version <v> --workspaces` bumps these two as well;
  `apps/ocm-lens/src/version.test.ts` fails the suite when that happens and
  names the fix.

A tag pipeline builds the vsix and the release. GitLab creates the release on
gitlab.com, where the mirrored tag runs the pipeline (`release-gitlab`,
`release-gitlab-ocm`); `.github/workflows/release.yml` creates the GitHub
release. Both take the version's section of the changelog as the notes. An
SBOM Lens tag also builds the container image, scans it, and attaches the
release's own SBOM.

Both extensions are on the release channel of both stores, OCM Lens since
2.5.0 (2.0.0 to 2.4.x were pre-releases). The GitHub release of OCM Lens is
created with `--latest=false`, which keeps the SBOM Lens release marked
"Latest" there.

## Publishing

Publishing is manual, per product and per store. Manual on purpose: a
published version is immutable, so a tag never publishes on its own. Open
VSX comes first, because the Marketplace takes its file from there.

1. **Open VSX**, in the GitLab tag pipeline: `publish-sbomlens` or
   `publish-ocmlens`. The job verifies its token first, refuses to run when
   the tag and the manifest version disagree, and ends by printing the
   command for step 2.
2. **VS Code Marketplace**, on GitHub: the workflow
   [`publish-marketplace.yml`](../../.github/workflows/publish-marketplace.yml),
   started with that command or under Actions > Publish to the VS Code
   Marketplace > Run workflow. It builds nothing: it takes the vsix GitLab
   published to Open VSX and stops unless SHA-256, publisher, name and
   version are the expected ones. Then it waits for approval (Review
   deployments, on the page of the run), uploads that file unchanged, and
   ends once the Marketplace serves it.

```sh
gh workflow run publish-marketplace.yml -R EverBright-IT/SBOM-Lens \
  -f tag=v<version> -f sha256=<from the GitLab job> -f publish=true
```

Without `publish=true` the run is a dry run: the same checks, the same
approval and the sign-in, but no upload. It works with a version that is
already published, so it can test the setup at any time.

Until the first dry run has passed, the tag pipeline also keeps the previous
jobs, `publish-vsce-sbomlens` and `publish-vsce-ocmlens`. Their token stops
working on 27 January 2027.

### Access to the stores

**Open VSX** reads `OVSX_TOKEN`, a masked and protected CI variable; the
comments next to the jobs in `.gitlab-ci.yml` say which token it is. A
protected variable only reaches pipelines on protected refs, so the release
tags (`v*` and `ocm-lens-v*`) are protected tags. A tag pipeline created
before its pattern was protected sees an empty token; push a fresh tag
rather than retrying the job.

**The Marketplace** needs no token. The workflow signs in through
[Trusted Publishing](https://aka.ms/vsm/trustedpublishing) (vsce 4.1.0 or
newer), which rests on two settings:

- On GitHub, the environment `vscode-marketplace` (Settings > Environments):
  a required reviewer, `main` as the only deployment branch, no bypass for
  administrators. "Prevent self-review" stays off, or nobody can approve a
  run they started.
- At the [publisher](https://marketplace.visualstudio.com/manage)
  `everbright-it`, a policy under Trusted Publishing: repository owner
  `EverBright-IT`, repository `SBOM-Lens`, workflow
  `publish-marketplace.yml`, environment `vscode-marketplace`. Renaming the
  workflow file or the environment breaks the sign-in until the policy
  follows.

### By hand

The publisher's page also accepts a vsix by web upload, without a token.
That is the way out when GitHub or the sign-in is not available: take the
vsix from the GitLab job (`vsix` or `vsix-ocm`), not a local build.

For Open VSX, with the token in the environment (`OVSX_PAT`) so it stays out
of the shell history:

```sh
npx ovsx publish sbomlens.vsix
npx ovsx publish ocmlens.vsix
```

### Notes

- OCM Lens 1.x (0.29.6) stays in both version lists and gets no further
  updates. Do not delete it: a published version cannot come back, and
  installs pinned to it would break.
- The store pages render the extension's `README.md`; the icon comes from
  `icon.png` (SBOM Lens: rasterized from `docs/brand/vscode-icon.svg`).
  Images and links in those READMEs must be absolute URLs: relative paths
  break on the registry pages.
- Versions are immutable per registry: bump before re-publishing. Publishing
  the same version twice fails loudly rather than silently doing nothing.
