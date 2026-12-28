# Extension architecture

SBOM Lens and OCM Lens each run in two hosts: a browser tab and a VS Code
webview. Each app reaches everything environment-specific through a small
host layer, and both VS Code extensions are configurations of one shared
extension shell. In every host, SBOMs and component descriptors are parsed
only in the app's own worker; the VS Code extension host reads, fetches and
saves bytes on the webview's behalf.

## Layers

| Path | Role |
| --- | --- |
| `packages/core` | `@sbomlens/core`, the framework-free model and parsers both apps use (private, not published) |
| `apps/web` | SBOM Lens; its host seam is `apps/web/src/host/` |
| `apps/ocm-lens` | OCM Lens 2.x; its host layer is `apps/ocm-lens/src/host/` |
| `packages/vscode-shell` | `@sbomlens/vscode-shell`, the extension-host side both extensions share, and the message protocol (`./protocol`) |
| `apps/vscode` | the SBOM Lens extension, `everbright-it.sbomlens` |
| `apps/vscode-ocm` | the OCM Lens extension, `everbright-it.ocmlens` |

Each app has a web build and a webview build (`vite build --mode vscode`,
written to its `dist-vscode`). The webview build disables the PWA, since a
webview has no service-worker lifecycle, and selects the VS Code host
through the build-time constant `IS_VSCODE`. The other host folds away, so
the browser bundle never calls `acquireVsCodeApi`. An extension's `compile`
script bundles `src/extension.ts`, shell included, into one CommonJS file
with esbuild and copies its app's `dist-vscode` into `media/`; the vsix
ships no runtime dependencies.

## The host layers

The apps call their host for anything that depends on the environment.
Each app picks its host once, at startup, before anything renders.

**SBOM Lens** (`HostAdapter` in `apps/web/src/host/adapter.ts`):

| | Browser (`webHost.ts`) | VS Code webview (`vscodeHost.ts`) |
| --- | --- | --- |
| `fetchDocument` | `fetch` under CORS; a redirect is refused, so a token never follows one | the extension host fetches: no CORS, redirects followed by hand (see below) |
| `readPref`, `persistPref` | `localStorage` | the snapshot the shell injects, kept current by `prefs` messages; writes go to the extension's `globalState` |
| `secretGet`, `secretSet` (access tokens) | `sessionStorage`, gone with the tab | VS Code secret storage |
| `exportFile` | a download link | VS Code's save dialog |
| `openExternal` | `window.open` | `vscode.env.openExternal` |
| `createWorker` | a module worker | a worker started from a Blob (see below) |
| `onIngestMessage` | nothing; files arrive by drop or picker | the files the extension opens; registering sends `ready` |

`caps.catalog` says whether a deployment may ship a `sbomlens.catalog.json`
(browser only). An ESLint rule keeps `localStorage` and `sessionStorage` out
of `apps/web/src` outside the host directory.

**OCM Lens** (`Host` in `apps/ocm-lens/src/host/types.ts`) asks less of its
host: a worker, preferences (pinned public keys), saving a file, and files
pushed in. The browser host uses a module worker, `localStorage` and a
download link, and pushes nothing. The VS Code host starts the worker from a
Blob, reads the injected preference snapshot, saves through `exportBytes`
and the save dialog, and takes the files the extension pushes. A file the
host cannot hand over arrives with the reason and is reported by name
instead of being parsed as an empty file. Registry access runs in the
extension host, not in the webview. [docs/ocm-lens-2.md](ocm-lens-2.md)
covers the OCM Lens side in its section "The VS Code extension".

## The extension shell

`activateLens(context, config)` in `packages/vscode-shell/src/shell.ts`
registers what both extensions have in common. The config names what
differs: the custom editor's view type, the command prefix, the display
name, the file glob for folder open and workspace scan, the preference
namespace (`sbomlens.` or `ocmlens.`), an optional directory for workspace
profiles, and an optional `extraBridge` for messages only one product uses.

- **Surfaces:** a read-only custom editor for the file names in the
  extension's `package.json`, which keeps its state while hidden
  (`retainContextWhenHidden`); "Open with" for one file or an explorer
  multi-select and, run from the command palette (SBOM Lens lists it
  there), for the file of the active editor or tab; "Open folder with" for
  every matching file under a folder; and a workspace scan. Folder open and
  scan use `findFiles` with the configured glob and skip `node_modules`.
- **One shared panel:** whatever opens several files at once (a
  multi-select, a folder, the workspace scan, and files an extension pushes
  through `openFiles`) goes to one panel per extension, and the next open
  replaces its content. A single file opens in a custom-editor tab of its
  own. Every webview holds its own workspace: two tabs do not share
  documents.
- **Files in:** when the webview sends `ready`, files up to 32 MB
  (`INLINE_PUSH_BYTES`) are read with `workspace.fs` and posted as bytes
  (`ingestFiles`). Larger files are posted as webview-resource URIs
  (`ingestUris`): only their parent directories join the panel's resource
  roots, and the webview fetches them into Blobs, which Chromium keeps on
  disk, so a multi-GB delivery never exists as one buffer on either side.
  With a profile directory configured (SBOM Lens: `.sbomlens`), the
  `profile.json` of each workspace folder (up to 64 KiB) rides along with
  the documents.
- **One listener per panel:** the shared panel is set up again for every
  open. The listener of the setup before is disposed, a setup that is no
  longer current neither touches the panel nor posts into it, and the
  listener goes with the panel when it closes.
- **Preferences stay current:** the snapshot in a page's HTML is as old as
  the HTML, and VS Code loads the shared panel again from the same HTML
  whenever its tab was hidden. The shell therefore posts the stored
  preferences when a page sends `ready`, and posts a changed one to every
  other open page, so what one tab clears does not come back from another.
  SBOM Lens starts on that answer (`apps/web/src/app/start.ts`), which
  arrives before any file: the policy its reader chose decides whether one
  of the workspace applies, and importing a profile stores the whole list,
  so an older one would drop what was imported since. OCM Lens
  reads its pinned keys from the same answer; pinning stores the whole list,
  and an older one would drop the keys pinned since.
- **The bridge** (`src/bridge.ts`): one handler per panel answers the
  webview: fetch a URL, read or store a secret, persist a preference, save
  a file as text or bytes, open a link. A product's `extraBridge` sees every
  message first and claims the ones it answers.
- **The protocol** (`src/protocol.ts`, subpath export
  `@sbomlens/vscode-shell/protocol`): the message types in both directions.
  It touches no VS Code API, so both webviews import it, and neither webview
  depends on the other's app package.

## What crosses between webview and extension host

- **Content Security Policy:** `buildWebviewHtml` injects a `<base href>`
  to the bundled assets in `media/`, a nonce on every script, and this
  policy, where `<origin>` is the webview's resource origin (`cspSource`):

  ```
  default-src 'none'; script-src 'nonce-<random>' <origin>;
  style-src <origin> 'unsafe-inline'; connect-src <origin>;
  worker-src blob:; img-src <origin> data:; font-src <origin>
  ```

- **Worker:** webview resource URLs are cross-origin for workers, and the
  policy allows `worker-src blob:` only. Both webviews therefore fetch the
  worker script and start it from a Blob, behind a synchronous proxy that
  queues messages until the worker runs; the worker is built as a single
  file.
- **Preferences:** the shell puts the extension's stored preferences under
  the product's namespace into the page (`window.__SBOMLENS_PREFS__`, one
  name for both products, since every webview is a page of its own), so
  reads work before the first message; writes come back as `persistPref`.
  The values go in through replacement functions, so no stored value is
  read as a replacement pattern, and `<` is escaped.
- **Fetches:** the extension host fetches with Node, so CORS does not apply
  (`nodeFetchBytes`). Redirects are followed by hand, at most five hops and
  only to https, and the caller's headers, a stored token among them, stay
  with the origin the request started at. An answer is read up to 256 MB
  and given up past it: the extension host is shared by every extension,
  and a server decides how much it sends.
- **Secrets:** VS Code secret storage. SBOM Lens keeps its URL-fetch tokens
  there, one per origin; OCM Lens keeps its registry credentials there, one
  per host (`ocmlens.registry.<host>`).
- **Saves:** webviews cannot download. An export arrives as `exportFile`
  (text) or `exportBytes` (binary) and goes through VS Code's save dialog,
  which suggests a plain file name in the first workspace folder whatever
  name the webview sent: the last path segment, only characters safe in a
  file name everywhere, no leading dot (`src/fileName.ts`).
- **Notifications:** VS Code renders `[label](target)` in a notification as
  a link, `command:` targets included. A notification that carries text
  from outside (a path from a link, a registry's answer) goes through
  `plainMessage` first: brackets replaced, control characters turned into
  spaces, cut to 500 characters.

## The two extensions

| | SBOM Lens (`apps/vscode`) | OCM Lens (`apps/vscode-ocm`) |
| --- | --- | --- |
| Extension | `everbright-it.sbomlens` | `everbright-it.ocmlens` |
| Webview | `apps/web/dist-vscode` | `apps/ocm-lens/dist-vscode` |
| Custom editor | SPDX and CycloneDX file names, under "Open With" | component descriptors and `*.ctf` by default, `*.tar` and `*.tgz` under "Open With" |
| Workspace profiles | `.sbomlens/profile.json` | none |
| On top of the shell | nothing | open from a registry, registry credentials, deep link |
| Version and tags | the monorepo version, `v*` | its own 2.x line, `ocm-lens-v*` |

In SBOM Lens the editor's file names (`package.json`) and the scan glob
(`src/extension.ts`) must agree, or the editor opens a file the scan never
finds.

**OCM Lens on top of the shell** (`apps/vscode-ocm/src/extension.ts`):

- **Open from a registry:** a QuickPick flow in the extension host: a
  component used before, or the registry (from the `ocmlens.registries`
  setting, or typed) and the component name, then a version from the tag
  list. The five pairs used last come from `src/recentComponents.ts` in the
  shell, which keeps names only, in the extension's `globalState` and
  outside the preference namespace, so they never reach the webview's page.
  The shell's registry client
  (`createOcmRegistryClient` in `src/ocmRegistry.ts`) speaks the OCI
  distribution API: it lists the tags under
  `<registry>/component-descriptors/<component>`, downloads the manifest
  and its layers, checks every blob against its digest, and packs the ones
  that match into a CTF-shaped tar that the delivery walker reads like a
  file from disk. The descriptor layer must arrive and match. Any other
  layer that is over 50 MB, would pass 256 MB in all, or does not arrive or
  match is skipped, and its resource shows without content. The result
  opens in the shared panel through `openFiles`.
- **Registry credentials:** "Set registry credential" stores `user:token`
  per host. The client sends it only to the token endpoint named in a
  registry's Bearer challenge, and accepts that endpoint only over https on
  the registry's own host or on the token host known for it. When a
  registry redirects to a blob store, `Authorization` stays behind.
- **Deep link:** `vscode://everbright-it.ocmlens/open?path=<absolute path>`
  opens a delivery from another tool once VS Code has asked the user. Only a
  regular file opens: up to 32 MB it is read and pushed, a larger one opens
  in the custom editor (served from disk), anything else is refused.

## Building and releasing

[apps/vscode/DEVELOPMENT.md](../apps/vscode/DEVELOPMENT.md) has the build
and F5 steps, the manual checklists for both extensions, packaging, the
release steps of both version lines, and the publishing setup for Open VSX
and the VS Code Marketplace. Both extensions build their vsix in their tag
pipelines and are published by hand, to Open VSX from GitLab and to the VS
Code Marketplace from GitHub.
