# Delivery acceptance: did we receive what the SBOM describes?

> **A verifier, not a guess.** An SBOM lists files with checksums. Delivery
> acceptance recomputes the digests of the files you were actually delivered
> and compares them, path by path, to the SBOM, so a tampered, corrupt,
> missing, or unexpected file shows up before you trust the delivery. It is
> the SBOM-side counterpart to the digest check OCM Lens runs on delivery
> blobs.

Load an SBOM that describes **files** with checksums: SPDX files (`FileName` +
`FileChecksum`) or CycloneDX components of type `file` with `hashes`. Then
choose *Check delivery...* in the Open menu and pick the delivered files or
folder. Everything is hashed **locally, in a worker**: the delivered bytes
never leave your machine and never reach the UI thread; only the digests do.

> **Try it in one click:** *ACME web delivery: acceptance check* in the demo
> catalog of the Open menu loads a file-level SBOM and a bundled delivery: two
> files match, one is tampered, one is missing, and one is an extra the SBOM
> never listed.

## Verdicts

Per file, matched by relative path:

- **match** (emerald): the delivered bytes hash to the checksum the SBOM
  declares.
- **mismatch** (red): a file is present but its digest differs, so it is
  tampered or corrupt. The detail pane shows declared vs. actual. Also a file
  that several delivered files read as (*ambiguous*, see below).
- **missing** (amber): the SBOM describes the file, but it was not
  delivered.
- **unverifiable** (slate): the SBOM file has no checksum, or none in an
  algorithm the check could recompute (see limits).

Delivered files the SBOM never mentions are listed as **extra**, the
counterpart to *missing*, and often the more interesting one (a stray
credential, a leftover build artifact).

The per-file verdict appears on each file element; the document detail pane
carries the workspace-level report with the counts and the full lists of
mismatches, missing, and extras.

## How paths are matched

SBOM file names are relative and usually carry a leading `./`; the check
strips that. When you pick a **folder**, the browser prefixes every path
with the chosen folder's name. That single shared root segment is stripped
so the paths line up with the SBOM. Files whose paths do not line up show as
*missing* (SBOM side) and *extra* (delivery side) rather than silently
matching.

A backslash counts as a path separator, so `lib\x.so` lines up with an SBOM
entry `./lib/x.so`. On Linux and macOS a backslash is also an ordinary
file-name character, and a delivery can carry both `lib\x.so` and
`lib/x.so`. Neither is picked: the SBOM file reads **mismatch** with the
reason *ambiguous*, and the report names every delivered path that reads as
it.

## Limits (deliberate)

- **Digests are recomputed with SHA-1, SHA-256, SHA-384, SHA-512.** A file
  whose only SBOM checksum is MD5 or a SHA-3 variant reads *unverifiable*
  rather than risking a wrong verdict. Only the algorithms the SBOM actually
  declares are computed.
- **Path-based matching.** A file delivered under a different name than the
  SBOM records shows as *missing* + *extra*, not as a rename.
- **The report is a snapshot** of one check. It does not recompute when the
  SBOM set changes (the delivered bytes are already gone); clear it or run
  the check again.
- Like every overlay, it lives outside the document model: SBOM exports are
  unaffected, and clearing the report removes every trace.
