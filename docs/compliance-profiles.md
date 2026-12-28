# Compliance profiles

SBOM Lens ships the
[NTIA minimum elements (2021)](https://www.ntia.gov/report/2021/minimum-elements-software-bill-materials-sbom)
as its default quality report, several presets (below), and lets every
organization define its **own** minimum elements as a small JSON file. The
active profile drives the Quality section of each document and its Markdown
export; nothing else in the app changes.

Profiles are pure data. There is no code execution. Licence checks in a
quality report stay field-level (presence, patterns, identifiers on the SPDX
License List). A v8 profile may also carry a **licence policy**, which the
Licenses view applies: it sorts packages by the levels its author sets, or
by the licence classes of the ScanCode LicenseDB without one, and interprets
no obligations and no compatibility. See [licenses.md](licenses.md).

## Format (`sbomlens-profile/v1` to `v8`)

```json
{
  "schema": "sbomlens-profile/v1",
  "name": "ACME SBOM Baseline",
  "description": "Minimum evidence for third-party deliveries.",
  "checks": [
    { "type": "document-field", "field": "creators" },
    { "type": "document-field", "field": "namespace", "pattern": "^https://sbom\\.acme\\.example/" },
    { "type": "document-field", "field": "dataLicense", "values": ["CC0-1.0"] },
    { "type": "created-recency", "maxAgeDays": 180 },
    { "type": "relationships", "minCount": 1 },
    { "type": "package-coverage", "field": "version", "threshold": 100 },
    { "type": "package-coverage", "field": "supplier", "threshold": 95, "pattern": "^(Organization: )?ACME" },
    { "type": "package-coverage", "field": "purpose", "threshold": 100, "values": ["APPLICATION", "CONTAINER"] },
    { "type": "package-coverage", "field": "checksum", "threshold": 100 },
    { "type": "package-coverage", "field": "downloadLocation" }
  ]
}
```

### Check types

| Type | Checks | Fields |
| --- | --- | --- |
| `document-field` | the field is present (and matches the modifiers); v6: with `absent: true`, the field is absent | `name`, `namespace`, `created`, `creators`, `dataLicense`, `comment`; v4: `sbomType`, `describes`, `externalDocumentRefs`; v6: `vulnerabilityData` (only with `absent: true`) |
| `relationships` | the document states at least `minCount` (default 1) dependency relationships (`DEPENDS_ON`, `CONTAINS` and their variants; a lone `DESCRIBES`, or the containment derived from a flat CycloneDX list, does not count) | - |
| `created-recency` | `created` parses and is at most `maxAgeDays` old (boundary inclusive) | - |
| `package-coverage` | the share of packages satisfying the field (and modifiers) reaches `threshold` %; v6: with `subject: "described"`, over the primary component only | `version`, `supplier`, `purl`, `uniqueId`, `checksum`, `license`, `downloadLocation`, `purpose`, `copyright`, `originator`; v4: `fileName`, `supportLevel`, `validUntil`, `licenseDeclared`, `licenseConcluded`, `properties`; v5: `description`; v6: `dependencies`, `dependencyCompleteness`, `deployableChecksum`, `executableProperty`, `archiveProperty`, `structuredProperty`, `sourceUri`, `deployableUri`, `securityTxt` |
| `crypto-coverage` | v5: the share of cryptographic assets in scope (CycloneDX `cryptoProperties`, filtered by `assetTypes`, `primitives`, `families`; v7: `identifiedAs`, `inCipherSuites`) satisfying the field (and modifiers) reaches `threshold` % | `name`, `assetType`, `primitive`, `family`, `parameterSet`, `curve`, `mode`, `padding`, `executionEnvironment`, `securityLevel`, `certificateSubject`, `certificateIssuer`, `certificateValidity`, `certificateState`, `certificateSignature`, `materialState`, `materialExpiration`, `materialSecuredBy`, `protocolVersion`, `cipherSuites`, `related`, `oid`; v7: `identifiedFamily`, `occurrences`, `linked` |

### Modifiers and semantics

- **`pattern`**: a regular expression the value must match, in JavaScript
  syntax. It is a substring match, as `RegExp.test` is: anchor with `^...$`
  when you mean the full value. No flags in v1 (matching is
  case-sensitive).

  A pattern is input from whoever wrote the profile, and it is matched on
  the page. JavaScript's own `RegExp` backtracks, so a short pattern such as
  `(a+)+$` can take hours on a short value. SBOM Lens therefore does not
  hand patterns to `RegExp`: it reads the pattern and follows every way it
  can match at once, which looks at each character of a value once per
  position of the pattern. No pattern runs long, whatever its shape, and
  the answer is the one the language defines for `RegExp.test`. Lookahead
  and lookbehind work. Two things do not:
  - back references (`\1`, `\k<name>`) are rejected on import: matching
    them needs backtracking by nature;
  - a pattern whose counted repetitions write out to more than 4096
    positions (`a{5000}`, `(a{70}){70}`) is rejected on import: write `a+`
    or a smaller count.

  One report has a fixed allowance of matching work, far more than ordinary
  patterns need on a large document. A check that would go past it is
  reported as *not evaluated* and fails, the same on every machine, instead
  of holding the page. A pattern that cannot be matched (only possible in a
  profile stored before these rules) matches nothing.
- **`values`**: exact-match allow-list. Combined with `pattern` via AND.
- **`creators`** is an array: SOME semantics: at least one creator must
  satisfy the modifiers.
- **`threshold`** on `package-coverage` is optional. Without it the check is
  an informational meter and never fails. Gating is exact
  (cross-multiplication): a displayed 95% can still fail a `95` threshold if
  the true ratio is 94.9%.
- `supplier`, `downloadLocation`, `copyright`, `originator` treat
  `NOASSERTION`/`NONE` as absent. `license` uses the concluded license,
  falling back to declared. `uniqueId` means purl, or an external reference
  that identifies the package: CPE, SWID, SWHID, gitoid (CycloneDX
  `omniborId`), or any `PACKAGE-MANAGER` or `PERSISTENT-ID` reference;
  references that point somewhere (website, vcs, advisory, bom, url) do not
  count.
  `pattern`/`values` do not apply to `uniqueId`/`checksum`.
- `relationships` counts dependency statements: `DEPENDS_ON`, `CONTAINS`
  and their variants, which CycloneDX `dependencies[]` and nested
  components map onto. A lone `DESCRIBES`, and the containment the parser
  derives from a flat CycloneDX `components[]` list, enumerate no
  dependency. The explicit "none" counts: a CycloneDX `dependencies[]`
  entry without targets, the form CycloneDX gives a component without
  dependencies, maps onto `DEPENDS_ON NONE`, as SPDX spells the same
  statement.
- Entity strings differ by format: SPDX 2 and 3 supplier and originator
  values carry the `Person:`/`Organization:` prefix SPDX defines, CycloneDX
  carries the bare entity name (the Inventory strips the prefix for display
  only). Creators and originators read from CycloneDX and SPDX 3 carry the
  stated contact in parentheses, as in `Organization: ACME Corp
  (security@acme.example)`. A pattern meant for both formats makes the
  prefix optional, as the example above does.
- Documents without packages pass coverage checks vacuously (and the Quality
  section stays hidden, as before). The one exception is a v6 check on the
  primary component, which never passes on 0 of 0 (see below).

### Schema v2: checksum algorithms

`sbomlens-profile/v2` adds one modifier: **`algorithms`** on
`package-coverage` with `field: "checksum"`. Only a checksum whose algorithm
is in the list (case and dash insensitive: `"SHA512"` equals `"SHA-512"`)
satisfies the check:

```json
{ "schema": "sbomlens-profile/v2", "name": "hash policy", "checks": [
  { "type": "package-coverage", "field": "checksum", "threshold": 100, "algorithms": ["SHA512"] }
] }
```

A profile using `algorithms` MUST declare `v2`. This is deliberate: engines
released before v2 ignore keys they do not know, so under `v1` they would
evaluate the check as a plain presence check and report a false pass. The
`v2` schema id makes them reject the profile outright instead. Everything
else is unchanged between v1 and v2; v1 profiles keep working as-is.

### Schema v3: format preconditions

`sbomlens-profile/v3` adds one profile-level field: **`requires`**. It
states a hard precondition of the requirement source itself and evaluates
as a leading **gated** check, before any field check:

```json
{ "schema": "sbomlens-profile/v3", "name": "spdx3 policy",
  "requires": { "spec": "spdx-3" },
  "checks": [ { "type": "relationships" } ] }
```

With `{ "spec": "spdx-3" }`, an SPDX 2.x document fails a visible
"Format baseline: SPDX 3.0.1 or later" check instead of rendering an
all-green report for a format the requirement source does not accept.
The same fail-closed reasoning applies as for v2: an older engine would
ignore `requires` and silently under-check, so the field demands the `v3`
schema id. v3 includes everything from v2.

Only released version numbers satisfy a baseline. A pre-release or any
other suffix (`1.7-beta`, `3.1-rc1`), a padded or malformed number, and a
version the parser could not read (`SPDX-3.x`) fail it, because the
requirement sources accept only published versions. A plain number the
format has not published yet is not detected.

### Schema v4: lifecycle and licensing fields, informational checks

`sbomlens-profile/v4` adds what the 2026 requirement sources ask for and
the earlier fields could not express:

- **Package fields** `fileName` (SPDX 2 packageFileName, the SPDX 3
  distribution artifact's file name reached through
  `hasDistributionArtifact`, or the CycloneDX property
  `bsi:component:filename`), `supportLevel`
  (SPDX 3 supportLevel, or a CycloneDX property named `support-level` or
  `support_level`, optionally prefixed `fda:lifecycle:` or either prefix
  alone), `validUntil` (SPDX 2.3 ValidUntilDate, SPDX 3 validUntilTime, or
  a CycloneDX property named `end-of-support`, `end-of-life`, `eos`, `eol`
  or `valid-until`, hyphen or underscore, with the same optional prefixes),
  `licenseDeclared` and `licenseConcluded` (the two licence fields
  separately; `license` remains "concluded, else declared"), and
  `properties` (CycloneDX `properties[]` rendered as `name=value` lines so
  a `pattern` can target one property; the value is multi-line and patterns
  run without flags, so anchor a name with `(^|\n)`). The reader keeps at
  most 1,024 properties per component (see [origin.md](origin.md)); a check
  on a field read from properties (`properties`, `fileName`, `supportLevel`,
  `validUntil` and the three BSI properties) reads "not evaluated" while a
  component in scope lost some, rather than counting it as not stating
  the value.
- **Document fields** `sbomType` (SPDX 3 sbomType or the first CycloneDX
  lifecycle phase; absent in SPDX 2.x), `describes` (a primary component
  is declared: only an id that is an element of the document counts, a
  described id that names nothing does not), `externalDocumentRefs`
  (other SBOMs are referenced).
- **`informational: true`** on `document-field`, `relationships` and
  `created-recency`: the check reports pass or fail but never counts as a
  gate. Before v4 every boolean check gated by construction; guidance
  documents describe facts worth showing without turning them into a
  verdict. (Coverage checks stay informational by omitting `threshold`.)
- **`licenseIds`** on `license`, `licenseDeclared` and `licenseConcluded`:
  `"known"` requires every identifier in the expression to be on the SPDX
  License List; `"known-or-ref"` also accepts `LicenseRef-...` (the form
  BSI TR-03183-2 prescribes for the ScanCode LicenseDB fallback). The
  exception after `WITH` is not a licence and is not checked. The list is
  generated from `spdx-license-ids` and carries identifiers and their
  deprecation flag, nothing else: whether a licence is acceptable is not a
  question this engine answers. **`allowDeprecated: false`** additionally
  fails identifiers the list marks deprecated (default: they count).

```json
{ "schema": "sbomlens-profile/v4", "name": "licence identifiers",
  "checks": [
    { "type": "package-coverage", "field": "licenseDeclared", "threshold": 100,
      "licenseIds": "known-or-ref" },
    { "type": "document-field", "field": "sbomType", "informational": true } ] }
```

New field tokens are rejected below v4 by the whitelist; the schema id
exists for the two modifiers, which an older engine would otherwise drop
silently. v4 includes everything from v3.

### Schema v5: purpose-scoped meters, description field

`sbomlens-profile/v5` adds:

- **`purposes`** on `package-coverage`: the meter runs only over packages
  whose purpose is one of the listed values, compared case-insensitively
  against the purpose the model carries (SPDX 2.3 `primaryPackagePurpose`,
  SPDX 3 `primaryPurpose`, or the CycloneDX component type mapped onto them,
  with `machine-learning-model` as `MODEL`; SPDX 3 `ai_AIPackage` and
  `dataset_DatasetPackage` count as `MODEL` and `DATA` even without a stated
  purpose). The total is the number of packages in scope. With none in scope
  the meter reads 0/0 and passes, which the report shows as "none in scope":
  a document without models cannot fail a model meter.
- **Package field `description`**: the component description (SPDX
  `description` or `summary`, CycloneDX `description`).
- **`crypto-coverage`**: a meter over the cryptographic assets of a
  CycloneDX CBOM (`cryptoProperties`), scoped by `assetTypes`, `primitives`
  and `families` (all case-insensitive), reading one `field`: `name` (the
  component name), `assetType`, `primitive`, `family`, `parameterSet`,
  `curve`, `mode`, `padding`, `executionEnvironment`, `securityLevel`,
  `certificateSubject`, `certificateIssuer`, `certificateValidity`,
  `certificateState`, `certificateSignature`, `materialState`,
  `materialExpiration`, `materialSecuredBy`, `protocolVersion`,
  `cipherSuites`, `related`, `oid`. String fields take `pattern` / `values`
  (`values` compare case-insensitively here, like the filters); `threshold`
  gates like package coverage. `family` and the `families` filter read the
  CycloneDX 1.7 `algorithmFamily`; a 1.6 CBOM has no such field, so a
  family-filtered row reads none in scope there. Schema v7 adds
  `identifiedAs`, which also reads the class from the OID and the name of a
  1.6 asset (see below). `certificateSignature` is satisfied by
  a `signatureAlgorithm` link or by an `algorithm` link to a signature
  primitive. The report lists these meters apart from the package meters,
  with the number of cryptographic assets. It measures what a BOM states
  and rates nothing: a row such as "RSA modulus of at least 3000 bits"
  counts the RSA assets whose stated parameter set matches, with the table
  it cites in the label.

```json
{ "schema": "sbomlens-profile/v5", "name": "models carry a hash, RSA keys are long",
  "requires": { "spec": "cdx-1.6" },
  "checks": [
    { "type": "package-coverage", "field": "checksum", "purposes": ["MODEL"] },
    { "type": "crypto-coverage", "field": "parameterSet", "assetTypes": ["algorithm"],
      "families": ["RSASSA-PSS", "RSAES-OAEP"], "pattern": "^(3[0-9]{3}|[4-9][0-9]{3})$",
      "label": "RSA modulus of at least 3000 bits" } ] }
```

An older engine would drop `purposes` and measure every package where the
author meant a subset, hence the id. v5 includes everything from v4.

### Schema v6: primary component, absence check, the deployable form

`sbomlens-profile/v6` adds what BSI TR-03183-2 asks of the primary
component, of the document and of each component beyond the earlier
fields:

- **`subject: "described"`** on `package-coverage`: the check runs over the
  primary component only, what the document describes (SPDX 2 `DESCRIBES`,
  in SPDX 3 the root element of the document's own `software_Sbom`, in
  CycloneDX `metadata.component`). Only described ids that are elements of
  the document count, and a described file is left out. Unlike every other
  coverage check, 0 of 0 does not pass here: with no primary component,
  with only files described, or with a described id that names nothing, a
  gated check fails at 0 % and the report says why in a fixed note with
  counts, never in text from the document. Without `threshold` the check is
  a meter and shows the note. Not combined with `purposes`.
- **`absent: true`** on `document-field` with the new field
  **`vulnerabilityData`**: passes when the document carries no
  vulnerability information (CycloneDX `vulnerabilities`, the nodes and
  relationships of the SPDX 3 security profile), fails when it carries
  entries, and fails when that place holds something that could not be
  read: an absence check passes only on a document read in full. SPDX 2
  has no such place and always reads as none. `absent` is accepted on this
  field only, and this field only with `absent`.
- **Package fields**:
  - `dependencies`: the document enumerates the component's dependencies.
    A dependency relationship (`DEPENDS_ON`, `CONTAINS` and their
    variants, which CycloneDX `dependencies[]` entries and nested
    components map onto) counts for the end whose dependencies it states:
    the source of `DEPENDS_ON`, the target of `DEPENDENCY_OF` and the other
    reverse types. The explicit "none" counts (in CycloneDX a missing or
    empty `dependsOn`); an edge to `NOASSERTION`, an edge the parser
    derives and a target that is not in the document do not. That makes it
    stricter than the document-level `relationships` check.
  - `dependencyCompleteness`: the completeness the document states for
    that enumeration, every distinct value, joined by a comma. SPDX 3
    carries it on each relationship (`completeness`), and a component has
    one only when every relationship enumerating its dependencies carries a
    value. CycloneDX carries it in `compositions`, and every composition
    that names the component counts, except `not_specified`. When the
    compositions could not be read in full, the check is not evaluated and
    fails. Takes `pattern` and `values`.
  - `deployableChecksum`: a hash of the deployable form, on the component
    itself or on its distribution artifact (the hashes of a CycloneDX
    `distribution` reference, the artifact an SPDX 3 package names with
    `hasDistributionArtifact`). Takes `algorithms`, like `checksum`.
  - `executableProperty`, `archiveProperty`, `structuredProperty`: the
    three BSI properties. CycloneDX states them as the properties
    `bsi:component:executable`, `bsi:component:archive` and
    `bsi:component:structured`; SPDX 3 as `software_additionalPurpose` on
    the distribution artifact (`executable`, `archive`, `container` for
    structured, `firmware` for unstructured). A missing `executable` or
    `archive` reads as non-executable or no archive only when the artifact
    carries the comment the TR prescribes for this use of the purposes.
    Take `pattern` and `values`.
  - `sourceUri` and `deployableUri`: the locations of the source and of
    the deployable form (CycloneDX `source-distribution` and
    `distribution` references, the locators of the SPDX 3 artifacts), one
    per line.
  - `securityTxt`: the URL of the security.txt (CycloneDX `rfc-9116`
    reference, SPDX 3 `securityOther` external reference).

The relationships and compositions behind `dependencies` and
`dependencyCompleteness` are worked out once per report, so a check over a
large document reads them per component by lookup.

```json
{ "schema": "sbomlens-profile/v6", "name": "primary component and deployable hashes",
  "checks": [
    { "type": "document-field", "field": "vulnerabilityData", "absent": true },
    { "type": "package-coverage", "field": "dependencies", "subject": "described", "threshold": 100 },
    { "type": "package-coverage", "field": "deployableChecksum", "algorithms": ["SHA512"] } ] }
```

Every new key demands the `v6` id and is rejected on check types it does
not apply to, because an engine that ignores unknown keys would measure
something else: without `subject` it would measure every package where the
author meant the primary component, without `absent` it would read
presence where the author meant absence. **An SBOM Lens before 0.30.0
therefore rejects a v6 profile outright** with an error, instead of
evaluating half of it. v6 includes everything from v5.

### Schema v7: crypto meters for CycloneDX 1.6 CBOMs

`sbomlens-profile/v7` adds to `crypto-coverage` what a CBOM written in
CycloneDX 1.6 can say:

- **`identifiedAs`**: a scope by the class of an algorithm, as
  [cbom.md](cbom.md) describes it: the stated 1.7 `algorithmFamily`, or the
  class read from a registered OID and a whole-name form of a 1.6 asset (a
  registry family, or `RSA` and `EC` for the key types). Case-insensitive. An
  asset that is not identified is never in scope. `families` keeps its
  meaning: the stated family only.
- **`inCipherSuites: true`**: only algorithm assets that a protocol's cipher
  suite lists by bom-ref.
- **Field `identifiedFamily`**: the identified class (a string, so `pattern`
  and `values` apply).
- **Field `occurrences`**: the asset states where it was found
  (`evidence.occurrences` with at least one location). It counts what the
  BOM states, also when the reader kept none of it under its bounds.
- **Field `linked`**: a stated relationship ties the asset to another
  element: a component provides it (PROVIDES), or it is either end of a
  dependency or containment the document states. A containment the parser
  derives from a flat components list does not count, and neither does an
  explicit "no dependencies".

A meter that scopes by `identifiedAs`, or reads `identifiedFamily`, says in
the report how many of its assets had their class read from the OID or the
name rather than stated.

A threshold on a row scoped by `identifiedAs` gates only what was
identified: an algorithm whose class cannot be read is in no such row, and
a row with nothing in scope passes, as every coverage row does. A profile
that gates this way should also gate `identifiedFamily` over all
algorithms, so that an asset nobody could classify fails a row instead of
leaving one.

```json
{ "schema": "sbomlens-profile/v7", "name": "RSA moduli and suite algorithms",
  "requires": { "spec": "cdx-1.6" },
  "checks": [
    { "type": "crypto-coverage", "field": "identifiedFamily", "assetTypes": ["algorithm"], "threshold": 100,
      "label": "Every algorithm: class identified" },
    { "type": "crypto-coverage", "field": "parameterSet", "identifiedAs": ["RSA", "RSASSA-PSS", "RSAES-OAEP"],
      "pattern": "^(3[0-9]{3}|[4-9][0-9]{3})$", "threshold": 100, "label": "RSA modulus of at least 3000 bits" },
    { "type": "crypto-coverage", "field": "identifiedFamily", "inCipherSuites": true,
      "label": "Cipher suite algorithms: class identified" } ] }
```

Every new key demands the `v7` id and is rejected below it, because an older
engine would ignore a scope and measure every asset. v7 includes everything
from v6.

### Schema v8: licence policy

`sbomlens-profile/v8` adds one profile-level key, **`licensePolicy`**: the
decisions the licence review of the Licenses view applies
([licenses.md](licenses.md)). A profile may carry checks, a policy, or both;
with a policy, `checks` may be absent or empty.

```json
{
  "schema": "sbomlens-profile/v8",
  "name": "ACME licence policy",
  "licensePolicy": {
    "classes": { "permissive": "allow", "limited-copyleft": "review", "copyleft": "deny", "restricted": "deny" },
    "licenses": {
      "MPL-2.0": { "level": "allow", "note": "Cleared for unmodified use" },
      "GPL-2.0-only WITH Classpath-exception-2.0": "allow",
      "LicenseRef-acme-*": "allow"
    }
  }
}
```

- **Levels** are `allow`, `review` and `deny`. What the policy does not
  name is `review`, never allowed.
- **`classes`** gives a level to any of the six classes `permissive`,
  `limited-copyleft`, `copyleft`, `restricted`, `unclear` and `none`.
- **`licenses`** gives a level, or `{ "level": ..., "note": ... }` with a
  note of at most 200 characters, to an identifier, to an identifier WITH
  an exception, or to a prefix ending in `*` with at least three characters
  before it. At most 2,000 entries, each key at most 200 characters.
- Per identifier the most specific rule wins: the exact pair with its
  exception, the exact identifier, the longest prefix, the class, otherwise
  `review`. Matching ignores letter case and strips the or-later `+`. A rule
  for an identifier holds with an exception too; an exception the SPDX list
  does not know holds the term at the level of the class `unclear` at least,
  unless a rule names exactly that pair.
- OR takes the best level of its operands, AND the worst, whatever their
  classes.
- The note of the rule that decided is shown next to the package and
  exported with it.
- The review reads the concluded licence. When the policy does not allow
  the declared one, an allowed concluded licence is held at `review`,
  never at `deny`, whatever the two classes.
- A WITH over a group in parentheses takes the level of the group; an
  exception the list does not know holds it at the level of `unclear` at
  least, and then the WITH decides.

Validation stays fail-closed: `licensePolicy` below v8, an unknown key in it,
an unknown class, a level other than the three, a key that is none of the
three forms, or two keys that name the same identifier reject the profile.
**An SBOM Lens before 0.33.0 rejects a v8 profile outright.** v8 includes
everything from v7.

### Validation is fail-closed

An unknown check type or field rejects the **whole** profile with a list of
errors: an older SBOM Lens will never half-evaluate a newer profile and
report a false "pass". Limits: 200 checks, 64 KB per file, patterns ≤ 500
chars (must be a regular expression the matcher under `pattern` above can
match), ids unique, `algorithms` ≤ 8 entries, a licence policy ≤ 2,000
entries with keys and notes ≤ 200 characters.

## Importing a profile

- **Drop it into the window** by itself (or pick *Compliance profile...* in
  the Open menu, or load it in the URL dialog). Detection is content-based
  (the `schema` field), not by file name. Imported profiles persist in the
  browser or editor, replace the imported one of the same name, and become
  active by what they carry: a profile with checks as the quality profile,
  one with a licence policy as the policy of the Licenses view, one with
  both as both. A profile that answers a fetch for a document (a deep link,
  an SBOM source of the catalog, a reference fetch) is named and not
  imported; an entry of the recently loaded addresses that answers with one
  takes a click on Fetch.
- **Along with other files**, such as a folder that holds SBOMs and a
  profile: it applies for the session and is not stored. It never replaces
  an imported profile, and its licence policy applies only when you have
  not chosen one. The selects mark it "came with the files".
- **Deployment catalog**: `sbomlens.catalog.json` may list profiles the
  instance rolls out to everyone (never auto-activated):

  ```json
  { "profiles": [{ "name": "ACME minimum elements", "url": "profiles/acme.json" }] }
  ```

- **VS Code**: put `.sbomlens/profile.json` into the workspace; the
  extension pushes it into every SBOM Lens panel automatically. It holds in
  the panels of that workspace, as a profile that came with the files; to
  keep one for every workspace, import it in the panel.

Switch profiles in the Quality section's dropdown; a profile that carries
only a licence policy is chosen and removed in the Licenses view instead.
`×` removes an imported profile (the report falls back to the builtin, NTIA
minimum elements (2021)); **Export** writes the current report as Markdown
for audits. Up to 16 imported profiles (256 KB total) persist;
anything beyond that stays session-only with a notice.

## Builtin presets

Besides the default (NTIA minimum elements (2021)), the dropdown offers:

- **[CISA 2026 minimum elements](https://www.cisa.gov/resources-tools/resources/2026-minimum-elements-software-bill-materials-sbom)**: the data fields of the *2026 Minimum
  Elements for a Software Bill of Materials* (CISA, NSA, FBI and 16
  international partners including the BSI, 29 July 2026), which
  **updates and replaces** the 2021 NTIA minimum elements. Nine checks
  cover eleven of the seventeen data fields in the document's Appendix A:
  SBOM author (a Person or Organization creator, not the tool), SBOM
  timestamp, SBOM tool name, and coverage meters for component producer,
  version, identifiers, hash and licence, plus dependency relationships.
  Two mapping decisions are worth knowing. **Component producer is read
  from the SPDX `originator` field, not `supplier`**: the 2026 text
  replaced "Supplier Name" because supplier denotes the distributor, and
  SPDX draws the same line. Mainstream generators populate neither field
  today, so a low meter is a finding about the SBOM rather than about the
  profile. **Hash value and hash algorithm are one check**, because both
  formats carry them as a pair. Unlike the BSI preset there is no format
  baseline: the 2026 elements name SPDX and CycloneDX without a version
  floor. Component name and the two SBOM data-format fields are satisfied
  by construction in any parsed document and are not checked; SBOM author
  signature, generation context, SBOM version and the tool version on its
  own are not readable by this engine and are listed in the profile's own
  description. The six *Practices and Processes* elements describe how an
  organisation handles SBOM data and are out of scope for a document
  check, with one note: the **Coverage** element explicitly accepts
  linking to separate SBOM documents, which is what the workspace
  resolves and reports as a cascade.
- **[BSI TR-03183-2 licence fields (6.1)](https://www.bsi.bund.de/dok/TR-03183)**: the
  licence data fields the TR lists per component, stated as section 6.1
  demands and mapped as the TR's appendix 8.2 maps them (schema v6). The
  distribution licence (5.2.2, required: SPDX 3 `hasConcludedLicense`,
  CycloneDX licence acknowledged as `concluded`, model field
  `licenseConcluded`) is **gated at 100 % on the primary component**, which
  every SBOM describes in full (8.3), and a meter over all components,
  because the TR does not require it of identified and referenced
  components (3.2.4, 3.2.5); it must be an SPDX identifier or expression
  whose identifiers are on the SPDX License List or are `LicenseRef-...`
  (the TR names the ScanCode LicenseDB, `LicenseRef-scancode-*`, as the
  fallback); the
  original licence (5.2.4, required where it exists: `hasDeclaredLicense`,
  acknowledgement `declared`, model field `licenseDeclared`) is a meter
  under the same identifier rule; the effective licence (5.2.5, optional)
  is a meter on the presence of the CycloneDX property
  `bsi:component:effectiveLicense` (or `bsi:component:effectiveLicence`,
  the spelling of the BSI CycloneDX property taxonomy), with NOASSERTION
  and NONE as absent and
  no identifier check, because a property value is free text (its SPDX 3
  form, a relationship of type `other` with the comment
  `hasEffectiveLicense`, is not read). A CycloneDX
  licence entry without acknowledgement counts as declared, so a BOM that
  omits the acknowledgement the mapping names fails the distribution gate
  on its primary component.
  Deprecated identifiers still count as identifiers; NOASSERTION and NONE
  count as absent; a licence text in place of an identifier is the
  expression grammar lint's finding, not this profile's. The TR format
  baseline (SPDX 3.0.1+ or CycloneDX 1.6+) leads, as in the field-coverage
  preset. The profile says nothing about which licence is acceptable, what
  it obliges, or whether two licences are compatible.
- **[FDA 524B cybersecurity (02/2026)](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/cybersecurity-medical-devices-quality-management-system-considerations-and-content-premarket)** (schema v4): the SBOM content the FDA guidance
  *Cybersecurity in Medical Devices* (final, February 2026) asks for under
  section 524B of the FD&C Act. The NTIA baseline checks reuse the NTIA
  preset's ids, so the two reports compare line by line; on top, **level
  of support** and **end-of-support date** are coverage meters. The
  guidance is nonbinding (the legal lever is refuse-to-accept at
  submission), so nothing gates and a complete report is not a statement
  of acceptability. Exactly three field conventions are read: SPDX 2.3
  `ValidUntilDate` (end of the support period from the supplier), SPDX
  3.0.1 `supportLevel` / `validUntilTime` (the latter means "reassess
  after", close to but not the same as end of support), and CycloneDX
  properties named `support-level` (or `support_level`) for the level and
  `end-of-support`, `end-of-life`, `eos`, `eol` or `valid-until` (hyphen or
  underscore) for the date, each optionally prefixed `fda:lifecycle:` or
  either prefix alone, because CycloneDX has no normative field for
  either. An addendum file is not read. Known vulnerabilities are the
  VEX/CSAF overlay's job and are not scored.
- **[OpenChain Automotive SBOM v1.1](https://github.com/OpenChain-Project/Automotive-SBOM)** (schema v4): the
  thirteen mandatory fields of the OpenChain Automotive SBOM Specification
  (CC0-1.0), which maps each onto SPDX and CycloneDX. The requirement is
  contractual (OEMs pass UNECE R155/R156 obligations down the tier chain),
  so package fields are meters and nothing gates. **SBOM type** and
  **external document references** are informational document facts: SPDX
  2.x has no dedicated field for the type, and a leaf SBOM references
  nothing. File name is SPDX 2 `packageFileName`, the SPDX 3 distribution
  artifact, or the CycloneDX property `bsi:component:filename` (CycloneDX
  has no dedicated field), concluded
  licence is `licenseConcluded`, copyright is read where the formats carry
  it, hashes are optional in the specification and shown as a meter, and
  component name is satisfied by construction and not checked. The n-tier
  vehicle SBOM the specification is written for is what the cascade view
  resolves.
- **[G7 SBOM for AI minimum elements](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/KI/SBOM-for-AI_minimum-elements.html)** (schema v5): the
  machine-checkable elements of *Software Bill of Materials for AI: Minimum
  Elements* (G7 Cybersecurity Working Group, 12 May 2026; published jointly
  by BSI, ACN, ANSSI, CSE, CISA, NCSC and NCO with the EU Commission). Of
  the 50 elements in seven clusters, 17 are measured, 6 hold by construction
  in any parsed document, and 27 are free-text or organisational elements
  the profile description lists for manual review. The model meters run only
  over components with purpose `MODEL` and the dataset meters only over
  `DATA`, so a library-heavy SBOM cannot hide a model without a hash; on
  SPDX 2.x, which has no such purposes, they read "none in scope". The paper
  states that its elements are not mandatory and create no requirements,
  standards, or legislation, and the report does not turn them into a
  verdict.
- **Four CBOM presets** (the EU roadmap, PCI DSS and BSI TR-02102-1 presets
  in schema v7, the DORA preset in v5; CycloneDX 1.6 or later as the format
  baseline, every check a meter over the cryptographic assets; how the class
  of a 1.6 asset is read is in [cbom.md](cbom.md)):
  **[EU PQC roadmap: cryptographic inventory](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography)**
  (how complete the inventory is that the Coordinated Implementation Roadmap
  of 11 June 2025 asks Member States to start with by the end of 2026, plus
  the quantum-safe share of KEMs and signatures, where each asset is used and
  whether a stated relationship ties it to a component),
  **[DORA RTS Article 7(4): certificate register](https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj/eng)**
  (whether certificates and keys carry what a register under Article 7(4)
  of Commission Delegated Regulation (EU) 2024/1774 needs, with the renewal
  duty of Article 7(5) in mind: subject, issuer, validity end, state,
  signature algorithm, storage mechanism),
  **[PCI DSS 12.3.3: cipher suite and protocol inventory](https://www.pcisecuritystandards.org/document_library/)**
  (protocols with version, cipher suites and where they are used; the
  algorithms a cipher suite lists, with their class and parameter set), and
  **[BSI TR-02102-1 (2026-01): recommended parameters](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.html)**
  (per mechanism class, how many assets state a parameter the TR
  recommends, each row citing its table: RSA, DLIES and DH moduli of at
  least 3000 bits, EC orders of at least 250 bits and the brainpool curves,
  the quantum-safe KEM and signature schemes and parameter sets, AES key
  lengths and modes, SHA-2 and SHA-3 output lengths; with the TR's horizons
  quoted: sole classical key agreement until the end of 2031, classical
  signatures until the end of 2035). Rows on the scheme itself read the
  asset name, so CycloneDX 1.6 and 1.7 BOMs both count; rows on a parameter
  set, mode or curve read the class of the algorithm, the stated 1.7
  `algorithmFamily` or, on a 1.6 BOM, the class read from the OID and the
  name, and say how many were read that way. A match means the stated parameter is within the cited
  recommendation, nothing more; an unmatched asset is outside the cited
  table and nothing more is said about it, and nothing gates except the
  format baseline.
- **[BSI TR-03183-2 field coverage (approximation)](https://www.bsi.bund.de/dok/TR-03183)** (schema v6): the
  machine-checkable field requirements of BSI TR-03183 part 2 v2.1.0
  (2025-08-20), mapped the way its appendix 8.2 maps them onto SPDX 3.0.1
  and CycloneDX 1.6, every check labelled with the clause it reads.
  The TR accepts only SPDX 3.0.1 or later or CycloneDX 1.6 or later, in
  released versions, and the profile enforces that baseline as a leading
  **gated check** (via the v3 `requires` precondition, which accepts a list
  of baselines): an SPDX 2.x, SPDX 3.0.0, CycloneDX 1.5 or pre-release
  document visibly fails the format-baseline check instead of looking
  conformant, while its field checks still show what data is present.

  Gated, because the TR states them without condition:
  - the SBOM creator with contact (5.2.1, 8.1.8: email or URL on a Person
    or Organization creator; SPDX 3 `createdBy` agent with an `email` or
    `urlScheme` external identifier, CycloneDX `metadata.manufacturer`
    contact) and the timestamp;
  - no vulnerability information in the SBOM (3.1, the v6 absence check:
    a document whose vulnerability data could not be read fails too);
  - on every component the version and the creator with contact (5.2.2:
    SPDX 3 `originatedBy`, CycloneDX `manufacturer`, read from the
    `originator` field, not the supplier), which the TR requires of
    identified and referenced components too (3.2.4, 3.2.5);
  - on the primary component, which every SBOM describes in full (8.3):
    the dependencies enumerated, the completeness of that enumeration, and
    the distribution licence (the concluded licence).

  Meters:
  - the dependencies, their completeness and the distribution licence over
    all components, because the TR does not require them of identified and
    referenced components and the profile cannot tell those classes apart;
  - the filename (SPDX 3 `hasDistributionArtifact` file name, CycloneDX
    property `bsi:component:filename`) and the **SHA-512** hash of the
    deployable form, on the distribution artifact or reference or on the
    component (3.2.1 and 3.2.2 exempt what an assembly cannot provide and
    logical components);
  - the executable, archive and structured properties, in both formats;
  - unique identifiers, the source code URI and the URI of the deployable
    form, where they exist (5.2.4);
  - the security.txt (5.2.5, optional) and the SBOM-URI (5.2.3).

  A document that declares no primary component fails the three primary
  gates, and the report says why. Before 0.30.0 the dependency check was a
  document-level gate and the distribution licence a gate over every
  component; both now gate on the primary component and are measured over
  all.
  It stays labelled an *approximation*: the profile verifies field
  coverage, not the full TR. What it does not measure (the hash of the
  source code and the effective licence, both optional; whether a plain
  numeric format version has been published; CycloneDX components of type
  `file`, which are not counted as components) is listed in the profile's
  own description, which the report shows under *What this profile
  checks* and the Markdown export carries as a blockquote, together with a
  link to the requirement source.

Builtin presets are code, not stored data: they cannot be removed, and the
selection persists per product.

## Scores in CI

For scoring SBOMs against the published standards in a pipeline, use
[sbomqs](https://github.com/interlynk-io/sbomqs): it implements BSI
TR-03183-2 (v1.1, v2.0 and v2.1), the NTIA minimum elements and, since
v2.1.0 (August 2026), their 2026 successor, FSCT v3 and OpenChain Telco,
reads both SPDX and CycloneDX, and is actively maintained. SBOM Lens
deliberately does not compete on standards breadth; the BSI preset above
stays a viewer-side approximation.

Profiles cover what a standards scorer does not: checks you define yourself
(field patterns, thresholds, format baselines), and a resolved multi-document
cascade measured as one workspace, in the browser or in VS Code, next to the
documents they judge. SBOM Lens has no command-line version: for a gate in
CI, sbomqs is the tool; for reading why a document passes or fails, the
profile report in SBOM Lens.
