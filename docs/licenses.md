# Licence review

The **Licenses** view answers the question a person asks first: which
packages of this release need a look for their licence? Its **Review** tab
sorts every package by licence class, or by a licence policy you pick, and
puts the ones to look at on top. The **Identifiers** tab is the table of
SPDX identifiers it was before: every identifier the documents name, with
counts and its status on the SPDX License List.

SBOM Lens sorts by a named source, the ScanCode LicenseDB, or by the levels
of a policy its user loads. It interprets no obligations and no
compatibility, reads no licence texts, and nothing it shows is legal advice.

## The answer

The tab opens with one line and a smaller one under it:

| Sorted by | Answer | Under it |
| --- | --- | --- |
| Licence classes only | 5 of 200 application packages need a look | Sorted by licence class, source: ScanCode LicenseDB. Not legal advice. |
| A starter list | Of 200 application packages: 2 to look at first, 3 to review | Starter list for software you ship. A starting point to edit, not legal advice. |
| Your policy | Of 200 application packages: 2 denied, 2 to review, 196 allowed | Decisions from "ACME licence policy", loaded on this device. |

When nothing is found, the answer reads "None of 200 application packages
needs a look", "Nothing flagged in 200 application packages" or "Nothing
denied or to review in 200 application packages".

Below them: a thin bar with a count per class, the packages to look at
(name and version, the licence value, a chip for the class or the level,
and a short reason; a note of the policy rule that decided comes first,
the reason after it), and two closed groups. The first holds the packages
that need nothing (titled Permissive, or by the level of the policy), with
the terms that decide them most; the second holds the system packages,
with their levels under a policy, or how many of them name a copyleft
licence without one. A package opens in Explore; its licence value lists
the packages naming the same deciding identifiers in the Inventory. The
search box filters by package name and identifier and opens the groups
while it holds text.

## Classes

Every identifier and exception of the SPDX License List this build ships
has one category of the [ScanCode LicenseDB](https://scancode-licensedb.aboutcode.org/),
and the categories map onto six classes:

| Class | ScanCode categories |
| --- | --- |
| Permissive | Permissive, Public Domain |
| Limited copyleft | Copyleft Limited |
| Copyleft | Copyleft |
| Restricted use | Non-Commercial, Source-available, Free Restricted, Proprietary Free, Commercial, Patent License, CLA |
| Unclear | Unstated License; a `LicenseRef-`, an identifier not on the list, a value that is no SPDX expression |
| No statement | the field is missing, `NONE` or `NOASSERTION` |

- The LicenseDB says of its own categories that they "are not legally
  precise". They sort; they do not interpret. The chip's tooltip names the
  original category.
- **Restricted use** says what the category says, nothing more. It never
  means "not open source": SISSL and Watcom-1.0, for example, are
  Proprietary Free in the LicenseDB and OSI-approved.
- The table is a reduced snapshot of the LicenseDB index under
  `packages/core/scripts/data/scancode-licensedb/licenses.json` (CC-BY-4.0,
  see NOTICE): the identifiers of the vendored SPDX list with their
  category, the source, the retrieval date and the SHA-256 of the index. The
  generator stops when an identifier of the list has no category; CI checks
  that the generated module matches the snapshot. A deprecated identifier
  without a live entry takes the category of the deprecated entry;
  `GPL-2.0-with-bison-exception`, which has none, takes the class of its
  successor with `Bison-exception-2.2`.
- A `LicenseRef-` is unclear, also when the LicenseDB knows the same name
  under its own keys: each document defines its own `LicenseRef-` names, so
  an equal name proves nothing. Only identifiers of the SPDX list are in
  the snapshot.

## How an expression is read

- The concluded licence counts, else the declared one. When both are stated
  and fall into different classes, the reason says so. When the declared
  one ranks stricter, the package needs a look, while its class and the
  class counts stay those of the concluded licence. With a policy only the
  levels count: an allowed concluded licence is held at review when the
  policy does not allow the declared one, whatever the two classes; it is
  never denied for it.
- OR takes the mildest class of its operands, AND the strictest, in the
  order permissive, unclear, limited copyleft, copyleft, restricted use.
  WITH binds before AND, AND before OR.
- WITH keeps the class of the licence, with one case apart: an exception
  the LicenseDB files as Copyleft Limited limits a copyleft licence, so
  `GPL-2.0-only WITH Classpath-exception-2.0` is limited copyleft. No
  exception makes a licence permissive or lifts a restriction on use:
  `GPL-3.0-only WITH LLVM-exception` stays copyleft and
  `SSPL-1.0 WITH LLVM-exception` stays restricted use. An exception the
  list does not know, or an SPDX 3 `AdditionRef-`, may also restrict, so
  the term is unclear at least. An exception does not make a licence the
  list lacks any clearer. A WITH over a group in parentheses decides itself
  when it changes the group's class (or level), and leaves the decision to
  the group when it does not.
- Identifiers match case-insensitively; the or-later `+` is stripped for the
  lookup (`GPL-2.0+` reads as the deprecated `GPL-2.0`). The grammar is the
  one of the spec findings, SPDX 3 lower-case operators included.
- The reason says what the sorting rests on. When one term is the whole
  expression, the licence column already shows it, so the reason gives its
  ScanCode category ("ScanCode category: Proprietary Free"), why it is
  unclear ("a LicenseRef the source does not classify", "not on the SPDX
  License List"), or with a policy the rule or class alone ("rule AGPL-*",
  "class Unclear, not in the policy"). A compound expression names the
  terms that decide: "names GPL-2.0-only and 14 more".
- Several statements about one package all hold, and the strictest decides,
  as AND would: the entries of a CycloneDX licence list, which carry no
  operator (the reason says so), and the licences an SPDX 3 document
  relates to a package, in one relationship or in several. Each is read on
  its own, so an OR inside one entry, or an entry that is no SPDX
  expression, changes nothing about the others.
- What a document states in a form that cannot be read counts as unclear,
  never as missing, and never makes the rest milder: a CycloneDX entry with
  only a text or an address, an SPDX 2 licence field that is a list or
  repeats with another value, an SPDX 3 licence structure that does not
  resolve. A concluded licence that cannot be read is not replaced by the
  declared one.

## Application packages, system packages, images, files

- A package whose purl type is `deb`, `rpm`, `apk`, `alpm` or `qpkg` is a
  **system package**: it comes with the operating system. Every other
  package, one without a purl included, is an **application package**. The
  answer counts application packages; when the documents list only system
  packages, it counts those and their group is open.
- An **image** (purl type `oci` or `docker`, purpose `CONTAINER` or
  `OPERATING-SYSTEM`) that states no licence of its own is left out, and
  the view and the exports name it. One that states a licence is reviewed
  like any other package.
- **Files** are not reviewed. When some of them state a licence to look at,
  the view and the exports say how many.
- Rows with the same ecosystem, name, version and licence value fold into
  one with a count, across documents, when their class, level and reason agree too.
  Rows sort application packages first, then by level or class, then by
  name, in a fixed collation that does not depend on the machine.
- "Look" means every class but Permissive, or with a policy every level but
  allow; a stricter declared licence counts as well (see above).

## Policies

The select above the answer offers:

- **Licence classes only**, the default.
- **Starter list: shipped software** and **Starter list: hosted service**.
  A starting point to edit, not a policy:

  | Class | Shipped software | Hosted service |
  | --- | --- | --- |
  | Permissive | allow | allow |
  | Limited copyleft | review | allow |
  | Copyleft | deny | review |
  | Restricted use | deny | deny |
  | Unclear, No statement | review | review |

  On top of the classes each list names single identifiers. Such an entry
  only adds to what gets a look: none allows, and none repeats what its
  class says already. For a hosted service these are the licences whose
  text names use over a network or deployment; for shipped software a few
  the LicenseDB files as Permissive although their text keeps derived
  works under the same licence; in both, `JSON`.
  [Starter lists: the evidence](#starter-lists-the-evidence) has every
  entry with its clause. Code a hosted service sends to its users, such as
  scripts for the browser or an app, is shipped: the list for shipped
  software fits it. With a starter list the levels read "Look first",
  "Review" and "Nothing flagged", and no colour marks them. **Save starter
  list as file** writes it as a profile to edit; loaded again, it is your
  policy.
- **Profiles with a licence policy** (schema v8, see
  [compliance-profiles.md](compliance-profiles.md#schema-v8-licence-policy)),
  imported or from the deployment catalog. Their levels read "Denied",
  "Review" and "Allowed", and only these are coloured. A policy that came
  along with other files, or from the workspace in VS Code, applies for the
  session and only when you have not chosen one yourself; it never replaces
  yours, and the select and the answer name where it came from. An imported or
  catalog profile that carries a licence policy and no checks can be
  removed next to the select; a profile with checks as well is removed in
  the Quality section, where it is listed.

The choice is a setting of its own, apart from the quality profile, and is
kept between sessions. What a policy does not name is review: nothing is
allowed by omission.

## Starter lists: the evidence

The lists were checked on 2026-12-18 against the licence texts of the SPDX
License List and against seven other published lists (see
[Sources](#sources)). They say where to start reading. They state no
obligation and no compatibility, and they are not legal advice.

### Hosted service: licences that name network use or deployment

An identifier is named when its own text makes use over a network,
deployment or operation a trigger for conditions on the source code or on
the licence of the work. It then sits one step above its class: deny when
the class is Copyleft, review when it is Limited copyleft. The candidates
are the network and maximal copyleft families of Blue Oak Council, the
licences choosealicense.com marks `network-use-disclose`, and a search of
the 695 licence texts of the list for such wording; every clause below was
read in the text.

| Entry | Level | Class | Where the text says it | Also listed by |
| --- | --- | --- | --- | --- |
| `AGPL-*` (6 identifiers) | deny | Copyleft | version 3: section 13; version 1: section 2(d) | Blue Oak (network), choosealicense (3.0) |
| `OSL-*` (1.0 to 3.0) | deny | Copyleft | section 5, External Deployment; in 1.1 to 2.1 of a derivative work | Blue Oak (network), choosealicense (3.0) |
| `NPOSL-3.0` | deny | Copyleft | section 5, External Deployment | Blue Oak (network) |
| `CPAL-1.0` | deny | Copyleft | section 15, Network Use | Blue Oak (network) |
| `TGPPL-1.0` | deny | Copyleft | section 5, External Deployment | none, the text alone |
| `CAL-1.0` | deny | Copyleft | section 4: a recipient over a network connection | Blue Oak (maximal) |
| `Parity-*` (6.0.0, 7.0.0) | deny | Copyleft | 7.0.0: "Copyleft"; 6.0.0: condition 3 | Blue Oak (maximal) |
| `EUPL-1.1`, `EUPL-1.2` | review | Limited copyleft | article 1: access to the essential functionalities | Blue Oak (network), choosealicense |
| `APSL-*` (1.0 to 2.0) | review | Limited copyleft | 1.0: sections 1.3 and 2.2(b); 1.1: 1.4 and 2.2(b); 1.2 and 2.0: 1.4 and 2.2(c) | Blue Oak (network) |
| `RPSL-1.0` | review | Limited copyleft | sections 1.7 and 2.1(d) | Blue Oak (network) |
| `RPL-*` (1.1, 1.5) | review | Limited copyleft | sections 1.2, 1.14 and 6.1 | Blue Oak (maximal) |
| `UCL-1.0` | review | Limited copyleft | section 5, External Deployment | none, the text alone |
| `CAL-1.0-Combined-Work-Exception` | review | Limited copyleft | section 4, as CAL-1.0 | Blue Oak (maximal) |
| `CECILL-1.1`, `CECILL-2.0`, `CECILL-2.1` | review | Limited copyleft | section 5.3, as its publishers read it | choosealicense (2.1) |

CeCILL has no clause that names a network. Its publishers answer in the
[CeCILL FAQ](https://cecill.info/faq.en.html) that access through a web
site is distribution under section 5.3, and choosealicense.com follows
that reading. The three versions are named because their class would
otherwise let them pass.

Checked and left at the class:

- `SSPL-1.0` (section 13) and `Elastic-2.0` name offering the software as
  a service, `Watcom-1.0` (section 1.4) counts internal use as deploying,
  and `BUSL-1.1` grants non-production use only. Their class is Restricted
  use, which both lists deny.
- `EUPL-1.0`: Blue Oak files it with the network family, but its article 1
  lacks the words on access to functionalities that version 1.1 added. Its
  class is Copyleft, which is reviewed.
- `CECILL-1.0` and `CECILL-C` carry the same section 5.3. Their class is
  Copyleft, which is reviewed.
- `AFL-3.0` has the External Deployment section of OSL-3.0, but its section
  1(c) lets a derived work take any licence that does not contradict it.
  Permissive.
- `GPL-3.0` and `LGPL-3.0` mention section 13 of the AGPL for combined
  works only.

### Shipped software: Permissive in the LicenseDB, same licence in the text

An identifier is named when the LicenseDB files it as Permissive, its text
keeps derived works under the same licence or notice or asks for the
source code, and no other list confirms it as permissive. Each is reviewed,
as limited copyleft is. The first two rows are cases where the LicenseDB
files a sibling with the same clause as Copyleft Limited; the others were
found by a search of the 446 texts of the class for such wording, which is
a screen and not a full reading.

| Entry | Where the text says it | The LicenseDB itself |
| --- | --- | --- |
| `OFL-*` (OFL-1.0, OFL-1.1 and their RFN variants) | clause 5: the font stays under this licence | files `OFL-1.1` as Copyleft Limited, the five others as Permissive |
| `Sendmail`, `Sendmail-Open-Source-1.1` | clause 1: at no charge, or with the source code | files `Sendmail-8.23`, with the same clause, as Copyleft Limited |
| `Latex2e`, `Latex2e-translated-notice`, `Abstyles` | modified versions only under an identical notice | Permissive |
| `CERN-OHL-1.1`, `CERN-OHL-1.2` | section 3.3 (1.1) and 3.4 (1.2): modified documentation under this licence | Permissive |

Checked and left as Permissive, because another list confirms the class
and the condition is of another kind:

- `MS-PL` and `MS-LPL` keep source code under the licence (section 3(D)).
  OSADL calls the copyleft of MS-PL questionable; Blue Oak and Google's
  licence classifier file it as permissive.
- `BSD-4-Clause` and `OpenSSL` ask for an acknowledgement in advertising.
  That is a notice, which the review does not list.
- `WTFPL` is forbidden in Google's licence classifier; its text sets no
  condition. The `AFL` versions sit under weak copyleft in the licence
  groups of Dependency-Track; their text sets no same-licence condition.

### Both lists: JSON

`JSON` is reviewed in both. Its text adds a clause on the purpose of use.
The SPDX list records that the FSF does not consider it free, and the
Apache Software Foundation lists it under Category X, which its projects
may not include. It is the one identifier of the class Permissive that two
of the lists read here flag.

### How far the classes are confirmed

Both lists rest on the classes, and the classes on the LicenseDB alone. Of
its 452 Permissive identifiers, 220 are filed as permissive or without
copyleft by at least one of Blue Oak, OSADL, Google's licence classifier,
Dependency-Track and choosealicense.com, 97 of them by two or more. The
other 232 are mostly notices of fonts, documentation and single historical
packages, which those lists do not carry. Where lists differ, the class
stays as the LicenseDB has it, and the tooltip of a row names the category:

- `SISSL` and `Watcom-1.0` are Restricted use (Proprietary Free in the
  LicenseDB) and approved by the OSI.
- `CECILL-2.0` and `CECILL-2.1` are Limited copyleft and `CECILL-C` is
  Copyleft; choosealicense.com describes CECILL-2.1 as strong copyleft, and
  Blue Oak files all of them as weak.
- `BSD-3-Clause-No-Nuclear-License`, its 2014 version and
  `BSD-3-Clause-No-Nuclear-Warranty` are Restricted use; Dependency-Track
  files all three as permissive, Blue Oak two of them.
- `Artistic-2.0` is Limited copyleft; OSADL sees no copyleft in it, and
  Blue Oak and Google's licence classifier file it as permissive.

## Exports

- **Markdown**: the summary (answer, classes and levels per group, the
  system packages, the images left out, the files that state a licence to
  look at) and the rows to look at.
- **CSV**: every row, application packages first, with group, name, version,
  licence value, the field it came from, class, ScanCode category, level,
  look, reason, note, package count and documents. Every text cell is
  guarded against spreadsheet formulas.
- **JSON** `sbomlens-license-review/v1`: the policy with its decisions,
  the source, the documents, the answer, totals per group and every row.

Each names the policy, the source with its date and the loaded documents
with their SHA-1. Text from a document cannot create Markdown structure: a
line break, a pipe, a tag or a link in a package name is folded or escaped.

## Limits

- Every expression is evaluated once per dialect, linear in its length and
  without recursion: 100,000 nested parentheses and a 1 MB expression are
  tests, and so is a review of 50,000 packages.
- A row lists the first 8 documents its packages appear in and counts the
  rest; the closed group names the 12 terms that decide most of its
  packages; the answer names the first 8 images left out. A term that is a
  WITH over a long group is cut at 256 characters.
- An export writes a licence value up to 4,096 characters and a document's
  file name up to 200, then how long it is: both can stand in every row.
- A policy holds at most 2,000 entries, a key and a note at most 200
  characters each, and the profile file at most 64 KB.

## What the review does not do

No compatibility between licences, no list of obligations, no licence
texts, no lookups in package registries, no exceptions per package with an
expiry date.

## Sources

- [ScanCode LicenseDB help](https://scancode-licensedb.aboutcode.org/help.html):
  field and category definitions, licence of the data. The classes come
  from it and from nothing else.
- [SPDX License List data](https://github.com/spdx/license-list-data):
  the licence texts the clauses were read in, and the flags for OSI
  approval and the FSF's verdict (list at commit `4103e93`, 2026-12-18).
- [Blue Oak Council](https://blueoakcouncil.org/list): the permissive list
  (version 16) and the [copyleft families](https://blueoakcouncil.org/copyleft)
  (version 11), with network and maximal copyleft.
- [choosealicense.com licences](https://github.com/github/choosealicense.com/tree/gh-pages/_licenses):
  the `network-use-disclose` condition, and the change that added it to
  CeCILL 2.1 (pull request 1018).
- [CeCILL FAQ](https://cecill.info/faq.en.html) of CEA, CNRS and Inria:
  access through a web site.
- [OSADL copyleft checklist](https://www.osadl.org/fileadmin/checklists/copyleft.json)
  (2026-10-22), [Google licenseclassifier](https://github.com/google/licenseclassifier/blob/main/license_type.go),
  the [licence groups of Dependency-Track](https://github.com/DependencyTrack/dependency-track/blob/master/src/main/resources/default-objects/licenseGroups.json)
  and the [third-party licence policy of the Apache Software Foundation](https://www.apache.org/legal/resolved.html):
  read as cross-checks of the classes.
