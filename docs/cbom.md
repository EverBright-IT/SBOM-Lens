# Reading CBOMs

SBOM Lens reads a CycloneDX CBOM (Cryptography Bill of Materials: components
of type `cryptographic-asset` with `cryptoProperties`) in JSON and XML, from
CycloneDX 1.6 and 1.7. This page says what it reads, how it tells which
algorithm an asset is when the BOM does not say, and what it leaves aside.
None of it rates an algorithm: the crypto presets measure what a BOM states
and cite the source of every row.

## What is read

| Asset type | Fields |
| --- | --- |
| algorithm | primitive, 1.7 `algorithmFamily`, `parameterSetIdentifier`, `ellipticCurve` and the 1.6 `curve`, mode, padding, execution environment, platform, certification levels, crypto functions, classical and NIST quantum security level, OID |
| certificate | subject, issuer, serial number, validity, format, file extension, states, the five lifecycle dates, fingerprint, the signature algorithm and public key it refers to |
| related-crypto-material | type, id, state, the four dates, size, format, `securedBy`, fingerprint, the algorithm it refers to |
| protocol | type, version, cipher suites (name, the algorithms by bom-ref, IANA identifiers, 1.7 TLS groups and signature schemes), the assets it refers to |

`dependencies[].provides` becomes a PROVIDES relationship (a library that
provides an algorithm). Every list inside `cryptoProperties` is kept up to 256
entries; past that the first 256 are read and a warning says so
(`CDX_CRYPTO_LISTS_CAPPED`). The detail pane lists up to 64 cipher suites or
related assets and says how many more there are.

## Where a component was found

`evidence.occurrences` says where a component was found: a path with line and
offset in source code, or a location such as `filesystem:///...`,
`container://...` or `tcp://host:port`, with an optional symbol and context.
It is read for every component, not only for cryptographic assets, and shown
in the component detail as plain text, never as a link. The inventory export
carries a count column in CSV and the list in JSON when a row has occurrences.

A source scanner can list thousands of places, so the reader keeps at most 256
occurrences per component and 250,000 per document. A location longer than
2,048 characters is not kept, and a symbol or context longer than 512
characters is omitted rather than cut. A component that lost some says how
many the BOM states, also when none was kept, and `CDX_OCCURRENCES_CAPPED`
names the bounds. The profile field `occurrences` counts what the BOM states,
not what was kept, so a bound never turns "says where it is used" into "does
not". An occurrence without its required `location` is a spec finding
(`CDX_SCHEMA_OCCURRENCE_NO_LOCATION`).

## Which algorithm an asset is

CycloneDX 1.7 states the algorithm family of an asset (`algorithmFamily`). A
1.6 CBOM cannot, and generators that still write 1.6 name the algorithm only
through its OID and its component name (`RSA-2048`, `AES128-GCM`,
`EC-secp256r1`). SBOM Lens reads both, under rules strict enough that a wrong
answer stays rarer than no answer:

1. A stated `algorithmFamily` is taken as it is.
2. An OID counts only as a whole string found in a table of 98 registered
   OIDs (PKCS #1 and the RSA signatures, DSA, finite-field and elliptic-curve
   Diffie-Hellman, ECDSA, X25519 and X448, Ed25519 and Ed448, the AES node and
   its modes, SHA-1, SHA-2, SHA-3 and SHAKE, MD5, HMAC, ML-KEM, ML-DSA and
   SLH-DSA). Each entry cites its registration (RFC 8017, 3279, 5480, 5758,
   8018, 8410, PKCS #3, the NIST Computer Security Objects Register). Nothing
   is read off an OID arc: the MGF1 OID sits under PKCS #1 and does not read as
   RSA.
3. A name counts only when the whole name (at most 64 characters, any case)
   is one of a closed set of forms: a family name of the
   [CycloneDX Cryptography Registry](https://cyclonedx.org/registry/cryptography/),
   or a spelling of RSA, EC, ECDH or ECDSA (with a curve the registry knows),
   AES (with key size, mode, padding, tag and IV length), SHA-1, SHA-2, SHA-3,
   SHAKE, HMAC with one of those hashes, ML-KEM, ML-DSA, SLH-DSA, Ed25519,
   Ed448, X25519 or X448. `SHA512withRSA`, `X25519MLKEM768`, `Kyber768`,
   `MGF1` or a scanner's `RAW` are no such form and say nothing.
4. When both the OID and the name identify, they must agree. A key type
   agrees with the families that use that key, and the more specific one is
   reported: an EC public-key OID next to the name `ECDSA` reads as ECDSA.
5. A stated primitive other than `other` and `unknown` must be one the
   registry lists for the class; otherwise nothing is identified.

The class is a registry family, or one of two key types the registry has no
family for: RSA (`rsaEncryption`) and EC (`id-ecPublicKey`). Parameter sets,
curves and modes are never read off a name or an OID; the presets read them
from their fields.

The detail pane says what an algorithm is identified as and from where
("RSA, read from the OID and the name"), or why it is not ("the stated
primitive ae is not one the registry lists for ML-DSA"). A preset row that
counts classes read this way is marked "(read)" and gives the counts on hover
and in the Markdown report.

## The presets

The EU roadmap, PCI DSS and BSI TR-02102-1 presets use profile schema v7 (see
[compliance-profiles.md](compliance-profiles.md)): the BSI rows on a parameter,
mode or curve scope by the identified class, so a 1.6 CBOM no longer reads
"none in scope" there; the EU roadmap adds rows for the identified class, for
where each asset is used, and for whether a stated relationship ties it to a
component; the PCI rows on algorithms count only what a cipher suite lists.
The DORA preset reads certificates and keys and is unchanged.

## What is not read

- The certificate extension list and the IKEv2 transform types (1.7). A BOM
  that carries them gets a note naming them (`CDX_CRYPTO_FIELDS_NOT_READ`).
- The `value` of key material. It may be a private key, so it is copied into
  no field: the detail pane, the profiles, the reports and the exports do not
  carry it, and the same note counts the assets that have one. The file
  itself is shown as it was written: the Source tab of the asset and of the
  document shows the value with everything else.
- Relationships between cryptographic assets (a certificate's signature
  algorithm, a key's algorithm) are shown in the asset's detail; they are not
  drawn as edges of the tree.

## In VS Code

The extension opens `cbom.json`, `*.cbom.json`, `cbom.xml` and `*.cbom.xml`
from the editor picker, the explorer menu and the workspace scan, next to the
SBOM names.
