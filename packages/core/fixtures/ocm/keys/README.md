# OCM signature test keys

Public **test** keypair behind the signature tests and the demo delivery of
OCM Lens. NOT a secret: it signs synthetic content only (ACME and ECME), so
the verifier has a deterministic, checkable input. Never used for anything
real.

- `test-rsa.pub.pem`: SPKI public key, imported by the verifier. OCM Lens
  ships the same file as `examples/ecme-public-key.pem`, for the demo
  delivery.
- `test-rsa.key.pem`: matching private key, used to sign the fixtures below
  with the `ocm` CLIs. No test and no build reads it.

| Signed with it | CLI | Signature |
| --- | --- | --- |
| `signed-descriptor.json` (`acme.org/webstack`) | `ocm` v0.9.0 | RSASSA-PSS over `jsonNormalisation/v4alpha1` |
| `signed-ecme-descriptor.json` (`ecme.org/webstack`), part of the demo delivery `ecme-delivery.ctf.tar` | `ocm` v0.13.0 | RSASSA-PSS over `jsonNormalisation/v4alpha1` |
| the corpus in [`../normalisation`](../normalisation/README.md) | several, listed there | listed there |

The signatures come from the real CLIs, which is why they pin the exact
normalisation and, for RSASSA-PSS, the maximum-salt-length convention the
verifier must match. RSASSA-PSS is randomised at signing time, so the
fixtures are frozen, not regenerated in CI.
