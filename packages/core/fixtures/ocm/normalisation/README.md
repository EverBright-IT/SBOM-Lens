# Normalisation corpus (signed by the ocm CLIs)

Component descriptors exactly as the ocm CLIs stored them in a CTF (the
descriptor layer of each tagged component version), signed with the test
keypair in [`../keys`](../keys). They pin every
`jsonNormalisation/*` algorithm OCM Lens computes against the CLI that
defines it. Synthetic content only (ACME). Frozen: RSASSA signatures are
randomised at signing time, so these files are not regenerated in CI.

Generated on 2026-12-11.

| Directory | CLI | Signature | Reference digests |
| --- | --- | --- | --- |
| `v4alpha1`, `v4alpha2`, `v4alpha3` | open-component-model 0.26.0 | RSASSA-PSS over `jsonNormalisation/v4alpha1`, `v4alpha2`, `v4alpha3` | `v4alpha3` (minted by `ocm add cv`) |
| `none-v4alpha*` | open-component-model 0.26.0 | as above | none |
| `null-v4alpha*` | open-component-model 0.26.0 | as above | none |
| `pem-v4alpha3` | open-component-model 0.26.0 | RSASSA-PSS over `v4alpha3`, PEM encoded with the signer certificate | `v4alpha3` |
| `tsa-v4alpha3` | open-component-model 0.26.0 | RSASSA-PSS over `v4alpha3`, with an RFC 3161 time stamp | `v4alpha3` |
| `cli021-v4alpha1` | open-component-model 0.21.0 | RSASSA-PSS over `v4alpha1` | `v4alpha1` |
| `legacy-v3`, `legacy-v2`, `legacy-v1` | ocm (legacy) 0.56.0 | RSASSA-PKCS1-V1_5 over `jsonNormalisation/v3`, `v2`, `v1` | `v3` |

What the root descriptors carry, so that the algorithms differ:

- signed labels with a `version` on the component, the provider, a
  resource and a source, next to unsigned labels;
- a provider with labels, which both CLIs store as a JSON string;
- a component reference with a signed and an unsigned label, both
  versioned;
- in the legacy root, a signed label whose value is `null`;
- `none-*`: a resource with access type `none` that carries a digest;
- `null-*`: a signed label whose value is `null`, and lists stored as
  `null`.
- `pem-v4alpha3`: the signature written with `signatureEncodingPolicy:
  PEM`, a `SIGNATURE` block with a `Signature Algorithm` header followed by
  a certificate for the test key ("ACME Test Signer", issued by "ACME Test
  Root"). The root's key was a throwaway and is deleted; the certificate is
  only ever shown, never checked.
- `tsa-v4alpha3`: the signature with an RFC 3161 time stamp (`--tsa`, the
  CLI's default public time-stamping authority). OCM Lens names the time
  stamp and does not check it.

How they were made (new CLI; the legacy CLI uses `ocm add
componentversions --create`, `ocm sign componentversions --private-key`
and `--normalization`):

```
ocm --config http.ocmconfig add cv -r ctf::base -c component-constructor.yaml
ocm --config sign.ocmconfig sign cv --signature acme-test --hash SHA-256 \
  --normalisation jsonNormalisation/<algorithm> ctf::signed//acme.org/norm/root:1.0.0
ocm --config verify.ocmconfig verify cv --signature acme-test ctf::signed//acme.org/norm/root:1.0.0
```

The PEM case was signed with a signer configuration
(`RSASigningConfiguration/v1alpha1`, `signatureEncodingPolicy: PEM`) whose
credentials name the test key and the leaf certificate, and verified with
the root certificate as the trust anchor.

Every signature verified with the CLI that made it. `jsonNormalisation/v1`
(legacy, verify-only in the current CLI) is kept to pin that OCM Lens
reports it as not computed rather than guessing a verdict.
