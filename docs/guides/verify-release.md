# Verifying a Hearth Release

Every Hearth release ships two artefacts per platform — the binary and its Sigstore bundle — plus a CycloneDX SBOM, a signed checksum manifest, and one SLSA provenance document:

| File | Description |
|------|-------------|
| `hearth-<os>-<arch>` | Release binary |
| `hearth-<os>-<arch>.sigstore.json` | Sigstore bundle: the cosign signature, the Fulcio certificate and the Rekor transparency-log proof |
| `hearth-sbom.cdx.json` | CycloneDX SBOM (JSON) |
| `hearth-sbom.cdx.json.sigstore.json` | Sigstore bundle for the SBOM |
| `SHA256SUMS` | SHA-256 checksums for all five binaries and the SBOM. It does not, and cannot, contain its own checksum — its integrity comes from `SHA256SUMS.sigstore.json` |
| `SHA256SUMS.sigstore.json` | Sigstore bundle for SHA256SUMS |
| `multiple.intoto.jsonl` | SLSA L1 provenance document (covers all binaries and the SBOM) |

Releases up to v2.0.4 ship a detached `<file>.sig` and `<file>.pem` instead of the bundle. Verify those with `--signature <file>.sig --certificate <file>.pem` in place of `--bundle`; every other flag below is the same.

All signing is **keyless** — there is no long-lived private key. Each binary receives a short-lived X.509 certificate issued by [Sigstore Fulcio](https://docs.sigstore.dev/certificate_authority/overview/) bound to the GitHub Actions workflow that produced it. The certificate is logged to [Sigstore Rekor](https://docs.sigstore.dev/logging/overview/) (public, append-only transparency log).

## Prerequisites

Install `cosign` (v2.4 or later, which reads Sigstore bundles):

```bash
# Linux / macOS via Homebrew
brew install cosign

# Or download from https://github.com/sigstore/cosign/releases
# and verify the cosign binary itself using its own certificate.
```

Install `slsa-verifier` (for SLSA provenance). There is no Homebrew formula —
install it with Go, or download a release binary from
[slsa-framework/slsa-verifier](https://github.com/slsa-framework/slsa-verifier/releases):

```bash
go install github.com/slsa-framework/slsa-verifier/v2/cli/slsa-verifier@v2.7.1
```

Install `rekor-cli` if you want to inspect transparency-log entries (optional):

```bash
brew install rekor-cli
# Or: go install github.com/sigstore/rekor/cmd/rekor-cli@latest
```

## Verify a binary with cosign

Download the binary and its `.sigstore.json` from the [GitHub Releases page](https://github.com/hearth-auth/hearth/releases), then run:

```bash
VERSION=v3.1.6   # replace with the release tag
ARTIFACT=hearth-linux-amd64   # replace with your target

cosign verify-blob \
  --bundle              "${ARTIFACT}.sigstore.json" \
  --certificate-identity-regexp \
    '^https://github\.com/hearth-auth/hearth/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$' \
  --certificate-oidc-issuer \
    'https://token.actions.githubusercontent.com' \
  "${ARTIFACT}"
```

Expected output:

```
Verified OK
```

If verification fails, do not run the binary.

## Verify the checksum manifest

`SHA256SUMS` is itself cosign-signed, so you can confirm it was not tampered with after the build:

```bash
cosign verify-blob \
  --bundle              SHA256SUMS.sigstore.json \
  --certificate-identity-regexp \
    '^https://github\.com/hearth-auth/hearth/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$' \
  --certificate-oidc-issuer \
    'https://token.actions.githubusercontent.com' \
  SHA256SUMS
```

Once verified, check your binary or SBOM against it:

```bash
sha256sum -c SHA256SUMS --ignore-missing

# macOS has no sha256sum:
# shasum -a 256 -c SHA256SUMS --ignore-missing
```

Verify the manifest **before** checking against it. A checksum taken from an
unverified manifest proves only that two files you downloaded from the same
place agree with each other.

## Verify the SBOM

```bash
cosign verify-blob \
  --bundle              hearth-sbom.cdx.json.sigstore.json \
  --certificate-identity-regexp \
    '^https://github\.com/hearth-auth/hearth/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$' \
  --certificate-oidc-issuer \
    'https://token.actions.githubusercontent.com' \
  hearth-sbom.cdx.json
```

## Verify SLSA L1 provenance

Download `multiple.intoto.jsonl` from the release assets, then:

```bash
slsa-verifier verify-artifact \
  --provenance-path multiple.intoto.jsonl \
  --source-uri     github.com/hearth-auth/hearth \
  --source-tag     "$VERSION" \
  "${ARTIFACT}"
```

SLSA L1 provenance asserts that the binary was built by the declared workflow and that the build inputs (git ref, SHA) are recorded. It does not guarantee builder isolation (that requires SLSA L2/L3).

## Inspect the certificate

The bundle carries the certificate (base64 DER). Decode it to see the embedded workflow identity:

```bash
jq -r '.verificationMaterial.certificate.rawBytes
       // .verificationMaterial.x509CertificateChain.certificates[0].rawBytes' \
  "${ARTIFACT}.sigstore.json" \
  | base64 -d \
  | openssl x509 -inform DER -noout -text \
  | grep -A2 "Subject Alternative Name"
```

You should see a URI extension containing the full workflow path, for example:

```
URI:https://github.com/hearth-auth/hearth/.github/workflows/release.yml@refs/tags/v3.1.6
```

## Inspect the transparency log entry

cosign logs every signing event to Rekor. `cosign triangulate` does **not** work
here — it derives the signature tag of a container image, and these are detached
blob signatures. Two ways to reach the entry:

`cosign verify-blob` prints the entry index on success:

```
tlog entry verified with uuid: <uuid> index: <n>
```

Or search Rekor for the artefact directly, with `rekor-cli`:

```bash
rekor-cli search --artifact "${ARTIFACT}"
# Then, for the full audit record:
rekor-cli get --uuid <uuid-from-the-search>
```

## Inspect the SBOM

The SBOM is a CycloneDX 1.x JSON document listing every Rust dependency with its name, version, and licence. To view a dependency summary:

```bash
# With jq installed:
jq '.components[] | {name: .name, version: .version, licenses: .licenses}' \
  hearth-sbom.cdx.json
```

Integrate with your own SCA tooling (Dependency-Track, Grype, Trivy) by importing `hearth-sbom.cdx.json`.

## What these checks prove

| Check | What it proves |
|-------|---------------|
| `cosign verify-blob` | The binary was signed by the `release.yml` workflow in this exact repository at a `v*` tag. The signing key was made for this one signature; there is no long-lived key to steal. |
| `slsa-verifier` | The git commit SHA, ref, and workflow that produced the binary are recorded and signed. |
| Rekor transparency log | The signing event is publicly auditable and cannot be silently removed. |

## What these checks do NOT prove

- That the binary is free of bugs or vulnerabilities — use your SCA tooling on the SBOM for that.
- Builder isolation — Hearth currently targets SLSA L1. L2 and L3 require a separate hardened builder and are planned for a future release.
- **That the commit passed its own test suite.** Provenance attests origin, not fitness. Both
  commands on this page passed for v1.6.11, a commit whose Rust suite failed four tests — the
  container image and Helm chart were published 37 minutes *before* the validation job wrote
  "Release is NOT cleared to publish" (audit 2026-08-28 §4.8#2, §4.12). Every release channel
  now waits for that verdict, but a *verified signature is still not evidence of a green
  build*. For that, read the `validation-summary.txt` asset attached to the GitHub Release: it
  records the per-gate verdicts and test counts for the tagged commit.
