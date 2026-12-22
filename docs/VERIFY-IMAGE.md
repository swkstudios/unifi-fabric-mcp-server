# Verify the image

Release images are signed keylessly with [Sigstore Cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
by this repository’s `release.yml` workflow, which also attaches an SPDX SBOM attestation and a
GitHub build-provenance attestation. Verify the digest, not a mutable tag. The expected workflow
identity and the GitHub Actions OIDC issuer make these checks reject images that were not published
and signed from the release workflow on `main`. For images signed by the earlier workflow, use
`^https://github\.com/swkstudios/unifi-fabric-mcp-server/\.github/workflows/publish\.yml@refs/tags/v[0-9].*$` as the expected identity. Use cosign v3 or later: images from 0.7.1 on <!-- docs-currency: historical: first release with Sigstore bundles -->
store their signature and attestations as Sigstore bundles attached through OCI referrers, which
older cosign releases do not read.

<!-- install-case: verify-image-01 mode=non-executable reason=verification requires a published digest -->
<!-- doc-provenance: source=file:.github/workflows/release.yml@sha256:627403c256c82c56b629f549d670fc57f55e4d34da658a0f70dd9d382357271d case=verify-image-01 -->
```bash
IMAGE=ghcr.io/swkstudios/unifi-fabric-mcp-server@sha256:<digest>
IDENTITY='^https://github\.com/swkstudios/unifi-fabric-mcp-server/\.github/workflows/release\.yml@refs/heads/main$'
ISSUER='https://token.actions.githubusercontent.com'

cosign verify --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER" "$IMAGE"
cosign verify-attestation --type spdxjson --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER" "$IMAGE"
gh attestation verify "oci://${IMAGE}" --repo swkstudios/unifi-fabric-mcp-server --cert-identity-regex "$IDENTITY" --cert-oidc-issuer "$ISSUER"
```

Each command exits non-zero if the image was not signed by this repository's release workflow.

## Platforms and per-platform digests

Each release tag points to one image index that holds a `linux/amd64` and a `linux/arm64`
image. The release workflow builds and smoke tests each platform on a hosted native runner. The signature, the SBOM attestation and the
provenance attestation are attached to the index digest: the digest a tag resolves to, and
the one `docker inspect --format='{{index .RepoDigests 0}}'` reports after pulling a tag.
The per-platform images carry no signature of their own. To check a per-platform digest,
verify the index digest with the commands above, then list the images that index holds;
the per-platform digest must appear next to its platform:

<!-- install-case: verify-image-02 mode=non-executable reason=verification requires a published digest -->
<!-- doc-provenance: source=file:.github/workflows/release.yml@sha256:627403c256c82c56b629f549d670fc57f55e4d34da658a0f70dd9d382357271d case=verify-image-02 -->
```bash
docker buildx imagetools inspect "$IMAGE"
```

The SBOM attestation lists the packages of the `linux/amd64` image; the `linux/arm64` image
installs the same locked package versions.
