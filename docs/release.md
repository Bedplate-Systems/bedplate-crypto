# Release candidate builds

Run the manually triggered **Build signed release candidates** workflow against the commit to prepare. It builds and tests the Linux x64 native SDK and CLI, creates an SPDX SBOM, attests build provenance, and generates a keyless Sigstore signature bundle. Candidate files are uploaded to GitHub Actions artifacts. The workflow has no registry publishing or release creation steps.

Verify the archive after downloading it.

```sh
sha256sum --check SHA256SUMS
gh attestation verify bedplate-crypto-linux-x64.tar.gz --repo Bedplate-Systems/bedplate-crypto
cosign verify-blob --bundle bedplate-crypto-linux-x64.tar.gz.sigstore.json \
  --certificate-identity https://github.com/Bedplate-Systems/bedplate-crypto/.github/workflows/release-build.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  bedplate-crypto-linux-x64.tar.gz
```

Use the selected source ref in the certificate identity when verifying a candidate from another branch. Package registry releases, ABI stability, and the independent review require their own release gates.
