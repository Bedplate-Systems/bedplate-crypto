# Release candidate builds

Run the manually triggered **Build signed release candidates** workflow against the commit to prepare. It builds and tests the Linux x64 native SDK and CLI, creates an SPDX SBOM, attests build provenance, and generates a keyless Sigstore signature bundle. Candidate files are uploaded to GitHub Actions artifacts. The workflow has no registry publishing or release creation steps.

Download the candidate artifact into an empty directory and verify it there. Set `run_id` to the workflow run you want to verify.

```sh
gh run download "$run_id" --repo Bedplate-Systems/bedplate-crypto --name signed-linux-x64-candidate
sha256sum --check SHA256SUMS
gh attestation verify bedplate-crypto-linux-x64.tar.gz --repo Bedplate-Systems/bedplate-crypto
cosign verify-blob --bundle bedplate-crypto-linux-x64.tar.gz.sigstore.json \
  --certificate-identity https://github.com/Bedplate-Systems/bedplate-crypto/.github/workflows/release-build.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  bedplate-crypto-linux-x64.tar.gz
```

Use the selected source ref in the certificate identity when verifying a candidate from another branch. Package registry releases, ABI stability, and the independent review require their own release gates.

For commit `53dbb2b`, the Linux x64 candidate completed the build workflow. The downloaded archive matched SHA-256, its Sigstore signature verified against the workflow identity, and GitHub attestation verification returned the same identity. [Verified workflow run](https://github.com/Bedplate-Systems/bedplate-crypto/actions/runs/49103468899)
