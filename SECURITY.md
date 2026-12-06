# Security policy

Report vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/Bedplate-Systems/bedplate-crypto/security/advisories/new). Include affected versions, platform, impact and a minimal safe reproduction. Keep key material, credentials and confidential plaintext out of reports.

The 0.x development line has evolving API and ABI contracts. No independent audit or FIPS validation has been completed for Bedplate Crypto. See the [threat model](docs/threat-model.md) for the intended trust boundaries.

The dependency audit allows [RUSTSEC-2026-0374](https://rustsec.org/advisories/RUSTSEC-2026-0374.html) for `basic-toml` 0.1.10. Age's build-time translation macros use it to parse repository build configuration. The advisory records maintenance status and has no fixed release. Recheck this exception when updating age or its translation dependencies.
