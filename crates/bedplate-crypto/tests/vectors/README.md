# NIST ACVP fixtures

Selected cases from the NIST ACVP Server repository at commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, under `gen-val/json-files`:

- [ML-KEM encapDecap / FIPS203 internal projection](https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json)
- [ML-DSA sigGen / FIPS204 internal projection](https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json)
- [ML-DSA sigVer / FIPS204 internal projection](https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json)

The fixtures preserve group and case identifiers. A modified ML-KEM ciphertext has an expected implicit-rejection secret. The ML-DSA integration verifies the known-answer signatures from sigGen and exercises rejected signatures from sigVer. All selected ML-DSA cases exercise pure mode with empty context. These tests are functional checks, and Bedplate Crypto has no official algorithm validation certificate.
