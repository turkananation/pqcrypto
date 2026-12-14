# Security Audit and Risk Register

Last updated: 2026-12-14

This document tracks security-relevant findings against the current repository
state. It is evidence-scoped: when a finding is not directly verified in this
pass, it is marked as open or needs verification.

## Executive Summary

| Component | Current security posture                                                                        |
| --------- | ----------------------------------------------------------------------------------------------- |
| ML-KEM    | Supported surface with KAT, input-validation, Keccak, web, and OpenSSL/liboqs interop evidence. |
| ML-DSA    | FIPS 204-aligned; byte-exact on the checked-in KAT corpus; best-effort hardening.               |
| SLH-DSA   | FIPS 205-aligned (all 12 sets); external API shipped in 0.4.0; 1,248 ACVP cases complete.       |
| Common    | Vendored FIPS 202 and FIPS 180-4. SP 800-185 encodings only. No runtime dependencies. |
| Package   | Not FIPS 140/CMVP validated (see FIPS_140_BOUNDARY.md); zero runtime deps.                      |

## Current Verification Snapshot

- `dart analyze`: exits 0 with no issues.
- Focused VM gates are green for ML-KEM, ML-DSA, and SLH-DSA. The SLH-DSA
  evidence includes 120 byte-exact key generations, 624 byte-exact signatures,
  and 504 exact verification outcomes across all 12 sets.

## Resolved or Evidence-Backed Improvements

| ID         | Area                       | Current evidence                                                                                   |
| ---------- | -------------------------- | -------------------------------------------------------------------------------------------------- |
| KEM-01     | ML-KEM input validation    | `kem_validation_test.dart` covers pk/sk/ct validation paths.                                       |
| KEM-02     | Canonical ML-KEM reduction | `poly_test.dart` and `division_free_reduce_test.dart`: Barrett residues over `[-2000000, q^2]` and every residue product, with no `%`. |
| KEM-03     | KAT runner discovery       | Runner is `test/kat_evaluator_test.dart`, so it is discovered by `dart test`.                      |
| HASH-01    | Vendored SHA3/SHAKE        | `keccak_test.dart` and `fips202_examples_test.dart` cover SHA3-224/256/384/512 and SHAKE behavior. |
| INTEROP-01 | Native interoperability    | `tool/openssl_interop/` and `tool/liboqs_interop/` cover ML-KEM, ML-DSA, and SLH-DSA.              |
| DSA-01     | Per-level `tau` values     | `DilithiumParams` contains 39/49/60 for ML-DSA-44/65/87.                                           |
| DSA-02     | Production `print` leakage | `rg "print\\(" lib` shows no production-library `print()` calls.                                   |
| DSA-10     | ML-DSA correctness         | `mldsa_kat_test.dart`: 300 keygens + 1800 signatures byte-exact, all verify.                       |
| DSA-11     | ML-DSA KAT validation      | Repo-local corpus `test/data/MLDSA` (18 files); discovered runner.                                 |
| DSA-12     | Norm-check side channel    | `_normExceeds` masks every coefficient and signing scans every polynomial before rejecting. Not a constant-time claim. |
| DSA-13     | Sampler exhaustion         | `RejNTTPoly`/`RejBoundedPoly`/`SampleInBall` squeeze an incremental XOF.                           |
| SEC-01     | Secret lifetime            | `lib/src/common/zeroize.dart`; applied in keygen/sign `finally` blocks.                            |
| SHA2-01    | HashML-DSA pre-hash        | `sha2_test.dart` pins SHA-256/384/512 against direct NIST vectors.                                 |
| KEM-10     | Decapsulation selection    | Branchless select of K' vs J(z‖c); exact on VM, dart2js, and dart2wasm (`kem_implicit_rejection_test.dart`); VM KATs exact. Not a constant-time claim. |
| KEM-11     | RNG allocation             | `_secureRng` is a cached `Random.secure()` reused across calls.                                    |
| KEM-12     | ML-KEM web implicit rejection | GHSA-r683-c652-7385: under dart2js the invalid-ciphertext select returned a hybrid of K' and K_bar instead of K_bar. Fixed; `kem_implicit_rejection_test.dart` checks `J(z‖c)` on VM, dart2js, and dart2wasm. |
| DSA-21     | HashML-DSA pre-hash        | Resolved: `MlDsaPreHash` covers all 12 FIPS 204 Table 2 pre-hashes; the ACVP execution test runs all 135 HashML-DSA cases.          |
| HASH-20    | FIPS 202 completeness      | Resolved: the official NIST example corpus, including non-byte lengths, passes on the VM, dart2js, and dart2wasm.                    |

## Open Findings

| ID      | Severity | Area                  | Finding                                                                    | Required action                                          |
| ------- | -------- | --------------------- | -------------------------------------------------------------------------- | -------------------------------------------------------- |
| DSA-20  | Medium   | ML-DSA / ML-KEM side channels | Secret coefficient `%` / `~/` on the hot paths is gone and the secret-indexed eta table is removed. Rejection sampling still branches, and pure Dart is not provably constant-time. | Keep the best-effort wording; do not claim constant-time. |
| DOC-01  | Medium   | Assurance wording     | Any broad "FIPS validated" claim exceeds the evidence.                     | Keep wording evidence-scoped.                            |
| HASH-21 | Medium   | SP 800-185            | cSHAKE, KMAC, TupleHash, and ParallelHash match their NIST samples. | Keep claims on those samples. |

DOC-01 detail: the acceptable/unacceptable wording list is in
[FIPS_140_BOUNDARY.md](FIPS_140_BOUNDARY.md).

## ML-KEM Security Boundary

ML-KEM is the package's supported security surface. Current evidence covers:

- standard parameter sizes and encodings;
- checked-in KAT vectors;
- keygen/encaps/decaps and invalid decapsulation vectors;
- public-key, secret-key, and ciphertext validation;
- vendored FIPS 202 primitives;
- web compiler round-trips;
- OpenSSL/liboqs interop for ML-KEM-512/768/1024.

Field multiplication, the short sums reduced before compression, and CBD noise
no longer divide. The replacement is a Barrett multiply-shift plus one ±q
mask, proved against the old residue on `[-2000000, q^2]` and on every product
of two residues. That is not a constant-time guarantee on the Dart VM,
dart2js, or dart2wasm.

The dart2js invalid-ciphertext select defect tracked as GHSA-r683-c652-7385
is fixed. The select is branchless and byte-exact on the VM, dart2js, and
dart2wasm; `test/kem_implicit_rejection_test.dart` pins the FIPS 203
implicit-rejection value `J(z || c)` on all three backends. This is
correctness/regression evidence, not a constant-time guarantee.

Remaining hardening work should focus on maintaining KAT/native-interop
coverage, monitoring secret lifetime, and deepening side-channel review as the
code changes.

## FIPS 202 / SP 800-185 Security Boundary

Current FIPS 202 support is a shared primitive surface used by ML-KEM, ML-DSA,
and SLH-DSA. It is not a complete standalone SHA-3 release. The official
example corpus, including non-byte messages, passes on the VM, Chrome, and
dart2wasm. The public API
accepts byte strings only. SP 800-185 encodings, cSHAKE128/256, KMAC/KMACXOF,
TupleHash/TupleHashXOF, and ParallelHash/ParallelHashXOF are tested.
Completion is controlled by
[FIPS202_SP800185_RELEASE_GUIDE.md](FIPS202_SP800185_RELEASE_GUIDE.md).

Security controls before any broader public claim:

- Keep the FIPS 202 corpus green on the VM, Chrome, and dart2wasm.
- Keep rate, capacity, suffix, and Keccak constant tests.
- Keep the encoding tests green before cSHAKE, KMAC, TupleHash, or ParallelHash.
- KMAC API docs must warn about key length and tag length when KMAC exists.
- The public API stays byte-only unless a bit-string API is added on purpose.
- No hard constant-time or hard memory-erasure guarantee may be made for Dart.

## ML-DSA Security Boundary

ML-DSA is now FIPS 204-aligned with byte-exact KAT evidence for 44/65/87. The
Definition of Done in
[MLDSA_FIPS204_RELEASE_GUIDE.md](MLDSA_FIPS204_RELEASE_GUIDE.md) is complete. The
implemented security posture includes:

- byte-exact KAT conformance across raw/pure/hashed × deterministic/hedged;
- hedged-by-default signing (explicit, discouraged deterministic path);
- total verification (returns `false`, never throws, on malformed input);
- a norm check (`_normExceeds`) that folds every coefficient with a sign mask
  and does not return early; signing also scans every polynomial in a
  rejection check before rejecting;
- unbounded incremental-XOF rejection sampling (no fixed-buffer exhaustion);
- best-effort secret zeroization in keygen/sign `finally` blocks.

Residual, accepted risks (do not affect KAT conformance):

- Products, NTT butterflies, `power2Round`, and the norm canonicalizer no
  longer use `%` or `~/`. `ExpandS` for `eta = 2` computes `b mod 5`
  arithmetically, with no table indexed by secret data. The accept/reject branch in `ExpandS`, the signing
  retry, and `SampleInBall`'s secret-dependent coefficient indexes are still
  data-dependent. Masks and limb arithmetic are not a
  constant-time guarantee on the VM, dart2js, or dart2wasm. Best-effort
  zeroization is also not a hard memory-erasure guarantee under Dart's GC.
  See DSA-20.
- This is algorithm/KAT conformance evidence, not a CMVP/FIPS 140 validation.

## SLH-DSA Security Boundary

SLH-DSA ships in 0.4.0. Its external API is exported from the package root.
Algorithms 1-25 are implemented for both hash families,
and all 1,248 cases in the pinned official NIST ACVP sample corpus are
byte-exact. Hedged signing, explicit deterministic signing, context/pre-hash
domain separation, total verification, slow-set opt-in, and optional
verify-after-sign have focused regressions.
BUFF/performance guidance and per-target benchmark baselines are published.
The decomposed VM matrix and both web compiler suites are green. 0.4.0 was
tagged and published. The current package is 0.5.0.

| ID     | Severity | Area                    | Status and residual                                                                                                                   |
| ------ | -------- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| SLH-01 | High     | Message-bound (BUFF)    | Mitigated/documented: context + unique payload identity required except for the `*-128f` sets; protocol enforcement remains external. |
| SLH-02 | Medium   | Fault / grafting        | Mitigated/documented: hedged default plus optional verify-after-sign; hardware/mobile fault resistance remains best-effort.           |
| SLH-03 | Medium   | RBG strength            | Documented: fresh `addrnd` from `Random.secure()`; no SP 800-90 validation claim; deterministic mode remains explicit.                |
| SLH-04 | Low      | `s`-variant performance | Mitigated/measured: explicit opt-in and 29-56 second signing baselines; deployment-specific latency remains the caller's concern.     |
| SLH-05 | Low      | Secret zeroization      | Mitigated/documented: generated secret material is wiped in `finally`; Dart GC prevents a hard memory-erasure guarantee.              |

The hash-based threat model differs from ML-DSA: there is no secret-dependent
rejection-sampling timing loop (WOTS+ chain lengths and FORS leaf selection
derive from the public digest), so constant-time work is largely not the issue;
fault/grafting, RBG quality, and the BUFF gap are the real risks. See
[SLHDSA_FIPS205_RELEASE_GUIDE.md](SLHDSA_FIPS205_RELEASE_GUIDE.md).

## Side-Channel and Timing Audit (2026-12-14)

Read-only source audit of the released 0.5.0 tree. It is static analysis: no
instrumented timing or cache measurements were run, and Dart JIT/GC noise
bounds practical exploitability.

| ID    | Severity | Location                                | Finding                                                                                                                     | Status                                                                                   |
| ----- | -------- | --------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| SC-01 | Medium   | `dilithium/symmetric.dart` `_rejBoundedPoly` | Rejection loop branches and iterates on secret-derived half-bytes.                                                     | Accepted: inherent to FIPS 204 sampling; hedged signing is the default.                   |
| SC-02 | Medium   | `dilithium/dsa.dart` `signInternal`     | Signing retry loop rejects candidates from the secret mask `y`; iteration count is secret-dependent.                          | Accepted: inherent to FIPS 204; no constant-time claim.                                   |
| SC-03 | Low      | `dilithium/symmetric.dart`              | Secret-indexed 16-entry table lookup.                                                                                         | Resolved: replaced by arithmetic `_eta2Value`.                                             |
| SC-04 | Low      | `dilithium/rounding.dart` `makeHint`    | Data-dependent ternary inside the signing loop.                                                                              | Accepted: the hint is part of the signature.                                              |
| SC-05 | Info     | `dilithium/reduce.dart` `mlDsaReduce32` | Documented int32 exactness relied on backend shift behavior.                                                                 | Verified: boundary values exact on VM and dart2js; pinned by `division_free_reduce_test.dart`. |
| SC-06 | Low      | `slhdsa/wots.dart`                     | WOTS/FORS chain lengths and checksum conversion follow the secret-derived digest.                                            | Accepted: the signature publishes those digits.                                          |

Verified clean in the same pass: the ML-KEM decapsulation select uses the
corrected branchless mask with a regression test; `_normExceeds` has no early
exit; no secret-dependent `%` or `~/` remains on the ML-KEM/ML-DSA hot paths;
Keccak and SHA-2 control flow depend only on public lengths; inputs are
validated before decoding; secret intermediates are zeroized in `finally`.

## Audit Commands

```bash
rg "print\\(" lib
rg "Random\\.secure|_normExceeds|secureZero|fillRange" lib
dart analyze
dart test test/kat_evaluator_test.dart   # ML-KEM KAT
dart test test/mldsa_kat_test.dart       # ML-DSA KAT
dart test test/slhdsa_kat_test.dart      # SLH-DSA all-set ACVP (expensive)
dart test
```

Use the full suite result to constrain documentation claims. KAT conformance is
algorithm evidence, not a CMVP/FIPS 140 module validation.
