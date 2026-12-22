# c2pa_raw_crypto

[![CI](https://github.com/contentauth/c2pa-raw-crypto/actions/workflows/ci.yml/badge.svg)](https://github.com/contentauth/c2pa-raw-crypto/actions/workflows/ci.yml) [![Latest Version](https://img.shields.io/crates/v/c2pa-raw-crypto.svg)](https://crates.io/crates/c2pa-raw-crypto) [![docs.rs](https://img.shields.io/docsrs/c2pa_raw_crypto)](https://docs.rs/c2pa_raw_crypto/) [![codecov](https://codecov.io/gh/contentauth/c2pa-raw-crypto/branch/main/graph/badge.svg?token=z1yA0Y6HZK)](https://codecov.io/gh/contentauth/c2pa-raw-crypto)

Raw cryptographic signing and validation primitives for [C2PA](https://c2pa.org).

This crate primarily supports the [`c2pa`](https://crates.io/crates/c2pa) crate
and related C2PA integrations, not a general-purpose cryptography framework.
The documented public API is a compatibility commitment regardless of the
caller; support priorities and integration testing focus on those C2PA
consumers.

This crate provides the `RawSigner` and `RawSignatureValidator` traits together with built-in implementations of the digital signature algorithms required by the C2PA specification.
It deliberately stays narrow: it knows nothing about COSE framing, RFC 3161 time stamping, or OCSP — those concerns are handled by the calling code (today, the `c2pa` crate).

## Sign and validate

This example requires a built-in backend (default features or OpenSSL).
Supply a matching P-256 PKCS#8 PEM private key and DER SubjectPublicKeyInfo
public key; certificate PEM files are not public-key inputs.

```rust,no_run
use c2pa_raw_crypto::{SigningAlg, signer_from_private_key, validator_for_signing_alg};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let private_key = std::fs::read("private-key.pem")?;
let public_key = std::fs::read("public-key.der")?;
let signer = signer_from_private_key(&private_key, SigningAlg::Es256)?;
let validator = validator_for_signing_alg(signer.alg()).ok_or("no built-in validator")?;
let data = b"content to sign";
let signature = signer.sign(data)?;
validator.validate(&signature, data, &public_key)?;
# Ok(())
# }
```

The runnable [example](examples/sign_then_validate.rs) uses the same public API:

```sh
cargo run --example sign_then_validate -- private-key.pem public-key.der
cargo run --no-default-features --features openssl --example sign_then_validate -- private-key.pem public-key.der
```

Example tests exercise a real sign/validate round trip with the shared keys in
`examples/fixtures`, which are included in the packaged crate. The documentation
example is compile-checked without requiring local keys.
Do not use the test-fixture keys for real content.

## Cryptography backend / Crate features

Crate capabilities are available via Cargo feature flags:

- **`rust_native_crypto`** (enabled by default) — pure-Rust crates.
- **`openssl`** — a vendored OpenSSL implementation. **Unsupported on all `wasm32` targets**, including browser Wasm and WASI; enabling it there is a compile-time error.
- **`serde`** (enabled by default) — `Serialize` and `Deserialize` support for `SigningAlg`.

Disable default features and enable only what you need to omit serde, for
example `--no-default-features --features rust_native_crypto`.

**On non-`wasm32` targets, `rust_native_crypto` takes precedence.** If both features end up enabled (which can happen through Cargo feature unification in a workspace), the rust-native backend is selected at runtime and the OpenSSL backend, while compiled, is not used.
This is not considered an error.

**On `wasm32`, `openssl` is prohibited even when `rust_native_crypto` is also enabled.**
OpenSSL relies on C-language facilities unavailable on these targets. It is not
silently ignored: `--all-features` is therefore also unsupported on `wasm32`.
Use default features or `--no-default-features --features rust_native_crypto`,
and ensure no dependency enables this crate's `openssl` feature through Cargo
feature unification.

| Feature selection | Non-`wasm32` platforms | Browser Wasm / WASI |
| --- | --- | --- |
| Default features | Rust-native backend | Rust-native backend |
| `--no-default-features` | No built-in backend | No built-in backend |
| `--no-default-features --features rust_native_crypto` | Rust-native backend | Rust-native backend |
| `--no-default-features --features openssl` | OpenSSL backend | Compile-time error |
| `--all-features` | Rust-native backend (OpenSSL also compiled) | Compile-time error |

Enabling neither is allowed (e.g. when only the type definitions are needed, or when signing is delegated to a remote service and no validation is performed); in that case the built-in signer/validator constructors report an error / return `None` at runtime.

### Supported input and backend contract

| Algorithms | Key family / curve | Signing output |
| --- | --- | --- |
| ES256 / ESP256 | P-256 with SHA-256 | 64-byte P1363 |
| ES384 / ESP384 | P-384 with SHA-384 | 96-byte P1363 |
| ES512 / ESP512 | P-521 with SHA-512 | 132-byte P1363 |
| PS256 / PS384 / PS512 | RSA-PSS with the named SHA-2 digest and matching MGF1 digest | Modulus-sized bytes; salt length equals digest length |
| Ed25519 | Ed25519 | 64 bytes |

Both backends support every `SigningAlg`. The portable private-key encoding is
unencrypted PEM PKCS#8, with a matching key family and named EC curve.
The public signer factory normalizes literal `\n` sequences in JSON-escaped
PEM into newlines. Validators accept DER SubjectPublicKeyInfo, not certificates,
PEM, or bare curve points. Ed25519 small-order public keys are rejected.
ECDSA accepts both low-S and high-S signatures; input-format rules are below.
RSA and Ed25519 signature lengths must match their key/algorithm sizes.

The following backend differences are intentional:

* OpenSSL additionally accepts PEM SEC1 EC and PKCS#1 RSA private keys.
  Convert those to PKCS#8 for portable use. Cargo feature unification can select
  the native backend and thereby reject these OpenSSL-only encodings.
* RSA PKCS#1 v1.5 verification with SHA-256/384/512 is available through the
  OID factory on either backend, for legacy signatures such as time stamps;
  it is not exposed as a `SigningAlg` or a built-in signer.
* SHA-1 RSA verification is OpenSSL-only, selected using `RSA_OID` and
  `SHA1_OID`. It is unavailable when native takes precedence, even if OpenSSL
  also compiles. This is legacy verification, not a signing recommendation.
* ECDSA signatures from the native backend are deterministic, while OpenSSL
  signatures can differ between calls. Signature-byte equality across
  backends is not promised; interoperability is.

The OID factory uses a recognized digest-bearing signature OID directly,
ignoring the separate hash OID. For generic EC, RSA-PSS, or RSA key OIDs, it
requires a supported hash OID. Unknown combinations return `None`.

### Errors and thread safety

Signer constructors return `InvalidSigningCredentials` for malformed or
algorithm-incompatible credentials. With no backend they return
`NoCryptoBackend`; an unavailable signing algorithm uses `UnsupportedAlgorithm`.
Validator factories instead return `None` for unavailable algorithms/backends.

Built-in validators check the key first, then the signature. Invalid,
unsupported, or algorithm-incompatible keys return `InvalidPublicKey`;
invalid signature encodings/lengths and invalid ECDSA scalars return
`InvalidSignature`. Well-formed signatures that fail verification return
`SignatureMismatch`. Unexpected cryptography-library failures use
`CryptoLibraryError`; crate invariant or mutex failures use `InternalError`.
If multiple inputs are invalid, key errors take precedence.

Error variants are the machine-readable contract. Public string payloads
remain diagnostic text: exact wording is not stable and must not be parsed.
`Eq`/`PartialEq` compare complete values, including those strings; category-only
checks should use pattern matching. Backend diagnostics are retained as text,
not an underlying `Error::source()` chain. `UnknownAlgorithmError(pub String)`
retains the original unrecognized `FromStr` input.

Both signer and validator factories return `Send + Sync` trait objects.
`RawSigner` and `RawSignatureValidator` remain open to external implementations,
including custom implementations without those thread-safety bounds.
Validators have no required algorithm-introspection method; callers retain the
algorithm used to select them.

### Supported helper APIs

`ec_utils`, `EcdsaCurve`, `EcSigComps` and its public fields, and all exported
DER/P1363 and curve-identification helpers are supported public APIs.
`EcdsaCurve` is intentionally exhaustive for P-256/P-384/P-521.
`EcSigComps` borrows DER INTEGER content octets, including any sign padding;
parsing checks canonical encoding, not scalar validity. Curve-identification
helpers inspect key metadata, not the validity of the key material.
`der_to_p1363` takes the **total** output length (64, 96, or 132 bytes) and
retains its signing-error return type for compatibility; invalid input or
length returns `RawSignerError::InternalError`. Validators translate that
conversion failure to `InvalidSignature`.

With `openssl` on non-Wasm platforms, `OpenSslMutex`,
`OpenSslMutexUnavailable`, and conversions from that error and
`openssl::error::ErrorStack` into both public error enums are supported APIs.
This intentionally exposes OpenSSL type compatibility as part of the
feature-gated API. The mutex is needed by existing downstream C2PA crates and
shares the lock used internally, including when native crypto takes precedence.
Do not call built-in OpenSSL signing/validation while holding the guard:
the lock is not reentrant. A panic while holding it poisons the lock.
The mutex API may be removed in a future proper breaking release, such as 2.0,
if downstream OpenSSL coordination is no longer needed; it is not unstable
or exempt from the compatibility promise.

### Fully specified ECDSA (ESP)

The existing signer and validator traits support the ESP algorithms from
[C2PA 2.5 section 12.3.1](https://spec.c2pa.org/specifications/specifications/2.5/specs/C2PA_Specification.html):

| `SigningAlg` | Parse / display name | COSE ID (reference only) | Raw signature bytes |
| --- | --- | --- | --- |
| `Esp256` | `esp256` | -9 | 64 |
| `Esp384` | `esp384` | -51 | 96 |
| `Esp512` | `esp512` | -52 | 132 |

ESP retains its own algorithm identity while reusing the existing ECDSA
primitives. Both signing and verification require exactly P-256/SHA-256,
P-384/SHA-384, or P-521/SHA-512 respectively
([RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html)).
Signing produces fixed-width P1363 signatures; verification accepts P1363
or strictly decoded DER.

ES algorithms also require the matching NIST curve: ES256/P-256,
ES384/P-384, and ES512/P-521. All built-in signer constructors reject a
wrong key family or curve with `RawSignerError::InvalidSigningCredentials`.
ECDSA verification treats signatures of the algorithm's exact P1363 length
as P1363, regardless of their first byte. Other lengths must be canonical DER:
exactly two minimally encoded non-negative INTEGERs, canonical lengths, and
no trailing data inside or outside the sequence. Oversized components are
rejected rather than truncated; only legitimate DER sign padding is removed.
Both backends reject zero or out-of-range signature scalars.

These are intentional pre-1.0 input-contract corrections: callers relying on
cross-curve ES verification or permissive DER parsing must migrate to the
matching algorithm and canonical signatures.

ESP is available through either existing backend without a new feature flag.
When both backends are enabled, Rust-native still takes precedence.
With no backend, signing returns `NoCryptoBackend` and validator factories
return `None`.

`SigningAlg` remains `#[non_exhaustive]`; downstream matches must retain a
fallback arm. Existing serialized algorithm names are unchanged, and the new
variants serialize as `Esp256`, `Esp384`, and `Esp512`, consistent with the
existing variants. Deserialization remains case-insensitive, while `FromStr`
accepts lowercase names only.
COSE framing, certificate parsing, certificate-chain policy, PKI refactoring,
and SDK end-to-end integration are outside this raw-algorithm addition.

### RustCrypto dependency compatibility

ECDSA uses the stable `ecdsa` 0.17 / `p256`, `p384`, and `p521` 0.14
family together: `signature` 3, `elliptic-curve` 0.14, `digest` / `sha2`
0.11, and PKCS#8 0.11 / SPKI 0.8. Import key-decoding and signature traits
from that family, not from the older RSA dependencies. This replaces the
standalone `ecdsa` update proposed in [#26](https://github.com/contentauth/c2pa-raw-crypto/pull/26):
`ecdsa` 0.17 traits and signature types cannot be used with the 0.13 curves.
Dependabot groups ECDSA and the three curves so updates can be reviewed together.

Ed25519 uses `ed25519-dalek` 3 with `signature` 3, `digest` / `sha2` 0.11,
and PKCS#8 0.11 / SPKI 0.8, matching the newer ECDSA dependency family.

RSA uses stable `rsa` 0.10, `pkcs1` 0.8, `signature` 3, and PKCS#8 0.11.
The shared byte-oriented parsers also retain PKCS#8 0.10 alongside SPKI 0.8.
These dependency generations coexist intentionally, with bounded duplicate
exceptions in `deny.toml`.

The portable ECDSA key/signature formats are PEM PKCS#8 private
keys, DER SPKI public keys, fixed-width P1363 signing output (64, 96, and 132
bytes), and DER or P1363 verification input. Both low-S and high-S NIST
signatures remain accepted. P-521 now uses the same zeroize-on-drop signing
key and direct key decoding as the other curves, without an intermediate
private-key byte copy. Its upstream implementation now uses deterministic
RFC6979 signing, as P-256 and P-384 already did; callers must not rely on
fresh randomness making repeated ECDSA signatures distinct.

The ECDSA/curve releases and PKCS#8 0.11 / SPKI 0.8 / `getrandom` 0.4
declare Rust 1.85. The resolved `crypto-bigint` 0.7.6 and `sha2` 0.11.1
require Rust 1.87 and 1.88 respectively, also below this crate's unchanged
Rust 1.96.0 requirement.
Browser Wasm enables `getrandom` 0.4's `wasm_js` feature; this needs no custom
`RUSTFLAGS`. This JavaScript feature is scoped to
`wasm32-unknown-unknown`, not WASI.
WASI continues to use system randomness, and the supported targets and
backend precedence are unchanged.

Upstream migration references:
[ECDSA 0.17 changelog](https://github.com/RustCrypto/signatures/blob/ecdsa/v0.17.0/ecdsa/CHANGELOG.md),
[P-521 0.14 changelog](https://github.com/RustCrypto/elliptic-curves/blob/p521/v0.14.0/p521/CHANGELOG.md),
and [getrandom 0.4 target support](https://github.com/rust-random/getrandom/blob/v0.4.3/README.md).

## Contributions and feedback

We welcome contributions to this project. For information on contributing, providing feedback, and about ongoing work, see [Contributing](./CONTRIBUTING.md).

## Requirements

The toolkit requires **Rust version 1.96.0** or newer. When a newer version of Rust becomes required, a new minor version of this crate will be released.

### Compatibility and the 1.0 release gate

Stable releases follow SemVer for the documented public API, supported
feature-specific exports, and persisted algorithm representations.
`SigningAlg` and the error enums remain non-exhaustive: downstream matches
must allow future variants. Existing Serde names and case-insensitive
deserialization are retained, so already persisted values need no text-format
migration; lowercase-only `FromStr` is a separate, unchanged contract.
MSRV increases are announced in release notes and require at least a minor
release, not a patch. Platform support is the matrix below, not every target
that happens to compile.

The pre-1.0 corrections here still require a 0.x release and adoption through
`c2pa-rs` (or an explicitly recorded equivalent downstream release rehearsal)
before 1.0 is tagged. The existing release process uses `cargo-semver-checks`
against the latest published crate to identify structural API changes and
plan version increments; there is no separate API snapshot approval gate.
The published 1.0 crate establishes the stable baseline. Behavioral contracts
and supported feature/platform configurations still require their own tests
and review. The [release checklist](CONTRIBUTING.md#10-release-gate) separates
local validation from publication, downstream adoption, and final release
verification. No downstream adoption or release is implied by these changes.

### Supported platforms

This crate's [CI workflow](./.github/workflows/ci.yml) builds and tests against the platforms that the [`c2pa-rs` support tiers](https://github.com/contentauth/c2pa-rs/blob/main/docs/support-tiers.md) cover (Tiers 1A, 1B, and 2). Unlike `c2pa-rs`, this crate does not split those platforms across separate tier workflows — because it evolves more slowly, every platform below is exercised on every commit.

The crate is built and tested on the following platforms:

* Windows (`x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`)
  * Only the MSVC build chain is supported on Windows. As discussed in [#155](https://github.com/adobe/xmp-toolkit-rs/issues/155), we would welcome a PR to enable GNU build chain support on Windows.

* macOS on Apple silicon (`aarch64-apple-darwin`)

* Linux on x86 (`x86_64-unknown-linux-gnu`) and ARM v8 (`aarch64-unknown-linux-gnu`)

* Wasm in the browser (`wasm32-unknown-unknown`)

* WASI (`wasm32-wasip2`)

The crate is also verified on the following platforms. CI runs the full test suite on the iOS simulator and confirms that the remaining targets build, but does not run tests on physical devices:

* iOS (tested on the `aarch64-apple-ios-sim` simulator; `aarch64-apple-ios` and `x86_64-apple-ios` are build-verified)

* Android (`aarch64-linux-android`, `armv7-linux-androideabi`, `i686-linux-android`, and `x86_64-linux-android` are build-verified)

Android CI covers no-backend and rust-native-only configurations without
serde. OpenSSL-enabled Android configurations are not CI-verified.

## License

The `c2pa_raw_crypto` crate is distributed under the terms of both the MIT license and the Apache License (Version 2.0).

See [LICENSE-APACHE](./LICENSE-APACHE) and [LICENSE-MIT](./LICENSE-MIT).

Note that some components and dependent crates are licensed under different terms; please check the license terms for each crate and component for details.
