# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

## [0.5.0](https://github.com/contentauth/c2pa-raw-crypto/compare/v0.4.0...v0.5.0)
_22 December 2026_

### Added

* [**breaking**] Finalize pre-1.0 crypto contracts and release gates ([#80](https://github.com/contentauth/c2pa-raw-crypto/pull/80))

### Fixed

* Package shared fixtures for sign-validate example tests ([#83](https://github.com/contentauth/c2pa-raw-crypto/pull/83))

### Changed

* **Breaking:** ES256/ES384/ES512 now bind keys to P-256/P-384/P-521, and
  ECDSA verification rejects noncanonical DER, trailing data, and oversized
  components rather than truncating or retrying malformed signatures.
* **Breaking:** Built-in validator factories now return `Send + Sync` objects.
  The signer and validator traits remain externally implementable without new
  required methods or supertrait bounds.
* Align malformed-key and signature error categories across backends while
  retaining the existing error enums, diagnostic payloads, and text formats.
* Document the retained EC helpers and public OpenSSL mutex/conversions,
  feature/key-format differences, and the primarily C2PA integration support
  contract. Mutex removal would require a proper future breaking release.

### Added

* Feature-specific linting and contract tests, with API compatibility checked
  by the existing release process.
* A runnable sign/validate example, executable example tests, and a
  compile-checked documentation example.

These pre-1.0 changes still require a 0.x release and downstream adoption or
an agreed release rehearsal before 1.0; neither is implied by this entry.

## [0.4.0](https://github.com/contentauth/c2pa-raw-crypto/compare/v0.3.0...v0.4.0)
_21 December 2026_

### Added

* Add fully specified ECDSA algorithms ([#75](https://github.com/contentauth/c2pa-raw-crypto/pull/75))

### Fixed

* Move to rsa 0.10 (RUSTSEC-2023-0071) and drop the advisory ignore ([#72](https://github.com/contentauth/c2pa-raw-crypto/pull/72))

### Other

* Update spki requirement from 0.7.3 to 0.8.1 ([#58](https://github.com/contentauth/c2pa-raw-crypto/pull/58))

## [0.3.0](https://github.com/contentauth/c2pa-raw-crypto/compare/v0.2.2...v0.3.0)
_03 November 2026_

### Added

* [**breaking**] Reissue crate as version 0.3.0 to avoid breaking changes due to `serde` becoming optional ([#63](https://github.com/contentauth/c2pa-raw-crypto/pull/63))

## [0.2.2](https://github.com/contentauth/c2pa-raw-crypto/compare/v0.2.1...v0.2.2)
_02 November 2026_

This version was yanked because the change to make `serde` optional caused `c2pa` crates to build.
An identical version will be released as 0.3.0.

### Added

* Add fuzz targets for public APIs ([#46](https://github.com/contentauth/c2pa-raw-crypto/pull/46))
* Make `serde` optional ([#43](https://github.com/contentauth/c2pa-raw-crypto/pull/43))

### Fixed

* Reject weak public keys in ed25519 validator ([#62](https://github.com/contentauth/c2pa-raw-crypto/pull/62))
* Explicitly reject OpenSSL on wasm32 targets ([#57](https://github.com/contentauth/c2pa-raw-crypto/pull/57))

## [0.2.1](https://github.com/contentauth/c2pa-raw-crypto/compare/v0.2.0...v0.2.1)
_24 October 2026_

### Other

* Update rasn requirement from 0.28.2 to 0.29.0 ([#39](https://github.com/contentauth/c2pa-raw-crypto/pull/39))
* Update ed25519-dalek requirement from 2.1.1 to 3.0.0 ([#29](https://github.com/contentauth/c2pa-raw-crypto/pull/29))

## [0.2.0](https://github.com/contentauth/c2pa-raw-crypto/compare/v0.1.2...v0.2.0)
_24 October 2026_

### Added

* Migrate RustCrypto ECDSA dependencies ([#38](https://github.com/contentauth/c2pa-raw-crypto/pull/38))
* Raise MSRV to Rust 1.96.0 and modernize CI ([#35](https://github.com/contentauth/c2pa-raw-crypto/pull/35))

## [0.1.2](https://github.com/contentauth/c2pa-raw-crypto/compare/v0.1.1...v0.1.2)
_20 June 2026_

### Added

* Update sha2 dependency to 0.11.0 ([#23](https://github.com/contentauth/c2pa-raw-crypto/pull/23))

## [0.1.1](https://github.com/contentauth/c2pa-raw-crypto/compare/v0.1.0...v0.1.1)
_08 June 2026_

### Added

* Implement `ZeroizeOnDrop` for private key data ([#16](https://github.com/contentauth/c2pa-raw-crypto/pull/16))

### Fixed

* Drop direct `const-oid` dependency to avoid version conflict ([#17](https://github.com/contentauth/c2pa-raw-crypto/pull/17))

## [0.1.0](https://github.com/contentauth/c2pa-raw-crypto/releases/tag/v0.1.0)
_04 June 2026_

### New

* Split this crate out from c2pa-rs
* Verify all c2pa-rs support-tier platforms ([#14](https://github.com/contentauth/c2pa-raw-crypto/pull/14))
