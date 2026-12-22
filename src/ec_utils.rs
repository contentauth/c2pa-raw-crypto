// Copyright 2025 Adobe. All rights reserved.
// This file is licensed to you under the Apache License,
// Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
// or the MIT license (http://opensource.org/licenses/MIT),
// at your option.

// Unless required by applicable law or agreed to in writing,
// this software is distributed on an "AS IS" BASIS, WITHOUT
// WARRANTIES OR REPRESENTATIONS OF ANY KIND, either express or
// implied. See the LICENSE-MIT and LICENSE-APACHE files for the
// specific language governing permissions and limitations under
// each license.

//! Utilities for working with the EC signatures used by C2PA in ECDSA
//! signatures.

use pkcs8::PrivateKeyInfo;
use spki::{SubjectPublicKeyInfoRef, der::Tagged};

use crate::{
    RawSignerError,
    oids::{EC_PUBLICKEY_OID, PRIME256V1_OID, SECP384R1_OID, SECP521R1_OID},
};

/// NIST curves supported by the built-in ECDSA signers and validators.
///
/// This enum is intentionally exhaustive for the three supported curves.
/// Adding a curve variant requires a breaking release.
pub enum EcdsaCurve {
    /// NIST curve P-256
    P256,

    /// NIST curve P-384
    P384,

    /// NIST curve P-521
    P521,
}

impl EcdsaCurve {
    /// Return the IEEE P1363 `r‖s` signature size (in bytes) for this curve.
    pub fn p1363_sig_len(&self) -> usize {
        match self {
            EcdsaCurve::P256 => 64,
            EcdsaCurve::P384 => 96,
            EcdsaCurve::P521 => 132,
        }
    }
}

/// Parses an ASN.1 DER-encoded ECDSA signature (`SEQUENCE { r INTEGER, s
/// INTEGER }`) into its `r` and `s` integer components.
///
/// Requires complete consumption, canonical DER lengths, and minimally encoded
/// non-negative INTEGERs. Returns `None` for invalid encodings.
pub fn parse_ec_der_sig(data: &[u8]) -> Option<EcSigComps<'_>> {
    const SEQUENCE_TAG: u8 = 0x30;
    const INTEGER_TAG: u8 = 0x02;

    let (seq_content, trailing) = read_der_tlv(data, SEQUENCE_TAG)?;
    let (r, rest) = read_der_tlv(seq_content, INTEGER_TAG)?;
    let (s, inner_trailing) = read_der_tlv(rest, INTEGER_TAG)?;

    if !trailing.is_empty() || !inner_trailing.is_empty() {
        return None;
    }

    for component in [r, s] {
        let first = *component.first()?;

        if first & 0x80 != 0 || (first == 0 && component.len() > 1 && component[1] & 0x80 == 0) {
            return None;
        }
    }

    Some(EcSigComps { r, s })
}

/// The `r` and `s` integer components of an ECDSA signature.
pub struct EcSigComps<'a> {
    /// The `r` INTEGER content octets, including any DER sign-padding byte.
    pub r: &'a [u8],

    /// The `s` INTEGER content octets, including any DER sign-padding byte.
    pub s: &'a [u8],
}

/// Reads a single DER TLV (tag-length-value) with the expected `tag`.
///
/// Returns the content slice and the trailing bytes after the TLV.
fn read_der_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    if *input.first()? != expected_tag {
        return None;
    }

    let (content_len, length_octets) = read_der_length(input.get(1..)?)?;
    let header_len = 1usize.checked_add(length_octets)?;
    let total = header_len.checked_add(content_len)?;
    if input.len() < total {
        return None;
    }

    Some((&input[header_len..total], &input[total..]))
}

/// Reads DER length octets.
///
/// Returns `(content_length, length_octet_count)`.
fn read_der_length(input: &[u8]) -> Option<(usize, usize)> {
    let first = *input.first()?;
    if first & 0x80 == 0 {
        // Short form: length fits in 7 bits.
        return Some((first as usize, 1));
    }

    // Long form: low 7 bits give the number of subsequent length octets.
    let n = (first & 0x7f) as usize;
    if n == 0 || n > core::mem::size_of::<usize>() {
        // Indefinite length (n == 0) is not valid in DER; values wider than
        // `usize` cannot be represented on this platform.
        return None;
    }
    let bytes = input.get(1..1 + n)?;

    if bytes.first() == Some(&0) {
        return None;
    }

    let mut len: usize = 0;
    for &b in bytes {
        len = (len << 8) | b as usize;
    }

    if len < 128 {
        return None;
    }

    Some((len, 1 + n))
}

/// Converts an ASN.1 DER-encoded ECDSA signature to fixed-size IEEE P1363
/// (`r‖s`) form of length `sig_len` bytes.
///
/// `sig_len` must be 64 (P-256), 96 (P-384), or 132 (P-521). Only canonical
/// DER sign padding is removed; components exceeding the curve's field size
/// are rejected, never truncated. Scalar validity is checked by validators.
///
/// For compatibility this conversion reports malformed DER, oversized
/// components, and unsupported lengths as [`RawSignerError::InternalError`].
/// Its diagnostic message is not a stable identifier. Validators map conversion
/// failures to [`crate::RawSignatureValidationError::InvalidSignature`].
pub fn der_to_p1363(data: &[u8], sig_len: usize) -> Result<Vec<u8>, RawSignerError> {
    let p = parse_ec_der_sig(data)
        .ok_or_else(|| RawSignerError::InternalError("invalid DER signature".to_string()))?;

    if ![64usize, 96, 132].contains(&sig_len) {
        return Err(RawSignerError::InternalError(
            "unsupported algorithm for der_to_p1363".to_string(),
        ));
    }

    let mut result = vec![0; sig_len];
    let component_len = sig_len / 2;

    for (component, output) in [p.r, p.s]
        .into_iter()
        .zip(result.chunks_exact_mut(component_len))
    {
        let component = component.strip_prefix(&[0]).unwrap_or(component);

        let offset = component_len.checked_sub(component.len()).ok_or_else(|| {
            RawSignerError::InternalError("invalid signature components".to_string())
        })?;

        if sig_len == 132 && component.len() == component_len && component[0] > 1 {
            return Err(RawSignerError::InternalError(
                "invalid signature components".to_string(),
            ));
        }

        output[offset..].copy_from_slice(component);
    }

    Ok(result)
}

/// Returns the [`EcdsaCurve`] for a DER-encoded SubjectPublicKeyInfo
/// or `None` if the key is not on a supported curve.
///
/// This identifies algorithm/curve metadata; it does not validate the point.
pub fn ec_curve_from_public_key_der(public_key: &[u8]) -> Option<EcdsaCurve> {
    let spki = SubjectPublicKeyInfoRef::try_from(public_key).ok()?;

    if spki.algorithm.oid.as_bytes() != EC_PUBLICKEY_OID.as_bytes() {
        return None;
    }

    // The `parameters` field of an `id-ecPublicKey` algorithm identifier is a
    // named-curve OID. Extract its DER content octets and compare.
    let params = spki.algorithm.parameters.as_ref()?;
    if params.tag() != spki::der::Tag::ObjectIdentifier {
        return None;
    }
    let curve_oid = params.value();

    if curve_oid == PRIME256V1_OID.as_bytes() {
        Some(EcdsaCurve::P256)
    } else if curve_oid == SECP384R1_OID.as_bytes() {
        Some(EcdsaCurve::P384)
    } else if curve_oid == SECP521R1_OID.as_bytes() {
        Some(EcdsaCurve::P521)
    } else {
        None
    }
}

/// Returns the [`EcdsaCurve`] for a DER-encoded PKCS#8 private key
/// or `None` if the key is not on a supported curve.
///
/// This identifies algorithm/curve metadata; it does not validate key material.
pub fn ec_curve_from_private_key_der(private_key: &[u8]) -> Option<EcdsaCurve> {
    use pkcs8::der::Decode;
    let ec_key = PrivateKeyInfo::from_der(private_key).ok()?;

    if ec_key.algorithm.oid.as_bytes() != EC_PUBLICKEY_OID.as_bytes() {
        return None;
    }

    let p256_oid = pkcs8::ObjectIdentifier::from_bytes(PRIME256V1_OID.as_bytes()).ok()?;
    let p384_oid = pkcs8::ObjectIdentifier::from_bytes(SECP384R1_OID.as_bytes()).ok()?;
    let p521_oid = pkcs8::ObjectIdentifier::from_bytes(SECP521R1_OID.as_bytes()).ok()?;

    if ec_key.algorithm.assert_parameters_oid(p256_oid).is_ok() {
        return Some(EcdsaCurve::P256);
    } else if ec_key.algorithm.assert_parameters_oid(p384_oid).is_ok() {
        return Some(EcdsaCurve::P384);
    } else if ec_key.algorithm.assert_parameters_oid(p521_oid).is_ok() {
        return Some(EcdsaCurve::P521);
    }

    None
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]
    #![allow(clippy::panic)]
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::RawSignerError;

    /// Builds a DER `SEQUENCE { r INTEGER, s INTEGER }` from raw `r`/`s`
    /// content octets.
    fn der_sig(r: &[u8], s: &[u8]) -> Vec<u8> {
        let int = |v: &[u8]| {
            let mut out = vec![0x02u8, v.len() as u8];
            out.extend_from_slice(v);
            out
        };

        let body: Vec<u8> = int(r).into_iter().chain(int(s)).collect();

        let mut out = if body.len() < 128 {
            vec![0x30, body.len() as u8]
        } else {
            vec![0x30, 0x81, body.len() as u8]
        };

        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn p1363_sig_len_per_curve() {
        assert_eq!(EcdsaCurve::P256.p1363_sig_len(), 64);
        assert_eq!(EcdsaCurve::P384.p1363_sig_len(), 96);
        assert_eq!(EcdsaCurve::P521.p1363_sig_len(), 132);
    }

    #[test]
    fn parse_ec_der_sig_round_trip() {
        let sig = der_sig(&[0x01, 0x02], &[0x03]);
        let comps = parse_ec_der_sig(&sig).expect("valid DER");
        assert_eq!(comps.r, &[0x01, 0x02]);
        assert_eq!(comps.s, &[0x03]);
    }

    #[test]
    fn parse_ec_der_sig_rejects_non_sequence() {
        // Leading tag is INTEGER, not SEQUENCE.
        assert!(parse_ec_der_sig(&[0x02, 0x01, 0x00]).is_none());
    }

    #[test]
    fn parse_ec_der_sig_rejects_truncated() {
        // SEQUENCE claims 4 content bytes but only 1 is present.
        assert!(parse_ec_der_sig(&[0x30, 0x04, 0x02]).is_none());
    }

    #[test]
    fn read_der_length_short_and_long_form() {
        // Short form: high bit clear, value is the length itself.
        assert_eq!(read_der_length(&[0x7f]), Some((0x7f, 1)));

        // Long form: 0x82 => two subsequent length octets => 0x0100 = 256.
        assert_eq!(read_der_length(&[0x82, 0x01, 0x00]), Some((256, 3)));
    }

    #[test]
    fn read_der_length_rejects_indefinite_and_oversize() {
        // Indefinite length (0x80) is invalid in DER.
        assert!(read_der_length(&[0x80]).is_none());

        // More length octets than a usize can hold.
        let oversize = 0x80u8 | ((core::mem::size_of::<usize>() + 1) as u8);
        assert!(read_der_length(&[oversize, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_none());

        // Empty input.
        assert!(read_der_length(&[]).is_none());
    }

    #[test]
    fn der_to_p1363_rejects_invalid_der() {
        let err = der_to_p1363(&[0x00], 64).unwrap_err();
        assert!(matches!(err, RawSignerError::InternalError(m) if m == "invalid DER signature"));
    }

    #[test]
    fn der_to_p1363_rejects_unsupported_sig_len() {
        let sig = der_sig(&[0x01], &[0x02]);
        let err = der_to_p1363(&sig, 65).unwrap_err();

        assert!(
            matches!(err, RawSignerError::InternalError(m) if m == "unsupported algorithm for der_to_p1363")
        );
    }

    #[test]
    fn parse_rejects_noncanonical_der() {
        for signature in [
            vec![0x30, 6, 2, 1, 1, 2, 1, 1, 0],
            vec![0x30, 7, 2, 1, 1, 2, 1, 1, 0],
            vec![0x30, 0x81, 6, 2, 1, 1, 2, 1, 1],
            vec![0x30, 0x82, 0, 6, 2, 1, 1, 2, 1, 1],
            vec![0x30, 7, 2, 0x81, 1, 1, 2, 1, 1],
            vec![0x30, 0x80, 2, 1, 1, 2, 1, 1, 0, 0],
            der_sig(&[], &[1]),
            der_sig(&[0x80], &[1]),
            der_sig(&[1], &[0xff]),
            der_sig(&[0, 1], &[1]),
            der_sig(&[1], &[0, 0]),
        ] {
            assert!(parse_ec_der_sig(&signature).is_none(), "{signature:x?}");
            assert!(der_to_p1363(&signature, 64).is_err());
        }
    }

    #[test]
    fn der_to_p1363_left_pads_short_components() {
        // r and s are far shorter than the field size, so both are left-padded
        // with zeros out to 32 bytes each (64 bytes total for P-256).
        let sig = der_sig(&[0x01, 0x02], &[0x03]);
        let p1363 = der_to_p1363(&sig, 64).unwrap();

        assert_eq!(p1363.len(), 64);

        // r occupies the first 32 bytes, right-aligned.
        assert_eq!(p1363[30], 0x01);
        assert_eq!(p1363[31], 0x02);
        assert_eq!(p1363[..30], [0u8; 30]);

        // s occupies the second 32 bytes, right-aligned.
        assert_eq!(p1363[63], 0x03);
        assert_eq!(p1363[32..63], [0u8; 31]);
    }

    #[test]
    fn der_to_p1363_removes_only_sign_padding() {
        // A 33-byte r (DER's leading 0x00 sign byte on a high-bit-set value) is
        // one byte too long for P-256 and must have its leading byte dropped.
        let mut r = vec![0x00u8];
        r.extend(std::iter::repeat_n(0xab, 32));
        let sig = der_sig(&r, &[0x05]);

        let p1363 = der_to_p1363(&sig, 64).unwrap();
        assert_eq!(p1363.len(), 64);

        // The leading 0x00 is gone; the 32 0xab bytes remain as r.
        assert_eq!(p1363[..32], [0xabu8; 32]);
    }

    #[test]
    fn der_to_p1363_enforces_component_boundaries() {
        for (size, width) in [(64, 32), (96, 48), (132, 66)] {
            let mut value = vec![0xff; width];

            if size == 132 {
                value[0] = 1;
            } else {
                value.insert(0, 0);
            }

            let encoded = der_sig(&value, &value);
            let converted = der_to_p1363(&encoded, size).unwrap();
            assert_eq!(converted.len(), size);
            assert_eq!(converted[width - 1], 0xff);

            let mut oversized = vec![1; width + 1];
            assert!(der_to_p1363(&der_sig(&oversized, &[1]), size).is_err());
            assert!(der_to_p1363(&der_sig(&[1], &oversized), size).is_err());

            if size == 132 {
                oversized = vec![0xff; width];
                oversized[0] = 2;
                assert!(der_to_p1363(&der_sig(&oversized, &[1]), size).is_err());
            }
        }
    }

    #[test]
    fn ec_curve_from_public_key_der_recognizes_supported_curves() {
        let p256 = include_bytes!("../tests/fixtures/raw_signature/es256.pub_key");
        let p384 = include_bytes!("../tests/fixtures/raw_signature/es384.pub_key");
        let p521 = include_bytes!("../tests/fixtures/raw_signature/es512.pub_key");

        assert!(matches!(
            ec_curve_from_public_key_der(p256),
            Some(EcdsaCurve::P256)
        ));

        assert!(matches!(
            ec_curve_from_public_key_der(p384),
            Some(EcdsaCurve::P384)
        ));

        assert!(matches!(
            ec_curve_from_public_key_der(p521),
            Some(EcdsaCurve::P521)
        ));
    }

    #[test]
    fn ec_curve_from_public_key_der_rejects_non_ec_and_garbage() {
        // A valid SPKI, but an RSA key rather than an EC key.
        let rsa = include_bytes!("../tests/fixtures/raw_signature/ps256.pub_key");
        assert!(ec_curve_from_public_key_der(rsa).is_none());

        // Not parseable as SPKI at all.
        assert!(ec_curve_from_public_key_der(&[0x00, 0x01, 0x02]).is_none());
    }

    #[test]
    fn ec_curve_from_public_key_der_rejects_unsupported_curve() {
        // A valid EC SPKI, but on secp256k1 — not one of the supported NIST
        // curves, so the named-curve OID matches none of them.
        let k1 = include_bytes!("../tests/fixtures/raw_signature/secp256k1.pub_key");
        assert!(ec_curve_from_public_key_der(k1).is_none());
    }

    // Decoding the PEM fixtures to DER needs `SecretDocument::from_pem`, which
    // requires the `pem` feature that the rust-native crypto deps enable.
    #[test]
    #[cfg(feature = "rust_native_crypto")]
    fn ec_curve_from_private_key_der_recognizes_supported_curves() {
        for (pem, expect_256) in [
            (
                include_bytes!("../tests/fixtures/raw_signature/es256.priv").as_slice(),
                EcdsaCurve::P256,
            ),
            (
                include_bytes!("../tests/fixtures/raw_signature/es384.priv").as_slice(),
                EcdsaCurve::P384,
            ),
            (
                include_bytes!("../tests/fixtures/raw_signature/es512.priv").as_slice(),
                EcdsaCurve::P521,
            ),
        ] {
            let pem_str = std::str::from_utf8(pem).unwrap();
            let (_label, der) = pkcs8::der::SecretDocument::from_pem(pem_str).unwrap();
            let curve = ec_curve_from_private_key_der(der.as_bytes()).expect("supported curve");
            assert_eq!(curve.p1363_sig_len(), expect_256.p1363_sig_len());
        }
    }

    #[test]
    fn ec_curve_from_private_key_der_rejects_garbage() {
        assert!(ec_curve_from_private_key_der(&[0x00, 0x01, 0x02]).is_none());
    }

    #[test]
    fn ec_curve_from_private_key_der_requires_ec_algorithm() {
        let pem = include_str!("../tests/fixtures/raw_signature/es256.priv");
        let (_, document) = pkcs8::der::SecretDocument::from_pem(pem).unwrap();
        let mut der = document.as_bytes().to_vec();
        let oid = EC_PUBLICKEY_OID.as_bytes();
        let index = der
            .windows(oid.len())
            .position(|bytes| bytes == oid)
            .unwrap();
        der[index + oid.len() - 1] ^= 1;
        assert!(ec_curve_from_private_key_der(&der).is_none());
    }

    // PEM decoding needs the `pem` feature enabled by the rust-native deps.
    #[test]
    #[cfg(feature = "rust_native_crypto")]
    fn ec_curve_from_private_key_der_rejects_unsupported_curve() {
        // A valid PKCS#8 EC key on secp256k1: parses fine, but its curve OID
        // matches none of the supported NIST curves.
        let pem = include_bytes!("../tests/fixtures/raw_signature/secp256k1.priv");
        let pem_str = std::str::from_utf8(pem).unwrap();
        let (_label, der) = pkcs8::der::SecretDocument::from_pem(pem_str).unwrap();
        assert!(ec_curve_from_private_key_der(der.as_bytes()).is_none());
    }
}
