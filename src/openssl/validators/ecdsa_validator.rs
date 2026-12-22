// Copyright 2022 Adobe. All rights reserved.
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

use std::cmp::Ordering;

use openssl::{
    bn::{BigNum, BigNumContext},
    ec::EcKey,
    ecdsa::EcdsaSig,
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    sign::Verifier,
};

use crate::{
    RawSignatureValidationError, RawSignatureValidator, ec_utils::der_to_p1363,
    openssl::OpenSslMutex,
};

/// Validates raw signatures with one of the ECDSA signature algorithms.
pub(crate) enum EcdsaValidator {
    /// ECDSA with P-256 and SHA-256
    Esp256,

    /// ECDSA with P-384 and SHA-384
    Esp384,

    /// ECDSA with P-521 and SHA-512
    Esp512,

    /// ECDSA with SHA-256
    Es256,

    /// ECDSA with SHA-384
    Es384,

    /// ECDSA with SHA-512
    Es512,
}

impl RawSignatureValidator for EcdsaValidator {
    fn validate(
        &self,
        sig: &[u8],
        data: &[u8],
        public_key: &[u8],
    ) -> Result<(), RawSignatureValidationError> {
        let _openssl = OpenSslMutex::acquire()?;

        let public_key = EcKey::public_key_from_der(public_key)
            .map_err(|_| RawSignatureValidationError::InvalidPublicKey)?;

        let required_curve = match self {
            Self::Es256 | Self::Esp256 => Nid::X9_62_PRIME256V1,
            Self::Es384 | Self::Esp384 => Nid::SECP384R1,
            Self::Es512 | Self::Esp512 => Nid::SECP521R1,
        };

        if public_key.group().curve_name() != Some(required_curve) {
            return Err(RawSignatureValidationError::InvalidPublicKey);
        }

        let sig_len = match self {
            Self::Es256 | Self::Esp256 => 64,
            Self::Es384 | Self::Esp384 => 96,
            Self::Es512 | Self::Esp512 => 132,
        };

        let signature = if sig.len() == sig_len {
            sig.to_vec()
        } else {
            der_to_p1363(sig, sig_len).map_err(|_| RawSignatureValidationError::InvalidSignature)?
        };

        let r = BigNum::from_slice(&signature[..sig_len / 2])?;
        let s = BigNum::from_slice(&signature[sig_len / 2..])?;
        let mut order = BigNum::new()?;
        let mut context = BigNumContext::new()?;
        public_key.group().order(&mut order, &mut context)?;

        for component in [&r, &s] {
            if component.num_bits() == 0 || component.ucmp(&order) != Ordering::Less {
                return Err(RawSignatureValidationError::InvalidSignature);
            }
        }

        let sig_der = EcdsaSig::from_private_components(r, s)?.to_der()?;
        let key = PKey::from_ec_key(public_key)?;

        let mut verifier = match self {
            Self::Es256 | Self::Esp256 => Verifier::new(MessageDigest::sha256(), &key)?,
            Self::Es384 | Self::Esp384 => Verifier::new(MessageDigest::sha384(), &key)?,
            Self::Es512 | Self::Esp512 => Verifier::new(MessageDigest::sha512(), &key)?,
        };

        verifier.update(data)?;

        if verifier.verify(&sig_der)? {
            Ok(())
        } else {
            Err(RawSignatureValidationError::SignatureMismatch)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const SAMPLE_DATA: &[u8] = b"some sample content to sign";

    #[test]
    fn unparseable_public_key_is_invalid_public_key() {
        let sig = include_bytes!("../../../tests/fixtures/raw_signature/es256.raw_sig");

        let err = EcdsaValidator::Es256
            .validate(sig, SAMPLE_DATA, &[0x00, 0x01, 0x02])
            .unwrap_err();

        assert!(matches!(err, RawSignatureValidationError::InvalidPublicKey));
    }
}
