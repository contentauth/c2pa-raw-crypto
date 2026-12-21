// post-quantum ML-DSA (FIPS 204) for C2PA 2.5 §12.3.1.
// Licensed under the MIT license or the Apache License 2.0, at your option,
// like the rest of this crate.

//! Validates pure ML-DSA signatures (empty context string), as COSE
//! algorithms -48 / -49 / -50 require. The public key arrives as a DER
//! SubjectPublicKeyInfo whose algorithm is the RFC 9881 OID, with no
//! parameters.

use ml_dsa::{EncodedSignature, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, VerifyingKey};
use spki::SubjectPublicKeyInfoRef;

use crate::{
    RawSignatureValidationError, RawSignatureValidator,
    oids::{ML_DSA_44_OID, ML_DSA_65_OID, ML_DSA_87_OID},
};

/// Validates raw signatures with one ML-DSA parameter set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MlDsaValidator {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl RawSignatureValidator for MlDsaValidator {
    fn validate(
        &self,
        sig: &[u8],
        data: &[u8],
        public_key: &[u8],
    ) -> Result<(), RawSignatureValidationError> {
        match self {
            Self::MlDsa44 => verify::<MlDsa44>(ML_DSA_44_OID.as_bytes(), sig, data, public_key),
            Self::MlDsa65 => verify::<MlDsa65>(ML_DSA_65_OID.as_bytes(), sig, data, public_key),
            Self::MlDsa87 => verify::<MlDsa87>(ML_DSA_87_OID.as_bytes(), sig, data, public_key),
        }
    }
}

fn verify<P: MlDsaParams>(
    oid: &[u8],
    sig: &[u8],
    data: &[u8],
    public_key: &[u8],
) -> Result<(), RawSignatureValidationError> {
    let spki = SubjectPublicKeyInfoRef::try_from(public_key)
        .map_err(|_| RawSignatureValidationError::InvalidPublicKey)?;

    // RFC 9881 §2: the parameters field MUST be absent, and the key must be the
    // parameter set this validator was chosen for (no ML-DSA-44 key accepted
    // under ML-DSA-87, or the reverse).
    if spki.algorithm.oid.as_bytes() != oid || spki.algorithm.parameters.is_some() {
        return Err(RawSignatureValidationError::InvalidPublicKey);
    }

    // A BIT STRING with unused bits is not a key.
    let raw = spki
        .subject_public_key
        .as_bytes()
        .ok_or(RawSignatureValidationError::InvalidPublicKey)?;
    let encoded_key = ml_dsa::EncodedVerifyingKey::<P>::try_from(raw)
        .map_err(|_| RawSignatureValidationError::InvalidPublicKey)?;
    let vk = VerifyingKey::<P>::decode(&encoded_key);

    let encoded_sig = EncodedSignature::<P>::try_from(sig)
        .map_err(|_| RawSignatureValidationError::InvalidSignature)?;
    let sig = Signature::<P>::decode(&encoded_sig)
        .ok_or(RawSignatureValidationError::InvalidSignature)?;

    // Pure ML-DSA with the empty context string (C2PA 2.5 §12.3.1).
    if vk.verify_with_context(data, &[], &sig) {
        Ok(())
    } else {
        Err(RawSignatureValidationError::SignatureMismatch)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use ml_dsa::signature::{Keypair, Signer};
    use pkcs8::EncodePublicKey;

    use super::*;

    const DATA: &[u8] = b"some sample content to sign";

    fn key_and_sig<P: MlDsaParams>() -> (Vec<u8>, Vec<u8>)
    where
        VerifyingKey<P>: EncodePublicKey,
    {
        let sk = ml_dsa::SigningKey::<P>::from_seed(&[7u8; 32].into());
        let spki = sk.verifying_key().to_public_key_der().unwrap().into_vec();
        let sig = sk.sign(DATA).encode().to_vec();
        (spki, sig)
    }

    #[test]
    fn round_trip_each_parameter_set() {
        let (k, s) = key_and_sig::<MlDsa44>();
        MlDsaValidator::MlDsa44.validate(&s, DATA, &k).unwrap();
        let (k, s) = key_and_sig::<MlDsa65>();
        MlDsaValidator::MlDsa65.validate(&s, DATA, &k).unwrap();
        let (k, s) = key_and_sig::<MlDsa87>();
        MlDsaValidator::MlDsa87.validate(&s, DATA, &k).unwrap();
    }

    #[test]
    fn tampered_data_is_a_mismatch() {
        let (k, s) = key_and_sig::<MlDsa65>();
        assert_eq!(
            MlDsaValidator::MlDsa65.validate(&s, b"other content", &k),
            Err(RawSignatureValidationError::SignatureMismatch)
        );
    }

    #[test]
    fn wrong_parameter_set_key_rejected() {
        let (k, s) = key_and_sig::<MlDsa44>();
        assert_eq!(
            MlDsaValidator::MlDsa65.validate(&s, DATA, &k),
            Err(RawSignatureValidationError::InvalidPublicKey)
        );
    }

    #[test]
    fn short_signature_rejected() {
        let (k, s) = key_and_sig::<MlDsa65>();
        assert_eq!(
            MlDsaValidator::MlDsa65.validate(&s[..s.len() - 1], DATA, &k),
            Err(RawSignatureValidationError::InvalidSignature)
        );
    }

    #[test]
    fn garbage_key_rejected() {
        assert_eq!(
            MlDsaValidator::MlDsa65.validate(&[0; 3309], DATA, &[0xff, 0xfe]),
            Err(RawSignatureValidationError::InvalidPublicKey)
        );
    }
}
