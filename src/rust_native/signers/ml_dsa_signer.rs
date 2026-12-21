// post-quantum ML-DSA (FIPS 204) for C2PA 2.5 §12.3.1.
// Licensed under the MIT license or the Apache License 2.0, at your option,
// like the rest of this crate.

//! Local ML-DSA signing from a PKCS#8 PEM private key (RFC 9881 seed form).
//! Production keys live in Cloud KMS and sign through a remote/callback
//! signer; this exists for tests and local chains.

use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams, SigningKey, signature::Signer};
use pkcs8::DecodePrivateKey;

use crate::{RawSigner, RawSignerError, SigningAlg};

/// The key is zeroized on drop by ml-dsa itself (feature `zeroize`).
pub(crate) enum MlDsaSigner {
    MlDsa44(Box<SigningKey<MlDsa44>>),
    MlDsa65(Box<SigningKey<MlDsa65>>),
    MlDsa87(Box<SigningKey<MlDsa87>>),
}

fn load<P: MlDsaParams>(pem: &str) -> Result<Box<SigningKey<P>>, RawSignerError>
where
    SigningKey<P>: DecodePrivateKey,
{
    SigningKey::<P>::from_pkcs8_pem(pem)
        .map(Box::new)
        .map_err(|e| RawSignerError::InvalidSigningCredentials(format!("invalid private key: {e}")))
}

impl MlDsaSigner {
    pub(crate) fn from_private_key(
        private_key: &[u8],
        alg: SigningAlg,
    ) -> Result<Self, RawSignerError> {
        let pem = std::str::from_utf8(private_key).map_err(|e| {
            RawSignerError::InvalidSigningCredentials(format!("invalid private key: {e}"))
        })?;
        match alg {
            SigningAlg::MlDsa44 => Ok(Self::MlDsa44(load(pem)?)),
            SigningAlg::MlDsa65 => Ok(Self::MlDsa65(load(pem)?)),
            SigningAlg::MlDsa87 => Ok(Self::MlDsa87(load(pem)?)),
            other => Err(RawSignerError::UnsupportedAlgorithm(other)),
        }
    }
}

fn sign<P: MlDsaParams>(key: &SigningKey<P>, data: &[u8]) -> Result<Vec<u8>, RawSignerError> {
    // Pure ML-DSA, empty context (the Signer impl), deterministic variant
    // (FIPS 204 §3.4 allows it).
    key.try_sign(data)
        .map(|s| s.encode().to_vec())
        .map_err(|e| RawSignerError::InternalError(format!("signature error: {e}")))
}

impl RawSigner for MlDsaSigner {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, RawSignerError> {
        match self {
            Self::MlDsa44(k) => sign(k, data),
            Self::MlDsa65(k) => sign(k, data),
            Self::MlDsa87(k) => sign(k, data),
        }
    }

    fn alg(&self) -> SigningAlg {
        match self {
            Self::MlDsa44(_) => SigningAlg::MlDsa44,
            Self::MlDsa65(_) => SigningAlg::MlDsa65,
            Self::MlDsa87(_) => SigningAlg::MlDsa87,
        }
    }

    /// FIPS 204 Table 2: signature sizes are fixed per parameter set.
    fn max_signature_size(&self) -> usize {
        match self {
            Self::MlDsa44(_) => 2420,
            Self::MlDsa65(_) => 3309,
            Self::MlDsa87(_) => 4627,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use ml_dsa::signature::Keypair;
    use pkcs8::{EncodePrivateKey, LineEnding};

    use super::*;
    use crate::rust_native::validators::validator_for_signing_alg;

    #[test]
    fn pem_sign_then_validate() {
        let sk = SigningKey::<MlDsa65>::from_seed(&[9u8; 32].into());
        let pem = sk.to_pkcs8_pem(LineEnding::LF).unwrap();
        let spki = {
            use pkcs8::EncodePublicKey;
            sk.verifying_key().to_public_key_der().unwrap().into_vec()
        };
        let signer = MlDsaSigner::from_private_key(pem.as_bytes(), SigningAlg::MlDsa65).unwrap();
        assert_eq!(signer.alg(), SigningAlg::MlDsa65);
        let sig = signer.sign(b"data").unwrap();
        assert_eq!(sig.len(), signer.max_signature_size());
        validator_for_signing_alg(SigningAlg::MlDsa65)
            .unwrap()
            .validate(&sig, b"data", &spki)
            .unwrap();
    }

    #[test]
    fn wrong_alg_for_key_rejected() {
        let sk = SigningKey::<MlDsa44>::from_seed(&[1u8; 32].into());
        let pem = sk.to_pkcs8_pem(LineEnding::LF).unwrap();
        assert!(MlDsaSigner::from_private_key(pem.as_bytes(), SigningAlg::MlDsa87).is_err());
    }
}
