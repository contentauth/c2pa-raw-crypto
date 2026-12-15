// Copyright 2026 Adobe. All rights reserved.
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

use ml_dsa::{
    MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, Signer, SigningKey, pkcs8::DecodePrivateKey,
};
use zeroize::ZeroizeOnDrop;

use crate::{RawSigner, RawSignerError, SigningAlg, ml_dsa::MlDsaAlgorithm};

#[derive(ZeroizeOnDrop)]
pub(crate) enum MlDsaSigner {
    MlDsa44(SigningKey<MlDsa44>),
    MlDsa65(SigningKey<MlDsa65>),
    MlDsa87(SigningKey<MlDsa87>),
}

impl MlDsaSigner {
    pub(crate) fn from_private_key(
        pem: &[u8],
        alg: MlDsaAlgorithm,
    ) -> Result<Self, RawSignerError> {
        let der = alg.private_key_der(pem)?;

        match alg {
            MlDsaAlgorithm::MlDsa44 => {
                SigningKey::from_pkcs8_der(der.as_bytes()).map(Self::MlDsa44)
            }
            MlDsaAlgorithm::MlDsa65 => {
                SigningKey::from_pkcs8_der(der.as_bytes()).map(Self::MlDsa65)
            }
            MlDsaAlgorithm::MlDsa87 => {
                SigningKey::from_pkcs8_der(der.as_bytes()).map(Self::MlDsa87)
            }
        }
        .map_err(|e| {
            RawSignerError::InvalidSigningCredentials(format!(
                "Rust-native ML-DSA requires RFC 9881 seed-form PKCS#8 (expanded/both unsupported): {e}"
            ))
        })
    }

    fn algorithm(&self) -> MlDsaAlgorithm {
        match self {
            Self::MlDsa44(_) => MlDsaAlgorithm::MlDsa44,
            Self::MlDsa65(_) => MlDsaAlgorithm::MlDsa65,
            Self::MlDsa87(_) => MlDsaAlgorithm::MlDsa87,
        }
    }
}

fn sign<P: MlDsaParams>(key: &SigningKey<P>, data: &[u8]) -> Result<Vec<u8>, RawSignerError> {
    // This fallible API uses pure deterministic ML-DSA with an empty context,
    // not DigestSigner, HashML-DSA, or the internal/precomputed-mu API.
    let signature: Signature<P> = key
        .try_sign(data)
        .map_err(|e| RawSignerError::CryptoLibraryError(e.to_string()))?;

    Ok(signature.encode().to_vec())
}

impl RawSigner for MlDsaSigner {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, RawSignerError> {
        match self {
            Self::MlDsa44(key) => sign(key, data),
            Self::MlDsa65(key) => sign(key, data),
            Self::MlDsa87(key) => sign(key, data),
        }
    }

    fn alg(&self) -> SigningAlg {
        self.algorithm().signing_alg()
    }

    fn max_signature_size(&self) -> usize {
        self.algorithm().signature_size()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_keys_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<SigningKey<MlDsa44>>();
        assert_zeroize_on_drop::<SigningKey<MlDsa65>>();
        assert_zeroize_on_drop::<SigningKey<MlDsa87>>();
        assert_zeroize_on_drop::<MlDsaSigner>();
    }
}
