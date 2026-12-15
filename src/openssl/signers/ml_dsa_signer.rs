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

use openssl::{
    pkey::{KeyType, PKey, Private},
    sign::Signer,
};

use crate::{RawSigner, RawSignerError, SigningAlg, ml_dsa::MlDsaAlgorithm, openssl::OpenSslMutex};

pub(crate) struct MlDsaSigner {
    alg: MlDsaAlgorithm,
    // OpenSSL owns and clears the private key allocation.
    key: PKey<Private>,
}

impl MlDsaSigner {
    pub(crate) fn from_private_key(
        pem: &[u8],
        alg: MlDsaAlgorithm,
    ) -> Result<Self, RawSignerError> {
        if !crate::openssl::ml_dsa_supported() {
            return Err(RawSignerError::UnsupportedAlgorithm(alg.signing_alg()));
        }

        let der = alg.private_key_der(pem)?;
        let _openssl = OpenSslMutex::acquire()?;
        let key = PKey::private_key_from_pkcs8(der.as_bytes())?;

        let key_type = match alg {
            MlDsaAlgorithm::MlDsa44 => KeyType::ML_DSA_44,
            MlDsaAlgorithm::MlDsa65 => KeyType::ML_DSA_65,
            MlDsaAlgorithm::MlDsa87 => KeyType::ML_DSA_87,
        };

        if !key.is_a(key_type) {
            return Err(RawSignerError::InvalidSigningCredentials(
                "ML-DSA parameter set does not match the key".to_string(),
            ));
        }

        Ok(Self { alg, key })
    }
}

impl RawSigner for MlDsaSigner {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, RawSignerError> {
        let _openssl = OpenSslMutex::acquire()?;
        // No digest and a fresh context: pure ML-DSA, default empty context.
        let sig = Signer::new_without_digest(&self.key)?.sign_oneshot_to_vec(data)?;

        if sig.len() != self.max_signature_size() {
            return Err(RawSignerError::InternalError(
                "unexpected ML-DSA signature size".to_string(),
            ));
        }

        Ok(sig)
    }

    fn alg(&self) -> SigningAlg {
        self.alg.signing_alg()
    }

    fn max_signature_size(&self) -> usize {
        self.alg.signature_size()
    }
}
