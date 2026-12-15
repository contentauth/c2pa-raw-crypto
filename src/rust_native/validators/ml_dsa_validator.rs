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
    MlDsa44, MlDsa65, MlDsa87, Signature, Verifier, VerifyingKey, pkcs8::DecodePublicKey,
};

use crate::{RawSignatureValidationError, RawSignatureValidator, ml_dsa::MlDsaAlgorithm};

pub(crate) struct MlDsaValidator(pub(crate) MlDsaAlgorithm);

impl RawSignatureValidator for MlDsaValidator {
    fn validate(
        &self,
        sig: &[u8],
        data: &[u8],
        public_key: &[u8],
    ) -> Result<(), RawSignatureValidationError> {
        self.0.check_public_key(public_key)?;

        if sig.len() != self.0.signature_size() {
            return Err(RawSignatureValidationError::InvalidSignature);
        }

        macro_rules! verify {
            ($params:ty) => {{
                let key = VerifyingKey::<$params>::from_public_key_der(public_key)
                    .map_err(|_| RawSignatureValidationError::InvalidPublicKey)?;
                let signature = Signature::<$params>::try_from(sig)
                    .map_err(|_| RawSignatureValidationError::InvalidSignature)?;

                key.verify(data, &signature)
                    .map_err(|_| RawSignatureValidationError::SignatureMismatch)
            }};
        }

        match self.0 {
            MlDsaAlgorithm::MlDsa44 => verify!(MlDsa44),
            MlDsaAlgorithm::MlDsa65 => verify!(MlDsa65),
            MlDsaAlgorithm::MlDsa87 => verify!(MlDsa87),
        }
    }
}
