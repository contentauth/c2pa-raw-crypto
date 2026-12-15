// Copyright 2026 Adobe. All rights reserved.
// Licensed under the Apache License, Version 2.0 or the MIT license.

use openssl::{pkey::PKey, sign::Verifier};

use crate::{
    RawSignatureValidationError, RawSignatureValidator, ml_dsa::MlDsaAlgorithm,
    openssl::OpenSslMutex,
};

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

        let _openssl = OpenSslMutex::acquire()?;
        let key = PKey::public_key_from_der(public_key)?;

        if Verifier::new_without_digest(&key)?.verify_oneshot(sig, data)? {
            Ok(())
        } else {
            Err(RawSignatureValidationError::SignatureMismatch)
        }
    }
}
