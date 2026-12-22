use std::rc::Rc;

use c2pa_raw_crypto::{
    RawSignatureValidationError, RawSignatureValidator, RawSigner, RawSignerError, SigningAlg,
    signer_from_private_key, validator_for_sig_and_hash_algs, validator_for_signing_alg,
};

struct ExternalSigner {
    _not_thread_safe: Rc<()>,
}

impl RawSigner for ExternalSigner {
    fn sign(&self, _data: &[u8]) -> Result<Vec<u8>, RawSignerError> {
        Err(RawSignerError::UnsupportedAlgorithm(self.alg()))
    }

    fn alg(&self) -> SigningAlg {
        SigningAlg::Es256
    }

    fn max_signature_size(&self) -> usize {
        64
    }
}

struct ExternalValidator {
    _not_thread_safe: Rc<()>,
}

impl RawSignatureValidator for ExternalValidator {
    fn validate(
        &self,
        _sig: &[u8],
        _data: &[u8],
        _public_key: &[u8],
    ) -> Result<(), RawSignatureValidationError> {
        Err(RawSignatureValidationError::UnsupportedAlgorithm)
    }
}

#[test]
fn traits_remain_externally_implementable_without_thread_bounds() {
    let signer = ExternalSigner {
        _not_thread_safe: Rc::new(()),
    };

    let validator = ExternalValidator {
        _not_thread_safe: Rc::new(()),
    };

    let _: &dyn RawSigner = &signer;
    let _: &dyn RawSignatureValidator = &validator;
}

#[test]
fn built_in_factory_objects_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>(_: &T) {}

    assert_send_sync(&signer_from_private_key(b"not a key", SigningAlg::Es256));
    assert_send_sync(&validator_for_signing_alg(SigningAlg::Es256));
    assert_send_sync(&validator_for_sig_and_hash_algs(
        &c2pa_raw_crypto::oids::RSA_OID,
        &c2pa_raw_crypto::oids::SHA256_OID,
    ));
}

#[cfg(all(feature = "openssl", not(target_arch = "wasm32")))]
#[test]
fn openssl_error_conversions_remain_public() {
    fn assert_conversion<T: Into<RawSignerError> + Into<RawSignatureValidationError>>() {}

    assert_conversion::<openssl::error::ErrorStack>();
    assert_conversion::<c2pa_raw_crypto::OpenSslMutexUnavailable>();

    let guard = c2pa_raw_crypto::OpenSslMutex::acquire().unwrap();
    drop(guard);
}
