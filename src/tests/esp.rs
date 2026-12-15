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

#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
use wasm_bindgen_test::wasm_bindgen_test;

use crate::{RawSignerError, SigningAlg, signer_from_private_key, validator_for_signing_alg};

const CASES: [(SigningAlg, &[u8], &[u8], usize); 3] = [
    (
        SigningAlg::Esp256,
        include_bytes!("../../tests/fixtures/raw_signature/es256.priv"),
        include_bytes!("../../tests/fixtures/raw_signature/es256.pub_key"),
        64,
    ),
    (
        SigningAlg::Esp384,
        include_bytes!("../../tests/fixtures/raw_signature/es384.priv"),
        include_bytes!("../../tests/fixtures/raw_signature/es384.pub_key"),
        96,
    ),
    (
        SigningAlg::Esp512,
        include_bytes!("../../tests/fixtures/raw_signature/es512.priv"),
        include_bytes!("../../tests/fixtures/raw_signature/es512.pub_key"),
        132,
    ),
];

#[test]
#[cfg_attr(
    all(target_arch = "wasm32", not(target_os = "wasi")),
    wasm_bindgen_test
)]
fn esp_identity_sizes_and_key_binding() {
    use pkcs8::der::{
        Encode, Tag,
        asn1::{AnyRef, UintRef},
    };

    for (alg, private, public, size) in CASES {
        let signer = signer_from_private_key(private, alg);

        if !cfg!(any(feature = "rust_native_crypto", feature = "openssl")) {
            assert!(matches!(signer, Err(RawSignerError::NoCryptoBackend)));
            assert!(validator_for_signing_alg(alg).is_none());
            continue;
        }

        let signer = signer.unwrap();
        assert_eq!(signer.alg(), alg);
        assert_eq!(signer.max_signature_size(), size);

        let sig = signer.sign(b"ESP message").unwrap();
        assert_eq!(sig.len(), size);

        let validator = validator_for_signing_alg(alg).unwrap();
        validator.validate(&sig, b"ESP message", public).unwrap();

        let r = UintRef::new(&sig[..size / 2]).unwrap().to_der().unwrap();
        let s = UintRef::new(&sig[size / 2..]).unwrap().to_der().unwrap();
        let components = [r, s.clone()].concat();
        let mut der = AnyRef::new(Tag::Sequence, &components)
            .unwrap()
            .to_der()
            .unwrap();
        validator.validate(&der, b"ESP message", public).unwrap();
        der.push(0);
        assert!(validator.validate(&der, b"ESP message", public).is_err());

        let oversized_r = [vec![1], sig[..size / 2].to_vec()].concat();
        let r = AnyRef::new(Tag::Integer, &oversized_r)
            .unwrap()
            .to_der()
            .unwrap();
        let components = [r, s].concat();
        let der = AnyRef::new(Tag::Sequence, &components)
            .unwrap()
            .to_der()
            .unwrap();
        assert!(validator.validate(&der, b"ESP message", public).is_err());

        assert!(validator.validate(&sig, b"tampered", public).is_err());
        assert!(
            validator
                .validate(&sig[..size - 1], b"ESP message", public)
                .is_err()
        );
        assert!(
            validator
                .validate(&sig, b"ESP message", b"malformed key")
                .is_err()
        );

        let mut tampered = sig.clone();
        tampered[0] ^= 1;
        assert!(
            validator
                .validate(&tampered, b"ESP message", public)
                .is_err()
        );

        for (other_alg, other_private, other_public, _) in CASES {
            if other_alg != alg {
                assert!(signer_from_private_key(other_private, alg).is_err());
                assert!(
                    validator
                        .validate(&sig, b"ESP message", other_public)
                        .is_err()
                );
                assert!(
                    validator_for_signing_alg(other_alg)
                        .unwrap()
                        .validate(&sig, b"ESP message", public)
                        .is_err()
                );
            }
        }
    }
}

#[test]
#[cfg_attr(
    all(target_arch = "wasm32", not(target_os = "wasi")),
    wasm_bindgen_test
)]
fn esp_accepts_existing_ecdsa_vectors() {
    if !cfg!(any(feature = "rust_native_crypto", feature = "openssl")) {
        return;
    }

    for ((alg, _, public, _), signature) in CASES.into_iter().zip([
        include_bytes!("../../tests/fixtures/raw_signature/es256.raw_sig").as_slice(),
        include_bytes!("../../tests/fixtures/raw_signature/es384.raw_sig").as_slice(),
        include_bytes!("../../tests/fixtures/raw_signature/es512.raw_sig").as_slice(),
    ]) {
        validator_for_signing_alg(alg)
            .unwrap()
            .validate(signature, b"some sample content to sign", public)
            .unwrap();
    }
}

#[cfg(all(feature = "openssl", not(target_arch = "wasm32")))]
#[test]
fn esp_rejects_valid_ecdsa_with_wrong_curve() {
    use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};

    for (alg, digest, wrong_private, wrong_public) in [
        (
            SigningAlg::Esp256,
            MessageDigest::sha256(),
            CASES[1].1,
            CASES[1].2,
        ),
        (
            SigningAlg::Esp384,
            MessageDigest::sha384(),
            CASES[2].1,
            CASES[2].2,
        ),
        (
            SigningAlg::Esp512,
            MessageDigest::sha512(),
            CASES[0].1,
            CASES[0].2,
        ),
    ] {
        let signature = {
            let _lock = crate::OpenSslMutex::acquire().unwrap();
            let key = PKey::private_key_from_pem(wrong_private).unwrap();
            let mut signer = Signer::new(digest, &key).unwrap();
            signer.update(b"message").unwrap();
            signer.sign_to_vec().unwrap()
        };

        // The corresponding legacy ES validator still permits curve selection
        // from the key; ESP must reject even a cryptographically valid signature.
        let legacy = match alg {
            SigningAlg::Esp256 => SigningAlg::Es256,
            SigningAlg::Esp384 => SigningAlg::Es384,
            SigningAlg::Esp512 => SigningAlg::Es512,
            _ => unreachable!(),
        };

        validator_for_signing_alg(legacy)
            .unwrap()
            .validate(&signature, b"message", wrong_public)
            .unwrap();

        assert!(
            validator_for_signing_alg(alg)
                .unwrap()
                .validate(&signature, b"message", wrong_public)
                .is_err()
        );
    }
}
