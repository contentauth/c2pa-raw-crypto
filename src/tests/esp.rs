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

use crate::{SigningAlg, signer_from_private_key, validator_for_signing_alg};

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

#[cfg(not(any(feature = "rust_native_crypto", feature = "openssl")))]
#[test]
#[cfg_attr(
    all(target_arch = "wasm32", not(target_os = "wasi")),
    wasm_bindgen_test
)]
fn esp_requires_backend() {
    for (alg, private, _, _) in CASES {
        assert!(matches!(
            signer_from_private_key(private, alg),
            Err(crate::RawSignerError::NoCryptoBackend)
        ));
        assert!(validator_for_signing_alg(alg).is_none());
    }
}

#[cfg(any(feature = "rust_native_crypto", feature = "openssl"))]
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

    fn encode_der(value: &impl Encode) -> Vec<u8> {
        let len = usize::try_from(value.encoded_len().unwrap()).unwrap();
        let mut der = vec![0; len];
        value.encode_to_slice(&mut der).unwrap();
        der
    }

    for (alg, private, public, size) in CASES {
        let signer = signer_from_private_key(private, alg).unwrap();
        assert_eq!(signer.alg(), alg);
        assert_eq!(signer.max_signature_size(), size);

        let sig = signer.sign(b"ESP message").unwrap();
        assert_eq!(sig.len(), size);

        let validator = validator_for_signing_alg(alg).unwrap();
        validator.validate(&sig, b"ESP message", public).unwrap();

        let r = encode_der(&UintRef::new(&sig[..size / 2]).unwrap());
        let s = encode_der(&UintRef::new(&sig[size / 2..]).unwrap());
        let components = [r, s.clone()].concat();
        let mut der = encode_der(&AnyRef::new(Tag::Sequence, &components).unwrap());
        validator.validate(&der, b"ESP message", public).unwrap();
        der.push(0);
        assert!(validator.validate(&der, b"ESP message", public).is_err());

        let oversized_r = [vec![1], sig[..size / 2].to_vec()].concat();
        let r = encode_der(&AnyRef::new(Tag::Integer, &oversized_r).unwrap());
        let components = [r, s].concat();
        let der = encode_der(&AnyRef::new(Tag::Sequence, &components).unwrap());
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

#[cfg(feature = "rust_native_crypto")]
#[test]
#[cfg_attr(
    all(target_arch = "wasm32", not(target_os = "wasi")),
    wasm_bindgen_test
)]
fn esp_private_key_errors_identify_algorithm_and_curve() {
    for (index, ((alg, _, _, _), curve)) in CASES
        .into_iter()
        .zip(["P-256", "P-384", "P-521"])
        .enumerate()
    {
        let wrong_private = CASES[(index + 1) % CASES.len()].1;

        let Err(crate::RawSignerError::InvalidSigningCredentials(message)) =
            crate::rust_native::signers::signer_from_private_key(wrong_private, alg)
        else {
            panic!("expected invalid signing credentials for {alg}");
        };

        assert!(message.contains(&format!("invalid {alg} private key")));
        assert!(message.contains(&format!("requires {curve}")));
    }
}

#[cfg(all(
    feature = "rust_native_crypto",
    feature = "openssl",
    not(target_arch = "wasm32")
))]
#[test]
fn esp_backend_interoperability() {
    for (alg, private, public, size) in CASES {
        let native = crate::rust_native::signers::signer_from_private_key(private, alg).unwrap();
        let openssl = crate::openssl::signers::signer_from_private_key(private, alg).unwrap();

        assert_eq!(native.alg(), alg);
        assert_eq!(openssl.alg(), alg);
        assert_eq!(native.max_signature_size(), size);
        assert_eq!(openssl.max_signature_size(), size);

        let native_validator =
            crate::rust_native::validators::validator_for_signing_alg(alg).unwrap();
        let openssl_validator = crate::openssl::validators::validator_for_signing_alg(alg).unwrap();

        for data in [b"".as_slice(), b"ESP interoperability"] {
            let native_sig = native.sign(data).unwrap();
            let openssl_sig = openssl.sign(data).unwrap();

            assert_eq!(native_sig.len(), size);
            assert_eq!(openssl_sig.len(), size);
            openssl_validator
                .validate(&native_sig, data, public)
                .unwrap();
            native_validator
                .validate(&openssl_sig, data, public)
                .unwrap();
            assert_eq!(
                signer_from_private_key(private, alg)
                    .unwrap()
                    .sign(data)
                    .unwrap(),
                native_sig
            );
        }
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
