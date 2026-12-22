// Copyright 2024 Adobe. All rights reserved.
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

use crate::{
    RawSigner, RawSignerError, SigningAlg, signer_from_private_key, validator_for_signing_alg,
};

/// Unwraps the signer when a crypto backend is compiled in.
///
/// When neither the `rust_native_crypto` nor the `openssl` feature is enabled,
/// no backend is available: asserts that the expected `NoCryptoBackend` error
/// was returned and yields `None` so the test can stop early.
fn check_signer(
    result: Result<Box<dyn RawSigner + Send + Sync>, RawSignerError>,
) -> Option<Box<dyn RawSigner + Send + Sync>> {
    #[cfg(any(feature = "rust_native_crypto", feature = "openssl"))]
    {
        Some(result.unwrap())
    }

    #[cfg(not(any(feature = "rust_native_crypto", feature = "openssl")))]
    {
        assert!(matches!(result, Err(RawSignerError::NoCryptoBackend)));
        None
    }
}

#[test]
#[cfg_attr(
    all(target_arch = "wasm32", not(target_os = "wasi")),
    wasm_bindgen_test
)]
fn es256() {
    let private_key = include_bytes!("../../tests/fixtures/raw_signature/es256.priv");

    let Some(signer) = check_signer(signer_from_private_key(private_key, SigningAlg::Es256)) else {
        return;
    };

    assert_eq!(signer.alg(), SigningAlg::Es256);

    let data = b"some sample content to sign";
    let signature = signer.sign(data).unwrap();

    println!("signature len = {}", signature.len());
    assert_eq!(signature.len(), 64);
    assert_eq!(signer.max_signature_size(), 64);

    let pub_key = include_bytes!("../../tests/fixtures/raw_signature/es256.pub_key");

    let validator = validator_for_signing_alg(SigningAlg::Es256).unwrap();
    validator.validate(&signature, data, pub_key).unwrap();
}

#[test]
#[cfg_attr(
    all(target_arch = "wasm32", not(target_os = "wasi")),
    wasm_bindgen_test
)]
fn es384() {
    let private_key = include_bytes!("../../tests/fixtures/raw_signature/es384.priv");

    let Some(signer) = check_signer(signer_from_private_key(private_key, SigningAlg::Es384)) else {
        return;
    };

    assert_eq!(signer.alg(), SigningAlg::Es384);

    let data = b"some sample content to sign";
    let signature = signer.sign(data).unwrap();

    println!("signature len = {}", signature.len());
    assert_eq!(signature.len(), 96);
    assert_eq!(signer.max_signature_size(), 96);

    let pub_key = include_bytes!("../../tests/fixtures/raw_signature/es384.pub_key");

    let validator = validator_for_signing_alg(SigningAlg::Es384).unwrap();
    validator.validate(&signature, data, pub_key).unwrap();
}

#[test]
#[cfg_attr(
    all(target_arch = "wasm32", not(target_os = "wasi")),
    wasm_bindgen_test
)]
fn es512() {
    let private_key = include_bytes!("../../tests/fixtures/raw_signature/es512.priv");

    let Some(signer) = check_signer(signer_from_private_key(private_key, SigningAlg::Es512)) else {
        return;
    };

    assert_eq!(signer.alg(), SigningAlg::Es512);

    let data = b"some sample content to sign";
    let signature = signer.sign(data).unwrap();

    println!("signature len = {}", signature.len());
    assert_eq!(signature.len(), 132);
    assert_eq!(signer.max_signature_size(), 132);

    let pub_key = include_bytes!("../../tests/fixtures/raw_signature/es512.pub_key");

    let validator = validator_for_signing_alg(SigningAlg::Es512).unwrap();
    validator.validate(&signature, data, pub_key).unwrap();
}

#[test]
#[cfg_attr(
    all(target_arch = "wasm32", not(target_os = "wasi")),
    wasm_bindgen_test
)]
fn ed25519() {
    let private_key = include_bytes!("../../tests/fixtures/raw_signature/ed25519.priv");

    let Some(signer) = check_signer(signer_from_private_key(private_key, SigningAlg::Ed25519))
    else {
        return;
    };

    assert_eq!(signer.alg(), SigningAlg::Ed25519);

    let data = b"some sample content to sign";
    let signature = signer.sign(data).unwrap();

    println!("signature len = {}", signature.len());
    assert!(signature.len() <= signer.max_signature_size());

    let pub_key = include_bytes!("../../tests/fixtures/raw_signature/ed25519.pub_key");

    let validator = validator_for_signing_alg(SigningAlg::Ed25519).unwrap();
    validator.validate(&signature, data, pub_key).unwrap();
}

#[test]
#[cfg_attr(
    all(target_arch = "wasm32", not(target_os = "wasi")),
    wasm_bindgen_test
)]
fn ps256() {
    let private_key = include_bytes!("../../tests/fixtures/raw_signature/ps256.priv");

    let Some(signer) = check_signer(signer_from_private_key(private_key, SigningAlg::Ps256)) else {
        return;
    };

    assert_eq!(signer.alg(), SigningAlg::Ps256);

    let data = b"some sample content to sign";
    let signature = signer.sign(data).unwrap();

    println!("signature len = {}", signature.len());
    assert!(signature.len() <= signer.max_signature_size());

    let pub_key = include_bytes!("../../tests/fixtures/raw_signature/ps256.pub_key");

    let validator = validator_for_signing_alg(SigningAlg::Ps256).unwrap();
    validator.validate(&signature, data, pub_key).unwrap();
}

#[test]
#[cfg_attr(
    all(target_arch = "wasm32", not(target_os = "wasi")),
    wasm_bindgen_test
)]
fn ps384() {
    let private_key = include_bytes!("../../tests/fixtures/raw_signature/ps384.priv");

    let Some(signer) = check_signer(signer_from_private_key(private_key, SigningAlg::Ps384)) else {
        return;
    };

    assert_eq!(signer.alg(), SigningAlg::Ps384);

    let data = b"some sample content to sign";
    let signature = signer.sign(data).unwrap();

    println!("signature len = {}", signature.len());
    assert!(signature.len() <= signer.max_signature_size());

    let pub_key = include_bytes!("../../tests/fixtures/raw_signature/ps384.pub_key");

    let validator = validator_for_signing_alg(SigningAlg::Ps384).unwrap();
    validator.validate(&signature, data, pub_key).unwrap();
}

#[test]
#[cfg_attr(
    all(target_arch = "wasm32", not(target_os = "wasi")),
    wasm_bindgen_test
)]
fn ps512() {
    let private_key = include_bytes!("../../tests/fixtures/raw_signature/ps512.priv");

    let Some(signer) = check_signer(signer_from_private_key(private_key, SigningAlg::Ps512)) else {
        return;
    };

    assert_eq!(signer.alg(), SigningAlg::Ps512);

    let data = b"some sample content to sign";
    let signature = signer.sign(data).unwrap();

    println!("signature len = {}", signature.len());
    assert!(signature.len() <= signer.max_signature_size());

    let pub_key = include_bytes!("../../tests/fixtures/raw_signature/ps512.pub_key");

    let validator = validator_for_signing_alg(SigningAlg::Ps512).unwrap();
    validator.validate(&signature, data, pub_key).unwrap();
}

#[test]
#[cfg(any(feature = "rust_native_crypto", feature = "openssl"))]
#[cfg_attr(
    all(target_arch = "wasm32", not(target_os = "wasi")),
    wasm_bindgen_test
)]
fn signer_algorithm_key_conformance() {
    type Factory =
        fn(&[u8], SigningAlg) -> Result<Box<dyn RawSigner + Send + Sync>, RawSignerError>;

    let factories: &[(&str, Factory)] = &[
        ("selected", signer_from_private_key),
        #[cfg(feature = "rust_native_crypto")]
        (
            "native",
            crate::rust_native::signers::signer_from_private_key,
        ),
        #[cfg(all(feature = "openssl", not(target_arch = "wasm32")))]
        ("openssl", crate::openssl::signers::signer_from_private_key),
    ];

    let keys: &[(&[SigningAlg], &[u8])] = &[
        (
            &[SigningAlg::Es256, SigningAlg::Esp256],
            include_bytes!("../../tests/fixtures/raw_signature/es256.priv"),
        ),
        (
            &[SigningAlg::Es384, SigningAlg::Esp384],
            include_bytes!("../../tests/fixtures/raw_signature/es384.priv"),
        ),
        (
            &[SigningAlg::Es512, SigningAlg::Esp512],
            include_bytes!("../../tests/fixtures/raw_signature/es512.priv"),
        ),
        (
            &[SigningAlg::Ed25519],
            include_bytes!("../../tests/fixtures/raw_signature/ed25519.priv"),
        ),
        (
            &[SigningAlg::Ps256, SigningAlg::Ps384, SigningAlg::Ps512],
            include_bytes!("../../tests/fixtures/raw_signature/ps256.priv"),
        ),
    ];

    for (backend, factory) in factories {
        for (compatible, key) in keys {
            for alg in keys.iter().flat_map(|(algorithms, _)| *algorithms) {
                if compatible.contains(alg) {
                    let signer = factory(key, *alg).unwrap();
                    assert_eq!(signer.alg(), *alg);
                    assert!(
                        signer.sign(b"key binding").unwrap().len() <= signer.max_signature_size()
                    );
                } else {
                    assert!(
                        matches!(
                            factory(key, *alg),
                            Err(RawSignerError::InvalidSigningCredentials(_))
                        ),
                        "{backend}: {alg} accepted incompatible credentials"
                    );
                }
            }

            for alg in *compatible {
                assert!(matches!(
                    factory(b"not a private key", *alg),
                    Err(RawSignerError::InvalidSigningCredentials(_))
                ));
            }
        }
    }
}

#[test]
#[cfg(all(feature = "openssl", not(target_arch = "wasm32")))]
fn openssl_private_key_format_extensions() {
    use openssl::{ec::EcKey, pkey::PKey};
    use zeroize::Zeroizing;

    let ec = include_bytes!("../../tests/fixtures/raw_signature/es256.priv");
    let rsa = include_bytes!("../../tests/fixtures/raw_signature/ps256.priv");

    let (sec1, pkcs1) = {
        let _guard = crate::openssl::OpenSslMutex::acquire().unwrap();
        let sec1 = EcKey::private_key_from_pem(ec)
            .unwrap()
            .private_key_to_pem()
            .unwrap();
        let pkcs1 = PKey::private_key_from_pem(rsa)
            .unwrap()
            .rsa()
            .unwrap()
            .private_key_to_pem()
            .unwrap();

        (Zeroizing::new(sec1), Zeroizing::new(pkcs1))
    };

    for (alg, key) in [(SigningAlg::Es256, &sec1), (SigningAlg::Ps256, &pkcs1)] {
        assert!(crate::openssl::signers::signer_from_private_key(key, alg).is_ok());

        #[cfg(feature = "rust_native_crypto")]
        {
            assert!(matches!(
                crate::rust_native::signers::signer_from_private_key(key, alg),
                Err(RawSignerError::InvalidSigningCredentials(_))
            ));

            assert!(matches!(
                signer_from_private_key(key, alg),
                Err(RawSignerError::InvalidSigningCredentials(_))
            ));
        }
    }
}

#[cfg(any(feature = "rust_native_crypto", feature = "openssl"))]
const ECDSA_CASES: [(SigningAlg, &[u8], &[u8], usize); 3] = [
    (
        SigningAlg::Es256,
        include_bytes!("../../tests/fixtures/raw_signature/es256.priv"),
        include_bytes!("../../tests/fixtures/raw_signature/es256.pub_key"),
        64,
    ),
    (
        SigningAlg::Es384,
        include_bytes!("../../tests/fixtures/raw_signature/es384.priv"),
        include_bytes!("../../tests/fixtures/raw_signature/es384.pub_key"),
        96,
    ),
    (
        SigningAlg::Es512,
        include_bytes!("../../tests/fixtures/raw_signature/es512.priv"),
        include_bytes!("../../tests/fixtures/raw_signature/es512.pub_key"),
        132,
    ),
];

#[cfg(any(feature = "rust_native_crypto", feature = "openssl"))]
fn ecdsa_der_components(r: &[u8], s: &[u8]) -> Vec<u8> {
    use pkcs8::der::{
        Encode, Tag,
        asn1::{AnyRef, UintRef},
    };

    fn encode(value: &impl Encode) -> Vec<u8> {
        let len = usize::try_from(value.encoded_len().unwrap()).unwrap();
        let mut der = vec![0; len];
        value.encode_to_slice(&mut der).unwrap();
        der
    }

    let body = [
        encode(&UintRef::new(r).unwrap()),
        encode(&UintRef::new(s).unwrap()),
    ]
    .concat();
    encode(&AnyRef::new(Tag::Sequence, &body).unwrap())
}

#[cfg(any(feature = "rust_native_crypto", feature = "openssl"))]
fn ecdsa_der(signature: &[u8]) -> Vec<u8> {
    let width = signature.len() / 2;
    ecdsa_der_components(&signature[..width], &signature[width..])
}

#[cfg(feature = "rust_native_crypto")]
fn ecdsa_opposite_s(alg: SigningAlg, signature: &[u8]) -> Vec<u8> {
    macro_rules! opposite_s {
        ($signature:ty) => {{
            let signature = <$signature>::from_slice(signature).unwrap();
            let (r, s) = signature.split_scalars();
            <$signature>::from_scalars(r.to_bytes(), (-s).to_bytes())
                .unwrap()
                .to_vec()
        }};
    }
    match alg {
        SigningAlg::Es256 => opposite_s!(p256::ecdsa::Signature),
        SigningAlg::Es384 => opposite_s!(p384::ecdsa::Signature),
        SigningAlg::Es512 => opposite_s!(p521::ecdsa::Signature),
        _ => unreachable!(),
    }
}

#[test]
#[cfg(any(feature = "rust_native_crypto", feature = "openssl"))]
#[cfg_attr(
    all(target_arch = "wasm32", not(target_os = "wasi")),
    wasm_bindgen_test
)]
fn ecdsa_formats_and_errors() {
    use crate::{RawSignatureValidationError, ec_utils::der_to_p1363};

    for (alg, private_key, public_key, size) in ECDSA_CASES {
        let signer = signer_from_private_key(private_key, alg).unwrap();
        let validator = validator_for_signing_alg(alg).unwrap();
        for data in [b"".as_slice(), b"sample", b"some sample content to sign"] {
            let signature = signer.sign(data).unwrap();
            assert_eq!(signature.len(), size);
            assert_eq!(signer.max_signature_size(), size);
            validator.validate(&signature, data, public_key).unwrap();

            let der = ecdsa_der(&signature);
            assert_eq!(der_to_p1363(&der, size).unwrap(), signature);
            validator.validate(&der, data, public_key).unwrap();

            #[cfg(feature = "rust_native_crypto")]
            {
                // C2PA NIST signatures accept both low-S and high-S encodings.
                let opposite_s = ecdsa_opposite_s(alg, &signature);
                assert_ne!(opposite_s, signature);
                validator.validate(&opposite_s, data, public_key).unwrap();
                validator
                    .validate(&ecdsa_der(&opposite_s), data, public_key)
                    .unwrap();
            }

            assert_eq!(
                validator.validate(&der, b"wrong message", public_key),
                Err(RawSignatureValidationError::SignatureMismatch)
            );

            let mut oversized = signature.clone();
            oversized.push(0);

            let mut trailing_der = der.clone();
            trailing_der.push(0);

            let oversized_r = [vec![1], signature[..size / 2].to_vec()].concat();
            let oversized_der = ecdsa_der_components(&oversized_r, &signature[size / 2..]);

            for malformed in [
                &signature[..size - 1],
                oversized.as_slice(),
                vec![0; size].as_slice(),
                trailing_der.as_slice(),
                oversized_der.as_slice(),
                &[0x30, 0x03, 0x02, 0x01, 0x01],
                &[0x30, 7, 2, 1, 1, 2, 1, 1, 0],
                &[0x30, 0x81, 6, 2, 1, 1, 2, 1, 1],
                &[0x30, 6, 2, 1, 0x80, 2, 1, 1],
                &[0x30, 7, 2, 2, 0, 1, 2, 1, 1],
            ] {
                assert_eq!(
                    validator.validate(malformed, data, public_key),
                    Err(RawSignatureValidationError::InvalidSignature)
                );
            }
            assert_eq!(
                validator.validate(&signature, data, b"not a public key"),
                Err(RawSignatureValidationError::InvalidPublicKey)
            );
        }

        if size != 132 {
            let mut raw = vec![1; size];
            raw[0] = 0x30;
            assert_eq!(
                validator.validate(&raw, b"message", public_key),
                Err(RawSignatureValidationError::SignatureMismatch)
            );
        }

        let spki = spki::SubjectPublicKeyInfoRef::try_from(public_key).unwrap();
        let point_start = public_key.len() - spki.subject_public_key.raw_bytes().len();
        let mut invalid_point = public_key.to_vec();
        invalid_point[point_start] = 0;

        assert_eq!(
            validator.validate(&[], b"message", &invalid_point),
            Err(RawSignatureValidationError::InvalidPublicKey)
        );

        for (other_alg, other_private_key, other_public_key, _) in ECDSA_CASES {
            if other_alg != alg {
                assert!(matches!(
                    signer_from_private_key(other_private_key, alg),
                    Err(RawSignerError::InvalidSigningCredentials(_))
                ));
                assert_eq!(
                    validator.validate(&[], b"message", other_public_key),
                    Err(RawSignatureValidationError::InvalidPublicKey)
                );
            }
        }
    }
}

#[test]
#[cfg(all(
    feature = "rust_native_crypto",
    feature = "openssl",
    not(target_arch = "wasm32")
))]
fn ecdsa_cross_backend_and_native_precedence() {
    use crate::{RawSignatureValidationError, openssl, rust_native};

    let data = b"cross-backend ECDSA interoperability";
    for (alg, private_key, public_key, size) in ECDSA_CASES {
        let native_signer =
            rust_native::signers::signer_from_private_key(private_key, alg).unwrap();
        let openssl_signer = openssl::signers::signer_from_private_key(private_key, alg).unwrap();
        let native_validator = rust_native::validators::validator_for_signing_alg(alg).unwrap();
        let openssl_validator = openssl::validators::validator_for_signing_alg(alg).unwrap();

        for signer in [&native_signer, &openssl_signer] {
            let signature = signer.sign(data).unwrap();
            assert_eq!(signature.len(), size);
            let der = ecdsa_der(&signature);
            for validator in [&native_validator, &openssl_validator] {
                validator.validate(&signature, data, public_key).unwrap();
                validator.validate(&der, data, public_key).unwrap();
                assert_eq!(
                    validator.validate(&signature, b"wrong message", public_key),
                    Err(RawSignatureValidationError::SignatureMismatch)
                );
            }
        }

        // Rust-native signing is deterministic; OpenSSL signing is randomized.
        let selected = signer_from_private_key(private_key, alg).unwrap();
        assert_eq!(
            selected.sign(data).unwrap(),
            native_signer.sign(data).unwrap()
        );
        let selected_validator = validator_for_signing_alg(alg).unwrap();
        assert_eq!(
            selected_validator.validate(&[], data, public_key),
            Err(RawSignatureValidationError::InvalidSignature)
        );
    }
}
