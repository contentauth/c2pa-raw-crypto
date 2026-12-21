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

use pkcs8::spki;
#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
use wasm_bindgen_test::wasm_bindgen_test;

use crate::{
    Oid, RawSignerError, SigningAlg, oids::*, signer_from_private_key,
    validator_for_sig_and_hash_algs, validator_for_signing_alg,
};

const CASES: [(SigningAlg, Oid<'static>, usize); 3] = [
    (SigningAlg::MlDsa44, ML_DSA_44_OID, 2420),
    (SigningAlg::MlDsa65, ML_DSA_65_OID, 3309),
    (SigningAlg::MlDsa87, ML_DSA_87_OID, 4627),
];

const ENABLED: bool = cfg!(any(feature = "rust_native_crypto", feature = "openssl"));

// Deliberately public, fixed test seed; never use these keys outside tests.
fn seed_pem(oid: Oid<'_>) -> zeroize::Zeroizing<String> {
    let mut seed = [0x42; 34];
    seed[0] = 0x80;
    seed[1] = 32;

    private_key_pem(oid, &seed)
}

fn private_key_pem(oid: Oid<'_>, value: &[u8]) -> zeroize::Zeroizing<String> {
    use pkcs8::{
        PrivateKeyInfo,
        der::{EncodePem, pem::LineEnding},
    };
    use spki::{AlgorithmIdentifierRef, ObjectIdentifier};

    PrivateKeyInfo::new(
        AlgorithmIdentifierRef {
            oid: ObjectIdentifier::from_bytes(oid.as_bytes()).unwrap(),
            parameters: None,
        },
        value,
    )
    .to_pem(LineEnding::LF)
    .map(zeroize::Zeroizing::new)
    .unwrap()
}

#[test]
#[cfg_attr(
    all(target_arch = "wasm32", not(target_os = "wasi")),
    wasm_bindgen_test
)]
fn ml_dsa_feature_selection() {
    for (alg, oid, _) in CASES {
        assert_eq!(validator_for_signing_alg(alg).is_some(), ENABLED);
        assert_eq!(
            validator_for_sig_and_hash_algs(&oid, &SHA256_OID).is_some(),
            ENABLED
        );

        let signer = signer_from_private_key(seed_pem(oid).as_bytes(), alg);

        if ENABLED {
            assert_eq!(signer.unwrap().alg(), alg);
        } else {
            assert!(matches!(signer, Err(RawSignerError::NoCryptoBackend)));
        }
    }

    // HashML-DSA-44's OID must not select a pure ML-DSA validator.
    let hash_ml_dsa = Oid::new(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x20]);
    assert!(validator_for_sig_and_hash_algs(&hash_ml_dsa, &SHA256_OID).is_none());
}

#[cfg(any(feature = "rust_native_crypto", feature = "openssl"))]
fn public_key(alg: SigningAlg, pem: &str) -> Vec<u8> {
    #[cfg(feature = "rust_native_crypto")]
    {
        use ml_dsa::{
            Keypair, MlDsa44, MlDsa65, MlDsa87, SigningKey,
            pkcs8::{DecodePrivateKey, EncodePublicKey},
        };

        let (_, document) = pkcs8::SecretDocument::from_pem(pem).unwrap();
        let der = document.as_bytes();

        match alg {
            SigningAlg::MlDsa44 => SigningKey::<MlDsa44>::from_pkcs8_der(der)
                .unwrap()
                .verifying_key()
                .to_public_key_der()
                .unwrap()
                .as_bytes()
                .to_vec(),
            SigningAlg::MlDsa65 => SigningKey::<MlDsa65>::from_pkcs8_der(der)
                .unwrap()
                .verifying_key()
                .to_public_key_der()
                .unwrap()
                .as_bytes()
                .to_vec(),
            SigningAlg::MlDsa87 => SigningKey::<MlDsa87>::from_pkcs8_der(der)
                .unwrap()
                .verifying_key()
                .to_public_key_der()
                .unwrap()
                .as_bytes()
                .to_vec(),
            _ => unreachable!(),
        }
    }

    #[cfg(not(feature = "rust_native_crypto"))]
    {
        let _ = alg;
        let _lock = crate::OpenSslMutex::acquire().unwrap();
        openssl::pkey::PKey::private_key_from_pem(pem.as_bytes())
            .unwrap()
            .public_key_to_der()
            .unwrap()
    }
}

#[cfg(any(feature = "rust_native_crypto", feature = "openssl"))]
#[test]
#[cfg_attr(
    all(target_arch = "wasm32", not(target_os = "wasi")),
    wasm_bindgen_test
)]
fn ml_dsa_roundtrip_and_rejections() {
    use pkcs8::{
        PrivateKeyInfo, SecretDocument,
        der::{AnyRef, Encode, pem::LineEnding},
    };
    use spki::SubjectPublicKeyInfoRef;

    if !ENABLED {
        return;
    }

    for (alg, oid, size) in CASES {
        let pem = seed_pem(oid);
        let public = public_key(alg, &pem);
        let signer = signer_from_private_key(pem.as_bytes(), alg).unwrap();
        let validator = validator_for_signing_alg(alg).unwrap();
        let data = b"pure ML-DSA message, not an external digest";
        let sig = signer.sign(data).unwrap();

        assert_eq!(signer.alg(), alg);
        assert_eq!(signer.max_signature_size(), size);
        assert_eq!(sig.len(), size);
        validator.validate(&sig, data, &public).unwrap();
        assert!(validator.validate(&sig, b"tampered", &public).is_err());
        assert!(validator.validate(&sig[..size - 1], data, &public).is_err());

        let mut oversized_sig = sig.clone();
        oversized_sig.push(0);

        assert!(validator.validate(&oversized_sig, data, &public).is_err());

        assert!(validator.validate(&[0; 8], data, &public).is_err());
        assert!(validator.validate(&sig, data, b"bad key").is_err());
        assert!(
            validator
                .validate(&sig, data, &public[..public.len() - 1])
                .is_err()
        );

        let mut bad_sig = sig.clone();
        bad_sig[0] ^= 1;
        assert!(validator.validate(&bad_sig, data, &public).is_err());

        let mut trailing = public.clone();
        trailing.push(0);
        assert!(validator.validate(&sig, data, &trailing).is_err());

        let mut spki = SubjectPublicKeyInfoRef::try_from(public.as_slice()).unwrap();
        spki.algorithm.parameters = Some(AnyRef::NULL);
        assert!(
            validator
                .validate(&sig, data, &spki.to_der().unwrap())
                .is_err()
        );

        let (_, doc) = SecretDocument::from_pem(&pem).unwrap();
        let mut info = PrivateKeyInfo::try_from(doc.as_bytes()).unwrap();
        info.algorithm.parameters = Some(AnyRef::NULL);
        let bad_pem = SecretDocument::try_from(info.to_der().unwrap())
            .unwrap()
            .to_pem("PRIVATE KEY", LineEnding::LF)
            .unwrap();
        assert!(signer_from_private_key(bad_pem.as_bytes(), alg).is_err());
        assert!(signer_from_private_key(b"not PEM", alg).is_err());
        assert!(signer_from_private_key(&[0xff], alg).is_err());

        let wrong_label = pem.replace("PRIVATE KEY", "PUBLIC KEY");

        assert!(signer_from_private_key(wrong_label.as_bytes(), alg).is_err());

        // A bare AKP seed is not a PEM/PKCS#8 private key.
        assert!(signer_from_private_key(&[0x42; 32], alg).is_err());

        for (other_alg, other_oid, _) in CASES {
            if other_alg != alg {
                assert!(signer_from_private_key(seed_pem(other_oid).as_bytes(), alg).is_err());
                assert!(
                    validator_for_signing_alg(other_alg)
                        .unwrap()
                        .validate(&sig, data, &public)
                        .is_err()
                );

                let mut wrong_oid = SubjectPublicKeyInfoRef::try_from(public.as_slice()).unwrap();
                wrong_oid.algorithm.oid =
                    spki::ObjectIdentifier::from_bytes(other_oid.as_bytes()).unwrap();
                assert!(
                    validator
                        .validate(&sig, data, &wrong_oid.to_der().unwrap())
                        .is_err()
                );
            }
        }

        // A hash OID supplied alongside the pure signature OID does not prehash data.
        validator_for_sig_and_hash_algs(&oid, &SHA512_OID)
            .unwrap()
            .validate(&sig, data, &public)
            .unwrap();
    }
}

#[cfg(all(
    feature = "rust_native_crypto",
    feature = "openssl",
    not(target_arch = "wasm32")
))]
#[test]
fn ml_dsa_independent_backend_interoperability() {
    for (alg, oid, _) in CASES {
        let pem = seed_pem(oid);
        let public = public_key(alg, &pem);
        let native =
            crate::rust_native::signers::signer_from_private_key(pem.as_bytes(), alg).unwrap();
        let openssl =
            crate::openssl::signers::signer_from_private_key(pem.as_bytes(), alg).unwrap();
        let native_validator =
            crate::rust_native::validators::validator_for_signing_alg(alg).unwrap();
        let openssl_validator = crate::openssl::validators::validator_for_signing_alg(alg).unwrap();

        for data in [b"".as_slice(), b"independent backend interoperability"] {
            let native_sig = native.sign(data).unwrap();
            let openssl_sig = openssl.sign(data).unwrap();
            openssl_validator
                .validate(&native_sig, data, &public)
                .unwrap();
            native_validator
                .validate(&openssl_sig, data, &public)
                .unwrap();

            // Public dispatch must retain Rust-native deterministic signing precedence.
            assert_eq!(
                signer_from_private_key(pem.as_bytes(), alg)
                    .unwrap()
                    .sign(data)
                    .unwrap(),
                native_sig
            );
        }
    }
}

#[cfg(any(feature = "rust_native_crypto", feature = "openssl"))]
#[test]
#[cfg_attr(
    all(target_arch = "wasm32", not(target_os = "wasi")),
    wasm_bindgen_test
)]
fn ml_dsa_rejects_non_rfc_private_encodings() {
    if !ENABLED {
        return;
    }

    for (alg, oid, _) in CASES {
        for value in [
            vec![0x42; 32],
            vec![0x80, 0],
            vec![0x80, 1, 0x42],
            vec![0x04, 1, 0x42],
            vec![0x30, 0],
            vec![0x80, 32],
        ] {
            assert!(signer_from_private_key(private_key_pem(oid, &value).as_bytes(), alg).is_err());
        }

        let mut trailing = vec![0x80, 32];
        trailing.extend_from_slice(&[0x42; 32]);
        trailing.push(0);
        assert!(signer_from_private_key(private_key_pem(oid, &trailing).as_bytes(), alg).is_err());
    }
}

#[cfg(feature = "rust_native_crypto")]
#[test]
#[cfg_attr(
    all(target_arch = "wasm32", not(target_os = "wasi")),
    wasm_bindgen_test
)]
fn ml_dsa_native_seed_only_boundary() {
    use pkcs8::der::{Encode, asn1::OctetStringRef};

    for ((alg, oid, _), expanded_len) in CASES.into_iter().zip([2560, 4032, 4896]) {
        let expanded = vec![0; expanded_len];
        let inner = OctetStringRef::new(&expanded).unwrap().to_der().unwrap();
        let pem = private_key_pem(oid, &inner);
        let error = signer_from_private_key(pem.as_bytes(), alg).err().unwrap();

        assert!(matches!(
            error,
            RawSignerError::InvalidSigningCredentials(_)
        ));
        assert!(error.to_string().contains("seed-form PKCS#8"));
    }
}

#[cfg(all(feature = "openssl", not(target_arch = "wasm32")))]
#[test]
fn ml_dsa_expanded_and_both_key_encodings() {
    use pkcs8::der::{
        Encode, Tag,
        asn1::{AnyRef, OctetStringRef},
    };

    for (alg, oid, _) in CASES {
        let seed_pem = seed_pem(oid);
        let public = public_key(alg, &seed_pem);

        let expanded = {
            let _lock = crate::OpenSslMutex::acquire().unwrap();
            let key = openssl::pkey::PKey::private_key_from_pem(seed_pem.as_bytes()).unwrap();
            zeroize::Zeroizing::new(key.raw_private_key().unwrap())
        };

        let expanded_der = OctetStringRef::new(&expanded).unwrap().to_der().unwrap();
        let mut both_value = OctetStringRef::new(&[0x42; 32]).unwrap().to_der().unwrap();
        both_value.extend_from_slice(&expanded_der);

        let both_der = AnyRef::new(Tag::Sequence, &both_value)
            .unwrap()
            .to_der()
            .unwrap();

        for inner in [&expanded_der, &both_der] {
            let pem = private_key_pem(oid, inner);
            let signer =
                crate::openssl::signers::signer_from_private_key(pem.as_bytes(), alg).unwrap();
            let sig = signer.sign(b"expanded key").unwrap();

            crate::openssl::validators::validator_for_signing_alg(alg)
                .unwrap()
                .validate(&sig, b"expanded key", &public)
                .unwrap();

            #[cfg(feature = "rust_native_crypto")]
            {
                assert!(
                    crate::rust_native::signers::signer_from_private_key(pem.as_bytes(), alg)
                        .is_err()
                );
                assert!(signer_from_private_key(pem.as_bytes(), alg).is_err());
            }
        }

        // The provider must not silently prefer a seed over a conflicting expansion.
        let mut inconsistent = both_value.clone();
        inconsistent[2] ^= 1;
        let inner = AnyRef::new(Tag::Sequence, &inconsistent)
            .unwrap()
            .to_der()
            .unwrap();
        let pem = private_key_pem(oid, &inner);

        assert!(crate::openssl::signers::signer_from_private_key(pem.as_bytes(), alg).is_err());
    }
}

#[cfg(any(feature = "rust_native_crypto", feature = "openssl"))]
#[test]
#[cfg_attr(
    all(target_arch = "wasm32", not(target_os = "wasi")),
    wasm_bindgen_test
)]
fn ml_dsa_nist_known_answers() {
    use spki::{
        AlgorithmIdentifierRef, ObjectIdentifier, SubjectPublicKeyInfoRef,
        der::{Encode, asn1::BitStringRef},
    };

    if !ENABLED {
        return;
    }

    for ((alg, oid, _), vectors) in CASES.into_iter().zip([
        include_str!("../../tests/fixtures/ml_dsa/ml-dsa-44.txt"),
        include_str!("../../tests/fixtures/ml_dsa/ml-dsa-65.txt"),
        include_str!("../../tests/fixtures/ml_dsa/ml-dsa-87.txt"),
    ]) {
        let validator = validator_for_signing_alg(alg).unwrap();
        let mut lines = vectors.lines();

        while let Some(header) = lines.next() {
            let public = const_hex::decode(lines.next().unwrap()).unwrap();
            let message = const_hex::decode(lines.next().unwrap()).unwrap();
            let signature = const_hex::decode(lines.next().unwrap()).unwrap();

            let spki = SubjectPublicKeyInfoRef {
                algorithm: AlgorithmIdentifierRef {
                    oid: ObjectIdentifier::from_bytes(oid.as_bytes()).unwrap(),
                    parameters: None,
                },
                subject_public_key: BitStringRef::from_bytes(&public).unwrap(),
            }
            .to_der()
            .unwrap();

            assert_eq!(
                validator.validate(&signature, &message, &spki).is_ok(),
                header.ends_with(" valid"),
                "{alg}: NIST {header}"
            );
        }
    }
}
