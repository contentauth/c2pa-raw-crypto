// Copyright 2022 Adobe. All rights reserved.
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

use std::{fmt, str::FromStr};

#[cfg(feature = "serde")]
use serde::{Deserialize, Deserializer, Serialize};

/// Describes the digital signature algorithms allowed by the C2PA spec.
///
/// Per [§12.3.1, “Digital Signatures”]:
///
/// > All digital signatures applied as per the technical requirements of this
/// > specification shall be generated using one of the digital signature
/// > algorithms and key types listed as described in this section.
///
/// [§12.3.1, “Digital Signatures”]: https://spec.c2pa.org/specifications/specifications/2.5/specs/C2PA_Specification.html#_digital_signatures
///
/// Post-quantum ML-DSA variants are available only with the non-default
/// `unstable_ml_dsa` feature, independently of the selected cryptography
/// backend.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize))]
#[non_exhaustive]
pub enum SigningAlg {
    /// ECDSA with SHA-256
    Es256,

    /// ECDSA with SHA-384
    Es384,

    /// ECDSA with SHA-512
    Es512,

    /// RSASSA-PSS using SHA-256 and MGF1 with SHA-256
    Ps256,

    /// RSASSA-PSS using SHA-384 and MGF1 with SHA-384
    Ps384,

    /// RSASSA-PSS using SHA-512 and MGF1 with SHA-512
    Ps512,

    /// Edwards-Curve DSA (Ed25519 instance only)
    Ed25519,

    /// ECDSA with P-256 and SHA-256 (fully specified; COSE -9)
    Esp256,

    /// ECDSA with P-384 and SHA-384 (fully specified; COSE -51)
    Esp384,

    /// ECDSA with P-521 and SHA-512 (fully specified; COSE -52)
    Esp512,

    /// Pure ML-DSA-44 with empty context (COSE -48)
    #[cfg(feature = "unstable_ml_dsa")]
    #[cfg_attr(feature = "serde", serde(rename = "ml-dsa-44"))]
    MlDsa44,

    /// Pure ML-DSA-65 with empty context (COSE -49)
    #[cfg(feature = "unstable_ml_dsa")]
    #[cfg_attr(feature = "serde", serde(rename = "ml-dsa-65"))]
    MlDsa65,

    /// Pure ML-DSA-87 with empty context (COSE -50)
    #[cfg(feature = "unstable_ml_dsa")]
    #[cfg_attr(feature = "serde", serde(rename = "ml-dsa-87"))]
    MlDsa87,
}

impl FromStr for SigningAlg {
    type Err = UnknownAlgorithmError;

    fn from_str(alg: &str) -> Result<Self, Self::Err> {
        match alg {
            "esp256" => Ok(Self::Esp256),
            "esp384" => Ok(Self::Esp384),
            "esp512" => Ok(Self::Esp512),
            #[cfg(feature = "unstable_ml_dsa")]
            "ml-dsa-44" => Ok(Self::MlDsa44),
            #[cfg(feature = "unstable_ml_dsa")]
            "ml-dsa-65" => Ok(Self::MlDsa65),
            #[cfg(feature = "unstable_ml_dsa")]
            "ml-dsa-87" => Ok(Self::MlDsa87),
            "es256" => Ok(Self::Es256),
            "es384" => Ok(Self::Es384),
            "es512" => Ok(Self::Es512),
            "ps256" => Ok(Self::Ps256),
            "ps384" => Ok(Self::Ps384),
            "ps512" => Ok(Self::Ps512),
            "ed25519" => Ok(Self::Ed25519),
            _ => Err(UnknownAlgorithmError(alg.to_owned())),
        }
    }
}

// Case-insensitive for backwards compatibility with the `config` crate.
#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for SigningAlg {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.to_lowercase()
            .parse()
            .map_err(|UnknownAlgorithmError(name)| {
                serde::de::Error::custom(format!("unknown signing algorithm: {name}"))
            })
    }
}

impl fmt::Display for SigningAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(
            f,
            "{}",
            match self {
                Self::Esp256 => "esp256",
                Self::Esp384 => "esp384",
                Self::Esp512 => "esp512",
                #[cfg(feature = "unstable_ml_dsa")]
                Self::MlDsa44 => "ml-dsa-44",
                #[cfg(feature = "unstable_ml_dsa")]
                Self::MlDsa65 => "ml-dsa-65",
                #[cfg(feature = "unstable_ml_dsa")]
                Self::MlDsa87 => "ml-dsa-87",
                Self::Es256 => "es256",
                Self::Es384 => "es384",
                Self::Es512 => "es512",
                Self::Ps256 => "ps256",
                Self::Ps384 => "ps384",
                Self::Ps512 => "ps512",
                Self::Ed25519 => "ed25519",
            }
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
/// This error is thrown when converting from a string to [`SigningAlg`]
/// if the algorithm string is unrecognized.
///
/// The string must be a lowercase algorithm name recognized by [`SigningAlg`].
pub struct UnknownAlgorithmError(pub String);

impl fmt::Display for UnknownAlgorithmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(f, "UnknownAlgorithmError({})", self.0)
    }
}

impl std::error::Error for UnknownAlgorithmError {}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]
    #![allow(clippy::panic)]
    #![allow(clippy::unwrap_used)]

    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    use wasm_bindgen_test::wasm_bindgen_test;

    use crate::{SigningAlg, UnknownAlgorithmError};

    #[cfg(feature = "unstable_ml_dsa")]
    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn ml_dsa_algorithm_names() {
        for (alg, name, serialized) in [
            (SigningAlg::MlDsa44, "ml-dsa-44", "ml-dsa-44"),
            (SigningAlg::MlDsa65, "ml-dsa-65", "ml-dsa-65"),
            (SigningAlg::MlDsa87, "ml-dsa-87", "ml-dsa-87"),
        ] {
            assert_eq!(name.parse(), Ok(alg));
            assert_eq!(alg.to_string(), name);
            assert!(name.to_uppercase().parse::<SigningAlg>().is_err());

            #[cfg(feature = "serde")]
            {
                use serde::{
                    Deserialize,
                    de::{IntoDeserializer, value::StrDeserializer},
                };

                let upper = name.to_uppercase();
                let de: StrDeserializer<serde::de::value::Error> =
                    upper.as_str().into_deserializer();

                assert_eq!(SigningAlg::deserialize(de).unwrap(), alg);

                let de: StrDeserializer<serde::de::value::Error> = serialized.into_deserializer();

                assert_eq!(SigningAlg::deserialize(de).unwrap(), alg);

                serde_test::assert_ser_tokens(
                    &alg,
                    &[serde_test::Token::UnitVariant {
                        name: "SigningAlg",
                        variant: serialized,
                    }],
                );
            }

            #[cfg(not(feature = "serde"))]
            let _ = serialized;
        }
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn esp_algorithm_names() {
        for (alg, name) in [
            (SigningAlg::Esp256, "esp256"),
            (SigningAlg::Esp384, "esp384"),
            (SigningAlg::Esp512, "esp512"),
        ] {
            assert_eq!(name.parse(), Ok(alg));
            assert_eq!(alg.to_string(), name);
            assert!(name.to_uppercase().parse::<SigningAlg>().is_err());
        }
    }

    #[cfg(feature = "serde")]
    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn serialized_algorithm_names() {
        use serde::{
            Deserialize,
            de::{IntoDeserializer, value::StrDeserializer},
        };

        for (alg, name, serialized) in [
            (SigningAlg::Es256, "es256", "Es256"),
            (SigningAlg::Es384, "es384", "Es384"),
            (SigningAlg::Es512, "es512", "Es512"),
            (SigningAlg::Ps256, "ps256", "Ps256"),
            (SigningAlg::Ps384, "ps384", "Ps384"),
            (SigningAlg::Ps512, "ps512", "Ps512"),
            (SigningAlg::Ed25519, "ed25519", "Ed25519"),
            (SigningAlg::Esp256, "esp256", "Esp256"),
            (SigningAlg::Esp384, "esp384", "Esp384"),
            (SigningAlg::Esp512, "esp512", "Esp512"),
        ] {
            for value in [name.to_owned(), name.to_uppercase(), serialized.to_owned()] {
                let de: StrDeserializer<serde::de::value::Error> =
                    value.as_str().into_deserializer();

                assert_eq!(SigningAlg::deserialize(de).unwrap(), alg);
            }

            serde_test::assert_ser_tokens(
                &alg,
                &[serde_test::Token::UnitVariant {
                    name: "SigningAlg",
                    variant: serialized,
                }],
            );
        }
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn alg_from_str() {
        assert_eq!("es256".parse(), Ok(SigningAlg::Es256));
        assert_eq!("es384".parse(), Ok(SigningAlg::Es384));
        assert_eq!("es512".parse(), Ok(SigningAlg::Es512));
        assert_eq!("ps256".parse(), Ok(SigningAlg::Ps256));
        assert_eq!("ps384".parse(), Ok(SigningAlg::Ps384));
        assert_eq!("ps512".parse(), Ok(SigningAlg::Ps512));
        assert_eq!("ed25519".parse(), Ok(SigningAlg::Ed25519));

        let r: Result<SigningAlg, UnknownAlgorithmError> = "bogus".parse();
        assert_eq!(r, Err(UnknownAlgorithmError("bogus".to_string())));
    }

    #[cfg(not(feature = "unstable_ml_dsa"))]
    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn ml_dsa_names_require_unstable_ml_dsa() {
        for name in ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"] {
            assert_eq!(
                name.parse::<SigningAlg>(),
                Err(UnknownAlgorithmError(name.to_owned()))
            );

            #[cfg(feature = "serde")]
            for value in [name.to_owned(), name.to_uppercase()] {
                use serde::{
                    Deserialize,
                    de::{IntoDeserializer, value::StrDeserializer},
                };

                let de: StrDeserializer<serde::de::value::Error> =
                    value.as_str().into_deserializer();

                assert!(SigningAlg::deserialize(de).is_err());
            }
        }
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn signing_alg_impl_display() {
        assert_eq!(format!("{}", SigningAlg::Es256), "es256");
        assert_eq!(format!("{}", SigningAlg::Es384), "es384");
        assert_eq!(format!("{}", SigningAlg::Es512), "es512");
        assert_eq!(format!("{}", SigningAlg::Ps256), "ps256");
        assert_eq!(format!("{}", SigningAlg::Ps384), "ps384");
        assert_eq!(format!("{}", SigningAlg::Ps512), "ps512");
        assert_eq!(format!("{}", SigningAlg::Ed25519), "ed25519");
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    #[cfg(feature = "serde")]
    fn alg_deserialize() {
        use serde::{
            Deserialize,
            de::{
                IntoDeserializer,
                value::{Error as ValueError, StrDeserializer},
            },
        };

        let de: StrDeserializer<ValueError> = "es384".into_deserializer();
        assert_eq!(SigningAlg::deserialize(de).unwrap(), SigningAlg::Es384);

        // Case-insensitive, for backwards compatibility with the `config` crate.
        let de: StrDeserializer<ValueError> = "ES384".into_deserializer();
        assert_eq!(SigningAlg::deserialize(de).unwrap(), SigningAlg::Es384);

        // An unknown algorithm surfaces a custom serde error.
        let de: StrDeserializer<ValueError> = "bogus".into_deserializer();
        let err = SigningAlg::deserialize(de).unwrap_err();
        assert_eq!(err.to_string(), "unknown signing algorithm: bogus");
    }

    #[cfg(feature = "serde")]
    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn legacy_serialized_names_roundtrip() {
        use serde::{
            Deserialize,
            de::{IntoDeserializer, value::StrDeserializer},
        };

        for (alg, name) in [
            (SigningAlg::Es256, "Es256"),
            (SigningAlg::Es384, "Es384"),
            (SigningAlg::Es512, "Es512"),
            (SigningAlg::Ps256, "Ps256"),
            (SigningAlg::Ps384, "Ps384"),
            (SigningAlg::Ps512, "Ps512"),
            (SigningAlg::Ed25519, "Ed25519"),
        ] {
            serde_test::assert_ser_tokens(
                &alg,
                &[serde_test::Token::UnitVariant {
                    name: "SigningAlg",
                    variant: name,
                }],
            );

            let de: StrDeserializer<serde::de::value::Error> = name.into_deserializer();

            assert_eq!(SigningAlg::deserialize(de).unwrap(), alg);
        }
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn err_impl_display() {
        assert_eq!(
            format!("{}", UnknownAlgorithmError("bogus".to_owned())),
            "UnknownAlgorithmError(bogus)"
        );
    }
}
