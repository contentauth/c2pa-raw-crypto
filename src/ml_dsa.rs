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

use pkcs8::{
    PrivateKeyInfo, SecretDocument,
    der::{
        Decode, Tag, TagNumber, Tagged,
        asn1::{AnyRef, OctetStringRef},
    },
};
use spki::SubjectPublicKeyInfoRef;

use crate::{
    Oid, RawSignatureValidationError, RawSignerError, SigningAlg,
    oids::{ML_DSA_44_OID, ML_DSA_65_OID, ML_DSA_87_OID},
};

#[derive(Clone, Copy)]
pub(crate) enum MlDsaAlgorithm {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl MlDsaAlgorithm {
    pub(crate) fn from_signing_alg(alg: SigningAlg) -> Option<Self> {
        match alg {
            SigningAlg::MlDsa44 => Some(Self::MlDsa44),
            SigningAlg::MlDsa65 => Some(Self::MlDsa65),
            SigningAlg::MlDsa87 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    pub(crate) fn from_oid(oid: &[u8]) -> Option<Self> {
        if oid == ML_DSA_44_OID.as_bytes() {
            Some(Self::MlDsa44)
        } else if oid == ML_DSA_65_OID.as_bytes() {
            Some(Self::MlDsa65)
        } else if oid == ML_DSA_87_OID.as_bytes() {
            Some(Self::MlDsa87)
        } else {
            None
        }
    }

    pub(crate) fn signing_alg(self) -> SigningAlg {
        match self {
            Self::MlDsa44 => SigningAlg::MlDsa44,
            Self::MlDsa65 => SigningAlg::MlDsa65,
            Self::MlDsa87 => SigningAlg::MlDsa87,
        }
    }

    fn oid(self) -> Oid<'static> {
        match self {
            Self::MlDsa44 => ML_DSA_44_OID,
            Self::MlDsa65 => ML_DSA_65_OID,
            Self::MlDsa87 => ML_DSA_87_OID,
        }
    }

    pub(crate) fn signature_size(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    pub(crate) fn private_key_der(self, pem: &[u8]) -> Result<SecretDocument, RawSignerError> {
        let invalid = |e| {
            RawSignerError::InvalidSigningCredentials(format!("invalid ML-DSA PKCS#8 key: {e}"))
        };

        let pem = std::str::from_utf8(pem).map_err(|e| invalid(e.to_string()))?;
        let (label, document) =
            SecretDocument::from_pem(pem).map_err(|e| invalid(e.to_string()))?;

        if label != "PRIVATE KEY" {
            return Err(invalid("expected PRIVATE KEY PEM label".to_string()));
        }

        let info =
            PrivateKeyInfo::try_from(document.as_bytes()).map_err(|e| invalid(e.to_string()))?;

        if info.algorithm.oid.as_bytes() != self.oid().as_bytes()
            || info.algorithm.parameters.is_some()
        {
            return Err(invalid(
                "wrong parameter set or forbidden AlgorithmIdentifier parameters".to_string(),
            ));
        }

        if !self.valid_private_key_encoding(info.private_key) {
            return Err(invalid(
                "expected RFC 9881 seed, expanded, or both encoding".to_string(),
            ));
        }

        Ok(document)
    }

    fn valid_private_key_encoding(self, der: &[u8]) -> bool {
        let Ok(value) = AnyRef::from_der(der) else {
            return false;
        };

        let expanded_len = match self {
            Self::MlDsa44 => 2560,
            Self::MlDsa65 => 4032,
            Self::MlDsa87 => 4896,
        };

        match value.tag() {
            Tag::ContextSpecific {
                constructed: false,
                number: TagNumber::N0,
            } => value.value().len() == 32,
            Tag::OctetString => value.value().len() == expanded_len,
            Tag::Sequence => {
                value
                    .sequence(|reader| {
                        let seed = OctetStringRef::decode(reader)?;
                        let expanded = OctetStringRef::decode(reader)?;
                        Ok(
                            seed.as_bytes().len() == 32
                                && expanded.as_bytes().len() == expanded_len,
                        )
                    })
                    .ok()
                    == Some(true)
            }
            _ => false,
        }
    }

    pub(crate) fn check_public_key(self, der: &[u8]) -> Result<(), RawSignatureValidationError> {
        let info = SubjectPublicKeyInfoRef::try_from(der)
            .map_err(|_| RawSignatureValidationError::InvalidPublicKey)?;

        let expected_len = match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        };

        if info.algorithm.oid.as_bytes() != self.oid().as_bytes()
            || info.algorithm.parameters.is_some()
            || info.subject_public_key.as_bytes().map(<[u8]>::len) != Some(expected_len)
        {
            return Err(RawSignatureValidationError::InvalidPublicKey);
        }

        Ok(())
    }
}
