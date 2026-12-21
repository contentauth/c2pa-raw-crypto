// the ML-DSA validator against Wycheproof's ML-DSA verify
// vectors (C2SP/wycheproof testvectors_v1/mldsa_{44,65,87}_verify_test.json).
// The files are ~5 MB, so they are not vendored: point WYCHEPROOF_DIR at
// a folder holding them. Without it the test only says it was skipped.
//
// Only cases with an empty context are applied, since C2PA uses pure ML-DSA
// with the empty context (2.5 §12.3.1). Groups without a DER key (malformed
// key lengths) are wrapped as-is and must be rejected.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use c2pa_raw_crypto::{SigningAlg, validator_for_signing_alg};
use serde::Deserialize;

#[derive(Deserialize)]
struct File {
    #[serde(rename = "testGroups")]
    groups: Vec<Group>,
}

#[derive(Deserialize)]
struct Group {
    #[serde(rename = "publicKey", default)]
    public_key: String,
    #[serde(rename = "publicKeyDer", default)]
    public_key_der: Option<String>,
    tests: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    #[serde(rename = "tcId")]
    id: usize,
    msg: String,
    #[serde(default)]
    ctx: String,
    sig: String,
    result: String,
}

/// DER SubjectPublicKeyInfo for a raw key, used when the vector file has none.
fn spki(oid_last: u8, key: &[u8]) -> Vec<u8> {
    fn len(n: usize) -> Vec<u8> {
        if n < 0x80 {
            vec![n as u8]
        } else if n < 0x100 {
            vec![0x81, n as u8]
        } else {
            vec![0x82, (n >> 8) as u8, n as u8]
        }
    }
    let alg = [
        0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, oid_last,
    ];
    let mut bits = vec![0x03];
    bits.extend(len(key.len() + 1));
    bits.push(0);
    bits.extend_from_slice(key);
    let mut out = vec![0x30];
    out.extend(len(alg.len() + bits.len()));
    out.extend_from_slice(&alg);
    out.extend(bits);
    out
}

fn run(name: &str, alg: SigningAlg, oid_last: u8) -> Option<(usize, usize)> {
    let dir = std::env::var("WYCHEPROOF_DIR").ok()?;
    let text = std::fs::read_to_string(format!("{dir}/{name}")).expect("vector file");
    let file: File = serde_json::from_str(&text).unwrap();
    let v = validator_for_signing_alg(alg).unwrap();
    let (mut applied, mut skipped) = (0, 0);
    for g in file.groups {
        let key = match &g.public_key_der {
            Some(der) => const_hex::decode(der).unwrap(),
            None => spki(oid_last, &const_hex::decode(&g.public_key).unwrap()),
        };
        for c in g.tests {
            if !c.ctx.is_empty() {
                skipped += 1;
                continue;
            }
            let ok = v
                .validate(
                    &const_hex::decode(&c.sig).unwrap(),
                    &const_hex::decode(&c.msg).unwrap(),
                    &key,
                )
                .is_ok();
            match c.result.as_str() {
                "valid" => assert!(ok, "{name} tcId {} should verify", c.id),
                "invalid" => assert!(!ok, "{name} tcId {} should be rejected", c.id),
                _ => {}
            }
            applied += 1;
        }
    }
    Some((applied, skipped))
}

#[test]
fn wycheproof_ml_dsa_verify() {
    for (name, alg, oid) in [
        ("mldsa_44_verify_test.json", SigningAlg::MlDsa44, 0x11),
        ("mldsa_65_verify_test.json", SigningAlg::MlDsa65, 0x12),
        ("mldsa_87_verify_test.json", SigningAlg::MlDsa87, 0x13),
    ] {
        match run(name, alg, oid) {
            Some((a, s)) => println!("{name}: {a} cases applied, {s} with a context skipped"),
            None => println!("WYCHEPROOF_DIR not set: Wycheproof ML-DSA vectors skipped"),
        }
    }
}
