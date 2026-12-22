use std::{error::Error, fs};

use c2pa_raw_crypto::{SigningAlg, signer_from_private_key, validator_for_signing_alg};

fn sign_then_validate(private_key: &[u8], public_key: &[u8]) -> Result<(), Box<dyn Error>> {
    let signer = signer_from_private_key(private_key, SigningAlg::Es256)?;
    let validator =
        validator_for_signing_alg(signer.alg()).ok_or("no built-in validator is available")?;

    let data = b"content to sign";
    let signature = signer.sign(data)?;
    validator.validate(&signature, data, public_key)?;

    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let usage = "usage: sign_then_validate <PKCS#8 PEM private key> <DER SPKI public key>";
    let private_path = args.next().ok_or(usage)?;
    let public_path = args.next().ok_or(usage)?;

    if args.next().is_some() {
        return Err(usage.into());
    }

    let private_key = fs::read(private_path)?;
    let public_key = fs::read(public_path)?;
    sign_then_validate(&private_key, &public_key)
}

#[cfg(all(test, any(feature = "rust_native_crypto", feature = "openssl")))]
mod tests {
    #[test]
    fn public_api_round_trip() {
        super::sign_then_validate(
            include_bytes!("../tests/fixtures/raw_signature/es256.priv"),
            include_bytes!("../tests/fixtures/raw_signature/es256.pub_key"),
        )
        .unwrap();
    }
}
