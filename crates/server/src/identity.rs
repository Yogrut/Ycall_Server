use anyhow::{bail, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};
pub fn key(encoded: &str) -> Result<(String, VerifyingKey)> {
    if encoded.len() != 88 {
        bail!("身份公钥格式不正确");
    }
    let bytes = STANDARD.decode(encoded).context("身份公钥格式不正确")?;
    if bytes.len() != 65 || bytes[0] != 4 || STANDARD.encode(&bytes) != encoded {
        bail!("身份公钥格式不正确");
    }
    let key = VerifyingKey::from_sec1_bytes(&bytes).context("身份公钥无效")?;
    Ok((URL_SAFE_NO_PAD.encode(Sha256::digest(bytes)), key))
}
pub fn challenge(server: &str, nonce: &str, audience: &str) -> String {
    format!("Ycall/auth/v1\n{server}\n{audience}\n{nonce}")
}
pub fn verify(
    public: &str,
    signature: &str,
    server: &str,
    nonce: &str,
    audience: &str,
) -> Result<String> {
    let (uid, key) = key(public)?;
    if signature.len() > 100 {
        bail!("身份签名格式不正确");
    }
    let bytes = STANDARD.decode(signature).context("身份签名格式不正确")?;
    let signature = Signature::from_slice(&bytes).context("身份签名格式不正确")?;
    key.verify(challenge(server, nonce, audience).as_bytes(), &signature)
        .context("身份验证失败")?;
    Ok(uid)
}
#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};
    #[test]
    fn signatures_bind_nonce_server_audience_and_identity() {
        let private = SigningKey::random(&mut rand::rngs::OsRng);
        let public = STANDARD.encode(private.verifying_key().to_encoded_point(false).as_bytes());
        let audience = "https://voice.example";
        let signature: Signature = private.sign(challenge("server", "one", audience).as_bytes());
        let signature = STANDARD.encode(signature.to_bytes());
        assert!(verify(&public, &signature, "server", "one", audience).is_ok());
        assert!(verify(&public, &signature, "server", "two", audience).is_err());
        assert!(verify(&public, &signature, "other", "one", audience).is_err());
        assert!(verify(
            &public,
            &signature,
            "server",
            "one",
            "https://hostile.example"
        )
        .is_err());
        assert!(
            key(&STANDARD.encode(private.verifying_key().to_encoded_point(true).as_bytes()))
                .is_err()
        );
    }
}
