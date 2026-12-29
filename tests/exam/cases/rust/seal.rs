use ed25519_dalek::SigningKey;
use ml_kem::MlKem768;
use p256::ecdsa::signature::Signer;
use x25519_dalek::EphemeralSecret;

pub fn stamp(seed: &[u8; 32]) -> SigningKey {
    ed25519_dalek::SigningKey::from_bytes(seed)
}

pub fn agree() -> EphemeralSecret {
    x25519_dalek::EphemeralSecret::random()
}

pub fn seal(key: &p256::ecdsa::SigningKey, body: &[u8]) -> p256::ecdsa::Signature {
    key.sign(body)
}
