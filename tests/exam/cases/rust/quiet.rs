// p256::ecdsa was tried and dropped.
pub const NOTE: &str = "reversal of a payment";

pub fn digest(body: &[u8]) -> Vec<u8> {
    sha2::Sha256::digest(body).to_vec()
}
