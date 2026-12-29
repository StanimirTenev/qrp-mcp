use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit};
use aes::Aes128;
use argon2::Argon2;
use hmac::{Hmac, Mac};
use hkdf::Hkdf;
use pbkdf2::pbkdf2_hmac;
use ring::{aead, digest, hmac as rhmac, rand::SystemRandom};
use sha2::{Digest, Sha256, Sha512};
use sha3::Keccak256 as K;
use chacha20poly1305::XChaCha20Poly1305;
use openssl::{hash::MessageDigest, symm::Cipher};

type HmacSha256 = Hmac<Sha256>;
type Enc = cbc::Encryptor<Aes128>;

/// Sha256::digest(b"x") in a doc comment
struct A { h: Sha256, mac: HmacSha256 }

fn f(h: &Sha256) -> Sha512 {
    let a = Sha256::digest(b"x"); //~ SHA-256
    let mut b = Sha512::new(); //~ SHA-512
    let c = K::digest(b"x"); //~ Keccak
    let d = HmacSha256::new_from_slice(key); //~ HMAC;digest=SHA-256
    let e = Hmac::<Sha512>::new_from_slice(key); //~ HMAC;digest=SHA-512
    let f = Hkdf::<Sha256>::new(None, ikm); //~ HKDF;digest=SHA-256
    pbkdf2_hmac::<Sha256>(p, s, 9, &mut out); //~ PBKDF2;digest=SHA-256
    let g = Aes256Gcm::new(key); //~ AES;mode=gcm;bits=256
    let h = Enc::new(key, iv); //~ AES;mode=cbc;bits=128
    let i = XChaCha20Poly1305::new(key); //~ ChaCha20-Poly1305
    let j = Argon2::default().hash_password(p, &s); //~ Argon2
    let k = bcrypt::hash(p, 12); //~ bcrypt;role=password storage
    let l = md5::compute(b"x"); //~ MD5
    let m = blake3::hash(b"x"); //~ BLAKE3
    let n = digest::digest(&digest::SHA256, b"x"); //~ SHA-256
    let o = rhmac::Key::new(rhmac::HMAC_SHA384, k); //~ HMAC;digest=SHA-384
    let p = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, k); //~ ChaCha20-Poly1305
    let q = SystemRandom::new(); //~ CSPRNG
    let r = MessageDigest::sha256(); //~ SHA-256
    let s = Cipher::aes_256_cbc(); //~ AES;mode=cbc;bits=256
    println!("Sha256::digest failed");
    let t: Option<Sha256> = None;
    let u = crate::own::Sha256x::new();
    if alg == &digest::SHA256 { }
}
