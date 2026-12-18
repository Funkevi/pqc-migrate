use rand::rngs::OsRng;
use rsa::{Oaep, RsaPrivateKey}; // EXPECT: rust-crate-import
use ring::agreement;

// RsaPrivateKey::new(&mut rng, 2048) in a comment must not match.

fn main() {
    let mut rng = OsRng;
    let key = RsaPrivateKey::new(&mut rng, 2048).unwrap(); // EXPECT: rust-rsa
    let padding = Oaep::new::<sha2::Sha256>(); // EXPECT: rust-rsa-encryption
    let alg = &agreement::X25519; // EXPECT: rust-ring-agreement
    let secret = x25519_dalek::EphemeralSecret::random(); // EXPECT: rust-x25519-secret
    let _ = (key, padding, alg, secret);
}
