//! Pure ML-DSA-87 (FIPS 204) signatures for single-algorithm verifiers.
//!
//! Distinct from [`crate::signing`], which is VELA's *hybrid* identity key
//! (ML-DSA-87 + Ed25519) for a verifier VELA controls on both ends. This is a
//! bare ML-DSA-87 keypair for the opposite case: a verifier that accepts one
//! algorithm and is not ours to choose — specifically WebAuthn credential keys
//! (COSE alg `-50`, RFC 9964), where the relying party fixes the algorithm. The
//! COSE/CBOR wrapping lives with the caller (the desktop credential module);
//! this module is only the primitive, which is why it belongs here and not in a
//! product crate (`security/formal/check-crate-boundaries.py`, `vault-primitives`).
//!
//! A credential is keyed from a 32-byte seed. FIPS 204 `KeyGen(ξ)` is
//! deterministic, so the caller stores only the seed and regenerates the
//! keypair on demand. The seed is the secret; its storage and zeroization are
//! the caller's concern, so this module keeps no state and defines no
//! secret-bearing type — every function takes the seed by reference and drops
//! the expanded key when it returns.

use fips204::ml_dsa_87::{self, PublicKey};
use fips204::traits::{KeyGen, SerDes, Signer as _, Verifier as _};

use crate::error::{Result, VelaError};

/// FIPS 204 `KeyGen` seed length (ξ).
pub const ML_DSA_87_SEED_LEN: usize = 32;

/// ML-DSA-87 public key length (FIPS 204).
pub const ML_DSA_87_PK_LEN: usize = ml_dsa_87::PK_LEN; // 2592

/// ML-DSA-87 signature length (FIPS 204).
pub const ML_DSA_87_SIG_LEN: usize = ml_dsa_87::SIG_LEN; // 4627

/// Empty signing context: a single-algorithm verifier (e.g. a WebAuthn relying
/// party) runs plain ML-DSA.Verify with no context string.
const CTX: &[u8] = b"";

/// The ML-DSA-87 public key for `seed`, as raw FIPS 204 bytes.
pub fn public_key_from_seed(seed: &[u8; ML_DSA_87_SEED_LEN]) -> [u8; ML_DSA_87_PK_LEN] {
    let (pk, _sk) = ml_dsa_87::KG::keygen_from_seed(seed);
    pk.into_bytes()
}

/// Sign `message` with the keypair derived from `seed`. Raw FIPS 204 signature.
pub fn sign_from_seed(
    seed: &[u8; ML_DSA_87_SEED_LEN],
    message: &[u8],
) -> Result<[u8; ML_DSA_87_SIG_LEN]> {
    let (_pk, sk) = ml_dsa_87::KG::keygen_from_seed(seed);
    sk.try_sign(message, CTX)
        .map_err(|e| VelaError::SigningError(format!("ML-DSA-87 credential sign: {e:?}")))
}

/// Verify a raw ML-DSA-87 signature against raw public-key bytes.
pub fn verify(
    public_key: &[u8; ML_DSA_87_PK_LEN],
    message: &[u8],
    signature: &[u8; ML_DSA_87_SIG_LEN],
) -> Result<bool> {
    let pk = PublicKey::try_from_bytes(*public_key)
        .map_err(|e| VelaError::SigningError(format!("ML-DSA-87 pk decode: {e:?}")))?;
    Ok(pk.verify(message, signature, CTX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_match_fips204() {
        assert_eq!(ML_DSA_87_SEED_LEN, 32);
        assert_eq!(ML_DSA_87_PK_LEN, 2592);
        assert_eq!(ML_DSA_87_SIG_LEN, 4627);
    }

    #[test]
    fn seed_is_deterministic() {
        let seed = [0x42u8; 32];
        assert_eq!(public_key_from_seed(&seed), public_key_from_seed(&seed));
    }

    #[test]
    fn sign_verifies() {
        let seed = [0x42u8; 32];
        let pk = public_key_from_seed(&seed);
        let msg = b"authenticatorData || clientDataHash";
        let sig = sign_from_seed(&seed, msg).unwrap();
        assert!(verify(&pk, msg, &sig).unwrap());
    }

    #[test]
    fn wrong_message_is_rejected() {
        let seed = [0x42u8; 32];
        let pk = public_key_from_seed(&seed);
        let sig = sign_from_seed(&seed, b"one origin").unwrap();
        assert!(!verify(&pk, b"another origin", &sig).unwrap());
    }

    #[test]
    fn wrong_key_is_rejected() {
        let mine = [0x42u8; 32];
        let theirs = [0x99u8; 32];
        let msg = b"authenticatorData || clientDataHash";
        let sig = sign_from_seed(&mine, msg).unwrap();
        assert!(!verify(&public_key_from_seed(&theirs), msg, &sig).unwrap());
    }
}
