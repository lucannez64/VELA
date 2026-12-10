//! ML-DSA-87 WebAuthn credential keys (COSE alg `-50`, RFC 9964).
//!
//! Sibling to [`crate::credential_key`] (ES256), kept separate on purpose: the
//! ES256 path is the only one production relying parties verify today, so it
//! stays byte-for-byte as it was and this module is purely additive. A
//! credential is minted here **only** when a relying party advertises `-50` in
//! `pubKeyCredParams`; otherwise [`crate::passkey`] falls back to ES256.
//!
//! Why ML-DSA-87 specifically: it is the level VELA already uses for its device
//! identity key ([`vela_crypto::signing`]), so a VELA-controlled verifier gets
//! the same post-quantum guarantee end to end. The primitive (`fips204`) is the
//! same crate.
//!
//! Storage mirrors the ES256 design: we persist a compact 32-byte seed (not the
//! 4896-byte expanded private key). FIPS 204 `KeyGen(ξ)` is deterministic, so
//! the seed regenerates the exact keypair on load.
//!
//! Spec status: RFC 9964 pins the COSE algorithm id, the `AKP` key type and the
//! `COSE_Key` encoding used below. The WebAuthn *binding* (how a `-50`
//! credential appears in `pubKeyCredParams`, and the assertion signature
//! wrapping) is still an early IETF draft (`draft-vitap-ml-dsa-webauthn`); we
//! emit a bare ML-DSA signature over `authenticatorData ‖ clientDataHash` with
//! an empty context, which is what a generic ML-DSA (FIPS 204) verifier
//! expects. Revisit if the WebAuthn binding finalizes a context or wrapper.

use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::credential_key::COSE_ALG_ML_DSA_87;

/// Length of the stored seed. FIPS 204 `KeyGen` takes a 32-byte ξ.
pub const ML_DSA_SEED_LEN: usize = 32;

/// ML-DSA-87 public key length (FIPS 204). Matches `ml_dsa_87::PK_LEN`.
pub const ML_DSA_PK_LEN: usize = ml_dsa_87::PK_LEN; // 2592

/// ML-DSA-87 signature length (FIPS 204). Matches `ml_dsa_87::SIG_LEN`.
pub const ML_DSA_SIG_LEN: usize = ml_dsa_87::SIG_LEN; // 4627

/// Empty signing context: a generic FIPS 204 verifier expects no context, and
/// the WebAuthn binding has not (yet) defined one.
const ML_DSA_CTX: &[u8] = b"";

/// A single credential's ML-DSA-87 private key, held as its 32-byte seed.
///
/// Zeroized on drop. Like the ES256 key it is sealed into the vault rather than
/// kept in an enclave, because a passkey has to survive sync to the user's
/// other devices; the boundary it must not cross is the IPC socket, not disk.
#[derive(ZeroizeOnDrop)]
pub struct MlDsaCredentialKey {
    seed: [u8; ML_DSA_SEED_LEN],
}

impl MlDsaCredentialKey {
    /// Generate a fresh credential keypair from the OS CSPRNG.
    pub fn generate() -> Result<Self, String> {
        let mut seed = [0u8; ML_DSA_SEED_LEN];
        getrandom::getrandom(&mut seed)
            .map_err(|e| format!("OS random source unavailable: {e}"))?;
        Ok(Self { seed })
    }

    /// Reconstruct a credential key from its stored 32-byte seed.
    pub fn from_seed(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != ML_DSA_SEED_LEN {
            return Err(format!(
                "ML-DSA seed must be {ML_DSA_SEED_LEN} bytes, got {}",
                bytes.len()
            ));
        }
        let mut seed = [0u8; ML_DSA_SEED_LEN];
        seed.copy_from_slice(bytes);
        Ok(Self { seed })
    }

    /// The raw seed, for sealing into the vault. Only vault persistence should
    /// want this; deliberately not `Serialize` (see the ES256 sibling).
    pub fn to_seed_bytes(&self) -> [u8; ML_DSA_SEED_LEN] {
        self.seed
    }

    fn keypair(&self) -> (ml_dsa_87::PublicKey, ml_dsa_87::PrivateKey) {
        ml_dsa_87::KG::keygen_from_seed(&self.seed)
    }

    /// Sign `message` and return the raw ML-DSA-87 signature.
    ///
    /// Unlike ES256 (ASN.1 DER), ML-DSA signatures are a fixed-length byte
    /// string carried verbatim.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        let (_pk, sk) = self.keypair();
        let sig: [u8; ML_DSA_SIG_LEN] = sk
            .try_sign(message, ML_DSA_CTX)
            .map_err(|e| format!("ML-DSA signing failed: {e}"))?;
        Ok(sig.to_vec())
    }

    /// This credential's public key, CBOR-encoded as a COSE_Key (AKP).
    pub fn public_key_cose(&self) -> Vec<u8> {
        let (pk, _sk) = self.keypair();
        cose_key_ml_dsa_87(&pk.into_bytes())
    }
}

/// Hand-encode the COSE_Key CBOR map for an ML-DSA-87 public key (RFC 9964).
///
/// Three entries in CTAP2 canonical key order (`1, 3, -1`, i.e. bytewise
/// `0x01, 0x03, 0x20`): `kty = 7` (AKP), `alg = -50`, and the public key under
/// label `-1`. As in the ES256 sibling this is hand-rolled rather than routed
/// through a CBOR encoder, because the shape is fixed and canonical order is
/// easier to guarantee by construction. Pinned by
/// [`tests::cose_key_layout_is_canonical`].
pub fn cose_key_ml_dsa_87(pk: &[u8]) -> Vec<u8> {
    debug_assert_eq!(pk.len(), ML_DSA_PK_LEN);
    let mut out = Vec::with_capacity(10 + ML_DSA_PK_LEN);
    out.push(0xA3); // map(3)
    out.push(0x01); // key 1 (kty)
    out.push(0x07); //   value 7 (AKP)
    out.push(0x03); // key 3 (alg)
    out.push(0x38); //   negative int, 1-byte argument follows
    out.push(0x31); //   argument 49 => -50 (ML-DSA-87)
    out.push(0x20); // key -1 (public key)
    out.push(0x59); //   byte string, 2-byte length follows
    out.push((ML_DSA_PK_LEN >> 8) as u8); //   0x0A
    out.push((ML_DSA_PK_LEN & 0xFF) as u8); //   0x20  (0x0A20 = 2592)
    out.extend_from_slice(pk);
    out
}

/// Verify a raw ML-DSA-87 signature against an AKP COSE_Key public key.
///
/// Present so tests can check an assertion the way a relying party would.
pub fn verify(cose_public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, String> {
    let pk = parse_cose_key_ml_dsa_87(cose_public_key)?;
    let sig_arr: [u8; ML_DSA_SIG_LEN] = signature
        .try_into()
        .map_err(|_| format!("ML-DSA signature must be {ML_DSA_SIG_LEN} bytes"))?;
    Ok(pk.verify(message, &sig_arr, ML_DSA_CTX))
}

/// Pull the public key back out of the fixed AKP COSE_Key layout written above.
fn parse_cose_key_ml_dsa_87(cose: &[u8]) -> Result<ml_dsa_87::PublicKey, String> {
    let header = [0xA3u8, 0x01, 0x07, 0x03, 0x38, 0x31, 0x20, 0x59, 0x0A, 0x20];
    if cose.len() != header.len() + ML_DSA_PK_LEN || cose[..header.len()] != header {
        return Err("not an ML-DSA-87 AKP COSE_Key in the layout this module writes".to_string());
    }
    let mut pk_arr = [0u8; ML_DSA_PK_LEN];
    pk_arr.copy_from_slice(&cose[header.len()..]);
    ml_dsa_87::PublicKey::try_from_bytes(pk_arr)
        .map_err(|e| format!("ML-DSA public key decode: {e}"))
}

impl Zeroize for MlDsaCredentialKey {
    fn zeroize(&mut self) {
        self.seed.zeroize();
    }
}

/// Sanity marker so a reader (and the type system) sees the COSE id is wired.
const _: () = assert!(COSE_ALG_ML_DSA_87 == -50);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_match_fips204() {
        assert_eq!(ML_DSA_PK_LEN, 2592);
        assert_eq!(ML_DSA_SIG_LEN, 4627);
        assert_eq!(ML_DSA_SEED_LEN, 32);
    }

    #[test]
    fn cose_key_layout_is_canonical() {
        let key = MlDsaCredentialKey::from_seed(&[0x42; 32]).unwrap();
        let cose = key.public_key_cose();
        assert_eq!(
            &cose[..10],
            &[0xA3, 0x01, 0x07, 0x03, 0x38, 0x31, 0x20, 0x59, 0x0A, 0x20]
        );
        assert_eq!(cose.len(), 10 + ML_DSA_PK_LEN);
    }

    #[test]
    fn a_seed_round_trips_to_the_same_public_key() {
        let original = MlDsaCredentialKey::generate().unwrap();
        let restored = MlDsaCredentialKey::from_seed(&original.to_seed_bytes()).unwrap();
        assert_eq!(original.public_key_cose(), restored.public_key_cose());
    }

    #[test]
    fn sign_verifies_like_a_relying_party_would() {
        let key = MlDsaCredentialKey::generate().unwrap();
        let cose = key.public_key_cose();
        let message = b"authenticatorData || clientDataHash";
        let sig = key.sign(message).unwrap();
        assert_eq!(sig.len(), ML_DSA_SIG_LEN);
        assert!(verify(&cose, message, &sig).unwrap());
    }

    #[test]
    fn a_signature_does_not_verify_for_a_different_message() {
        let key = MlDsaCredentialKey::generate().unwrap();
        let cose = key.public_key_cose();
        let sig = key.sign(b"one origin").unwrap();
        assert!(!verify(&cose, b"another origin", &sig).unwrap());
    }

    #[test]
    fn a_signature_does_not_verify_under_another_credentials_key() {
        let mine = MlDsaCredentialKey::generate().unwrap();
        let theirs = MlDsaCredentialKey::generate().unwrap();
        let message = b"authenticatorData || clientDataHash";
        let sig = mine.sign(message).unwrap();
        assert!(!verify(&theirs.public_key_cose(), message, &sig).unwrap());
    }

    #[test]
    fn a_short_seed_is_refused_rather_than_padded() {
        assert!(MlDsaCredentialKey::from_seed(&[0u8; 16]).is_err());
    }
}
