//! Hybrid device identity signing: ML-DSA-87 (FIPS 204) + Ed25519.
//!
//! ## Algorithm selection rationale
//!
//! The spec mandates hybrid post-quantum security at the same level as the KEM
//! (ML-KEM-1024 = NIST Level 5).  The signing scheme mirrors that pattern:
//!
//! | Role       | KEM              | Signing           |
//! |------------|------------------|-------------------|
//! | PQC (L5)   | ML-KEM-1024      | **ML-DSA-87**     |
//! | Classical  | X25519           | **Ed25519**       |
//! | Standard   | NIST FIPS 203    | NIST FIPS 204     |
//!
//! Both components must verify; either alone suffices against a partial
//! adversary.  Ed25519 is the signing analog of X25519 (same Curve25519
//! family) and is natively supported by hardware enclaves (Secure Enclave,
//! Android Keystore, TPM 2.0 firmware).  ML-DSA-87 is software-only today
//! but stored encrypted inside the enclave alongside vault keys.
//!
//! `ml-dsa` (RustCrypto) carries RUSTSEC-2025-0144 (timing side-channel in
//! the decomposition step) through v0.0.4.  This module uses `fips204` which
//! is constant-time and carries no known advisories.
//!
//! ## Wire formats
//!
//! ```text
//! HybridVerifyingKey  = ml_dsa_87_vk (2592 B) ‖ ed25519_vk (32 B)  → 2624 B
//! HybridSignature     = ml_dsa_87_sig (4627 B) ‖ ed25519_sig (64 B) → 4691 B
//! ```
//!
//! The signing key is never serialised — it lives in the hardware enclave or
//! is zeroized immediately after use.

use crate::{Result, VelaError};
use ed25519_dalek::{
    Signature as Ed25519Sig, Signer as _, SigningKey as Ed25519Sk, Verifier as _,
    VerifyingKey as Ed25519Vk,
};
use fips204::ml_dsa_87::{self, PrivateKey as MlDsaSk, PublicKey as MlDsaVk};
use fips204::traits::{SerDes, Signer as _, Verifier as _};
use rand_core::{OsRng, RngCore};
use zeroize::{ZeroizeOnDrop, Zeroizing};

// ── Byte-length constants (FIPS 204, Table 1; Curve25519 spec) ───────────────

/// ML-DSA-87 public-key length.
pub const ML_DSA_VK_LEN: usize = 2592;
/// ML-DSA-87 signature length (as produced by fips204 v0.4.x).
pub const ML_DSA_SIG_LEN: usize = 4627;

/// Ed25519 public-key length.
pub const ED25519_VK_LEN: usize = 32;
/// Ed25519 signature length.
pub const ED25519_SIG_LEN: usize = 64;

/// Total hybrid verifying-key wire length.
pub const HYBRID_VK_LEN: usize = ML_DSA_VK_LEN + ED25519_VK_LEN; // 2624
/// Total hybrid signature wire length.
pub const HYBRID_SIG_LEN: usize = ML_DSA_SIG_LEN + ED25519_SIG_LEN; // 4691

/// Domain-separation context passed to ML-DSA-87's context string parameter.
const ML_DSA_CTX: &[u8] = b"vela device identity v1";
const AUTH_MESSAGE_CONTEXT: &[u8] = b"vela auth challenge v1";
const ENROLLMENT_MESSAGE_CONTEXT: &[u8] = b"vela device enrollment v1";
const ENROLLMENT_RESULT_CONTEXT: &[u8] = b"vela enrollment result v3";
pub const SHARE_EK_BINDING_CONTEXT: &[u8] = b"vela share-ek binding v1";

fn append_len_prefixed(message: &mut Vec<u8>, value: &[u8]) {
    message.extend_from_slice(&(value.len() as u64).to_be_bytes());
    message.extend_from_slice(value);
}

/// Build the domain-separated message signed for server authentication.
pub fn auth_message(device_id: &str, challenge: &[u8]) -> Vec<u8> {
    let mut message =
        Vec::with_capacity(AUTH_MESSAGE_CONTEXT.len() + device_id.len() + challenge.len() + 16);
    message.extend_from_slice(AUTH_MESSAGE_CONTEXT);
    append_len_prefixed(&mut message, device_id.as_bytes());
    append_len_prefixed(&mut message, challenge);
    message
}

/// Build the domain-separated message authorizing a new device enrollment.
pub fn enrollment_message(hybrid_ek: &[u8], hybrid_vk: &[u8], rms_capsule: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(
        ENROLLMENT_MESSAGE_CONTEXT.len()
            + hybrid_ek.len()
            + hybrid_vk.len()
            + rms_capsule.len()
            + 24,
    );
    message.extend_from_slice(ENROLLMENT_MESSAGE_CONTEXT);
    append_len_prefixed(&mut message, hybrid_ek);
    append_len_prefixed(&mut message, hybrid_vk);
    append_len_prefixed(&mut message, rms_capsule);
    message
}

/// Build the domain-separated message binding a share encapsulation key to a
/// point in time (M19).
///
/// A device signs this under its hybrid identity key whenever it registers or
/// updates its `share_ek`. The server verifies the signature against that
/// device's enrolled public key before accepting the registration, so an
/// attacker with only database write access (or a stolen session token)
/// cannot silently substitute a victim's sharing key: they would need the
/// device's private identity key. `signed_at` is an RFC 3339 timestamp the
/// server compares monotonically against the currently registered binding,
/// turning replayed old signatures into no-ops.
pub fn share_ek_binding_message(share_ek: &[u8], signed_at: &str) -> Vec<u8> {
    let mut message =
        Vec::with_capacity(SHARE_EK_BINDING_CONTEXT.len() + share_ek.len() + signed_at.len() + 24);
    message.extend_from_slice(SHARE_EK_BINDING_CONTEXT);
    append_len_prefixed(&mut message, share_ek);
    append_len_prefixed(&mut message, signed_at.as_bytes());
    message
}

/// Build the message a joining device signs to collect the outcome of its own
/// enrollment (v3).
///
/// The device that claimed a grant needs to learn the `device_id` the server
/// minted for it, and it cannot authenticate to ask — that id is the thing it is
/// missing. Signing the grant id with the private half of the key it claimed
/// under proves it is that device, so an attacker who merely photographed the
/// enrollment code learns nothing: they never held the private key.
pub fn enrollment_result_message(grant_id: &str) -> Vec<u8> {
    let mut message = Vec::with_capacity(ENROLLMENT_RESULT_CONTEXT.len() + grant_id.len() + 8);
    message.extend_from_slice(ENROLLMENT_RESULT_CONTEXT);
    append_len_prefixed(&mut message, grant_id.as_bytes());
    message
}

// ── Key types ─────────────────────────────────────────────────────────────────

/// The combined signing key (ML-DSA-87 + Ed25519).
///
/// Zeroized on drop.  Never serialised to disk — lives in the secure enclave
/// or is reconstructed ephemerally from enclave-protected seed material.
#[derive(ZeroizeOnDrop)]
pub struct HybridSigningKey {
    ml_dsa: MlDsaSk,
    ed25519: Ed25519Sk,
}

/// The combined verifying (public) key, suitable for transmission and storage.
#[derive(Clone)]
pub struct HybridVerifyingKey {
    ml_dsa: MlDsaVk,
    ed25519: Ed25519Vk,
}

/// A hybrid signature: both components must verify.
#[derive(Clone)]
pub struct HybridSignature {
    ml_dsa: [u8; ML_DSA_SIG_LEN],
    ed25519: Ed25519Sig,
}

// ── Key generation ────────────────────────────────────────────────────────────

/// Generate a fresh hybrid device identity key pair.
///
/// Both key components are generated with fresh randomness from the OS CSPRNG.
pub fn generate_keypair() -> Result<(HybridVerifyingKey, HybridSigningKey)> {
    // ML-DSA-87 keygen (uses OsRng internally via fips204)
    let (ml_dsa_vk, ml_dsa_sk) = ml_dsa_87::try_keygen()
        .map_err(|e| VelaError::SigningError(format!("ML-DSA keygen: {e:?}")))?;

    // Ed25519 keygen
    // ed25519-dalek 3 takes a rand_core 0.10 RNG; filling the 32-byte seed
    // from the OS CSPRNG is exactly what `SigningKey::generate` does.
    let mut ed25519_seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(ed25519_seed.as_mut());
    let ed25519_sk = Ed25519Sk::from_bytes(&ed25519_seed);
    let ed25519_vk = ed25519_sk.verifying_key();

    let vk = HybridVerifyingKey {
        ml_dsa: ml_dsa_vk,
        ed25519: ed25519_vk,
    };
    let sk = HybridSigningKey {
        ml_dsa: ml_dsa_sk,
        ed25519: ed25519_sk,
    };
    Ok((vk, sk))
}

// ── Sign / Verify ─────────────────────────────────────────────────────────────

/// Sign `message` with both key components.
///
/// Both signatures are required for the counterpart [`verify`] to succeed.
pub fn sign(sk: &HybridSigningKey, message: &[u8]) -> Result<HybridSignature> {
    let ml_dsa_sig = sk
        .ml_dsa
        .try_sign(message, ML_DSA_CTX)
        .map_err(|e| VelaError::SigningError(format!("ML-DSA sign: {e:?}")))?;

    let ed25519_sig: Ed25519Sig = sk.ed25519.sign(message);

    Ok(HybridSignature {
        ml_dsa: ml_dsa_sig,
        ed25519: ed25519_sig,
    })
}

/// Verify a hybrid signature.
///
/// Returns `Ok(true)` only when **both** components verify independently.
/// Returns `Ok(false)` if either component fails verification.
pub fn verify(vk: &HybridVerifyingKey, message: &[u8], sig: &HybridSignature) -> Result<bool> {
    let ml_dsa_ok = vk.ml_dsa.verify(message, &sig.ml_dsa, ML_DSA_CTX);

    if !ml_dsa_ok {
        return Ok(false);
    }

    let ed25519_ok = vk.ed25519.verify(message, &sig.ed25519).is_ok();
    Ok(hybrid_components_verify(ml_dsa_ok, ed25519_ok))
}

/// Checked AND-composition gate. Primitive verification results are observations;
/// security of either primitive is a separate trusted assumption.
#[cfg_attr(hax, hax_lib::ensures(|result| result == (ml_dsa_ok && ed25519_ok)))]
pub fn hybrid_components_verify(ml_dsa_ok: bool, ed25519_ok: bool) -> bool {
    ml_dsa_ok && ed25519_ok
}

#[cfg_attr(hax, hax_lib::ensures(|result| result == false))]
pub fn invalid_ml_component_can_authenticate(ed25519_ok: bool) -> bool {
    hybrid_components_verify(false, ed25519_ok)
}

#[cfg_attr(hax, hax_lib::ensures(|result| result == false))]
pub fn invalid_ed_component_can_authenticate(ml_dsa_ok: bool) -> bool {
    hybrid_components_verify(ml_dsa_ok, false)
}

// ── Serialisation ─────────────────────────────────────────────────────────────

impl HybridVerifyingKey {
    /// Serialise to `[ml_dsa_vk (2592 B) ‖ ed25519_vk (32 B)]`.
    pub fn to_bytes(&self) -> [u8; HYBRID_VK_LEN] {
        let mut out = [0u8; HYBRID_VK_LEN];
        out[..ML_DSA_VK_LEN].copy_from_slice(&self.ml_dsa.clone().into_bytes());
        out[ML_DSA_VK_LEN..].copy_from_slice(self.ed25519.as_bytes());
        out
    }

    /// Deserialise from bytes produced by [`HybridVerifyingKey::to_bytes`].
    pub fn from_bytes(bytes: &[u8; HYBRID_VK_LEN]) -> Result<Self> {
        let vk_arr: &[u8; ML_DSA_VK_LEN] = bytes[..ML_DSA_VK_LEN]
            .try_into()
            .map_err(|_| VelaError::SigningError("ML-DSA vk slice length mismatch".into()))?;
        let ml_dsa = MlDsaVk::try_from_bytes(*vk_arr)
            .map_err(|e| VelaError::SigningError(format!("ML-DSA vk decode: {e:?}")))?;

        let mut ed_arr = [0u8; ED25519_VK_LEN];
        ed_arr.copy_from_slice(&bytes[ML_DSA_VK_LEN..]);
        let ed25519 = Ed25519Vk::from_bytes(&ed_arr)
            .map_err(|e| VelaError::SigningError(format!("Ed25519 vk decode: {e}")))?;

        Ok(Self { ml_dsa, ed25519 })
    }
}

impl HybridSignature {
    /// Serialise to `[ml_dsa_sig (4627 B) ‖ ed25519_sig (64 B)]`.
    pub fn to_bytes(&self) -> [u8; HYBRID_SIG_LEN] {
        let mut out = [0u8; HYBRID_SIG_LEN];
        out[..ML_DSA_SIG_LEN].copy_from_slice(&self.ml_dsa);
        out[ML_DSA_SIG_LEN..].copy_from_slice(&self.ed25519.to_bytes());
        out
    }

    /// Deserialise from bytes produced by [`HybridSignature::to_bytes`].
    pub fn from_bytes(bytes: &[u8; HYBRID_SIG_LEN]) -> Result<Self> {
        let mut ml_dsa = [0u8; ML_DSA_SIG_LEN];
        ml_dsa.copy_from_slice(&bytes[..ML_DSA_SIG_LEN]);

        let mut ed_arr = [0u8; ED25519_SIG_LEN];
        ed_arr.copy_from_slice(&bytes[ML_DSA_SIG_LEN..]);
        let ed25519 = Ed25519Sig::from_bytes(&ed_arr);

        Ok(Self { ml_dsa, ed25519 })
    }
}

// ── Signing-key serialisation ─────────────────────────────────────────────────

/// ML-DSA-87 private-key wire length (FIPS 204, Table 1).
pub const ML_DSA_SK_LEN: usize = 4896;

impl HybridSigningKey {
    /// Recompute the verifying half.
    ///
    /// Both components can regenerate their public key from the private one, so
    /// a stored identity does not have to carry the verifying key alongside —
    /// and code that holds the secret never needs the caller to hand it back.
    pub fn verifying_key(&self) -> HybridVerifyingKey {
        HybridVerifyingKey {
            ml_dsa: self.ml_dsa.get_public_key(),
            ed25519: self.ed25519.verifying_key(),
        }
    }

    /// Serialize the signing key without consuming it.
    ///
    /// `into_bytes` takes ownership because `fips204` does; sealing a key that
    /// is still in use needs a borrowing form, so this rebuilds the same layout
    /// from a re-encoded copy of each component.
    pub fn to_bytes(&self) -> Vec<u8> {
        let ml_dsa_bytes = <MlDsaSk as SerDes>::into_bytes(self.ml_dsa.clone());
        let mut out = Vec::with_capacity(ml_dsa_bytes.as_ref().len() + 32);
        out.extend_from_slice(ml_dsa_bytes.as_ref());
        out.extend_from_slice(&self.ed25519.to_bytes());
        out
    }

    /// Serialize the signing key for storage.
    ///
    /// Format: `ml_dsa_87_sk (4896 B) ‖ ed25519_sk (32 B)` = 4928 B.
    ///
    /// Consumes `self` because `fips204`'s `SerDes::into_bytes` takes ownership.
    pub fn into_bytes(self) -> Vec<u8> {
        // HybridSigningKey implements Drop (ZeroizeOnDrop), so we can't
        // destructure by moving the fields out directly. Wrap in ManuallyDrop
        // to prevent that destructor from running, then read the fields out.
        let this = std::mem::ManuallyDrop::new(self);
        // SAFETY: `this` is ManuallyDrop and will not be dropped, so reading the
        // fields gives owned values without a double-free.
        let ml_dsa = unsafe { std::ptr::read(&this.ml_dsa) };
        let ed25519 = unsafe { std::ptr::read(&this.ed25519) };
        let ml_dsa_bytes = <MlDsaSk as SerDes>::into_bytes(ml_dsa);
        let ed_bytes = ed25519.to_bytes();
        let mut out = Vec::with_capacity(ml_dsa_bytes.as_ref().len() + 32);
        out.extend_from_slice(ml_dsa_bytes.as_ref());
        out.extend_from_slice(&ed_bytes);
        // ManuallyDrop suppressed Drop, so the moved-from key material still
        // sits in `this`. Wipe it explicitly so no secret lingers in memory
        // (the whole point of ZeroizeOnDrop on this type).
        unsafe {
            std::ptr::write_bytes(
                &this.ml_dsa as *const MlDsaSk as *mut u8,
                0,
                std::mem::size_of::<MlDsaSk>(),
            );
            std::ptr::write_bytes(
                &this.ed25519 as *const Ed25519Sk as *mut u8,
                0,
                std::mem::size_of::<Ed25519Sk>(),
            );
        }
        out
    }

    /// Reconstruct from bytes produced by [`HybridSigningKey::into_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < ML_DSA_SK_LEN + 32 {
            return Err(VelaError::SigningError(format!(
                "hybrid_sk too short: {} bytes (need {})",
                bytes.len(),
                ML_DSA_SK_LEN + 32
            )));
        }
        let ml_dsa_arr: [u8; ML_DSA_SK_LEN] = bytes[..ML_DSA_SK_LEN]
            .try_into()
            .expect("slice length checked above");
        let ml_dsa = MlDsaSk::try_from_bytes(ml_dsa_arr)
            .map_err(|e| VelaError::SigningError(format!("ML-DSA-87 sk decode failed: {e:?}")))?;
        let ed_arr: [u8; 32] = bytes[ML_DSA_SK_LEN..ML_DSA_SK_LEN + 32]
            .try_into()
            .expect("slice length checked above");
        let ed25519 = Ed25519Sk::from_bytes(&ed_arr);
        Ok(Self { ml_dsa, ed25519 })
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ML-DSA-87 key generation and signing allocate ~57 KB of polynomial arrays
    // on the stack (matrix A = k×ℓ×n coefficients at 4 B each).  The default
    // Rust test thread stack (1 MB) is too small in unoptimised debug builds.
    // Spawn each cryptographic test in an 8 MB thread.
    fn run_in_large_stack<F: FnOnce() + Send + 'static>(f: F) {
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(f)
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn sign_verify_roundtrip() {
        run_in_large_stack(|| {
            let (vk, sk) = generate_keypair().unwrap();
            let msg = b"device B public key bytes go here";
            let sig = sign(&sk, msg).unwrap();
            assert!(verify(&vk, msg, &sig).unwrap());
        });
    }

    #[test]
    fn wrong_message_fails() {
        run_in_large_stack(|| {
            let (vk, sk) = generate_keypair().unwrap();
            let sig = sign(&sk, b"correct message").unwrap();
            assert!(!verify(&vk, b"wrong message", &sig).unwrap());
        });
    }

    #[test]
    fn enrollment_result_message_is_grant_specific_and_domain_separated() {
        // A signature collected for one grant must not collect another's
        // result: that would let a device that legitimately enrolled once
        // replay its proof against an unrelated grant.
        assert_ne!(
            enrollment_result_message("grant-a"),
            enrollment_result_message("grant-b")
        );
        // And it must not be confusable with the other two things a device
        // signs under the same key.
        assert_ne!(
            enrollment_result_message("grant-a"),
            auth_message("grant-a", b"")
        );
        assert_ne!(
            enrollment_result_message("grant-a"),
            enrollment_message(b"grant-a", b"", b"")
        );
    }

    #[test]
    fn wrong_key_fails() {
        run_in_large_stack(|| {
            let (_, sk) = generate_keypair().unwrap();
            let (vk2, _) = generate_keypair().unwrap();
            let sig = sign(&sk, b"message").unwrap();
            assert!(!verify(&vk2, b"message", &sig).unwrap());
        });
    }

    #[test]
    fn verifying_key_serialisation_roundtrip() {
        run_in_large_stack(|| {
            let (vk, sk) = generate_keypair().unwrap();
            let bytes = vk.to_bytes();
            assert_eq!(bytes.len(), HYBRID_VK_LEN);
            let vk2 = HybridVerifyingKey::from_bytes(&bytes).unwrap();
            let msg = b"vk serialisation test";
            let sig = sign(&sk, msg).unwrap();
            assert!(verify(&vk, msg, &sig).unwrap());
            // Deserialised key must produce the same result as the original.
            assert!(verify(&vk2, msg, &sig).unwrap());
        });
    }

    #[test]
    fn signature_serialisation_roundtrip() {
        run_in_large_stack(|| {
            let (vk, sk) = generate_keypair().unwrap();
            let msg = b"roundtrip test";
            let sig = sign(&sk, msg).unwrap();
            let bytes = sig.to_bytes();
            assert_eq!(bytes.len(), HYBRID_SIG_LEN);
            let sig2 = HybridSignature::from_bytes(&bytes).unwrap();
            assert!(verify(&vk, msg, &sig2).unwrap());
        });
    }

    #[test]
    fn wire_lengths_are_correct() {
        assert_eq!(HYBRID_VK_LEN, 2624);
        assert_eq!(HYBRID_SIG_LEN, 4691);
    }
}
