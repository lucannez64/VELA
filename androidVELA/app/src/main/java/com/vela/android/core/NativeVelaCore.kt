package com.vela.android.core

import org.json.JSONObject
import java.util.Base64

object NativeVelaCore {
    private val loadFailure: Throwable? = runCatching {
        System.loadLibrary("vela_android_bridge")
    }.exceptionOrNull()
    private val loaded: Boolean = loadFailure == null

    fun richItems(request: JSONObject): JSONObject {
        val raw = callNative { nativeRichItemsJson(request.toString()) } ?: error(CoreMessages.localize("Update the native VELA bridge to edit richer items"))
        return JSONObject(raw).also { result -> result.optString("error").takeIf { it.isNotEmpty() }?.let { error(CoreMessages.localize(it)) } }
    }
    private external fun nativeRichItemsJson(request: String): String

    fun parseImport(request: JSONObject): JSONObject {
        val raw = callNative { nativeParseImportJson(request.toString()) } ?: error(CoreMessages.localize("Update the native VELA bridge to import vaults"))
        return JSONObject(raw).also { result -> result.optString("error").takeIf { it.isNotEmpty() }?.let { error(CoreMessages.localize(it)) } }
    }
    private external fun nativeParseImportJson(request: String): String

    fun isAvailable(): Boolean = loaded

    fun versionOrNull(): String? {
        return callNative { nativeVersion() }
    }

    fun planRecoveryPublication(
        accountMatches: Boolean,
        journalEpoch: Long,
        currentEpoch: Long,
        accountEpochActive: Boolean,
        splitIdPresent: Boolean,
        cloudSharePresent: Boolean,
        serverSharePresent: Boolean,
        serverStaged: Boolean,
        cloudCandidateDurable: Boolean,
        serverFinalized: Boolean,
        cloudActive: Boolean,
    ): String? = callNative {
        val request = JSONObject()
            .put("journal_present", true)
            .put("account_matches", accountMatches)
            .put("split_id_present", splitIdPresent)
            .put("cloud_share_present", cloudSharePresent)
            .put("server_share_present", serverSharePresent)
            .put("journal_epoch", journalEpoch)
            .put("current_epoch", currentEpoch)
            .put("account_epoch_active", accountEpochActive)
            .put("server_staged", serverStaged)
            .put("cloud_candidate_durable", cloudCandidateDurable)
            .put("server_finalized", serverFinalized)
            .put("cloud_active", cloudActive)
            .toString()
        val response = JSONObject(nativePlanRecoveryPublicationJson(request))
        response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
        response.getString("action")
    }

    // The RMS crosses JNI as a ByteArray, never as a base64 String: JVM strings
    // are immutable, may be interned, are never zeroized, and survive in heap
    // dumps and crash reports (audit C-1). Callers wipe their array with
    // `fill(0)`; the Rust side wipes its copy on drop.

    fun encryptVaultJson(rms: ByteArray, vaultJson: String): String? {
        return callNative {
            val request = JSONObject()
                .put("vault_json", vaultJson)
                .toString()
            val response = JSONObject(nativeEncryptVaultJson(rms, request))
            response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
            response.getString("ciphertext_b64")
        }
    }

    fun decryptVaultJson(rms: ByteArray, ciphertext: ByteArray): String? {
        return callNative {
            val request = JSONObject()
                .put("ciphertext_b64", Base64.getEncoder().encodeToString(ciphertext))
                .toString()
            val response = JSONObject(nativeDecryptVaultJson(rms, request))
            response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
            response.getString("vault_json")
        }
    }

    /// `lamportClock` is the revision this chunk is about to be stored under.
    /// It is sealed into the ciphertext, so the server cannot serve an older
    /// revision back as if it were current (audit C-2, rollout step 3). Pass the
    /// clock that will actually be sent with the upload, or the result will not
    /// decrypt.
    fun encryptVaultChunkJson(
        rms: ByteArray,
        chunkId: String,
        vaultJson: String,
        lamportClock: Long,
        keyEpoch: Long,
    ): String? {
        return callNative {
            val request = JSONObject()
                .put("chunk_id", chunkId)
                .put("vault_json", vaultJson)
                .put("lamport_clock", lamportClock)
                .put("key_epoch", keyEpoch)
                .toString()
            val response = JSONObject(nativeEncryptVaultChunkJson(rms, request))
            response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
            response.getString("ciphertext_b64")
        }
    }

    /// `lamportClock` is the revision the server claimed for this chunk. It is
    /// verified for ciphertexts sealed with associated data and ignored for the
    /// older unbound ones, so this reads both while the fleet upgrades
    /// (audit C-2, rollout step 2).
    ///
    /// Low-level decrypt only: this makes **no** rollback/epoch admission
    /// decision. Production sync must call [decryptAdmittedVaultChunkJson].
    fun decryptVaultChunkJson(
        rms: ByteArray,
        chunkId: String,
        ciphertext: ByteArray,
        lamportClock: Long = 0,
        keyEpoch: Long,
    ): String? {
        return callNative {
            val request = JSONObject()
                .put("chunk_id", chunkId)
                .put("ciphertext_b64", Base64.getEncoder().encodeToString(ciphertext))
                .put("lamport_clock", lamportClock)
                .put("key_epoch", keyEpoch)
                .toString()
            val response = JSONObject(nativeDecryptVaultChunkJson(rms, request))
            response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
            response.getString("vault_json")
        }
    }

    /// Production sync download. Rust authenticates the chunk, verifies the
    /// manifest epoch equals this device's authenticated epoch, and applies the
    /// verified rollback policy against [lastSeenLamport] before returning any
    /// plaintext. The request carries raw integers only — the AAD-binding fact
    /// is derived from the actual AEAD open in Rust, never from Kotlin.
    ///
    /// Returns the revision the verified policy actually admitted. Callers must
    /// record *that* clock, not the manifest entry they asked for: the two
    /// differ only if a bug lets the request and the opened blob disagree, and
    /// trusting the request would then baseline a revision nobody authenticated.
    fun decryptAdmittedVaultChunkJson(
        rms: ByteArray,
        chunkId: String,
        ciphertext: ByteArray,
        lamportClock: Long,
        keyEpoch: Long,
        localKeyEpoch: Long,
        lastSeenLamport: Long?,
    ): AdmittedChunk? {
        return try {
            callNative {
                val request = JSONObject()
                    .put("chunk_id", chunkId)
                    .put("ciphertext_b64", Base64.getEncoder().encodeToString(ciphertext))
                    .put("lamport_clock", lamportClock)
                    .put("key_epoch", keyEpoch)
                    .put("local_key_epoch", localKeyEpoch)
                    .apply { lastSeenLamport?.let { put("last_seen_lamport", it) } }
                    .toString()
                val response = JSONObject(nativeDecryptAdmittedVaultChunkJson(rms, request))
                response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
                AdmittedChunk(
                    vaultJson = response.getString("vault_json"),
                    lamportClock = response.getLong("lamport_clock"),
                )
            }
        } catch (e: Throwable) {
            // Surface the one legacy case with an actionable message. The Rust
            // bridge still refuses it (the gate is not weakened); this only
            // stops the production caller from reporting it as a generic
            // unreadable/rollback chunk.
            throw mapAdmittedChunkFailure(e)
        }
    }

    /** A chunk the Rust admission gate accepted, with the revision it admitted. */
    data class AdmittedChunk(val vaultJson: String, val lamportClock: Long)

    /// Short out-of-band verification code for an enrollment code string.
    /// Compute this right after scanning/pasting an enrollment code and show
    /// it to the user to confirm against the enrolling device's screen
    /// *before* calling into the enrollment flow — neither device can
    /// otherwise establish trust in who actually produced the code.
    fun enrollmentVerificationCode(code: String): String? {
        return callNative { nativeEnrollmentVerificationCode(code) }
    }




    fun decryptRmsCapsule(transferKeyB64: String, capsuleB64: String): ByteArray? {
        return callNative {
            val request = JSONObject()
                .put("transfer_key_b64", transferKeyB64)
                .put("capsule_b64", capsuleB64)
                .toString()
            // The RMS comes back through this array, not through the JSON: a
            // base64 String would be another un-zeroizable copy (audit C-1).
            val rms = ByteArray(32)
            val response = JSONObject(nativeDecryptRmsCapsuleJson(request, rms))
            response.optString("error").takeIf { it.isNotBlank() }?.let {
                rms.fill(0)
                error(CoreMessages.localize(it))
            }
            rms
        }
    }

    fun decryptEnrollmentPackage(packageKey: ByteArray, ciphertext: ByteArray): String? {
        return callNative {
            val request = JSONObject()
                .put("key_b64", Base64.getEncoder().encodeToString(packageKey))
                .put("ciphertext_b64", Base64.getEncoder().encodeToString(ciphertext))
                .toString()
            val response = JSONObject(nativeDecryptEnrollmentPackageJson(request))
            response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
            response.getString("plaintext")
        }
    }

    /// The per-chunk vault keys a read-write web session is granted, as
    /// `chunk_id → base64(32-byte key)`. The browser gets these instead of the
    /// RMS, so a leaked capsule yields vault chunks only — no identity, share,
    /// audit or recovery key can be derived from it (audit D-2).
    fun webSessionChunkKeys(rms: ByteArray): Map<String, String>? {
        return callNative {
            val response = JSONObject(nativeWebSessionChunkKeysJson(rms, "{}"))
            response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
            val keys = response.getJSONObject("chunk_keys")
            keys.keys().asSequence().associateWith { keys.getString(it) }
        }
    }

    // ── Device identity handles (audit C-1) ──────────────────────────────────
    //
    // The signing key and the share decapsulation key never cross this boundary.
    // Callers get a handle plus an opaque sealed blob to persist, and ask the
    // native side to sign or to open a share. The seal key travels as a
    // ByteArray so both sides can wipe it, unlike a String.

    data class IdentityHandle(
        val handle: Long,
        val hybridEkB64: String,
        val hybridVkB64: String,
        val shareEkB64: String,
        val sealedB64: String
    )

    private fun parseHandle(json: String): IdentityHandle {
        val response = JSONObject(json)
        response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
        return IdentityHandle(
            handle = response.getLong("handle"),
            hybridEkB64 = response.getString("hybrid_ek_b64"),
            hybridVkB64 = response.getString("hybrid_vk_b64"),
            shareEkB64 = response.getString("share_ek_b64"),
            sealedB64 = response.getString("sealed_b64")
        )
    }

    /// Generate a fresh device identity. The private halves stay native.
    fun identityCreate(sealKey: ByteArray): IdentityHandle? = callNative {
        parseHandle(nativeIdentityCreateJson(sealKey, "{}"))
    }

    /// Adopt existing key material — migrating a device that stored its keys in
    /// the clear, or enrolling from a code that carries the signing key.
    fun identityImport(
        sealKey: ByteArray,
        hybridSkB64: String,
        shareDkB64: String = "",
        hybridEkB64: String = ""
    ): IdentityHandle? = callNative {
        val request = JSONObject()
            .put("hybrid_sk_b64", hybridSkB64)
            .put("share_dk_b64", shareDkB64)
            .put("hybrid_ek_b64", hybridEkB64)
            .toString()
        parseHandle(nativeIdentityImportJson(sealKey, request))
    }

    /// Reopen a persisted identity.
    fun identityOpen(sealKey: ByteArray, sealedB64: String): IdentityHandle? = callNative {
        val request = JSONObject().put("sealed_b64", sealedB64).toString()
        parseHandle(nativeIdentityOpenJson(sealKey, request))
    }

    /// Sign a server auth challenge with the held signing key.
    fun identitySign(handle: Long, deviceId: String, challengeB64: String): String? = callNative {
        val request = JSONObject()
            .put("handle", handle)
            .put("device_id", deviceId)
            .put("challenge_b64", challengeB64)
            .toString()
        val response = JSONObject(nativeIdentitySignJson(request))
        response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
        response.getString("signature")
    }

    /// Sign a share-key binding with the identity held under [handle] (M19).
    fun identitySignShareEkBinding(handle: Long, shareEkB64: String, signedAt: String): String? =
        callNative {
            val request = JSONObject()
                .put("handle", handle)
                .put("share_ek_b64", shareEkB64)
                .put("signed_at", signedAt)
                .toString()
            val response = JSONObject(nativeIdentitySignShareEkJson(request))
            response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
            response.getString("signature")
        }

    /// This device's own enrollment fingerprint (v3, audit P-1).
    ///
    /// Takes only the handle, and that is the point: the value shown to the
    /// user is derived from the key this device holds, so there is no way for
    /// the app to display a fingerprint that arrived over the network. If it
    /// could, the user would be comparing two devices' agreement about a number
    /// rather than about a key.
    fun identityEnrollmentFingerprint(handle: Long): String? = callNative {
        val request = JSONObject().put("handle", handle).toString()
        val response = JSONObject(nativeIdentityEnrollmentFingerprintJson(request))
        response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
        response.getString("fingerprint")
    }

    /// Sign a grant id, to collect the outcome of this device's own enrollment.
    /// Stands in for a session — the device_id it asks for is what a session
    /// would need.
    fun identitySignEnrollmentResult(handle: Long, grantId: String): String? = callNative {
        val request = JSONObject()
            .put("handle", handle)
            .put("grant_id", grantId)
            .toString()
        val response = JSONObject(nativeIdentitySignEnrollmentResultJson(request))
        response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
        response.getString("signature")
    }

    /// Open the RMS capsule the enrolling device sealed to this device's key.
    /// Returns the raw 32-byte root master secret.
    fun identityOpenEnrollmentCapsule(handle: Long, capsuleB64: String): ByteArray? = callNative {
        val request = JSONObject()
            .put("handle", handle)
            .put("capsule_b64", capsuleB64)
            .toString()
        val response = JSONObject(nativeIdentityOpenEnrollmentCapsuleJson(request))
        response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
        Base64.getDecoder().decode(response.getString("rms_b64"))
    }

    /// Open a capsule sealed to this device's share key.
    fun identityOpenShare(handle: Long, capsuleB64: String): String? = callNative {
        val request = JSONObject()
            .put("handle", handle)
            .put("capsule_b64", capsuleB64)
            .toString()
        val response = JSONObject(nativeIdentityOpenShareJson(request))
        response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
        response.getString("item_json")
    }

    /// Sign and seal a shared item for one recipient (share envelope v2).
    /// The signing key stays native; the envelope names this device's key.
    fun identitySealSignedShare(
        handle: Long,
        senderUserId: String,
        senderDeviceId: String,
        recipientUserId: String,
        recipientShareEkB64: String,
        lineageId: String,
        revision: Long,
        itemJson: String,
    ): String? = callNative {
        val request = JSONObject()
            .put("handle", handle)
            .put("sender_user_id", senderUserId)
            .put("sender_device_id", senderDeviceId)
            .put("recipient_user_id", recipientUserId)
            .put("recipient_share_ek_b64", recipientShareEkB64)
            .put("lineage_id", lineageId)
            .put("revision", revision)
            .put("item_json", itemJson)
            .toString()
        val response = JSONObject(nativeIdentitySealSignedShareJson(request))
        response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
        response.getString("capsule_b64")
    }

    /// Open a received share envelope, verify its signature and recipient
    /// binding, and run the verified admission policy. Throws when the share
    /// is rejected (unsigned, forged, misaddressed, or not newer than [pin]).
    fun identityAdmitShare(
        handle: Long,
        capsuleB64: String,
        recipientUserId: String,
        attributedSenderUserId: String,
        pin: SharePin? = null,
    ): AdmittedShare? = callNative {
        val request = JSONObject()
            .put("handle", handle)
            .put("capsule_b64", capsuleB64)
            .put("recipient_user_id", recipientUserId)
            .put("attributed_sender_user_id", attributedSenderUserId)
        pin?.let { request.put("pin", it.toJson()) }
        val response = JSONObject(nativeIdentityAdmitShareJson(request.toString()))
        response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
        AdmittedShare(
            itemJson = response.getString("item_json"),
            firstContact = response.getBoolean("first_contact"),
            pin = SharePin.fromJson(response.getJSONObject("pin")),
            senderFingerprint = response.getString("sender_fingerprint"),
        )
    }

    /// Replace the share keypair; returns the new public half and sealed blob.
    fun identityRotateShareKey(sealKey: ByteArray, handle: Long): Pair<String, String>? = callNative {
        val request = JSONObject().put("handle", handle).toString()
        val response = JSONObject(nativeIdentityRotateShareKeyJson(sealKey, request))
        response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
        response.getString("share_ek_b64") to response.getString("sealed_b64")
    }

    /// Drop a handle, wiping its keys. Called on lock/sign-out.
    fun identityForget(handle: Long) {
        callNative { nativeIdentityForgetJson(JSONObject().put("handle", handle).toString()) }
    }

    fun identityForgetAll() {
        callNative { nativeIdentityForgetAllJson("{}") }
    }

    /// Seal `itemJson` for a recipient using their share public key (base64, 1600 B).
    /// Returns base64 capsule on success, null on error.
    fun sealShare(recipientShareEkB64: String, itemJson: String): String? {
        return callNative {
            val request = JSONObject()
                .put("recipient_share_ek_b64", recipientShareEkB64)
                .put("item_json", itemJson)
                .toString()
            val response = JSONObject(nativeSealShareJson(request))
            response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
            response.getString("capsule_b64")
        }
    }


    /// Split the RMS into an [n]-share, [threshold]-of-[n] Shamir scheme
    /// (SPEC.md §4.3: recovery uses a 2-of-3 split). Returns each share
    /// base64-encoded, in order — the caller delivers each to its own
    /// channel (cloud backup, server, trusted contact).
    fun splitRecovery(rms: ByteArray, threshold: Int, n: Int): List<String>? {
        return callNative {
            val request = JSONObject()
                .put("threshold", threshold)
                .put("n", n)
                .toString()
            val response = JSONObject(nativeSplitRecoveryJson(rms, request))
            response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
            val shares = response.getJSONArray("shares_b64")
            (0 until shares.length()).map { shares.getString(it) }
        }
    }

    /// Reconstruct the RMS from any `threshold` of the base64 shares produced
    /// by [splitRecovery] (e.g. Share 1 from cloud backup + Share 2 released
    /// by the server after a WebAuthn-gated `/recovery/recover` call).
    fun combineRecovery(sharesB64: List<String>): ByteArray? {
        return callNative {
            val request = JSONObject()
                .put("shares_b64", org.json.JSONArray(sharesB64))
                .toString()
            val rms = ByteArray(32)
            val response = JSONObject(nativeCombineRecoveryJson(request, rms))
            response.optString("error").takeIf { it.isNotBlank() }?.let {
                rms.fill(0)
                error(CoreMessages.localize(it))
            }
            rms
        }
    }

    fun combinePairRecovery(
        requestedUserId: String,
        firstShareB64: String,
        firstChannel: String,
        firstAccountId: String,
        firstKeyEpoch: Long,
        firstSplitId: String?,
        secondShareB64: String,
        secondChannel: String,
        secondAccountId: String,
        secondKeyEpoch: Long,
        secondSplitId: String?,
        secondRecipientBound: Boolean
    ): ByteArray? {
        return callNative {
            val request = JSONObject()
                .put("shares_b64", org.json.JSONArray(listOf(firstShareB64, secondShareB64)))
                .put("requested_user_id", requestedUserId)
                .put(
                    "bound_shares",
                    org.json.JSONArray(
                        listOf(
                            JSONObject()
                                .put("share_b64", firstShareB64)
                                .put("channel", firstChannel)
                                .put("account_id", firstAccountId)
                                .put("key_epoch", firstKeyEpoch)
                                .put("split_id", firstSplitId ?: JSONObject.NULL),
                            JSONObject()
                                .put("share_b64", secondShareB64)
                                .put("channel", secondChannel)
                                .put("account_id", secondAccountId)
                                .put("key_epoch", secondKeyEpoch)
                                .put("split_id", secondSplitId ?: JSONObject.NULL)
                                .put("recipient_bound", secondRecipientBound),
                        )
                    )
                )
                .toString()
            val rms = ByteArray(32)
            val response = JSONObject(nativeCombineRecoveryJson(request, rms))
            response.optString("error").takeIf { it.isNotBlank() }?.let {
                rms.fill(0)
                error(CoreMessages.localize(it))
            }
            rms
        }
    }

    /** Blind RMS-possession commitment staged with the server share (M18). */
    fun rmsPossessionHash(rms: ByteArray): String? {
        return callNative {
            val response = JSONObject(nativeRmsPossessionHashJson(rms))
            response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
            response.getString("hash_b64")
        }
    }

    // ── Passkey provider primitives (security/passkey-android-provider-adr.md)
    //
    // Stateless WebAuthn primitives the Kotlin ceremony composes against keys
    // stored in the sealed vault. The byte layouts mirror the desktop core's
    // passkey.rs; the scalar crosses here as one call's input and is used and
    // dropped natively — nothing caches it.

    /** Fresh credential keypair + opaque credential ID, for a new registration. */
    data class PasskeyKey(
        val credentialIdB64: String,
        val scalarB64: String,
        val cosePublicKeyB64: String,
        val spkiDerB64: String,
    )

    fun passkeyKeygen(acceptedAlgorithms: List<Int>): PasskeyKey? {
        return callNative {
            val request = JSONObject()
                .put("algorithms", org.json.JSONArray(acceptedAlgorithms))
                .toString()
            val response = JSONObject(nativePasskeyKeygenJson(request))
            response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
            PasskeyKey(
                credentialIdB64 = response.getString("credential_id_b64"),
                scalarB64 = response.getString("scalar_b64"),
                cosePublicKeyB64 = response.getString("cose_public_key_b64"),
                spkiDerB64 = response.getString("public_key_spki_der_b64"),
            )
        }
    }

    fun passkeyAuthenticatorData(
        rpId: String,
        flags: Int,
        signCount: Int,
        credentialIdB64: String? = null,
        cosePublicKeyB64: String? = null,
    ): String? {
        return callNative {
            val request = JSONObject()
                .put("rp_id", rpId)
                .put("flags", flags)
                .put("sign_count", signCount)
                .put("credential_id_b64", credentialIdB64 ?: "")
                .put("cose_public_key_b64", cosePublicKeyB64 ?: "")
                .toString()
            val response = JSONObject(nativePasskeyAuthDataJson(request))
            response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
            // Already base64url from the bridge — handed through untouched, so
            // it can be fed straight back into the attestation request.
            response.getString("authenticator_data_b64")
        }
    }

    fun passkeyAttestationObject(authenticatorDataB64: String): ByteArray? {
        return callNative {
            val request = JSONObject()
                .put("authenticator_data_b64", authenticatorDataB64)
                .toString()
            val response = JSONObject(nativePasskeyAttestationObjectJson(request))
            response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
            Base64.getUrlDecoder().decode(response.getString("attestation_object_b64"))
        }
    }

    fun passkeySign(scalarB64: String, message: ByteArray): ByteArray? {
        return callNative {
            val request = JSONObject()
                .put("scalar_b64", scalarB64)
                // Base64url, unpadded: the bridge decodes with the URL-safe
                // alphabet and rejects standard-alphabet/padded input.
                .put("message_b64", Base64.getUrlEncoder().withoutPadding().encodeToString(message))
                .toString()
            val response = JSONObject(nativePasskeySignJson(request))
            response.optString("error").takeIf { it.isNotBlank() }?.let { error(CoreMessages.localize(it)) }
            Base64.getUrlDecoder().decode(response.getString("signature_der_b64"))
        }
    }

    private inline fun <T> callNative(block: () -> T): T? {
        if (!loaded) return null
        return runCatching(block).getOrElse { error(CoreMessages.localize("Native VELA bridge call failed: ${it.message}")) }
    }

    private external fun nativeVersion(): String
    private external fun nativeEnrollmentVerificationCode(code: String): String
    private external fun nativeEncryptVaultJson(rms: ByteArray, requestJson: String): String
    private external fun nativeDecryptVaultJson(rms: ByteArray, requestJson: String): String
    private external fun nativeEncryptVaultChunkJson(rms: ByteArray, requestJson: String): String
    private external fun nativeDecryptVaultChunkJson(rms: ByteArray, requestJson: String): String
    private external fun nativeDecryptAdmittedVaultChunkJson(rms: ByteArray, requestJson: String): String
    private external fun nativeDecryptRmsCapsuleJson(requestJson: String, rmsOut: ByteArray): String
    private external fun nativeDecryptEnrollmentPackageJson(requestJson: String): String
    private external fun nativeWebSessionChunkKeysJson(rms: ByteArray, requestJson: String): String
    private external fun nativeIdentityCreateJson(sealKey: ByteArray, requestJson: String): String
    private external fun nativeIdentityImportJson(sealKey: ByteArray, requestJson: String): String
    private external fun nativeIdentityOpenJson(sealKey: ByteArray, requestJson: String): String
    private external fun nativeIdentityRotateShareKeyJson(sealKey: ByteArray, requestJson: String): String
    private external fun nativeIdentitySignJson(requestJson: String): String
    private external fun nativeIdentitySignShareEkJson(requestJson: String): String
    private external fun nativeIdentityOpenShareJson(requestJson: String): String
    private external fun nativeIdentitySealSignedShareJson(requestJson: String): String
    private external fun nativeIdentityAdmitShareJson(requestJson: String): String
    private external fun nativeIdentityEnrollmentFingerprintJson(requestJson: String): String
    private external fun nativeIdentitySignEnrollmentResultJson(requestJson: String): String
    private external fun nativeIdentityOpenEnrollmentCapsuleJson(requestJson: String): String
    private external fun nativeIdentityForgetJson(requestJson: String): String
    private external fun nativeIdentityForgetAllJson(requestJson: String): String
    private external fun nativeSealShareJson(requestJson: String): String
    private external fun nativeSplitRecoveryJson(rms: ByteArray, requestJson: String): String
    private external fun nativeCombineRecoveryJson(requestJson: String, rmsOut: ByteArray): String
    private external fun nativeRmsPossessionHashJson(rms: ByteArray): String
    private external fun nativePlanRecoveryPublicationJson(requestJson: String): String
    private external fun nativePasskeyKeygenJson(requestJson: String): String
    private external fun nativePasskeyAuthDataJson(requestJson: String): String
    private external fun nativePasskeyAttestationObjectJson(requestJson: String): String
    private external fun nativePasskeySignJson(requestJson: String): String
}

/// What a recipient remembers about an accepted share (share envelope v2).
data class SharePin(
    val senderUserId: String,
    val senderVkB64: String,
    val lineageId: String,
    val revision: Long,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("sender_user_id", senderUserId)
        .put("sender_vk_b64", senderVkB64)
        .put("lineage_id", lineageId)
        .put("revision", revision)

    companion object {
        fun fromJson(json: JSONObject) = SharePin(
            senderUserId = json.getString("sender_user_id"),
            senderVkB64 = json.getString("sender_vk_b64"),
            lineageId = json.getString("lineage_id"),
            revision = json.getLong("revision"),
        )
    }
}

data class AdmittedShare(
    val itemJson: String,
    val firstContact: Boolean,
    val pin: SharePin,
    val senderFingerprint: String,
)

/**
 * The server supplied a pre-C-2 unsealed chunk. Admission is deliberately
 * refused because that ciphertext binds neither the chunk id nor the clock, so
 * no rollback decision about it would mean anything. This is distinct from a
 * generic decrypt/rollback refusal: the user needs the explicit migration path
 * (re-seal on a trusted client), not a "sync again" retry.
 */
class VaultChunkNeedsMigrationException(message: String) : IllegalStateException(message)

/**
 * Map the native bridge's generic failure into the actionable legacy-migration
 * error when that is what Rust refused. Exact text match is intentional: the
 * Rust bridge is the authority that made the decision and this code must not
 * infer it from the ciphertext shape (and must not weaken the gate). Keep in
 * sync with `open_admitted_fleet_chunk` in the Android bridge.
 */
internal fun mapAdmittedChunkFailure(cause: Throwable): Throwable {
    val detail = cause.message.orEmpty()
    if (!detail.contains(LEGACY_UNSEALED_REFUSAL_MARKER)) return cause
    return VaultChunkNeedsMigrationException(
        "The server returned a legacy unsealed vault chunk, which binds neither its chunk " +
            "id nor its revision. VELA cannot apply rollback protection to it and refuses " +
            "to admit it. Re-seal the vault through the explicit migration path on a " +
            "trusted client before syncing."
    )
}

private const val LEGACY_UNSEALED_REFUSAL_MARKER =
    "legacy unsealed chunk ciphertext cannot be admitted"
