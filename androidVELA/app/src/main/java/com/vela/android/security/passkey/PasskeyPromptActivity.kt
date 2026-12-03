package com.vela.android.security.passkey

import com.vela.android.core.AppLanguage
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.collectAsState
import com.vela.android.ui.components.CredentialConfirmation
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.ProviderCreateCredentialRequest
import androidx.credentials.provider.ProviderGetCredentialRequest
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.vela.android.MainActivity
import com.vela.android.R
import com.vela.android.core.VelaRepositories
import com.vela.android.core.VaultItem
import com.vela.android.ui.theme.VelaTheme
import java.time.Instant
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * The screen between a WebAuthn request and a signature — the Android
 * counterpart of the desktop provider's presence prompt.
 *
 * Everything the platform's invariant machinery cannot see happens here, so
 * the rules are strict:
 *
 * - One ceremony per approval: the ceremony runs exactly once per "Approve",
 *   and there is no code path that runs it without this screen having been
 *   shown and confirmed.
 * - `UV` is set only when a real biometric/PIN verification succeeded here,
 *   never because the relying party asked for it. A request that *requires*
 *   verification is refused if the device cannot provide it; a `"preferred"`
 *   request (WebAuthn's default) tries verification and falls back to
 *   presence-only, because Android platform passkeys are device-lock backed
 *   and relying parties check the flag server-side.
 * - The origin in `clientDataJSON` comes from the platform (privileged
 *   browser) or from the calling app's own signing certificate — never from
 *   anything the request could have chosen for itself. A privileged browser
 *   not on the shipped allowlist is refused, not downgraded.
 * - A second concurrent ceremony is refused (`ERROR_BUSY` semantics), like
 *   the Windows provider.
 */
class PasskeyPromptActivity : FragmentActivity() {

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(AppLanguage.wrap(newBase))
    }

    private var stage by mutableStateOf(Stage.Confirm)
    private var errorText by mutableStateOf<String?>(null)

    internal enum class Stage { Confirm, Verifying, Working, Done }

    /** The parsed ceremony, or null when the launch extras were not usable. */
    private val ceremony: Ceremony? by lazy { parseIntent(intent) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (!VelaRepositories.security.session.value.unlocked) {
            showLockedDialog()
            return
        }
        if (ceremony == null) {
            finish()
            return
        }

        setContent {
            val themeSetting by VelaRepositories.theme.theme.collectAsState()
            VelaTheme(themeSetting) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    when (val shown = ceremony) {
                        is Ceremony.Get -> CeremonyScreen(
                            title = stringResource(R.string.passkey_sign_in_title),
                            detail = shown.originSummary ?: stringResource(R.string.passkey_origin_app_on_device),
                            rpId = shown.options.rpId,
                            account = shown.accountName,
                            approveLabel = stringResource(R.string.passkey_sign_in_action),
                            stage = stage,
                            errorText = errorText,
                            onApprove = ::beginApprove,
                            onCancel = ::cancel,
                        )
                        is Ceremony.Create -> CeremonyScreen(
                            title = stringResource(R.string.passkey_create_title),
                            detail = shown.originSummary ?: stringResource(R.string.passkey_origin_app_on_device),
                            rpId = shown.options.rpId,
                            account = shown.options.userName.ifEmpty { shown.options.rpId },
                            approveLabel = stringResource(R.string.passkey_create_action),
                            stage = stage,
                            errorText = errorText,
                            onApprove = ::beginApprove,
                            onCancel = ::cancel,
                        )
                        null -> {}
                    }
                }
            }
        }
    }

    private fun showLockedDialog() {
        setContent {
            val themeSetting by VelaRepositories.theme.theme.collectAsState()
            VelaTheme(themeSetting) {
                CredentialConfirmation(
                    title = stringResource(R.string.passkey_locked_title),
                    relyingParty = stringResource(R.string.passkey_locked_relying_party),
                    account = "",
                    detail = stringResource(R.string.passkey_locked_detail),
                    approveLabel = stringResource(R.string.passkey_open_vela),
                    onApprove = { startActivity(Intent(this, MainActivity::class.java)); finish() },
                    onCancel = { finish() }
                )
            }
        }
    }

    // ── Approval: presence, then verification, then exactly one ceremony ─────

    private fun beginApprove() {
        val shown = ceremony ?: return
        if (stage != Stage.Confirm) return
        errorText = null

        if (shown.preferUserVerification) {
            // "required" refuses when the device cannot verify; "preferred"
            // (WebAuthn's default, and what Android platform passkeys do)
            // falls back to presence-only when it cannot.
            runBiometricVerification(required = shown.requireUserVerification) { verified ->
                runCeremony(shown, verified)
            }
        } else {
            // "discouraged": a tap on this screen. No UV flag.
            runCeremony(shown, verified = false)
        }
    }

    private fun runBiometricVerification(required: Boolean, onVerified: (Boolean) -> Unit) {
        val manager = BiometricManager.from(this)
        val authenticators = BiometricManager.Authenticators.BIOMETRIC_WEAK or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL
        if (manager.canAuthenticate(authenticators) !=
            BiometricManager.BIOMETRIC_SUCCESS
        ) {
            if (required) {
                errorText = getString(R.string.passkey_error_uv_unsupported)
            } else {
                // "preferred": presence-only is permitted, so proceed without UV.
                onVerified(false)
            }
            return
        }
        stage = Stage.Verifying
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    onVerified(true)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    stage = Stage.Confirm
                    if (errorCode != BiometricPrompt.ERROR_USER_CANCELED &&
                        errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON
                    ) {
                        errorText = getString(R.string.passkey_error_verification_failed, errString)
                    }
                }
            },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(getString(R.string.passkey_verify_title))
            .setAllowedAuthenticators(authenticators)
            .build()
        prompt.authenticate(info)
    }

    private fun runCeremony(shown: Ceremony, verified: Boolean) {
        stage = Stage.Working
        lifecycleScope.launch(Dispatchers.Default) {
            val result = runCatching { shown.run(verified) }
                .onFailure { failure ->
                    runOnUiThread {
                        stage = Stage.Confirm
                        errorText = failure.message ?: getString(R.string.passkey_error_ceremony_incomplete)
                    }
                    null
                }
                .getOrNull() ?: return@launch

            runOnUiThread {
                val outcome = Intent()
                when (shown) {
                    is Ceremony.Get -> PendingIntentHandler.setGetCredentialResponse(
                        outcome,
                        GetCredentialResponse(PublicKeyCredential(result.responseJson)),
                    )
                    is Ceremony.Create -> PendingIntentHandler.setCreateCredentialResponse(
                        outcome,
                        CreatePublicKeyCredentialResponse(result.responseJson),
                    )
                }
                setResult(RESULT_OK, outcome)
                stage = Stage.Done
                finish()
            }
        }
    }

    private fun cancel() {
        setResult(RESULT_CANCELED)
        finish()
    }

    // ── Request parsing ──────────────────────────────────────────────────────

    private sealed class Ceremony {
        abstract val originSummary: String?
        abstract val requireUserVerification: Boolean
        abstract val preferUserVerification: Boolean

        /** Runs the ceremony. Call at most once per approval. */
        abstract fun run(verified: Boolean): CeremonyResult

        data class Get(
            val options: WebAuthnJson.RequestOptions,
            val item: VaultItem.Passkey,
            val accountName: String,
            val origin: String?,
            val clientDataHash: ByteArray?,
        ) : Ceremony() {
            override val originSummary: String?
                get() = origin
            override val requireUserVerification: Boolean
                get() = options.requireUserVerification
            override val preferUserVerification: Boolean
                get() = options.preferUserVerification

            override fun run(verified: Boolean): CeremonyResult {
                val result = PasskeyAuthenticator.getAssertion(
                    item, options, origin, verified, clientDataHash
                )
                // Persist the counter only after the assertion was minted — a
                // counter that fails to persist is a future "cloned
                // authenticator" warning, not a refused login (desktop parity).
                VelaRepositories.vault.updateItem(
                    item.copy(
                        signCount = result.nextSignCount,
                        meta = item.meta.copy(updatedAt = Instant.now()),
                    )
                )
                return CeremonyResult(result.responseJson)
            }
        }

        data class Create(
            val options: WebAuthnJson.CreationOptions,
            val origin: String?,
            val clientDataHash: ByteArray?,
        ) : Ceremony() {
            override val originSummary: String?
                get() = origin
            override val requireUserVerification: Boolean
                get() = options.requireUserVerification
            override val preferUserVerification: Boolean
                get() = options.preferUserVerification

            override fun run(verified: Boolean): CeremonyResult {
                val registration = PasskeyAuthenticator.makeCredential(
                    options, origin, verified, clientDataHash
                )
                VelaRepositories.vault.addItem(registration.item)
                return CeremonyResult(registration.responseJson)
            }
        }
    }

    private data class CeremonyResult(val responseJson: String)

    private fun parseIntent(launched: Intent?): Ceremony? {
        if (launched == null) return null
        val get = runCatching {
            PendingIntentHandler.retrieveProviderGetCredentialRequest(launched)
        }.getOrNull()
        if (get != null) return parseGet(get)

        val create = runCatching {
            PendingIntentHandler.retrieveProviderCreateCredentialRequest(launched)
        }.getOrNull()
        if (create != null) return parseCreate(create)
        return null
    }

    private fun parseGet(request: ProviderGetCredentialRequest): Ceremony.Get? {
        val option = request.credentialOptions
            .filterIsInstance<GetPublicKeyCredentialOption>()
            .firstOrNull() ?: return null
        val options = WebAuthnJson.parseRequestOptions(option.requestJson) ?: return null
        val origin = resolveOrigin(request.callingAppInfo)

        val passkeys = VelaRepositories.vault.items.value
            .filterIsInstance<VaultItem.Passkey>()
            .filter { it.privateKey.isNotEmpty() }
        val chosen = WebAuthnJson.selectCredential(
            passkeys,
            rpIdOf = { it.rpId },
            credentialIdOf = { it.credentialId },
            rpId = options.rpId,
            allowCredentialIds = options.allowCredentialIds,
        ) ?: return null

        return Ceremony.Get(
            options = options,
            item = chosen,
            accountName = chosen.userName.ifEmpty {
                chosen.userDisplayName.ifEmpty { options.rpId }
            },
            origin = origin,
            clientDataHash = option.clientDataHash,
        )
    }

    private fun parseCreate(request: ProviderCreateCredentialRequest): Ceremony.Create? {
        val option = request.callingRequest as? CreatePublicKeyCredentialRequest ?: return null
        val options = WebAuthnJson.parseCreationOptions(option.requestJson) ?: return null

        // excludeCredentials exists so a relying party can stop a second
        // credential being minted for an account that already has one.
        val existing = VelaRepositories.vault.items.value
            .filterIsInstance<VaultItem.Passkey>()
            .map { it.credentialId }
            .toSet()
        if (options.excludedCredentialIds.any { it in existing }) {
            errorText = getString(R.string.passkey_error_already_exists)
            return null
        }

        // A browser puts the site origin on the request itself; an app falls
        // back to the signing-certificate origin.
        val declaredOrigin = runCatching { option.origin }.getOrNull()
        val origin = declaredOrigin.takeIf { !it.isNullOrBlank() }
            ?: resolveOrigin(request.callingAppInfo)

        return Ceremony.Create(
            options = options,
            origin = origin,
            clientDataHash = option.clientDataHash,
        )
    }

    /**
     * Where the request came from, as far as this device can honestly know.
     *
     * - A privileged browser (on the shipped allowlist) passes the site origin
     *   through the platform; [CallingAppInfo.getOrigin] returns it only when
     *   the caller's package *and* signing certificate are on the list, and
     *   throws otherwise — which is a refusal, never a downgrade.
     * - Anything else is an app speaking for itself, so the WebAuthn
     *   same-device app origin applies: its own signing certificate.
     * - `CallingAppInfo.signingInfo` needs API 28; below that we cannot vouch
     *   for any origin, so we return none and the request is refused.
     */
    private fun resolveOrigin(info: CallingAppInfo?): String? {
        if (info == null) return null
        if (info.isOriginPopulated()) {
            val allowlist = PrivilegedAllowlists.merge(
                PRIVILEGED_ALLOWLIST_ASSETS.map { asset ->
                    runCatching { assets.open(asset).bufferedReader().use { it.readText() } }.getOrNull()
                }.filterNotNull(),
            ) ?: return null
            return runCatching { info.getOrigin(allowlist) }.getOrNull()
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return null
        val certificate = runCatching {
            info.signingInfo.apkContentsSigners.lastOrNull()?.toByteArray()
        }.getOrNull() ?: return null
        return "android:apk-key-hash:" +
            WebAuthnJson.b64urlEncode(WebAuthnJson.sha256(certificate))
    }

    private companion object {
        /** Sources of "may speak for an origin", merged for
         * [CallingAppInfo.getOrigin] by [PrivilegedAllowlists.merge]: Google's
         * published list verbatim, the community forks (IronFox, Cromite,
         * Iceraven, …) Google does not carry, and the browsers verified by
         * hand — the same union the autofill side trusts; see
         * [com.vela.android.autofill.BrowserAllowlist] for the curation
         * policy. A browser declaring an origin but missing from all three is
         * refused, not downgraded.
         */
        val PRIVILEGED_ALLOWLIST_ASSETS = listOf(
            "privileged_browsers_google.json",
            "privileged_browsers_community.json",
            "privileged_browsers_vela.json",
        )
    }
}

@Composable
private fun CeremonyScreen(
    title: String,
    detail: String,
    rpId: String,
    account: String,
    approveLabel: String,
    stage: PasskeyPromptActivity.Stage,
    errorText: String?,
    onApprove: () -> Unit,
    onCancel: () -> Unit,
) {
    CredentialConfirmation(
        title = title, relyingParty = rpId, account = account,
        detail = stringResource(R.string.passkey_requested_by, detail),
        error = errorText,
        busy = stage == PasskeyPromptActivity.Stage.Verifying || stage == PasskeyPromptActivity.Stage.Working,
        approveEnabled = stage == PasskeyPromptActivity.Stage.Confirm,
        showActions = stage != PasskeyPromptActivity.Stage.Working && stage != PasskeyPromptActivity.Stage.Done,
        approveLabel = approveLabel,
        onApprove = onApprove, onCancel = onCancel
    )
}
