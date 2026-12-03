package com.vela.android

import com.vela.android.core.AppLanguage
import android.content.Context
import android.content.Intent
import android.content.IntentSender
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.util.Log
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import androidx.activity.compose.setContent
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.toArgb
import androidx.core.content.ContextCompat
import androidx.core.view.WindowCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.vela.android.autofill.AutofillDatasetBuilder
import com.vela.android.autofill.AutofillFieldSet
import com.vela.android.autofill.AutofillUnlockTokens
import com.vela.android.core.VelaRepositories
import com.vela.android.core.SharedCore
import com.vela.android.security.WebAuthnCeremony
import com.vela.android.sync.VaultEventStream
import com.vela.android.ui.navigation.VelaNavHost
import com.vela.android.ui.theme.LocalVelaPalette
import com.vela.android.ui.theme.VelaTheme
import com.google.zxing.integration.android.IntentIntegrator
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.suspendCancellableCoroutine
import java.util.Arrays
import javax.crypto.Cipher
import kotlin.coroutines.resume

class MainActivity : FragmentActivity() {

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(AppLanguage.wrap(newBase))
    }
    private var pendingCreateRms: ByteArray? = null
    private var backgroundSyncJob: Job? = null
    private var vaultEventsJob: Job? = null
    private var onQrScanResult: ((String?) -> Unit)? = null
    private var pendingAutofillFill: AutofillFillRequest? = null
    private var pendingDriveAuthContinuation: kotlin.coroutines.Continuation<Intent?>? = null

    private data class AutofillFillRequest(
        val fields: AutofillFieldSet,
        val domain: String?,
        val packageName: String?
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        // The OS owns the launch window; the app switches to its normal theme
        // immediately. No timer keeps the splash up after content is ready.
        setTheme(R.style.Theme_VELA)
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            splashScreen.setOnExitAnimationListener { splash ->
                splash.animate().alpha(0f)
                    .setDuration(if (android.animation.ValueAnimator.areAnimatorsEnabled()) 160L else 0L)
                    .withEndAction { splash.remove() }.start()
            }
        }
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        VelaRepositories.security.onLocked = { cancelBackgroundSync() }
        pendingAutofillFill = parseAutofillRequest(intent)
        setContent {
            val themeSetting by VelaRepositories.theme.theme.collectAsState()
            VelaTheme(themeSetting) {
                ApplyVelaSystemBars()
                val items by VelaRepositories.vault.items.collectAsState()
                val secureSession by VelaRepositories.security.session.collectAsState()
                val syncSettings by VelaRepositories.syncSettings.settings.collectAsState()
                val syncState by VelaRepositories.sync.state.collectAsState()
                val autoLockMinutes by VelaRepositories.autoLock.autoLockMinutes.collectAsState()
                val clipboardClearSeconds by VelaRepositories.autoLock.clipboardClearSeconds.collectAsState()
                val coreStatus = SharedCore.status()

                val isUnlocked = secureSession.unlocked

                VelaNavHost(
                    isUnlocked = isUnlocked,
                    hasBiometricVault = secureSession.hasBiometricVault,
                    hasPasswordVault = secureSession.hasPasswordVault,
                    itemCount = items.size,
                    items = items,
                    onAddItem = { item ->
                        if (VelaRepositories.vault.richerVaultReadOnly) {
                            android.widget.Toast.makeText(this@MainActivity, getString(R.string.main_upgrade_to_edit), android.widget.Toast.LENGTH_LONG).show()
                            false
                        } else {
                            // A rejected write (validation, storage) is shown, never a crash.
                            runCatching { VelaRepositories.vault.addItem(item) }
                                .onSuccess {
                                    VelaRepositories.audit.record("item_added", item.type.name.lowercase())
                                    requestSync("after-save")
                                }
                                .onFailure { showWriteError(it) }
                                .isSuccess
                        }
                    },
                    onUpdateItem = { item ->
                        if (VelaRepositories.vault.richerVaultReadOnly) {
                            android.widget.Toast.makeText(this@MainActivity, getString(R.string.main_upgrade_to_edit), android.widget.Toast.LENGTH_LONG).show()
                            false
                        } else {
                            runCatching { VelaRepositories.vault.updateItem(item) }
                                .onSuccess {
                                    VelaRepositories.audit.record("item_updated", item.type.name.lowercase())
                                    requestSync("after-save")
                                }
                                .onFailure { showWriteError(it) }
                                .isSuccess
                        }
                    },
                    onDeleteItem = { id ->
                        if (VelaRepositories.vault.richerVaultReadOnly) {
                            android.widget.Toast.makeText(this@MainActivity, getString(R.string.main_upgrade_to_edit), android.widget.Toast.LENGTH_LONG).show()
                            false
                        } else {
                            runCatching { VelaRepositories.vault.deleteItem(id) }
                                .onSuccess {
                                    VelaRepositories.audit.record("item_deleted", id.take(8))
                                    requestSync("after-save")
                                }
                                .onFailure { showWriteError(it) }
                                .isSuccess
                        }
                    },
                    onLock = {
                        VelaRepositories.audit.record("vault_locked")
                        VelaRepositories.security.lock()
                        VelaRepositories.vault.clearMemory()
                        cancelBackgroundSync()
                    },
                    onReset = {
                        VelaRepositories.security.resetLocalSecurity()
                        // A deliberate wipe is the documented way to clear a
                        // rollback baseline (e.g. the vault was re-created
                        // elsewhere). Routine server updates and epoch
                        // adoption must never do this.
                        VelaRepositories.syncSettings.clearBaselines()
                        VelaRepositories.vault.clearMemory()
                        cancelBackgroundSync()
                    },
                    onCreateBiometricVault = ::createBiometricVault,
                    onUnlockBiometric = ::unlockBiometricVault,
                    onCreatePasswordVault = { password ->
                        runCatching {
                            VelaRepositories.security.createPasswordVault(password.toCharArray())
                            VelaRepositories.vault.loadFromUnlockedSession()
                            startBackgroundSync()
                        }.onFailure { VelaRepositories.security.setError(it.message ?: getString(R.string.main_password_vault_creation_failed)) }
                    },
                    onUnlockPassword = { password ->
                        runCatching {
                            VelaRepositories.security.unlockWithPassword(password.toCharArray())
                            VelaRepositories.vault.loadFromUnlockedSession()
                            onVaultUnlocked()
                        }.onFailure { VelaRepositories.security.setError(getString(R.string.main_invalid_password)) }
                    },
                    onOpenAutofillSettings = {
                        val primary = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                            data = Uri.parse("package:$packageName")
                        }
                        if (primary.resolveActivity(packageManager) != null) {
                            startActivity(primary)
                        } else {
                            val secondary = Intent(Settings.ACTION_SETTINGS).apply {
                                setClassName("com.android.settings", "com.android.settings.Settings\$AutofillPickerActivity")
                                putExtra("package_name", packageName)
                            }
                            val resolved = runCatching {
                                if (secondary.resolveActivity(packageManager) != null) {
                                    startActivity(secondary)
                                    true
                                } else false
                            }.getOrDefault(false)

                            if (!resolved) {
                                val fallback = Intent(Settings.ACTION_SETTINGS)
                                if (fallback.resolveActivity(packageManager) != null) {
                                    startActivity(fallback)
                                }
                            }
                        }
                    },
                    onOpenPasskeyProviderSettings = {
                        // The Credential Manager provider picker. The androidx
                        // settings intent is the one that works across OEMs:
                        // a hand-rolled "android.settings.CREDENTIAL_PROVIDER"
                        // does not resolve through resolveActivity under the
                        // package-visibility rules, which is what used to drop
                        // the user on the base Settings screen.
                        val opened = if (Build.VERSION.SDK_INT >= 34) {
                            runCatching {
                                startIntentSenderForResult(
                                    androidx.credentials.CredentialManager.create(this)
                                        .createSettingsPendingIntent()
                                        .intentSender,
                                    /* requestCode = */ 101,
                                    null, 0, 0, 0,
                                )
                                true
                            }.getOrDefault(false)
                        } else {
                            false
                        }
                        if (!opened) {
                            startActivity(Intent(Settings.ACTION_SETTINGS))
                        }
                    },
                    onSyncNow = {
                        // lifecycleScope (not a bare CoroutineScope): ties this
                        // coroutine to the Activity so it's cancelled instead of
                        // running detached if the user navigates away mid-sync.
                        lifecycleScope.launch(Dispatchers.IO) {
                            VelaRepositories.sync.syncNow()
                            VelaRepositories.audit.record("vault_sync")
                        }
                    },
                    onResolveConflictUseLocal = {
                        lifecycleScope.launch(Dispatchers.IO) {
                            VelaRepositories.sync.resolveConflictUseLocal()
                            VelaRepositories.audit.record("sync_conflict_resolved", "kept Android vault")
                        }
                    },
                    onResolveConflictUseRemote = {
                        lifecycleScope.launch(Dispatchers.IO) {
                            VelaRepositories.sync.resolveConflictUseRemote()
                            VelaRepositories.audit.record("sync_conflict_resolved", "used server vault")
                        }
                    },
                    onUpdateSyncServer = { serverUrl, token ->
                        VelaRepositories.sync.updateServer(serverUrl, token)
                    },
                    onUpdateSyncPreferences = { syncOnStartup, backgroundSyncMinutes ->
                        VelaRepositories.syncSettings.updateSyncPreferences(syncOnStartup, backgroundSyncMinutes)
                        restartBackgroundSync()
                    },
                    autoLockMinutes = autoLockMinutes,
                    clipboardClearSeconds = clipboardClearSeconds,
                    onUpdateAutoLockMinutes = { minutes -> VelaRepositories.autoLock.setAutoLockMinutes(minutes) },
                    onUpdateClipboardClearSeconds = { VelaRepositories.autoLock.setClipboardClearSeconds(it) },
                    onNavigateToEnroll = {},
                    onEnrollDevice = { serverUrl, enrollmentCode ->
                        // Was invoked directly on the caller's (UI) thread —
                        // enrollWithCode does blocking network I/O, so this
                        // froze the UI for the duration of enrollment + sync.
                        lifecycleScope.launch(Dispatchers.IO) {
                            VelaRepositories.sync.enrollWithCode(serverUrl, enrollmentCode)
                            VelaRepositories.sync.syncNow()
                            startBackgroundSync()
                        }
                    },
                    onJoinDeviceV3 = { serverUrl, enrollmentCode, onFingerprint ->
                        // Enrollment v3 (audit P-1). Claim the grant with keys
                        // generated here, show this device's own fingerprint,
                        // and wait for the user to pick it on the other device.
                        // Nothing is enrolled until they do.
                        withContext(Dispatchers.IO) {
                            val session =
                                VelaRepositories.sync.beginV3Join(serverUrl, enrollmentCode)
                            withContext(Dispatchers.Main) { onFingerprint(session.fingerprint) }

                            var deviceId: String? = null
                            while (deviceId == null) {
                                delay(V3_JOIN_POLL_INTERVAL_MS)
                                deviceId = VelaRepositories.sync.pollV3Join(session)
                            }

                            VelaRepositories.sync.finishV3Join(session, deviceId)
                            VelaRepositories.sync.syncNow()
                            startBackgroundSync()
                        }
                    },
                    onNavigateToRecover = {},
                    onRecoverAccount = { serverUrl, userId, cloudUserId, share1Epoch, cloudSplitId, share1B64, deviceName ->
                        // Runs on Dispatchers.IO like onEnrollDevice above;
                        // WebAuthnCeremony's suspend functions manage their
                        // own dispatch to show the Credential Manager UI.
                        lifecycleScope.launch(Dispatchers.IO) {
                            val ceremony = WebAuthnCeremony(this@MainActivity)
                            VelaRepositories.sync.recoverAccount(
                                serverUrl,
                                userId,
                                cloudUserId,
                                share1Epoch,
                                cloudSplitId,
                                share1B64,
                                deviceName.ifBlank { null }
                            ) { options -> ceremony.assert(options) }
                            VelaRepositories.sync.syncNow()
                            startBackgroundSync()
                        }
                    },
                    onProtectEnrolledBiometric = ::protectEnrolledBiometric,
                    onProtectEnrolledPassword = ::protectEnrolledPassword,
                    serverUrl = syncSettings.serverUrl,
                    syncSettings = syncSettings,
                    syncState = syncState,
                    userId = VelaRepositories.serverIdentity.load()?.userId,
                    themeSetting = themeSetting,
                    onThemeChange = { VelaRepositories.theme.setTheme(it) }
                )
            }
        }
    }

    /**
     * Keeps the status/navigation bars in sync with the active palette so the
     * app chrome (FLAG_SECURE window) blends with whichever theme is selected,
     * including toggling light/dark icon appearance for the Latte light theme.
     */
    @androidx.compose.runtime.Composable
    private fun ApplyVelaSystemBars() {
        val palette = LocalVelaPalette.current
        SideEffect {
            val controller = WindowCompat.getInsetsController(window, window.decorView)
            controller.isAppearanceLightStatusBars = !palette.isDark
            controller.isAppearanceLightNavigationBars = !palette.isDark
            window.statusBarColor = palette.SurfaceBase.toArgb()
            window.navigationBarColor = palette.SurfaceBase.toArgb()
        }
    }

    private fun onVaultUnlocked() {
        val syncSettings = VelaRepositories.syncSettings.settings.value
        if (syncSettings.syncOnStartup && syncSettings.serverUrl.isNotBlank()) {
            lifecycleScope.launch(Dispatchers.IO) {
                VelaRepositories.sync.syncNow()
                VelaRepositories.audit.record("vault_sync", "sync on startup")
            }
        }
        startBackgroundSync()
        tryCompleteAutofillUnlock()
    }

    /**
     * Finishes the "unlock then fill" Autofill flow: if this Activity was
     * launched from [com.vela.android.autofill.VelaAutofillService]'s locked
     * response and the vault just became unlocked, hand the resolved
     * FillResponse back to the Autofill framework instead of leaving the
     * triggering field unfilled.
     */
    private fun tryCompleteAutofillUnlock() {
        val request = pendingAutofillFill ?: return
        if (!VelaRepositories.security.session.value.unlocked) return
        pendingAutofillFill = null

        val response = AutofillDatasetBuilder.buildFillResponse(
            this,
            request.fields,
            request.domain,
            request.packageName
        )
        val result = Intent()
        if (response != null) {
            result.putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response)
            setResult(RESULT_OK, result)
        } else {
            setResult(RESULT_CANCELED)
        }
        finish()
    }

    /**
     * Parse an "unlock then fill" request — but only one this app actually
     * issued.
     *
     * This Activity is the launcher, so it is exported and any installed app can
     * start it with crafted extras. Completing the flow hands a `FillResponse`
     * full of plaintext credentials back to whoever started it, so a request
     * without a valid one-time token from [AutofillUnlockTokens] is ignored
     * outright (audit A-1). The caller's identity is deliberately not used as
     * the check: the Autofill framework launches our PendingIntent from the
     * filled app's process, so `getCallingPackage()` is attacker-influenced.
     */
    private fun parseAutofillRequest(intent: Intent?): AutofillFillRequest? {
        if (intent == null || !intent.getBooleanExtra(EXTRA_AUTOFILL_UNLOCK, false)) return null
        if (!AutofillUnlockTokens.redeem(intent.getStringExtra(EXTRA_AUTOFILL_TOKEN))) {
            Log.w(TAG, "ignoring autofill-unlock intent without a valid token")
            return null
        }
        val usernameIds = intent.parcelableArrayListExtraCompat<AutofillId>(EXTRA_AUTOFILL_USERNAME_IDS).orEmpty()
        val passwordIds = intent.parcelableArrayListExtraCompat<AutofillId>(EXTRA_AUTOFILL_PASSWORD_IDS).orEmpty()
        val cardNumberIds = intent.parcelableArrayListExtraCompat<AutofillId>(EXTRA_AUTOFILL_CARD_NUMBER_IDS).orEmpty()
        val cardExpiryIds = intent.parcelableArrayListExtraCompat<AutofillId>(EXTRA_AUTOFILL_CARD_EXPIRY_IDS).orEmpty()
        val cardExpMonthIds = intent.parcelableArrayListExtraCompat<AutofillId>(EXTRA_AUTOFILL_CARD_EXP_MONTH_IDS).orEmpty()
        val cardExpYearIds = intent.parcelableArrayListExtraCompat<AutofillId>(EXTRA_AUTOFILL_CARD_EXP_YEAR_IDS).orEmpty()
        val cardCvvIds = intent.parcelableArrayListExtraCompat<AutofillId>(EXTRA_AUTOFILL_CARD_CVV_IDS).orEmpty()
        val cardNameIds = intent.parcelableArrayListExtraCompat<AutofillId>(EXTRA_AUTOFILL_CARD_NAME_IDS).orEmpty()
        if (usernameIds.isEmpty() && passwordIds.isEmpty() && cardNumberIds.isEmpty() &&
            cardExpiryIds.isEmpty() && cardExpMonthIds.isEmpty() && cardExpYearIds.isEmpty() &&
            cardCvvIds.isEmpty() && cardNameIds.isEmpty()
        ) {
            return null
        }
        return AutofillFillRequest(
            fields = AutofillFieldSet(
                usernameFields = usernameIds,
                passwordFields = passwordIds,
                cardNumberFields = cardNumberIds,
                cardExpiryFields = cardExpiryIds,
                cardExpiryMonthFields = cardExpMonthIds,
                cardExpiryYearFields = cardExpYearIds,
                cardCvvFields = cardCvvIds,
                cardNameFields = cardNameIds,
            ),
            domain = intent.getStringExtra(EXTRA_AUTOFILL_DOMAIN),
            packageName = intent.getStringExtra(EXTRA_AUTOFILL_PACKAGE)
        )
    }

    private inline fun <reified T : android.os.Parcelable> Intent.parcelableArrayListExtraCompat(name: String): ArrayList<T>? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            getParcelableArrayListExtra(name, T::class.java)
        } else {
            @Suppress("DEPRECATION")
            getParcelableArrayListExtra(name)
        }

    private fun startBackgroundSync() {
        cancelBackgroundSync()
        startVaultEvents()
        val syncSettings = VelaRepositories.syncSettings.settings.value
        val intervalMinutes = syncSettings.backgroundSyncMinutes
        if (intervalMinutes <= 0) return
        backgroundSyncJob = CoroutineScope(Dispatchers.IO).launch {
            while (isActive) {
                delay(intervalMinutes * 60 * 1000L)
                val currentSettings = VelaRepositories.syncSettings.settings.value
                if (currentSettings.serverUrl.isNotBlank() &&
                    VelaRepositories.security.session.value.unlocked
                ) {
                    VelaRepositories.sync.syncNow()
                }
            }
        }
    }

    /**
     * Follow the server's vault change stream while the vault is unlocked, so
     * a write from another device pulls in without waiting for the next timer
     * tick. Runs independently of `backgroundSyncMinutes` ("Never" disables
     * the timer, not the user's edits reaching their other devices).
     */
    private fun startVaultEvents() {
        cancelVaultEvents()
        if (VelaRepositories.syncSettings.settings.value.serverUrl.isBlank()) return
        vaultEventsJob = CoroutineScope(Dispatchers.IO).launch {
            var backoffMs = 1000L
            while (isActive) {
                val settings = VelaRepositories.syncSettings.settings.value
                if (!VelaRepositories.security.session.value.unlocked || settings.serverUrl.isBlank()) {
                    delay(2000)
                    continue
                }
                val deviceId = VelaRepositories.serverIdentity.load()?.deviceId ?: ""
                try {
                    VaultEventStream.follow(
                        serverUrl = settings.serverUrl,
                        token = settings.bearerToken,
                        deviceId = deviceId,
                        isCancelled = {
                            !isActive || !VelaRepositories.security.session.value.unlocked
                        },
                        onEvent = { requestSync("remote-change") },
                        onNewToken = { VelaRepositories.sync.acceptRefreshedToken(it) }
                    )
                    // A clean end means the server closed the stream; reconnect
                    // after a beat so a flushing connection cannot spin.
                    backoffMs = 1000L
                    delay(1000)
                } catch (e: Exception) {
                    if (!isActive) return@launch
                    backoffMs = (backoffMs * 2).coerceAtMost(30_000L)
                    delay(backoffMs)
                }
            }
        }
    }

    private fun showWriteError(error: Throwable) {
        android.widget.Toast.makeText(this, error.message ?: getString(R.string.main_could_not_save), android.widget.Toast.LENGTH_LONG).show()
    }

    /** Push a local edit now instead of waiting for the next timer tick. */
    private fun requestSync(why: String) {
        if (!VelaRepositories.security.session.value.unlocked) return
        // Offline vaults (no server configured) save locally without surfacing
        // a sync error the user did not ask for.
        if (VelaRepositories.syncSettings.settings.value.serverUrl.isBlank()) return
        lifecycleScope.launch(Dispatchers.IO) {
            VelaRepositories.sync.syncNow()
            VelaRepositories.audit.record("vault_sync", why)
        }
    }

    private fun restartBackgroundSync() {
        if (VelaRepositories.security.session.value.unlocked) {
            startBackgroundSync()
        }
    }

    private fun cancelBackgroundSync() {
        backgroundSyncJob?.cancel()
        backgroundSyncJob = null
        cancelVaultEvents()
    }

    private fun cancelVaultEvents() {
        vaultEventsJob?.cancel()
        vaultEventsJob = null
    }

    override fun onDestroy() {
        cancelBackgroundSync()
        super.onDestroy()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode == DRIVE_AUTH_REQUEST_CODE) {
            val continuation = pendingDriveAuthContinuation
            pendingDriveAuthContinuation = null
            continuation?.resume(if (resultCode == RESULT_OK) data else null)
            return
        }
        val result = IntentIntegrator.parseActivityResult(requestCode, resultCode, data)
        if (result != null) {
            onQrScanResult?.invoke(result.contents?.trim())
            onQrScanResult = null
            return
        }
        super.onActivityResult(requestCode, resultCode, data)
    }

    /// Launches a Drive-authorization consent `IntentSender` (from
    /// [com.vela.android.security.GoogleDriveRecoveryBackup.getAccessToken])
    /// and suspends until [onActivityResult] delivers the outcome. Returns
    /// null if the user cancelled or the consent screen failed to launch.
    suspend fun awaitDriveConsent(intentSender: IntentSender): Intent? =
        suspendCancellableCoroutine { continuation ->
            pendingDriveAuthContinuation = continuation
            try {
                startIntentSenderForResult(intentSender, DRIVE_AUTH_REQUEST_CODE, null, 0, 0, 0)
            } catch (e: IntentSender.SendIntentException) {
                pendingDriveAuthContinuation = null
                continuation.resume(null)
            }
        }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        pendingAutofillFill = parseAutofillRequest(intent)
        tryCompleteAutofillUnlock()
    }

    companion object {
        private const val TAG = "MainActivity"
        private const val DRIVE_AUTH_REQUEST_CODE = 9821

        /// How often the joining device asks whether the other device's user
        /// has confirmed. Slow enough not to hammer the server for the minute
        /// or two a person takes to compare two screens.
        private const val V3_JOIN_POLL_INTERVAL_MS = 2_000L
        const val EXTRA_AUTOFILL_UNLOCK = "com.vela.android.extra.AUTOFILL_UNLOCK"
        const val EXTRA_AUTOFILL_USERNAME_IDS = "com.vela.android.extra.AUTOFILL_USERNAME_IDS"
        const val EXTRA_AUTOFILL_PASSWORD_IDS = "com.vela.android.extra.AUTOFILL_PASSWORD_IDS"
        const val EXTRA_AUTOFILL_CARD_NUMBER_IDS = "com.vela.android.extra.AUTOFILL_CARD_NUMBER_IDS"
        const val EXTRA_AUTOFILL_CARD_EXPIRY_IDS = "com.vela.android.extra.AUTOFILL_CARD_EXPIRY_IDS"
        const val EXTRA_AUTOFILL_CARD_EXP_MONTH_IDS = "com.vela.android.extra.AUTOFILL_CARD_EXP_MONTH_IDS"
        const val EXTRA_AUTOFILL_CARD_EXP_YEAR_IDS = "com.vela.android.extra.AUTOFILL_CARD_EXP_YEAR_IDS"
        const val EXTRA_AUTOFILL_CARD_CVV_IDS = "com.vela.android.extra.AUTOFILL_CARD_CVV_IDS"
        const val EXTRA_AUTOFILL_CARD_NAME_IDS = "com.vela.android.extra.AUTOFILL_CARD_NAME_IDS"
        const val EXTRA_AUTOFILL_DOMAIN = "com.vela.android.extra.AUTOFILL_DOMAIN"
        const val EXTRA_AUTOFILL_PACKAGE = "com.vela.android.extra.AUTOFILL_PACKAGE"
        const val EXTRA_AUTOFILL_TOKEN = "com.vela.android.extra.AUTOFILL_TOKEN"
    }

    fun launchQrScanner(prompt: String, onResult: (String?) -> Unit) {
        onQrScanResult = onResult
        IntentIntegrator(this).apply {
            setCaptureActivity(VelaCaptureActivity::class.java)
            setDesiredBarcodeFormats(IntentIntegrator.QR_CODE)
            setPrompt(prompt)
            setBeepEnabled(false)
            setOrientationLocked(false)
            initiateScan()
        }
    }

    private fun createBiometricVault() {
        val rms = VelaRepositories.security.generateRms()
        val cipher = runCatching { VelaRepositories.security.beginBiometricVaultCreation() }
            .onFailure {
                rms.fill(0)
                VelaRepositories.security.setError(it.message ?: getString(R.string.main_biometric_vault_creation_failed))
            }
            .getOrNull() ?: return

        pendingCreateRms?.fill(0)
        pendingCreateRms = rms
        promptBiometric(
            title = getString(R.string.main_prompt_create_title),
            subtitle = getString(R.string.main_prompt_create_subtitle),
            cipher = cipher,
            onCipher = { authenticatedCipher ->
                val generated = pendingCreateRms ?: return@promptBiometric
                try {
                    VelaRepositories.security.finishBiometricVaultCreation(authenticatedCipher, generated)
                    VelaRepositories.vault.loadFromUnlockedSession()
                    // Was calling startBackgroundSync() directly, unlike every
                    // sibling unlock/protect flow — skipped the sync-on-startup
                    // check onVaultUnlocked() also does.
                    onVaultUnlocked()
                } finally {
                    generated.fill(0)
                    pendingCreateRms = null
                }
            }
        )
    }

    private fun unlockBiometricVault() {
        val cipher = runCatching { VelaRepositories.security.beginBiometricUnlock() }
            .onFailure { VelaRepositories.security.setError(it.message ?: getString(R.string.main_biometric_unlock_failed)) }
            .getOrNull() ?: return

        promptBiometric(
            title = getString(R.string.main_prompt_unlock_title),
            subtitle = getString(R.string.main_prompt_unlock_subtitle),
            cipher = cipher,
            onCipher = { authenticatedCipher ->
                runCatching {
                    VelaRepositories.security.finishBiometricUnlock(authenticatedCipher)
                    VelaRepositories.vault.loadFromUnlockedSession()
                    onVaultUnlocked()
                }.onFailure { VelaRepositories.security.setError(it.message ?: getString(R.string.main_biometric_unlock_failed)) }
            }
        )
    }

    private fun protectEnrolledBiometric() {
        val cipher = runCatching { VelaRepositories.security.beginBiometricVaultCreation() }
            .onFailure { VelaRepositories.security.setError(it.message ?: getString(R.string.main_biometric_protection_failed)) }
            .getOrNull() ?: return

        promptBiometric(
            title = getString(R.string.main_prompt_secure_title),
            subtitle = getString(R.string.main_prompt_secure_subtitle),
            cipher = cipher,
            onCipher = { authenticatedCipher ->
                val rmsCopy = VelaRepositories.security.currentRmsCopy() ?: return@promptBiometric
                try {
                    VelaRepositories.security.finishBiometricVaultCreation(authenticatedCipher, rmsCopy)
                    VelaRepositories.vault.loadFromUnlockedSession()
                    onVaultUnlocked()
                } finally {
                    rmsCopy.fill(0)
                }
            }
        )
    }

    private fun protectEnrolledPassword(password: String) {
        val rmsCopy = VelaRepositories.security.currentRmsCopy() ?: return
        try {
            VelaRepositories.security.createPasswordVaultFromRms(rmsCopy, password.toCharArray())
            VelaRepositories.vault.loadFromUnlockedSession()
            onVaultUnlocked()
        } finally {
            rmsCopy.fill(0)
        }
    }

    private fun promptBiometric(
        title: String,
        subtitle: String,
        cipher: Cipher,
        onCipher: (Cipher) -> Unit
    ) {
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    pendingCreateRms?.let {
                        Arrays.fill(it, 0)
                        pendingCreateRms = null
                    }
                    VelaRepositories.security.setError(errString.toString())
                }

                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authenticatedCipher = result.cryptoObject?.cipher
                    if (authenticatedCipher == null) {
                        VelaRepositories.security.setError(getString(R.string.main_biometric_no_cipher))
                        return
                    }
                    runCatching { onCipher(authenticatedCipher) }
                        .onFailure { VelaRepositories.security.setError(it.message ?: getString(R.string.main_could_not_open_vault)) }
                }

                override fun onAuthenticationFailed() {
                    VelaRepositories.security.setError(getString(R.string.main_biometric_auth_failed))
                }
            }
        )

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText(getString(R.string.common_cancel))
            .build()

        prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
    }
}
