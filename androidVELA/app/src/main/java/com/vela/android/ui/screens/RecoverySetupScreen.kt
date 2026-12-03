package com.vela.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.Key
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.vela.android.MainActivity
import com.vela.android.R
import com.vela.android.core.VelaRepositories
import com.vela.android.security.GoogleDriveRecoveryBackup
import com.vela.android.security.WebAuthnCeremony
import com.vela.android.ui.components.StatusBadge
import com.vela.android.ui.components.VelaButton
import com.vela.android.ui.components.VelaButtonStyle
import com.vela.android.ui.components.VelaCard
import com.vela.android.ui.theme.VelaColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Recovery setup (SPEC.md §4.3): split the RMS into a 2-of-3 Shamir scheme,
 * register a WebAuthn recovery passkey (a physical security key, independent
 * of this device's biometrics), deliver Share 2 to the server gated behind
 * that passkey, and back Share 1 up to the user's Google Drive appDataFolder
 * (hidden, per-app storage — see `GoogleDriveRecoveryBackup`). Share 3 is
 * shown here for the user to hand to a trusted contact — there's no
 * automated channel for that one.
 */
@Composable
fun RecoverySetupScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val activity = context as? MainActivity
    val scope = rememberCoroutineScope()

    var isSettingUp by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var trustedContactShare by remember { mutableStateOf<String?>(null) }
    var cloudBackupDone by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(VelaColors.SurfaceBase)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp)
    ) {
        Spacer(Modifier.height(24.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) {
                Icon(Icons.Filled.ArrowBack, contentDescription = stringResource(R.string.common_back))
            }
            Spacer(Modifier.width(4.dp))
            Text(stringResource(R.string.recovery_setup_title), fontSize = 22.sp, fontWeight = FontWeight.Bold)
        }
        Spacer(Modifier.height(16.dp))

        VelaCard {
            Text(
                stringResource(R.string.recovery_setup_intro),
                fontSize = 13.sp,
                color = VelaColors.TextSecondary
            )
            Spacer(Modifier.height(16.dp))

            if (errorMessage != null) {
                StatusBadge(
                    text = errorMessage!!,
                    backgroundColor = VelaColors.ErrorRedBg,
                    textColor = VelaColors.ErrorRed
                )
                Spacer(Modifier.height(12.dp))
            }

            if (trustedContactShare == null) {
                VelaButton(
                    text = if (isSettingUp) stringResource(R.string.recovery_setup_setting_up) else stringResource(R.string.recovery_setup_button),
                    onClick = {
                        val currentActivity = activity
                        if (currentActivity == null) {
                            errorMessage = context.getString(R.string.recovery_setup_error_activity)
                            return@VelaButton
                        }
                        isSettingUp = true
                        errorMessage = null
                        scope.launch(Dispatchers.IO) {
                            try {
                                val ceremony = WebAuthnCeremony(context)
                                val recovery = VelaRepositories.sync.setupRecovery { options ->
                                    ceremony.register(options)
                                }

                                if (!recovery.publicationComplete) {
                                    val userId = VelaRepositories.serverIdentity.load()?.userId
                                        ?: error(context.getString(R.string.recovery_setup_error_register_first))
                                    val driveBackup = GoogleDriveRecoveryBackup(currentActivity)
                                    val token = driveBackup.getAccessToken { intentSender ->
                                        currentActivity.awaitDriveConsent(intentSender)
                                    }
                                    if (!recovery.cloudCandidateDurable) {
                                        VelaRepositories.sync.authorizeRecoveryCloudCandidate(
                                            recovery.splitId,
                                            recovery.keyEpoch,
                                        )
                                        driveBackup.uploadCandidate(
                                            token,
                                            userId,
                                            recovery.cloudShareB64,
                                            recovery.keyEpoch,
                                            recovery.splitId,
                                        )
                                        VelaRepositories.sync.markRecoveryCloudCandidateDurable(
                                            recovery.splitId,
                                            recovery.keyEpoch,
                                        )
                                    }
                                    if (!recovery.serverFinalized) {
                                        VelaRepositories.sync.finalizeRecoverySetup(
                                            recovery.splitId,
                                            recovery.keyEpoch,
                                        )
                                    }
                                    VelaRepositories.sync.authorizeRecoveryCloudPromotion(
                                        recovery.splitId,
                                        recovery.keyEpoch,
                                    )
                                    driveBackup.promote(
                                        token,
                                        userId,
                                        recovery.cloudShareB64,
                                        recovery.keyEpoch,
                                        recovery.splitId,
                                    )
                                    VelaRepositories.sync.markRecoveryCloudActive(
                                        recovery.splitId,
                                        recovery.keyEpoch,
                                    )
                                }

                                withContext(Dispatchers.Main) {
                                    cloudBackupDone = true
                                    trustedContactShare = recovery.trustedContactShareB64
                                }
                            } catch (e: Exception) {
                                withContext(Dispatchers.Main) {
                                    errorMessage = e.message ?: context.getString(R.string.recovery_setup_error_failed)
                                }
                            } finally {
                                withContext(Dispatchers.Main) { isSettingUp = false }
                            }
                        }
                    },
                    style = VelaButtonStyle.Gradient,
                    enabled = !isSettingUp,
                    icon = Icons.Filled.Key
                )
            } else {
                Text(
                    if (cloudBackupDone) {
                        stringResource(R.string.recovery_setup_success_cloud)
                    } else {
                        stringResource(R.string.recovery_setup_success_no_cloud)
                    },
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = VelaColors.TextPrimary
                )
                Spacer(Modifier.height(12.dp))
                Text(stringResource(R.string.recovery_setup_share3_label), fontSize = 12.sp, color = VelaColors.TextMuted)
                Text(
                    trustedContactShare!!,
                    fontSize = 12.sp,
                    modifier = Modifier.fillMaxWidth().padding(bottom = 12.dp)
                )
            }
        }
    }
}
