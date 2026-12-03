package com.vela.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.DevicesOther
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.blur
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.vela.android.MainActivity
import com.vela.android.R
import com.vela.android.core.NativeVelaCore
import com.vela.android.sync.V3EnrollmentLocator
import com.vela.android.ui.components.StatusBadge
import com.vela.android.ui.components.VelaButton
import com.vela.android.ui.components.VelaButtonStyle
import com.vela.android.ui.components.VelaTextField
import com.vela.android.ui.theme.VelaColors

@Composable
fun EnrollDeviceScreen(
    errorMessage: String?,
    isEnrolling: Boolean,
    isEnrolled: Boolean,
    /// Set once this device has claimed a v3 grant: the fingerprint of the key
    /// it generated for itself, which its user has to find on the other
    /// device's screen. Computed natively from that key — never a value read
    /// back from the server, or the comparison would be about a number rather
    /// than about a key (audit P-1).
    joinFingerprint: String? = null,
    onCancelJoin: () -> Unit = {},
    onEnroll: (serverUrl: String, enrollmentCode: String) -> Unit,
    onProtectBiometric: () -> Unit,
    onProtectPassword: (String) -> Unit,
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val activity = context as? MainActivity
    var serverUrl by remember { mutableStateOf("") }
    var enrollmentCode by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var showPasswordSetup by remember { mutableStateOf(false) }
    var scannedParts by remember { mutableStateOf<Map<Int, String>>(emptyMap()) }
    var scannedTotal by remember { mutableStateOf<Int?>(null) }
    var scanMessage by remember { mutableStateOf<String?>(null) }

    // Out-of-band verification code for the current enrollment code. Neither
    // device can otherwise prove the code wasn't substituted (tampered QR,
    // wrong code scanned, etc.), so the user must confirm it matches what's
    // shown on the enrolling device before "Enroll" is enabled. Keyed by
    // enrollmentCode so editing/rescanning always requires re-confirmation.
    // A v3 code has nothing to verify at this point: the value the user compares
    // is derived from a key this device has not generated until it claims the
    // grant. A v2-style digest of a v3 code would be a number that means
    // nothing, ticked by a checkbox that attests to nothing.
    val isV3Code = remember(enrollmentCode) {
        enrollmentCode.isNotBlank() && V3EnrollmentLocator.looksLikeV3(enrollmentCode)
    }
    val verificationCode = remember(enrollmentCode) {
        enrollmentCode.takeIf { it.isNotBlank() && !V3EnrollmentLocator.looksLikeV3(it) }
            ?.let { NativeVelaCore.enrollmentVerificationCode(it) }
    }
    var codeConfirmed by remember(enrollmentCode) { mutableStateOf(false) }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(VelaColors.SurfaceBase)
    ) {
        Box(
            modifier = Modifier
                .size(280.dp)
                .offset(x = (-40).dp, y = (-40).dp)
                .blur(100.dp)
                .background(VelaColors.Violet.copy(alpha = 0.06f), CircleShape)
        )
        Box(
            modifier = Modifier
                .size(240.dp)
                .offset(x = 200.dp, y = 100.dp)
                .blur(80.dp)
                .background(VelaColors.Green.copy(alpha = 0.05f), CircleShape)
        )

        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(32.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Spacer(Modifier.weight(1f))

            Icon(
                Icons.Filled.DevicesOther, null,
                modifier = Modifier.size(48.dp),
                tint = VelaColors.Violet
            )

            Spacer(Modifier.height(24.dp))

            Text(
                stringResource(R.string.enroll_title),
                fontSize = 28.sp,
                fontWeight = FontWeight.Bold
            )

            Spacer(Modifier.height(8.dp))

            val subtitle = when {
                joinFingerprint != null && !isEnrolled -> stringResource(R.string.enroll_subtitle_confirm)
                isEnrolling -> stringResource(R.string.enroll_subtitle_registering)
                isEnrolled && !showPasswordSetup -> stringResource(R.string.enroll_subtitle_downloaded)
                isEnrolled && showPasswordSetup -> stringResource(R.string.enroll_subtitle_create_password)
                else -> stringResource(R.string.enroll_subtitle_default)
            }

            Text(
                subtitle,
                color = VelaColors.TextSecondary,
                fontSize = 15.sp,
                textAlign = TextAlign.Center
            )

            Spacer(Modifier.height(8.dp))

            if (errorMessage != null) {
                StatusBadge(
                    text = errorMessage,
                    backgroundColor = VelaColors.ErrorRedBg,
                    textColor = VelaColors.ErrorRed
                )
                Spacer(Modifier.height(8.dp))
            }

            Spacer(Modifier.weight(1f))

            if (joinFingerprint != null && !isEnrolled) {
                // Claimed, waiting on the other device's user. The form is gone
                // — there is nothing left to type, and one thing to read.
                Text(
                    stringResource(R.string.enroll_pick_code),
                    color = VelaColors.TextSecondary,
                    fontSize = 14.sp,
                    textAlign = TextAlign.Center
                )

                Spacer(Modifier.height(20.dp))

                Text(
                    joinFingerprint,
                    fontSize = 24.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 2.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(VelaColors.SurfaceHigh)
                        .padding(20.dp)
                )

                Spacer(Modifier.height(16.dp))

                Text(
                    stringResource(R.string.enroll_join_explanation),
                    color = VelaColors.TextMuted,
                    fontSize = 12.sp,
                    textAlign = TextAlign.Center
                )

                Spacer(Modifier.height(20.dp))

                Text(
                    stringResource(R.string.enroll_waiting),
                    color = VelaColors.TextSecondary,
                    fontSize = 13.sp,
                    textAlign = TextAlign.Center
                )

                Spacer(Modifier.height(20.dp))

                VelaButton(
                    text = stringResource(R.string.common_cancel),
                    onClick = onCancelJoin,
                    style = VelaButtonStyle.Surface
                )
            } else if (isEnrolled) {
                if (!showPasswordSetup) {
                    VelaButton(
                        text = stringResource(R.string.enroll_secure_biometric),
                        onClick = onProtectBiometric,
                        style = VelaButtonStyle.Gradient,
                        icon = Icons.Filled.Fingerprint
                    )

                    Spacer(Modifier.height(16.dp))

                    VelaButton(
                        text = stringResource(R.string.enroll_secure_password),
                        onClick = { showPasswordSetup = true },
                        style = VelaButtonStyle.Surface,
                        icon = Icons.Filled.Key
                    )

                    Spacer(Modifier.height(16.dp))

                    VelaButton(
                        text = stringResource(R.string.common_back),
                        onClick = onBack,
                        style = VelaButtonStyle.TextOnly
                    )
                } else {
                    VelaTextField(
                        value = password,
                        onValueChange = { password = it },
                        label = stringResource(R.string.enroll_master_password_label),
                        isPassword = true,
                        placeholder = stringResource(R.string.enroll_master_password_placeholder)
                    )

                    Spacer(Modifier.height(20.dp))

                    VelaButton(
                        text = stringResource(R.string.enroll_create_password_vault),
                        onClick = {
                            if (password.length >= 8) onProtectPassword(password)
                        },
                        style = VelaButtonStyle.Gradient,
                        enabled = password.length >= 8,
                        icon = Icons.Filled.Lock
                    )

                    Spacer(Modifier.height(12.dp))

                    VelaButton(
                        text = stringResource(R.string.common_back),
                        onClick = { showPasswordSetup = false },
                        style = VelaButtonStyle.TextOnly
                    )
                }
            } else {
                VelaTextField(
                    value = serverUrl,
                    onValueChange = { serverUrl = it },
                    label = stringResource(R.string.enroll_server_url_label),
                    placeholder = stringResource(R.string.enroll_server_url_placeholder),
                    enabled = !isEnrolling
                )

                Spacer(Modifier.height(16.dp))

                VelaTextField(
                    value = enrollmentCode,
                    onValueChange = { enrollmentCode = it },
                    label = stringResource(R.string.enroll_enrollment_code_label),
                    isPassword = true,
                    placeholder = stringResource(R.string.enroll_enrollment_code_placeholder),
                    enabled = !isEnrolling
                )

                scanMessage?.let {
                    Spacer(Modifier.height(8.dp))
                    Text(it, color = VelaColors.TextMuted, fontSize = 12.sp, textAlign = TextAlign.Center)
                }

                Spacer(Modifier.height(14.dp))

                VelaButton(
                    text = scannedTotal?.let { total ->
                        stringResource(R.string.enroll_scan_qr_progress, scannedParts.size, total)
                    } ?: stringResource(R.string.enroll_scan_qr),
                    onClick = {
                        if (activity == null) {
                            scanMessage = context.getString(R.string.enroll_error_scanner)
                        } else {
                            activity.launchQrScanner(context.getString(R.string.enroll_scan_qr_prompt)) { contents ->
                                if (contents.isNullOrBlank()) {
                                    scanMessage = context.getString(R.string.enroll_scan_cancelled)
                                } else {
                                    val parsed = parseEnrollmentQr(contents)
                                    if (parsed == null) {
                                        enrollmentCode = contents.trim()
                                        scanMessage = context.getString(R.string.enroll_code_scanned)
                                    } else {
                                        scannedTotal = parsed.total
                                        scannedParts = scannedParts + (parsed.index to parsed.payload)
                                        val count = (scannedParts + (parsed.index to parsed.payload)).size
                                        scanMessage = context.getString(R.string.enroll_qr_part_scanned, count, parsed.total)
                                        if (count == parsed.total) {
                                            enrollmentCode = (1..parsed.total).joinToString("") { part ->
                                                (scannedParts + (parsed.index to parsed.payload))[part].orEmpty()
                                            }
                                            scanMessage = context.getString(R.string.enroll_qr_complete)
                                        }
                                    }
                                }
                            }
                        }
                    },
                    style = VelaButtonStyle.Surface,
                    enabled = !isEnrolling,
                    icon = Icons.Filled.QrCodeScanner
                )

                if (!isV3Code && enrollmentCode.isNotBlank()) {
                    Spacer(Modifier.height(16.dp))
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(VelaColors.ErrorRedBg)
                            .padding(12.dp)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                Icons.Filled.Warning, null,
                                modifier = Modifier.size(16.dp),
                                tint = VelaColors.ErrorRed
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(stringResource(R.string.enroll_legacy_title), fontSize = 13.sp, fontWeight = FontWeight.Bold, color = VelaColors.ErrorRed)
                        }
                        Spacer(Modifier.height(4.dp))
                        Text(
                            stringResource(R.string.enroll_legacy_warning),
                            fontSize = 11.sp,
                            color = VelaColors.TextSecondary
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            stringResource(R.string.enroll_legacy_warning_bold),
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }

                verificationCode?.let { code ->
                    Spacer(Modifier.height(16.dp))
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(VelaColors.WarningAmberBg)
                            .padding(12.dp)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                Icons.Filled.VerifiedUser, null,
                                modifier = Modifier.size(16.dp),
                                tint = VelaColors.WarningAmber
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(stringResource(R.string.enroll_verify_title), fontSize = 13.sp, fontWeight = FontWeight.Bold, color = VelaColors.WarningAmber)
                        }
                        Spacer(Modifier.height(4.dp))
                        Text(
                            stringResource(R.string.enroll_verify_body),
                            fontSize = 11.sp,
                            color = VelaColors.TextSecondary
                        )
                        Spacer(Modifier.height(8.dp))
                        Text(
                            code,
                            fontSize = 20.sp,
                            fontWeight = FontWeight.Bold,
                            textAlign = TextAlign.Center,
                            letterSpacing = 2.sp,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.padding(top = 4.dp)
                        ) {
                            Checkbox(
                                checked = codeConfirmed,
                                onCheckedChange = { codeConfirmed = it },
                                colors = CheckboxDefaults.colors(checkedColor = VelaColors.Violet)
                            )
                            Text(
                                stringResource(R.string.enroll_verify_checkbox),
                                fontSize = 12.sp,
                                color = VelaColors.TextSecondary
                            )
                        }
                    }
                }

                Spacer(Modifier.height(24.dp))

                VelaButton(
                    text = when {
                        isEnrolling -> stringResource(R.string.enroll_enrolling)
                        isV3Code -> stringResource(R.string.enroll_continue)
                        else -> stringResource(R.string.enroll_action)
                    },
                    onClick = {
                        if (enrollmentCode.isNotBlank()) {
                            onEnroll(serverUrl.trim(), enrollmentCode.trim())
                        }
                    },
                    style = VelaButtonStyle.Gradient,
                    enabled = enrollmentCode.isNotBlank() && !isEnrolling && (codeConfirmed || isV3Code),
                    icon = Icons.Filled.DevicesOther
                )

                Spacer(Modifier.height(12.dp))

                VelaButton(
                    text = stringResource(R.string.common_back),
                    onClick = onBack,
                    style = VelaButtonStyle.TextOnly
                )
            }

            Spacer(Modifier.weight(1f))

            Row(
                modifier = Modifier.padding(bottom = 16.dp),
                horizontalArrangement = Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(Icons.Outlined.Lock, null, modifier = Modifier.size(12.dp), tint = VelaColors.TextMuted)
                Spacer(Modifier.width(6.dp))
                Text(
                    stringResource(R.string.enroll_footer),
                    fontSize = 11.sp,
                    color = VelaColors.TextMuted
                )
            }
        }
    }
}

private data class EnrollmentQrPart(
    val index: Int,
    val total: Int,
    val payload: String
)

private fun parseEnrollmentQr(value: String): EnrollmentQrPart? {
    val prefix = "VELA-ENROLL:"
    if (!value.startsWith(prefix)) return null
    val rest = value.removePrefix(prefix)
    val firstColon = rest.indexOf(':')
    if (firstColon <= 0) return null
    val range = rest.substring(0, firstColon)
    val slash = range.indexOf('/')
    if (slash <= 0) return null
    val index = range.substring(0, slash).toIntOrNull() ?: return null
    val total = range.substring(slash + 1).toIntOrNull() ?: return null
    val payload = rest.substring(firstColon + 1)
    if (index !in 1..total || payload.isEmpty()) return null
    return EnrollmentQrPart(index, total, payload)
}
