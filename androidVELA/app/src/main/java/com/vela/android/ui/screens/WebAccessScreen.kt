package com.vela.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.vela.android.MainActivity
import com.vela.android.R
import com.vela.android.core.VelaRepositories
import com.vela.android.ui.components.SegmentedControl
import com.vela.android.ui.components.VelaButton
import com.vela.android.ui.components.VelaButtonStyle
import com.vela.android.ui.components.VelaCard
import com.vela.android.ui.components.VelaCardStyle
import com.vela.android.ui.components.VelaTopBar
import com.vela.android.ui.theme.VelaColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private data class TtlOption(val labelRes: Int, val secs: Long)

private val TTL_OPTIONS = listOf(
    TtlOption(R.string.web_access_ttl_30m, 30 * 60),
    TtlOption(R.string.web_access_ttl_1h, 60 * 60),
    TtlOption(R.string.web_access_ttl_8h, 8 * 60 * 60),
    TtlOption(R.string.web_access_ttl_24h, 24 * 60 * 60),
)

/**
 * Approve a browser's temporary, revocable web access to this vault
 * (EPHEMERAL_WEB_ACCESS_DESIGN.md). Scan the code shown by the web page, pick a
 * duration, and approve. Read-only is the default; read-write is behind an
 * explicit "I trust this device" toggle.
 */
@Composable
fun WebAccessScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val activity = context as? MainActivity
    val scope = rememberCoroutineScope()

    var qrJson by remember { mutableStateOf<String?>(null) }
    var mode by remember { mutableStateOf("ro") }
    var showAdvanced by remember { mutableStateOf(false) }
    var ttlSecs by remember { mutableStateOf(TTL_OPTIONS[0].secs) }
    var busy by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }

    Column(Modifier.fillMaxSize().background(VelaColors.SurfaceBase)) {
        VelaTopBar(title = stringResource(R.string.web_access_title), onBack = onBack)

        Column(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(20.dp)
        ) {
            Spacer(Modifier.height(8.dp))
            Text(
                stringResource(R.string.web_access_intro),
                color = VelaColors.TextSecondary,
                fontSize = 14.sp,
            )

            Spacer(Modifier.height(24.dp))

            VelaButton(
                text = if (qrJson == null) stringResource(R.string.web_access_scan_code) else stringResource(R.string.web_access_rescan),
                onClick = {
                    if (activity == null) {
                        error = context.getString(R.string.web_access_error_scanner)
                    } else {
                        activity.launchQrScanner(context.getString(R.string.web_access_scan_prompt)) { contents ->
                            if (contents.isNullOrBlank()) {
                                status = context.getString(R.string.web_access_scan_cancelled)
                            } else {
                                qrJson = contents.trim()
                                status = context.getString(R.string.web_access_code_scanned)
                                error = null
                            }
                        }
                    }
                },
                style = VelaButtonStyle.Surface,
                icon = Icons.Filled.QrCodeScanner,
                enabled = !busy,
            )

            Spacer(Modifier.height(24.dp))

            Text(stringResource(R.string.web_access_duration), color = VelaColors.TextMuted, fontSize = 12.sp, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(8.dp))
            SegmentedControl(
                options = TTL_OPTIONS.map { it.secs to context.getString(it.labelRes) },
                selected = ttlSecs,
                onSelect = { ttlSecs = it }
            )

            Spacer(Modifier.height(24.dp))

            if (!showAdvanced) {
                VelaButton(
                    text = stringResource(R.string.web_access_advanced_trust),
                    onClick = { showAdvanced = true },
                    style = VelaButtonStyle.TextOnly,
                    enabled = !busy,
                )
            } else {
                Text(stringResource(R.string.web_access_mode), color = VelaColors.TextMuted, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(8.dp))
                SegmentedControl(
                    options = listOf("ro" to stringResource(R.string.web_access_mode_read_only), "rw" to stringResource(R.string.web_access_mode_read_write)),
                    selected = mode,
                    onSelect = { mode = it }
                )
                if (mode == "rw") {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        stringResource(R.string.web_access_read_write_warning),
                        color = VelaColors.ErrorRed,
                        fontSize = 12.sp,
                    )
                }
            }

            Spacer(Modifier.height(24.dp))

            error?.let {
                VelaCard(style = VelaCardStyle.Error) {
                    Text(it, color = VelaColors.ErrorRed, fontSize = 13.sp)
                }
                Spacer(Modifier.height(8.dp))
            }
            status?.let {
                if (error == null) {
                    Text(it, color = VelaColors.TextMuted, fontSize = 12.sp)
                    Spacer(Modifier.height(8.dp))
                }
            }

            VelaButton(
                text = if (busy) stringResource(R.string.web_access_approving) else stringResource(R.string.web_access_approve),
                onClick = {
                    val code = qrJson
                    if (code == null) {
                        error = context.getString(R.string.web_access_error_scan_first)
                        return@VelaButton
                    }
                    busy = true
                    error = null
                    val chosenMode = mode
                    val chosenTtl = ttlSecs
                    scope.launch(Dispatchers.IO) {
                        runCatching { VelaRepositories.sharing.grantWebAccess(code, chosenMode, chosenTtl) }
                            .onSuccess {
                                withContext(Dispatchers.Main) {
                                    busy = false
                                    status = context.getString(R.string.web_access_granted)
                                    onBack()
                                }
                            }
                            .onFailure { e ->
                                withContext(Dispatchers.Main) {
                                    busy = false
                                    error = e.message ?: context.getString(R.string.web_access_error_grant)
                                }
                            }
                    }
                },
                style = VelaButtonStyle.Gradient,
                icon = Icons.Filled.Public,
                enabled = !busy && qrJson != null,
            )

            Spacer(Modifier.height(24.dp))
        }
    }
}
