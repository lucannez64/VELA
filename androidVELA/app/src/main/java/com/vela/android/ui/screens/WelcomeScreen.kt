package com.vela.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.vela.android.R
import com.vela.android.ui.components.*
import com.vela.android.ui.theme.*

@Composable
fun WelcomeScreen(onCreateBiometricVault: () -> Unit, onCreatePasswordVault: (String) -> Unit,
    onNavigateToEnroll: () -> Unit, onNavigateToRecover: () -> Unit) {
    var setup by remember { mutableStateOf(false) }
    var password by remember { mutableStateOf("") }
    Column(Modifier.fillMaxSize().background(VelaColors.SurfaceBase).imePadding().verticalScroll(rememberScrollState()).padding(24.dp)) {
        InstrumentBrand()
        SunrisePanel {
            Column(Modifier.padding(24.dp)) {
                Text(stringResource(R.string.welcome_eyebrow), fontFamily = InstrumentMono, fontSize = 10.sp, color = androidx.compose.ui.graphics.Color(0xFFB2ACC3))
                Spacer(Modifier.height(24.dp))
                Text(stringResource(R.string.welcome_headline), fontFamily = InstrumentDisplay, fontSize = 38.sp, lineHeight = 42.sp, color = androidx.compose.ui.graphics.Color(0xFFF3F2EF))
                Spacer(Modifier.height(60.dp))
                Text(stringResource(R.string.welcome_subheadline), color = androidx.compose.ui.graphics.Color(0xFFE6DDF5), fontSize = 13.sp, lineHeight = 20.sp)
            }
        }
        Spacer(Modifier.height(28.dp))
        if (setup) {
            InstrumentHeading(
                stringResource(R.string.welcome_get_started_eyebrow),
                stringResource(R.string.welcome_setup_title),
                stringResource(R.string.welcome_setup_subtitle),
            )
            Spacer(Modifier.height(20.dp))
            VelaTextField(password, { password = it }, label = stringResource(R.string.welcome_master_password_label), isPassword = true, placeholder = stringResource(R.string.welcome_master_password_placeholder))
            Spacer(Modifier.height(18.dp))
            VelaButton(stringResource(R.string.welcome_create_password_vault), { val entered = password; password = ""; onCreatePasswordVault(entered) }, enabled = password.length >= 8, icon = Icons.Outlined.Lock)
            VelaButton(stringResource(R.string.common_back), { password = ""; setup = false }, style = VelaButtonStyle.TextOnly)
        } else {
            VelaButton(stringResource(R.string.welcome_create_biometrics), onCreateBiometricVault, icon = Icons.Outlined.Fingerprint)
            Spacer(Modifier.height(12.dp))
            VelaButton(stringResource(R.string.welcome_create_password), { setup = true }, style = VelaButtonStyle.Surface, icon = Icons.Outlined.Key)
            Spacer(Modifier.height(16.dp))
            VelaButton(stringResource(R.string.welcome_join_account), onNavigateToEnroll, style = VelaButtonStyle.TextOnly, icon = Icons.Outlined.Devices)
            VelaButton(stringResource(R.string.welcome_recover_account), onNavigateToRecover, style = VelaButtonStyle.TextOnly, icon = Icons.Outlined.Restore)
        }
        Spacer(Modifier.height(24.dp))
        InstrumentLabel(stringResource(R.string.welcome_local_first))
    }
}
