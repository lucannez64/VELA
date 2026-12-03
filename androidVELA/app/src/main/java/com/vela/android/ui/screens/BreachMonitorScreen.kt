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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.vela.android.R
import com.vela.android.core.BreachCheckService
import com.vela.android.core.PasswordBreachResult
import com.vela.android.core.VaultItem
import com.vela.android.core.VaultMeta
import com.vela.android.core.VelaRepositories
import com.vela.android.ui.components.VelaButton
import com.vela.android.ui.components.VelaButtonStyle
import com.vela.android.ui.components.VelaCard
import com.vela.android.ui.components.VelaTextField
import com.vela.android.ui.theme.VelaColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.Instant

@Composable
fun BreachMonitorScreen(items: List<VaultItem>, onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var email by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var passwordResults by remember { mutableStateOf<List<PasswordBreachResult>>(emptyList()) }
    var passwordChecking by remember { mutableStateOf(false) }
    var passwordCheckedCount by remember { mutableStateOf(0) }
    var passwordTotalCount by remember { mutableStateOf(0) }
    val monitors = items.filterIsInstance<VaultItem.BreachMonitor>().sortedBy { it.email.lowercase() }

    Column(Modifier.fillMaxSize().background(VelaColors.SurfaceBase).padding(20.dp)) {
        ScreenHeader(stringResource(R.string.breach_title), onBack)
        Spacer(Modifier.height(16.dp))
        VelaCard {
            Text(stringResource(R.string.breach_email_monitoring), fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.height(10.dp))
            VelaTextField(email, { email = it }, label = stringResource(R.string.breach_email_label), placeholder = stringResource(R.string.breach_email_placeholder))
            Spacer(Modifier.height(10.dp))
            VelaButton(
                stringResource(R.string.breach_check_add),
                onClick = {
                    scope.launch(Dispatchers.IO) {
                        runCatching { BreachCheckService.checkEmail(email.trim(), context) }
                            .onSuccess { breaches ->
                                val now = Instant.now()
                                VelaRepositories.vault.addItem(
                                    VaultItem.BreachMonitor(
                                        meta = VaultMeta(
                                            name = email.trim(),
                                            createdAt = now,
                                            updatedAt = now
                                        ),
                                        email = email.trim(),
                                        checkedAt = now,
                                        breachCount = breaches.size,
                                        breaches = breaches
                                    )
                                )
                                VelaRepositories.audit.record("breach_email_checked", "${email.trim()}: ${breaches.size} breach(es)")
                                withContext(Dispatchers.Main) { email = ""; error = null }
                            }
                            .onFailure { e -> withContext(Dispatchers.Main) { error = e.message ?: context.getString(R.string.breach_error_email_check_failed) } }
                    }
                },
                enabled = email.contains("@")
            )
        }

        Spacer(Modifier.height(12.dp))
        VelaCard {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Column(Modifier.weight(1f)) {
                    Text(stringResource(R.string.breach_password_check_title), fontWeight = FontWeight.SemiBold)
                    Text(stringResource(R.string.breach_password_check_description), color = VelaColors.TextMuted, fontSize = 12.sp)
                }
                VelaButton(if (passwordChecking) stringResource(R.string.breach_checking) else stringResource(R.string.breach_check), {
                    scope.launch(Dispatchers.IO) {
                        val passwords = items.filterIsInstance<VaultItem.Login>()
                            .filter { it.password.isNotBlank() }
                            .distinctBy { it.password }
                        withContext(Dispatchers.Main) {
                            error = null
                            passwordResults = emptyList()
                            passwordCheckedCount = 0
                            passwordTotalCount = passwords.size
                            passwordChecking = true
                        }
                        runCatching {
                            val results = mutableListOf<PasswordBreachResult>()
                            passwords.chunked(PASSWORD_CHECK_PARALLELISM).forEach { batch ->
                                val batchResults = batch.map { login ->
                                    async {
                                        val result = BreachCheckService.checkPassword(login.password, context)
                                        if (result.breached) {
                                            result.copy(description = context.getString(R.string.breach_password_breached, login.name, result.count))
                                        } else {
                                            result.copy(description = context.getString(R.string.breach_password_safe, login.name))
                                        }
                                    }
                                }.awaitAll()
                                results += batchResults
                                withContext(Dispatchers.Main) {
                                    passwordCheckedCount = results.size
                                    passwordResults = results.toList()
                                }
                            }
                            results.toList()
                        }.onSuccess { results ->
                            VelaRepositories.audit.record("breach_passwords_checked", "${results.count { it.breached }} exposed password(s)")
                        }.onFailure { e ->
                            withContext(Dispatchers.Main) { error = e.message ?: context.getString(R.string.breach_error_password_check_failed) }
                        }
                        withContext(Dispatchers.Main) { passwordChecking = false }
                    }
                }, style = VelaButtonStyle.Surface, fullWidth = false, enabled = !passwordChecking)
            }
            if (passwordChecking || passwordTotalCount > 0) {
                Spacer(Modifier.height(12.dp))
                LinearProgressIndicator(
                    progress = { if (passwordTotalCount == 0) 0f else passwordCheckedCount.toFloat() / passwordTotalCount.toFloat() },
                    modifier = Modifier.fillMaxWidth(),
                    color = VelaColors.Green,
                    trackColor = VelaColors.SurfaceHighest
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    if (passwordChecking) {
                        stringResource(R.string.breach_progress_checking, passwordCheckedCount, passwordTotalCount)
                    } else {
                        stringResource(R.string.breach_progress_last, passwordCheckedCount, passwordTotalCount)
                    },
                    color = VelaColors.TextMuted,
                    fontSize = 12.sp
                )
            }
        }

        error?.let {
            Spacer(Modifier.height(10.dp))
            Text(it, color = VelaColors.ErrorRed, fontSize = 13.sp)
        }
        Spacer(Modifier.height(16.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            items(monitors, key = { it.id }) { item ->
                VelaCard {
                    Text(item.email, fontWeight = FontWeight.SemiBold)
                    Text(stringResource(R.string.breach_last_checked, item.checkedAt ?: stringResource(R.string.breach_never)), color = VelaColors.TextMuted, fontSize = 12.sp)
                    Text(pluralStringResource(R.plurals.breach_count, item.breachCount, item.breachCount), color = if (item.breachCount > 0) VelaColors.ErrorRed else VelaColors.Green)
                    item.breaches.take(4).forEach { breach ->
                        Spacer(Modifier.height(8.dp))
                        Text(breach.title.ifBlank { breach.name }, fontWeight = FontWeight.Medium, fontSize = 13.sp)
                        Text("${breach.domain} · ${breach.breachDate}", color = VelaColors.TextMuted, fontSize = 12.sp)
                    }
                }
            }
            if (passwordResults.isNotEmpty()) {
                val breachedResults = passwordResults.filter { it.breached }
                items(breachedResults) { result ->
                    VelaCard {
                        Text(
                            stringResource(R.string.breach_exposed_times, result.count),
                            fontWeight = FontWeight.SemiBold,
                            color = VelaColors.ErrorRed
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(result.description, color = VelaColors.TextSecondary, fontSize = 13.sp)
                    }
                }
                if (passwordResults.all { !it.breached }) {
                    item {
                        VelaCard {
                            Text(stringResource(R.string.breach_all_secure_title), fontWeight = FontWeight.SemiBold, color = VelaColors.Green)
                            Spacer(Modifier.height(4.dp))
                            Text(stringResource(R.string.breach_all_secure_body), color = VelaColors.TextSecondary, fontSize = 13.sp)
                        }
                    }
                }
                if (breachedResults.isNotEmpty()) {
                    item {
                        VelaCard {
                            Text(stringResource(R.string.breach_warning_title), fontWeight = FontWeight.SemiBold, color = VelaColors.ErrorRed)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                stringResource(R.string.breach_warning_body, breachedResults.size),
                                color = VelaColors.TextSecondary,
                                fontSize = 13.sp
                            )
                        }
                    }
                }
                item {
                    VelaCard {
                        Text(stringResource(R.string.breach_results_title), fontWeight = FontWeight.SemiBold)
                        Text(stringResource(R.string.breach_results_summary, passwordResults.count { it.breached }, passwordResults.size), color = VelaColors.TextSecondary)
                    }
                }
            }
        }
    }
}

private const val PASSWORD_CHECK_PARALLELISM = 6
