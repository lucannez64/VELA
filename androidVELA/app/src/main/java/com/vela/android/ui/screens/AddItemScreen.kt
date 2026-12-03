package com.vela.android.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CreditCard
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.vela.android.MainActivity
import com.vela.android.R
import com.vela.android.core.*
import com.vela.android.core.VaultItem
import com.vela.android.core.VaultMeta
import com.vela.android.ui.components.*
import com.vela.android.ui.components.VelaButton
import com.vela.android.ui.components.VelaButtonStyle
import com.vela.android.ui.components.VelaCard
import com.vela.android.ui.components.VelaTextField
import com.vela.android.ui.components.VelaTopBar
import com.vela.android.ui.theme.VelaColors
import java.security.SecureRandom
import java.time.Instant
import java.util.UUID

@Composable
fun AddItemScreen(
    editItem: VaultItem? = null,
    onSave: (VaultItem) -> Unit,
    onBack: () -> Unit,
    initialPassword: String = "",
    readOnly: Boolean = com.vela.android.core.VelaRepositories.vault.richerVaultReadOnly,
    organization: VaultOrganization = VelaRepositories.vault.organization.value
) {
    val activity = LocalContext.current as? MainActivity
    val context = LocalContext.current
    val qrScanTitle = stringResource(R.string.add_item_scan_totp_qr_code)
    val qrMainAppMessage = stringResource(R.string.add_item_qr_scan_main_app)
    val qrScanCancelledMessage = stringResource(R.string.add_item_scan_cancelled)
    val qrTotpScannedMessage = stringResource(R.string.add_item_totp_qr_scanned)
    val qrUnsupportedMessage = stringResource(R.string.add_item_unsupported_qr)
    val defaultUntitledName = stringResource(R.string.add_item_default_name_untitled)
    val defaultCardName = stringResource(R.string.add_item_default_name_card)
    val defaultNoteName = stringResource(R.string.add_item_default_name_note)
    val defaultIdentityName = stringResource(R.string.add_item_default_name_identity)
    val saveErrorFallback = stringResource(R.string.add_item_error_save)
    val initialType = when (editItem) {
        is VaultItem.CreditCard -> "card"
        is VaultItem.SecureNote -> "note"
        is VaultItem.Identity -> "identity"
        is VaultItem.Passkey -> "passkey"
        is VaultItem.FileBlob -> "file"
        is VaultItem.BreachMonitor -> "breach"
        else -> "login"
    }
    var richData by remember(editItem?.id) { mutableStateOf(editItem?.rich ?: RichData()) }
    var firstName by remember(editItem?.id) { mutableStateOf((editItem as? VaultItem.Identity)?.firstName.orEmpty()) }
    var lastName by remember(editItem?.id) { mutableStateOf((editItem as? VaultItem.Identity)?.lastName.orEmpty()) }
    var ssn by remember(editItem?.id) { mutableStateOf((editItem as? VaultItem.Identity)?.ssn.orEmpty()) }
    var saveError by remember { mutableStateOf<String?>(null) }
    var selectedType by remember(editItem?.id) { mutableStateOf(initialType) }
    var name by remember(editItem?.id) { mutableStateOf(editItem?.name.orEmpty()) }
    var url by remember(editItem?.id) { mutableStateOf((editItem as? VaultItem.Login)?.url.orEmpty()) }
    var username by remember(editItem?.id) { mutableStateOf((editItem as? VaultItem.Login)?.username.orEmpty()) }
    var password by remember(editItem?.id) { mutableStateOf((editItem as? VaultItem.Login)?.password ?: initialPassword) }
    var totp by remember(editItem?.id) { mutableStateOf((editItem as? VaultItem.Login)?.totp.orEmpty()) }
    var notes by remember(editItem?.id) {
        mutableStateOf(
            when (editItem) {
                is VaultItem.Login -> editItem.notes.orEmpty()
                is VaultItem.SecureNote -> editItem.content
                is VaultItem.CreditCard -> editItem.notes.orEmpty()
                // Identities, passkeys and other types keep their notes on edit.
                else -> editItem?.notes.orEmpty()
            }
        )
    }
    var cardNumber by remember(editItem?.id) { mutableStateOf((editItem as? VaultItem.CreditCard)?.cardNumber.orEmpty()) }
    var cardholder by remember(editItem?.id) { mutableStateOf((editItem as? VaultItem.CreditCard)?.cardholderName.orEmpty()) }
    var expiration by remember(editItem?.id) { mutableStateOf((editItem as? VaultItem.CreditCard)?.expiration.orEmpty()) }
    var cvv by remember(editItem?.id) { mutableStateOf((editItem as? VaultItem.CreditCard)?.cvv.orEmpty()) }
    var pin by remember(editItem?.id) { mutableStateOf((editItem as? VaultItem.CreditCard)?.pin.orEmpty()) }
    var totpScanMessage by remember(editItem?.id) { mutableStateOf<String?>(null) }

    var advanced by remember { mutableStateOf(false) }
    var generatorOpen by remember { mutableStateOf(false) }
    Box(Modifier.fillMaxSize()) {
        InstrumentSheet(true, if (editItem == null) stringResource(R.string.add_item_sheet_create_title) else stringResource(R.string.add_item_sheet_edit_title), onBack) {
            if (editItem == null) {
                val typeOptions = listOf(
                    "login" to R.string.add_item_type_login,
                    "card" to R.string.add_item_type_card,
                    "note" to R.string.add_item_type_note,
                    "identity" to R.string.add_item_type_identity
                )
                val typeLabels = typeOptions.map { it.first to stringResource(it.second) }
                val selectedTypeLabel = typeLabels.firstOrNull { it.first == selectedType }?.second
                    ?: when (selectedType) {
                        "passkey" -> stringResource(R.string.add_item_type_passkey)
                        "file" -> stringResource(R.string.add_item_type_file)
                        "breach" -> stringResource(R.string.add_item_type_breach)
                        else -> selectedType.replaceFirstChar { it.uppercase() }
                    }
                ChipRow(typeLabels.map { it.second }, selectedTypeLabel,
                    { label -> selectedType = typeLabels.firstOrNull { it.second == label }?.first ?: selectedType })
            }
            SheetInput(stringResource(R.string.add_item_field_name), name, { name = it }, stringResource(R.string.add_item_placeholder_name))
            when (selectedType) {
                "login" -> {
                    SheetInput(stringResource(R.string.add_item_field_username), username, { username = it }, stringResource(R.string.add_item_placeholder_username), keyboard = KeyboardType.Email)
                    SheetInput(stringResource(R.string.add_item_field_password), password, { password = it }, stringResource(R.string.add_item_placeholder_password), secret = true)
                    InstrumentPill(stringResource(R.string.add_item_generate_password), { generatorOpen = true },
                        Modifier.padding(top = 10.dp), icon = InstrumentIcons.Dice)
                    SheetInput(stringResource(R.string.add_item_field_website), url, { url = it }, stringResource(R.string.add_item_placeholder_website), keyboard = KeyboardType.Uri)
                    InstrumentPill(if (advanced) stringResource(R.string.add_item_fewer_options) else stringResource(R.string.add_item_authenticator_notes), { advanced = !advanced }, Modifier.padding(top = 16.dp))
                    if (advanced || totp.isNotBlank() || notes.isNotBlank()) {
                        SheetInput(stringResource(R.string.add_item_field_totp_secret), totp, { totp = it }, stringResource(R.string.add_item_placeholder_totp_secret), secret = true)
                        InstrumentPill(stringResource(R.string.add_item_scan_totp_qr), {
                            if (activity == null) totpScanMessage = qrMainAppMessage
                            else activity.launchQrScanner(qrScanTitle) { contents ->
                                when {
                                    contents.isNullOrEmpty() -> totpScanMessage = qrScanCancelledMessage
                                    isSupportedTotpQr(contents) -> { totp = contents; totpScanMessage = qrTotpScannedMessage }
                                    else -> totpScanMessage = qrUnsupportedMessage
                                }
                            }
                        }, Modifier.padding(top = 10.dp), icon = InstrumentIcons.Grid)
                        totpScanMessage?.let { InstrumentFine(it) }
                        SheetInput(stringResource(R.string.add_item_field_notes), notes, { notes = it }, stringResource(R.string.add_item_placeholder_notes_readonly), multiline = true)
                    }
                }
                "card" -> {
                    SheetInput(stringResource(R.string.add_item_field_cardholder), cardholder, { cardholder = it }, stringResource(R.string.add_item_placeholder_cardholder))
                    SheetInput(stringResource(R.string.add_item_field_card_number), cardNumber, { cardNumber = it }, stringResource(R.string.add_item_placeholder_card_number), mono = true, keyboard = KeyboardType.Number)
                    SheetInput(stringResource(R.string.add_item_field_expires), expiration, { expiration = it }, stringResource(R.string.add_item_placeholder_expiry))
                    SheetInput(stringResource(R.string.add_item_field_cvv), cvv, { cvv = it }, secret = true, keyboard = KeyboardType.Number)
                    SheetInput(stringResource(R.string.add_item_field_pin), pin, { pin = it }, secret = true, keyboard = KeyboardType.Number)
                    SheetInput(stringResource(R.string.add_item_field_notes), notes, { notes = it }, multiline = true)
                }
                "identity" -> {
                    SheetInput(stringResource(R.string.add_item_field_first_name), firstName, { firstName = it })
                    SheetInput(stringResource(R.string.add_item_field_last_name), lastName, { lastName = it })
                    SheetInput(stringResource(R.string.add_item_field_identity_number), ssn, { ssn = it }, secret = true)
                    SheetInput(stringResource(R.string.add_item_field_notes), notes, { notes = it }, multiline = true)
                }
                "note" -> SheetInput(stringResource(R.string.add_item_field_notes), notes, { notes = it }, stringResource(R.string.add_item_placeholder_notes_encrypted), multiline = true)
            }
            RichItemEditor(richData, organization, selectedType) { richData = it }
            saveError?.let { androidx.compose.material3.Text(it, color = VelaColors.ErrorRed) }
            Spacer(Modifier.height(24.dp))
            VelaButton(
                text = if (readOnly) stringResource(R.string.add_item_button_read_only) else if (editItem == null) stringResource(R.string.add_item_button_add) else stringResource(R.string.add_item_button_save_changes),
                onClick = {
                    val item = when (selectedType) {
                        "login" -> VaultItem.Login(
                            meta = VaultMeta(
                                id = editItem?.id ?: UUID.randomUUID().toString(),
                                name = name.ifBlank { defaultUntitledName },
                                notes = notes.ifBlank { null },
                                createdAt = editItem?.createdAt ?: Instant.now(),
                                updatedAt = Instant.now(),
                                lastModifiedDevice = editItem?.lastModifiedDevice,
                                favorite = editItem?.favorite ?: false,
                                shared = editItem?.shared ?: false,
                                shareRecipient = editItem?.shareRecipient
                            ),
                            url = url,
                            username = username,
                            password = password,
                            totp = totp.ifBlank { null },
                            appIds = (editItem as? VaultItem.Login)?.appIds.orEmpty()
                        )
                        "card" -> VaultItem.CreditCard(
                            meta = VaultMeta(
                                id = editItem?.id ?: UUID.randomUUID().toString(),
                                name = name.ifBlank { cardholder.ifBlank { defaultCardName } },
                                notes = notes.ifBlank { null },
                                createdAt = editItem?.createdAt ?: Instant.now(),
                                updatedAt = Instant.now(),
                                lastModifiedDevice = editItem?.lastModifiedDevice,
                                favorite = editItem?.favorite ?: false,
                                shared = editItem?.shared ?: false,
                                shareRecipient = editItem?.shareRecipient
                            ),
                            cardholderName = cardholder,
                            cardNumber = cardNumber,
                            expiration = expiration,
                            cvv = cvv,
                            pin = pin.ifBlank { null }
                        )
                        "note" -> VaultItem.SecureNote(
                            meta = VaultMeta(
                                id = editItem?.id ?: UUID.randomUUID().toString(),
                                name = name.ifBlank { defaultNoteName },
                                notes = null,
                                createdAt = editItem?.createdAt ?: Instant.now(),
                                updatedAt = Instant.now(),
                                lastModifiedDevice = editItem?.lastModifiedDevice,
                                favorite = editItem?.favorite ?: false,
                                shared = editItem?.shared ?: false,
                                shareRecipient = editItem?.shareRecipient
                            ),
                            content = notes
                        )
                        "identity" -> VaultItem.Identity(
                            meta = editItem?.meta?.copy(name = name.ifBlank { defaultIdentityName }, notes = notes.ifBlank { null }, updatedAt = Instant.now())
                                ?: VaultMeta(name = name.ifBlank { defaultIdentityName }, notes = notes.ifBlank { null }),
                            firstName = firstName, lastName = lastName, ssn = ssn
                        )
                        else -> editItem?.withMeta { it.copy(name = name, notes = notes.ifBlank { null }, updatedAt = Instant.now()) }
                            ?: error("Unsupported item type")
                    }
                    try {
                        if (organization.enabled) organization.validate(richData, editItem?.rich ?: RichData())
                        onSave(item.withRich(richData))
                    } catch (e: Exception) { saveError = e.message ?: saveErrorFallback }
                },
                style = VelaButtonStyle.Gradient,
                enabled = !readOnly && when (selectedType) {
                    "login" -> username.isNotBlank() || password.isNotBlank() || name.isNotBlank()
                    "card" -> cardNumber.isNotBlank()
                    "note" -> notes.isNotBlank() || name.isNotBlank()
                    else -> true
                }
            )

            Spacer(Modifier.height(32.dp))
        }
        if (generatorOpen) InstrumentSheet(true, stringResource(R.string.add_item_sheet_generate_password), { generatorOpen = false }) {
            GeneratorScreen(onSaveLogin = { generated -> password = generated; generatorOpen = false },
                embedded = true, useLabel = stringResource(R.string.add_item_use_password))
        }
    }
}

private fun isSupportedTotpQr(contents: String): Boolean {
    if (contents.startsWith("otpauth://", ignoreCase = true)) return true
    return contents.matches(Regex("^[A-Z2-7=\\s-]{16,}$", RegexOption.IGNORE_CASE))
}
