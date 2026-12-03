package com.vela.android.ui.screens

import android.content.Context
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.vela.android.R
import com.vela.android.core.VaultItem
import com.vela.android.core.accountsNeedingAttention
import com.vela.android.security.SecureClipboard
import com.vela.android.sync.SyncState
import com.vela.android.ui.components.*
import com.vela.android.ui.theme.*
import kotlinx.coroutines.launch
import java.security.SecureRandom

private fun greeting(context: Context): String = when (java.time.LocalTime.now().hour) {
    in 5..11 -> context.getString(R.string.overview_greeting_morning)
    in 12..17 -> context.getString(R.string.overview_greeting_afternoon)
    else -> context.getString(R.string.overview_greeting_evening)
}

@Composable
internal fun VaultItem.rowSubtitle(): String = when (this) {
    is VaultItem.Login -> username.ifBlank { url.displayHost() }
    is VaultItem.Identity -> listOf(firstName,lastName).filter(String::isNotBlank).joinToString(" ")
    is VaultItem.CreditCard -> listOf("•••• ${cardNumber.filter(Char::isDigit).takeLast(4)}", expiration).filter(String::isNotBlank).joinToString(" · ")
    is VaultItem.Passkey -> userName.ifBlank { rpId }
    is VaultItem.SecureNote -> stringResource(R.string.overview_private_note)
    else -> kindLabel
}

/** The vault's standard row, shared by Overview and Vault. */
@Composable
fun VaultItemRow(item: VaultItem, needsReview: Boolean = false, modifier: Modifier = Modifier, onClick: () -> Unit) {
    val favicon = (item as? VaultItem.Login)?.url?.takeIf { it.isNotBlank() }
    InstrumentItemRow(item.glyph, item.name, item.rowSubtitle(), onClick, modifier,
        needsReview = needsReview, favorite = item.favorite, faviconUrl = favicon)
}

@Composable
fun OverviewScreen(items: List<VaultItem>, syncState: SyncState, onItem: (VaultItem) -> Unit,
    onVault: () -> Unit, onFavorites: () -> Unit, onGenerate: () -> Unit, onLock: () -> Unit,
    onAttention: () -> Unit = onVault, recentIds: List<String> = emptyList()) {
    val context = LocalContext.current
    val greet = remember { greeting(context) }
    val attentionIds = remember(items) { items.accountsNeedingAttention() }
    val recent = remember(items, recentIds) {
        val byId = items.associateBy { it.id }
        (recentIds.mapNotNull(byId::get) + items.sortedByDescending { it.updatedAt }).distinctBy { it.id }.take(3)
    }
    LazyColumn(Modifier.fillMaxSize().background(VelaColors.SurfaceBase),
        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 10.dp, bottom = 20.dp)) {
        item { Box(Modifier.arrive(0)) { InstrumentBrand(onLock, syncState) } }
        item { InstrumentHeading(stringResource(R.string.overview_title), greet, modifier = Modifier.arrive(1)) }
        item {
            SunrisePanel(Modifier.heightIn(min = 207.dp).arrive(2, 14.dp)) {
                Column(Modifier.padding(22.dp)) {
                    InstrumentLabel(stringResource(R.string.overview_panel_label), color = Color(0xFFB2ACC3))
                    Spacer(Modifier.height(10.dp))
                    Text(stringResource(R.string.overview_panel_headline), fontFamily = InstrumentDisplay, fontSize = 29.sp, lineHeight = 33.sp,
                        letterSpacing = (-.9).sp, fontWeight = FontWeight.Medium, color = Color(0xFFF3F2EF))
                    Spacer(Modifier.height(26.dp))
                    Row(verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                        DotMatrix(items.size.toString().padStart(2, '0'), color = Color(0xFFE9DCFF), pitch = 5.5.dp)
                        InstrumentFine(stringResource(R.string.overview_panel_caption), size = 10.sp, color = Color(0xC7E6DDF5),
                            align = androidx.compose.ui.text.style.TextAlign.End)
                    }
                }
            }
        }
        item {
            Row(Modifier.padding(top = 12.dp).height(IntrinsicSize.Min).arrive(3), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                InstrumentTile(InstrumentIcons.Star, items.count { it.favorite }.toString(), stringResource(R.string.overview_favourites), onFavorites, Modifier.weight(1f).fillMaxHeight())
                InstrumentTile(InstrumentIcons.Dice, stringResource(R.string.overview_generate), stringResource(R.string.overview_generate_subtitle), onGenerate, Modifier.weight(1f).fillMaxHeight())
            }
        }
        if (attentionIds.isNotEmpty()) item {
            val n = attentionIds.size
            Row(
                Modifier.padding(top = 16.dp).arrive(4).fillMaxWidth()
                    .instrumentPanel(18.dp, Ink.red.copy(alpha = .24f), Ink.red.copy(alpha = .04f).compositeOver(Ink.panel))
                    .instrumentClick(onClick = onAttention).padding(15.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                InstrumentIcon(InstrumentIcons.Shield, 20.dp, Ink.red)
                Spacer(Modifier.width(10.dp))
                Column(Modifier.weight(1f)) {
                    Text(pluralStringResource(R.plurals.overview_accounts_attention, n, n),
                        fontSize = 14.sp, fontWeight = FontWeight.Medium, color = VelaColors.TextPrimary)
                    Spacer(Modifier.height(3.dp))
                    InstrumentFine(stringResource(R.string.overview_attention_hint), size = 10.sp)
                }
                InstrumentIcon(InstrumentIcons.Chev, 16.dp, VelaColors.TextMuted)
            }
        }
        item { SectionHead(stringResource(R.string.overview_section_recent), Modifier.arrive(5)) { TextAction(stringResource(R.string.overview_view_all), onVault) } }
        if (items.isEmpty()) item {
            Column(Modifier.fillMaxWidth().padding(vertical = 32.dp).arrive(6), horizontalAlignment = Alignment.CenterHorizontally) {
                Text(stringResource(R.string.overview_empty_title), fontFamily = InstrumentDisplay, fontSize = 18.sp, color = VelaColors.TextPrimary)
                Spacer(Modifier.height(12.dp))
                InstrumentFine(stringResource(R.string.overview_empty_body))
                Spacer(Modifier.height(16.dp))
                InstrumentPill(stringResource(R.string.overview_open_vault), onVault, icon = InstrumentIcons.Vault)
            }
        }
        itemsIndexed(recent, key = { _, it -> it.id }) { i, item ->
            VaultItemRow(item, item.id in attentionIds, Modifier.arrive(6 + i)) { onItem(item) }
        }
    }
}

private fun Color.compositeOver(background: Color): Color {
    val a = alpha
    return Color(red * a + background.red * (1 - a), green * a + background.green * (1 - a), blue * a + background.blue * (1 - a), 1f)
}

@Composable
fun MoreScreen(userId: String?, onNavigate: (String) -> Unit, onLock: () -> Unit, syncState: SyncState? = null,
    favorites: Int? = null, attention: Int? = null) {
    LazyColumn(Modifier.fillMaxSize().background(VelaColors.SurfaceBase), contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 10.dp, bottom = 20.dp)) {
        item { Box(Modifier.arrive(0)) { InstrumentBrand(onLock, syncState) } }
        item {
            Row(
                Modifier.padding(top = 3.dp, bottom = 25.dp).arrive(1).fillMaxWidth().instrumentPanel(22.dp, Ink.line, Ink.panel)
                    .instrumentClick { onNavigate("settings") }.padding(17.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                InstrumentAvatar(InstrumentIcons.User, large = true)
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(stringResource(R.string.more_title), fontFamily = InstrumentDisplay, fontSize = 18.sp, fontWeight = FontWeight.Medium, color = VelaColors.TextPrimary)
                    Spacer(Modifier.height(4.dp))
                    Text(userId ?: stringResource(R.string.more_local_account), fontSize = 10.sp, color = VelaColors.TextMuted, maxLines = 1,
                        overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
                    Spacer(Modifier.height(4.dp))
                    InstrumentLabel(stringResource(R.string.more_device_label), size = 8.sp, color = Ink.faint)
                }
                InstrumentIcon(InstrumentIcons.Chev, 15.dp, VelaColors.TextMuted)
            }
        }
        item { Box(Modifier.arrive(2)) { GroupLabel(stringResource(R.string.more_section_vault)) } }
        item { InstrumentGroup(Modifier.arrive(2)) {
            InstrumentMenuRow(InstrumentIcons.Star, stringResource(R.string.more_favourites), favorites?.toString()) { onNavigate("favorites") }
            GroupDivider()
            InstrumentMenuRow(InstrumentIcons.Shield, stringResource(R.string.more_needs_attention), attention?.takeIf { it > 0 }?.toString()) { onNavigate("attention") }
        } }
        item { Box(Modifier.arrive(3)) { GroupLabel(stringResource(R.string.more_section_security)) } }
        item { InstrumentGroup(Modifier.arrive(3)) {
            InstrumentMenuRow(InstrumentIcons.Share, stringResource(R.string.more_sharing)) { onNavigate("sharing") }
            GroupDivider()
            InstrumentMenuRow(InstrumentIcons.Shield, stringResource(R.string.more_breach_watch)) { onNavigate("breach_monitor") }
        } }
        item { Box(Modifier.arrive(4)) { GroupLabel(stringResource(R.string.more_section_device)) } }
        item { InstrumentGroup(Modifier.arrive(4)) {
            InstrumentMenuRow(InstrumentIcons.Device, stringResource(R.string.more_devices)) { onNavigate("devices") }
            GroupDivider()
            InstrumentMenuRow(InstrumentIcons.Pulse, stringResource(R.string.more_activity)) { onNavigate("audit_log") }
            GroupDivider()
            InstrumentMenuRow(InstrumentIcons.Gear, stringResource(R.string.more_settings)) { onNavigate("settings") }
        } }
        item { InstrumentPill(stringResource(R.string.common_lock_vault), onLock, Modifier.fillMaxWidth().padding(top = 12.dp).arrive(5), icon = InstrumentIcons.Lock, style = PillStyle.Primary) }
    }
}

@Composable
fun GroupLabel(text: String) {
    InstrumentLabel(text, Modifier.padding(start = 3.dp, end = 3.dp, top = 11.dp, bottom = 12.dp), color = Ink.faint)
}

@Composable
fun GeneratorScreen(onSaveLogin: (String) -> Unit, syncState: SyncState? = null, embedded: Boolean = false, useLabel: String? = null) {
    val context = LocalContext.current
    val saveLabel = useLabel ?: stringResource(R.string.generator_save_as_new_login)
    val scope = rememberCoroutineScope()
    val toast = LocalInstrumentToast.current
    val random = remember { SecureRandom() }
    val words = remember { context.assets.open("instrument-words.txt").bufferedReader().use { it.readLines().filter(String::isNotBlank) } }
    var phrase by remember { mutableStateOf(false) }
    var length by remember { mutableIntStateOf(20) }
    var wordCount by remember { mutableIntStateOf(4) }
    val optionNames = remember { listOf("Uppercase", "Lowercase", "Numbers", "Symbols") }
    val options = remember { mutableStateMapOf("Uppercase" to true, "Lowercase" to true, "Numbers" to true, "Symbols" to true) }
    fun generate(): String {
        if (phrase) return List(wordCount) { words[random.nextInt(words.size)] }.joinToString("-")
        val sets = buildList {
            if (options["Uppercase"] == true) add("ABCDEFGHJKLMNPQRSTUVWXYZ")
            if (options["Lowercase"] == true) add("abcdefghijkmnopqrstuvwxyz")
            if (options["Numbers"] == true) add("23456789")
            if (options["Symbols"] == true) add("!@#$%&*+-=?")
        }.ifEmpty { listOf("abcdefghijkmnopqrstuvwxyz") }
        val alphabet = sets.joinToString("")
        // One from each chosen group, so "Numbers" really means at least one number.
        val chars = MutableList(length) { alphabet[random.nextInt(alphabet.length)] }
        sets.forEachIndexed { i, set -> chars[i] = set[random.nextInt(set.length)] }
        java.util.Collections.shuffle(chars, random)
        return chars.joinToString("")
    }
    var value by remember { mutableStateOf(generate()) }
    var spins by remember { mutableIntStateOf(0) }
    fun regenerate() { value = generate(); spins++ }

    val lime = Ink.lime; val violet = VelaColors.Violet
    val container = if (embedded) Modifier.fillMaxWidth() else Modifier.fillMaxSize()
        .background(VelaColors.SurfaceBase).verticalScroll(rememberScrollState())
        .padding(start = 20.dp, end = 20.dp, top = 10.dp, bottom = 20.dp)
    Column(container) {
        if (!embedded) {
            Box(Modifier.arrive(0)) { InstrumentBrand(syncState = syncState) }
            InstrumentHeading(stringResource(R.string.generator_section), stringResource(R.string.generator_title), modifier = Modifier.arrive(1))
        }
        Row(Modifier.horizontalScroll(rememberScrollState()).padding(vertical = 3.dp).arrive(2), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            InstrumentChip(stringResource(R.string.generator_password), !phrase, { if (phrase) { phrase = false; regenerate() } })
            InstrumentChip(stringResource(R.string.generator_passphrase), phrase, { if (!phrase) { phrase = true; regenerate() } })
        }
        Column(Modifier.padding(vertical = 16.dp).arrive(3).fillMaxWidth().instrumentPanel(22.dp, Ink.line2, Ink.panel)
            .padding(horizontal = 18.dp, vertical = 20.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                InstrumentLabel(if (phrase) stringResource(R.string.generator_passphrase) else stringResource(R.string.generator_password), Modifier.weight(1f))
                val turn by animateFloatAsState(spins * 180f, tween(450, easing = InstrumentEase), label = "spin")
                Box(Modifier.graphicsLayer { rotationZ = turn }) {
                    InstrumentIconButton(InstrumentIcons.Refresh, stringResource(R.string.generator_generate_again), ::regenerate, iconSize = 16.dp)
                }
            }
            // Readout settles in from 3dp below on every new value.
            val settle = remember { Animatable(1f) }
            LaunchedEffect(value) { settle.snapTo(0f); settle.animateTo(1f, tween(180)) }
            val lift = with(LocalDensity.current) { 3.dp.toPx() }
            Text(
                buildAnnotatedString {
                    value.forEach { c ->
                        when {
                            c.isDigit() -> withStyle(SpanStyle(color = lime)) { append(c) }
                            !c.isLetterOrDigit() && !phrase -> withStyle(SpanStyle(color = violet)) { append(c) }
                            else -> append(c)
                        }
                    }
                },
                Modifier.fillMaxWidth().heightIn(min = 118.dp).padding(top = 8.dp, bottom = 20.dp)
                    .graphicsLayer { alpha = .4f + .6f * settle.value; translationY = (1f - settle.value) * lift },
                fontFamily = InstrumentMono, fontWeight = FontWeight.Medium, fontSize = 22.sp, lineHeight = 37.sp,
                letterSpacing = (-1.1).sp, color = VelaColors.TextPrimary,
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                InstrumentFine(stringResource(R.string.generator_generated_on_device), Modifier.weight(1f), size = 9.sp)
                InstrumentIconButton(InstrumentIcons.Copy, stringResource(R.string.generator_copy_generated_password), {
                    SecureClipboard.copy(context, scope, context.getString(R.string.generator_generated_password_label), value)
                    toast.show(context.getString(R.string.generator_copied_clears_in_seconds, SecureClipboard.clearDelaySeconds))
                }, iconSize = 16.dp)
            }
        }
        Row(Modifier.padding(top = 7.dp).arrive(4), verticalAlignment = Alignment.CenterVertically) {
            InstrumentLabel(if (phrase) stringResource(R.string.generator_words) else stringResource(R.string.generator_length), Modifier.weight(1f))
            Text((if (phrase) wordCount else length).toString(), fontFamily = InstrumentMono, fontSize = 11.sp, color = violet)
        }
        InstrumentSlider(if (phrase) wordCount else length, if (phrase) 3..8 else 8..40, { v ->
            if (phrase && v != wordCount) { wordCount = v; value = generate() }
            if (!phrase && v != length) { length = v; value = generate() }
        }, if (phrase) stringResource(R.string.generator_word_count) else stringResource(R.string.generator_password_length), Modifier.padding(top = 8.dp, bottom = 16.dp).arrive(4))
        if (!phrase) InstrumentGroup(Modifier.arrive(5)) {
            optionNames.forEachIndexed { i, name ->
                if (i > 0) GroupDivider()
                val label = when (name) {
                    "Uppercase" -> stringResource(R.string.generator_option_uppercase)
                    "Lowercase" -> stringResource(R.string.generator_option_lowercase)
                    "Numbers" -> stringResource(R.string.generator_option_numbers)
                    else -> stringResource(R.string.generator_option_symbols)
                }
                InstrumentControlRow(label) {
                    InstrumentToggle(options[name] == true, { on ->
                        // Keep at least one character group switched on.
                        if (on || options.values.count { it } > 1) { options[name] = on; value = generate() }
                        else toast.show(context.getString(R.string.generator_keep_one_character_type))
                    }, label)
                }
            }
        } else InstrumentFine(stringResource(R.string.generator_passphrase_hint), Modifier.arrive(5))
        InstrumentPill(saveLabel, { onSaveLogin(value) }, Modifier.fillMaxWidth().padding(top = 16.dp).arrive(6),
            icon = InstrumentIcons.Plus, style = PillStyle.Primary)
    }
}
