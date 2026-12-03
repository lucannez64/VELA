package com.vela.android.ui.components

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogWindowProvider
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import com.vela.android.R
import com.vela.android.core.*
import com.vela.android.ui.theme.VelaColors
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

@Composable
fun RichDialog(visible: Boolean, title: String, onDismiss: () -> Unit, content: @Composable ColumnScope.() -> Unit) {
    if (!visible) return
    Dialog(onDismiss, DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false, securePolicy = SecureFlagPolicy.Inherit)) {
        // A wrap-content dialog window can measure taller than the display, in which
        // case a bottom sheet aligned to its bottom sits partly off-screen and its
        // scrollable content can never be reached. Force the window to the real
        // display size before laying the sheet out.
        val dialogWindow = (LocalView.current.parent as? DialogWindowProvider)?.window
        LaunchedEffect(dialogWindow) {
            dialogWindow?.setLayout(
                android.view.ViewGroup.LayoutParams.MATCH_PARENT,
                android.view.ViewGroup.LayoutParams.MATCH_PARENT,
            )
        }
        BoxWithConstraints(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.systemBars)) {
            InstrumentSheet(true, title, onDismiss, maxHeight = maxHeight * 0.94f, content = content)
        }
    }
}

/** All records start from the original JSON, preserving fields this build doesn't edit. */
@Composable
fun RichItemEditor(rich: RichData, organization: VaultOrganization, kind: String, onChange: (RichData) -> Unit) {
    var folderPicker by remember { mutableStateOf(false) }
    if (!organization.enabled) {
        InstrumentFine(stringResource(R.string.rich_editor_enable_hint), Modifier.padding(top=16.dp))
        return
    }
    SheetLabel(stringResource(R.string.rich_editor_organization))
    InstrumentPill(stringResource(R.string.rich_editor_folder, organization.folderPath(rich.folderId).ifEmpty { stringResource(R.string.rich_editor_unfiled) }), { folderPicker = true }, Modifier.fillMaxWidth())
    SheetLabel(stringResource(R.string.rich_editor_tags))
    if (organization.tags.isEmpty()) InstrumentFine(stringResource(R.string.rich_editor_create_tags_hint))
    organization.tags.chunked(3).forEach { group ->
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            group.forEach { raw -> val tag=JSONObject(raw); val id=tag.getString("id")
                InstrumentChip(tag.getString("name"),id in rich.tagIds, {
                    val ids=rich.tagIds.toMutableSet(); if(!ids.add(id)) ids.remove(id)
                    onChange(rich.set("tagIds",JSONArray(ids.toList())))
                })
            }
        }
    }
    SheetLabel(stringResource(R.string.rich_editor_custom_fields))
    rich.customFields.forEachIndexed { index, raw ->
        val field=JSONObject(raw); val type=field.getString("type")
        if (type !in listOf("text","concealed","boolean")) {
            InstrumentFine(stringResource(R.string.rich_editor_unsupported_field, field.stringOrEmpty("label")))
        } else {
            fun update(key:String,value:Any) = onChange(rich.setRecords("customFields",rich.customFields.toMutableList().also { it[index]=JSONObject(raw).put(key,value).toString() }))
            SheetInput(stringResource(R.string.rich_editor_field_label),field.stringOrEmpty("label"),{update("label",it)},stringResource(R.string.rich_editor_field_label_placeholder))
            ChipRow(listOf("Text","Secret","Boolean"),when(type){"concealed"->"Secret";"boolean"->"Boolean";else->"Text"},{ selected ->
                val newType=when(selected){"Secret"->"concealed";"Boolean"->"boolean";else->"text"}
                val changed=JSONObject(raw).put("type",newType).put("value",if(newType=="boolean") false else "")
                onChange(rich.setRecords("customFields",rich.customFields.toMutableList().also { it[index]=changed.toString() }))
            })
            if(type=="boolean") InstrumentControlRow(field.stringOrEmpty("label").ifEmpty{stringResource(R.string.rich_editor_value)}) {
                InstrumentToggle(field.optBoolean("value"),{update("value",it)},stringResource(R.string.rich_editor_field_value))
            } else SheetInput(stringResource(R.string.rich_editor_value),field.stringOrEmpty("value"),{update("value",it)},secret=type=="concealed")
            TextAction(stringResource(R.string.rich_editor_remove_field)) { onChange(rich.setRecords("customFields",rich.customFields.filterIndexed { i,_-> i!=index })) }
        }
    }
    InstrumentPill(stringResource(R.string.rich_editor_add_field),{ onChange(rich.setRecords("customFields",rich.customFields+JSONObject().put("id",UUID.randomUUID()).put("label","").put("type","text").put("value","").toString())) },Modifier.padding(top=10.dp),icon=InstrumentIcons.Plus,enabled=rich.customFields.size<128)
    if(kind=="login") {
        SheetLabel(stringResource(R.string.rich_editor_additional_websites))
        InstrumentFine(stringResource(R.string.rich_editor_additional_websites_hint))
        rich.additionalUrls.forEachIndexed { index,raw ->
            val url=JSONObject(raw);val mode=url.optString("match")
            if(mode !in listOf("exact","origin")) InstrumentFine(stringResource(R.string.rich_editor_unsupported_url_rule)) else {
                fun update(key:String,value:String) = onChange(rich.setRecords("additionalUrls",rich.additionalUrls.toMutableList().also { it[index]=JSONObject(raw).put(key,value).toString() }))
                SheetInput(stringResource(R.string.rich_editor_https_website),url.stringOrEmpty("url"),{update("url",it)},"https://example.test")
                ChipRow(listOf("Exact URL","Origin"),if(mode=="exact")"Exact URL" else "Origin",{update("match",if(it=="Origin")"origin" else "exact")})
                TextAction(stringResource(R.string.rich_editor_remove_website)) { onChange(rich.setRecords("additionalUrls",rich.additionalUrls.filterIndexed {i,_->i!=index})) }
            }
        }
        InstrumentPill(stringResource(R.string.rich_editor_add_website),{ onChange(rich.setRecords("additionalUrls",rich.additionalUrls+JSONObject().put("id",UUID.randomUUID()).put("url","").put("match","exact").toString())) },Modifier.padding(top=10.dp),icon=InstrumentIcons.Plus,enabled=rich.additionalUrls.size<32)
    }
    if(kind=="identity") {
        SheetLabel(stringResource(R.string.rich_editor_contact_work))
        listOf("middleName" to stringResource(R.string.rich_editor_middle_name),"preferredName" to stringResource(R.string.rich_editor_preferred_name),"email" to stringResource(R.string.rich_editor_email),"phone" to stringResource(R.string.rich_editor_phone),"company" to stringResource(R.string.rich_editor_company),"jobTitle" to stringResource(R.string.rich_editor_job_title)).forEach {(key,label)->
            SheetInput(label,rich.identity.stringOrEmpty(key),{onChange(rich.set("identityDetails",rich.identity.put(key,it)))})
        }
        SheetLabel(stringResource(R.string.rich_editor_addresses))
        val addresses=rich.identity.optJSONArray("addresses").records()
        addresses.forEachIndexed { index,raw ->
            val address=JSONObject(raw)
            listOf("label" to stringResource(R.string.rich_editor_address_label),"line1" to stringResource(R.string.rich_editor_street),"line2" to stringResource(R.string.rich_editor_apartment),"city" to stringResource(R.string.rich_editor_city),"region" to stringResource(R.string.rich_editor_state_region),"postalCode" to stringResource(R.string.rich_editor_postal_code),"countryCode" to stringResource(R.string.rich_editor_country_code)).forEach {(key,label)->
                SheetInput(label,address.stringOrEmpty(key),{value->
                    val changed=JSONObject(raw).put(key,if(key=="countryCode")value.uppercase() else value)
                    val next=addresses.toMutableList().also { it[index]=changed.toString() }
                    onChange(rich.set("identityDetails",rich.identity.put("addresses",JSONArray().apply {next.forEach {put(JSONObject(it))}})))
                })
            }
            TextAction(stringResource(R.string.rich_editor_remove_address)) {onChange(rich.set("identityDetails",rich.identity.put("addresses",JSONArray().apply {addresses.forEachIndexed {i,a->if(i!=index)put(JSONObject(a))}})))}
        }
        InstrumentPill(stringResource(R.string.rich_editor_add_address),{onChange(rich.set("identityDetails",rich.identity.put("addresses",JSONArray().apply {addresses.forEach {put(JSONObject(it))};put(JSONObject().put("id",UUID.randomUUID()))})))},Modifier.padding(top=10.dp),icon=InstrumentIcons.Plus,enabled=addresses.size<16)
    }
    RichDialog(folderPicker,stringResource(R.string.rich_editor_choose_folder),{folderPicker=false}) {
        InstrumentMenuRow(null,stringResource(R.string.rich_editor_unfiled)) {onChange(rich.set("folderId",""));folderPicker=false}
        organization.folders.forEach { val folder=JSONObject(it);val id=folder.getString("id")
            InstrumentMenuRow(null,organization.folderPath(id)) {onChange(rich.set("folderId",id));folderPicker=false}
        }
    }
}

@Composable
fun CollectionsManager(organization: VaultOrganization, onEnable: () -> Unit, onMutate: (JSONObject) -> Unit) {
    var section by remember { mutableStateOf("Folders") }
    var edit by remember { mutableStateOf<String?>(null) }
    var name by remember { mutableStateOf("") }
    var parent by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    val couldNotSave = stringResource(R.string.rich_editor_could_not_save)
    fun run(action:()->Unit) { try {action();error=null;edit=null} catch(e:Exception){error=e.message ?: couldNotSave} }
    if(!organization.enabled) {
        InstrumentFine(stringResource(R.string.rich_editor_collections_hint))
        InstrumentPill(stringResource(R.string.rich_editor_enable_collections),{run(onEnable)},Modifier.fillMaxWidth().padding(top=16.dp),style=PillStyle.Primary)
    } else {
        ChipRow(listOf("Folders","Tags"),section,{section=it})
        InstrumentPill(stringResource(if(section=="Folders") R.string.rich_editor_new_folder else R.string.rich_editor_new_tag),{name="";parent="";edit="new"},Modifier.padding(vertical=12.dp),icon=InstrumentIcons.Plus)
        val records=if(section=="Folders")organization.folders else organization.tags
        records.forEach {raw->val record=JSONObject(raw);val id=record.getString("id")
            InstrumentMenuRow(null,if(section=="Folders")organization.folderPath(id) else record.getString("name")) {
                name=record.getString("name");parent=record.stringOrEmpty("parentId");edit=raw
            }
        }
        if(records.isEmpty()) InstrumentFine(stringResource(if(section=="Folders") R.string.rich_editor_no_folders else R.string.rich_editor_no_tags))
    }
    error?.let {Text(it,color=VelaColors.ErrorRed)}
    // Same gesture-bar headroom as the filter sheet: the dialog can report a
    // taller viewport than the screen, so keep the last folder/tag scrollable.
    Spacer(Modifier.height(72.dp))
    RichDialog(edit!=null,stringResource(
        when {
            section=="Folders" && edit=="new" -> R.string.rich_editor_new_folder
            section=="Folders" -> R.string.rich_editor_edit_folder
            edit=="new" -> R.string.rich_editor_new_tag
            else -> R.string.rich_editor_edit_tag
        }
    ),{edit=null}) {
        SheetInput(stringResource(R.string.rich_editor_name),name,{name=it})
        if(section=="Folders") {
            SheetLabel(stringResource(R.string.rich_editor_parent_folder))
            Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                InstrumentChip(stringResource(R.string.rich_editor_top_level),parent.isEmpty(),{parent=""})
                organization.folders.forEach {val f=JSONObject(it);val id=f.getString("id")
                    if(edit=="new" || JSONObject(edit ?: "{}").optString("id")!=id) InstrumentChip(organization.folderPath(id),parent==id,{parent=id})
                }
            }
        }
        error?.let {Text(it,color=VelaColors.ErrorRed)}
        InstrumentPill(stringResource(R.string.common_save),{
            val action=JSONObject().put("name",name.trim()).put("operation",if(section=="Folders") {if(edit=="new")"createFolder" else "updateFolder"} else {if(edit=="new")"createTag" else "renameTag"})
            if(edit!="new") action.put("id",JSONObject(edit!!).getString("id"))
            if(section=="Folders") action.put("parentId",parent.ifEmpty{null})
            run {onMutate(action)}
        },Modifier.fillMaxWidth().padding(top=20.dp),style=PillStyle.Primary,enabled=name.isNotBlank())
        if(edit!=null && edit!="new") {
            InstrumentFine(stringResource(if(section=="Folders") R.string.rich_editor_delete_folder_hint else R.string.rich_editor_delete_tag_hint),Modifier.padding(top=14.dp))
            VelaButton(stringResource(if(section=="Folders") R.string.rich_editor_delete_folder else R.string.rich_editor_delete_tag),{
                run {onMutate(JSONObject().put("operation",if(section=="Folders")"deleteFolder" else "deleteTag").put("id",JSONObject(edit!!).getString("id")))}
            },style=VelaButtonStyle.Destructive)
        }
    }
}
