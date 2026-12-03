/* Dedicated extension page: no content-script access, plaintext storage or telemetry. */
"use strict";
const $ = id => document.getElementById(id);
const t = (key, substitutions) => browser.i18n.getMessage(key, substitutions) || key;
globalThis.VelaInstrument.localize(document);
let snapshot = { items: [], collections: { enabled: false, organization: {} } };
let filter = null, editing = null, selected = new Set(), collection = null, busy = false, secretTimer, editorDirty = false;
const labels = { login: t("manager_kindLogin"), creditcard: t("manager_kindCard"), creditCard: t("manager_kindCard"), securenote: t("manager_kindNote"), secureNote: t("manager_kindNote"), identity: t("manager_kindIdentity"), passkey: t("manager_kindPasskey") };
const org = () => snapshot.collections.organization;
const folders = () => org().folders || [];
const tags = () => org().tags || [];
function node(tag, text, className) { const el = document.createElement(tag); if (text != null) el.textContent = text; if (className) el.className = className; return el; }
function button(text, action, className) { const el = node("button", text, className); el.type = "button"; el.addEventListener("click", action); return el; }
function message(text, error = false) { $("status").textContent = text; $("status").style.color = error ? "var(--error)" : ""; }
function path(id) {
  const parts = [], seen = new Set();
  while (id && !seen.has(id) && seen.size < 16) { seen.add(id); const f = folders().find(f => f.id === id); if (!f) break; parts.unshift(f.name); id = f.parentId; }
  return parts.join(" / ");
}
async function request(operation, payload = {}) {
  if (busy) throw new Error(t("manager_waitCurrentAction"));
  busy = true; const disabled = new Map([...document.querySelectorAll("button")].map(el => [el, el.disabled]));
  disabled.forEach((_, el) => el.disabled = true);
  message(operation === "list" ? t("manager_loadingMetadata") : t("manager_approveAction"));
  try {
    const response = await browser.runtime.sendMessage({ command: "vaultManage", request: { operation, ...payload } });
    if (!response?.success) throw new Error(response?.error || t("manager_updateUnlockRetry"));
    message(t("manager_connectedToDesktop"));
    return response.data;
  } finally { busy = false; disabled.forEach((wasDisabled, el) => { if (el.isConnected) el.disabled = wasDisabled; }); }
}
function run(action) { return async () => { try { await action(); } catch (e) { message(e.message, true); } }; }
async function refresh() { snapshot = await request("list"); selected = new Set([...selected].filter(id => snapshot.items.some(i => i.id === id))); render(); }
function options(select, entries, first) {
  // Re-rendering must not silently change what the user picked (a bulk Move
  // would otherwise fall back to "Unfiled").
  const previous = select.value;
  const unselected = select.options.length > 0 && select.selectedIndex < 0;
  select.replaceChildren(); if (first) select.add(new Option(first[1], first[0])); entries.forEach(([id, name]) => select.add(new Option(name, id)));
  if (unselected) select.selectedIndex = -1;
  else if (previous) select.value = previous; // A deleted destination stays unselected, never silently Unfiled.
}
function setFilter(next) { filter = next; render(); }
function render() {
  $("activation").hidden = snapshot.collections.enabled;
  $("folders").replaceChildren(); $("tags").replaceChildren();
  for (const [kind, records] of [["folder", folders()], ["tag", tags()]]) for (const record of records) {
    const row = node("div", null, "collection-row");
    row.append(button(kind === "folder" ? path(record.id) : "# " + record.name, () => setFilter({ kind, id: record.id }), filter?.id === record.id ? "active" : ""), button("•••", () => editCollection(kind, record)));
    $(kind === "folder" ? "folders" : "tags").append(row);
  }
  $("newFolder").disabled = $("newTag").disabled = !snapshot.collections.enabled;
  $("scope").textContent = !filter ? t("manager_allItemsScope") : filter.kind === "folder" ? path(filter.id) : filter.kind === "tag" ? "# " + tags().find(t => t.id === filter.id)?.name : t("manager_unfiled");
  const query = $("search").value.toLocaleLowerCase();
  const list = snapshot.items.filter(item => item.name.toLocaleLowerCase().includes(query) && (!filter || (filter.kind === "tag" ? (item.tagIds || []).includes(filter.id) : filter.kind === "unfiled" ? !folders().some(f => f.id === item.folderId) : item.folderId === filter.id || path(item.folderId).startsWith(path(filter.id) + " / "))));
  $("items").replaceChildren();
  for (const item of list) {
    const row = node("div", null, "item-row"), check = node("input"); check.type = "checkbox"; check.checked = selected.has(item.id); check.disabled = item.readOnly; check.setAttribute("aria-label", t("manager_selectItem", [item.name]));
    check.addEventListener("change", () => { check.checked ? selected.add(item.id) : selected.delete(item.id); renderBulk(); });
    const open = button(item.name, run(async () => {
      editing = null; $("editor").replaceChildren(node("p", t("manager_waitingApproval")));
      const result = await request("read", { id: item.id }); editing = result.item; renderEditor(result.readOnly);
    }));
    open.append(node("span", labels[item.kind] || item.kind, "kind")); row.append(check, open); $("items").append(row);
  }
  if (!list.length) $("items").append(node("p", t("manager_noItemsInView"), "empty"));
  renderBulk();
}
function renderBulk() {
  $("bulk").hidden = !selected.size || !snapshot.collections.enabled;
  $("selectedCount").textContent = t("manager_selectedCount", [String(selected.size)]);
  options($("bulkFolder"), folders().map(f => [f.id, path(f.id)]), ["", t("manager_unfiled")]);
  options($("bulkTag"), tags().map(t => [t.id, t.name]));
}
function editCollection(kind, record = null) {
  collection = { kind, record }; $("collectionTitle").textContent = record ? t(kind === "folder" ? "manager_editFolder" : "manager_editTag") : t(kind === "folder" ? "manager_newFolder" : "manager_newTag");
  $("collectionName").value = record?.name || ""; $("parentLabel").hidden = kind !== "folder";
  options($("collectionParent"), folders().filter(f => f.id !== record?.id).map(f => [f.id, path(f.id)]), ["", t("manager_noParent")]);
  $("collectionParent").value = record?.parentId || "";
  const existing = $("collectionForm").querySelector(".danger"); existing?.remove();
  if (record) $("collectionForm").append(button(t(kind === "folder" ? "manager_deleteFolder" : "manager_deleteTag"), run(async () => {
    if (!confirm(t(kind === "folder" ? "manager_confirmDeleteFolder" : "manager_confirmDeleteTag"))) return;
    $("collectionDialog").close();
    await request("mutate", { action: { operation: kind === "folder" ? "deleteFolder" : "deleteTag", id: record.id } }); await refresh();
  }), "danger"));
  $("collectionDialog").showModal();
}
function input(parent, label, object, key, type = "text") {
  const wrap = node("label", label), el = node(type === "textarea" ? "textarea" : "input");
  if (type !== "textarea") el.type = type; el.value = object[key] ?? "";
  if (type === "password") el.dataset.secret = "true";
  el.addEventListener("input", () => object[key] = el.value); wrap.append(el);
  if (type === "password") wrap.append(button(t("common_show"), event => {
    el.type = el.type === "password" ? "text" : "password";
    event.currentTarget.textContent = el.type === "password" ? t("common_show") : t("common_hide");
  }));
  parent.append(wrap); return el;
}
function richEditor(form, item) {
  form.append(node("h3", t("manager_organisation")));
  const folderLabel = node("label", t("manager_folder")), folder = node("select"); options(folder, folders().map(f => [f.id, path(f.id)]), ["", t("manager_unfiled")]); folder.value = item.folderId || "";
  folder.addEventListener("change", () => item.folderId = folder.value); folderLabel.append(folder); form.append(folderLabel);
  const tagList = node("div", null, "tags");
  for (const tag of tags()) { const label = node("label", null, "check"), check = node("input"); check.type = "checkbox"; check.checked = (item.tagIds || []).includes(tag.id); check.addEventListener("change", () => { const ids = new Set(item.tagIds || []); check.checked ? ids.add(tag.id) : ids.delete(tag.id); item.tagIds = [...ids]; }); label.append(check, node("span", tag.name)); tagList.append(label); }
  form.append(tagList, node("h3", t("manager_customFields")));
  const typeSelect = node("select"); options(typeSelect, [["text", t("manager_fieldText")], ["concealed", t("manager_fieldSecret")], ["boolean", t("manager_fieldBoolean")]]); typeSelect.setAttribute("aria-label", t("manager_newFieldType"));
  form.append(typeSelect);
  records(form, item, "customFields", field => {
    const card = node("div");
    if (!["text", "concealed", "boolean"].includes(field.type)) { card.append(node("p", t("manager_unsupportedFieldType"))); return card; }
    input(card, t("manager_label"), field, "label");
    if (field.type === "boolean") { const label = node("label", null, "check"), check = node("input"); check.type = "checkbox"; check.checked = field.value === true; check.addEventListener("change", () => field.value = check.checked); label.append(check, node("span", t("manager_enabled"))); card.append(label); }
    else input(card, field.type === "concealed" ? t("manager_secretValue") : t("manager_value"), field, "value", field.type === "concealed" ? "password" : "text");
    return card;
  }, () => ({ id: crypto.randomUUID(), label: "", type: typeSelect.value, value: typeSelect.value === "boolean" ? false : "" }));
  if (item.item_type === "login") {
    form.append(node("h3", t("manager_additionalWebsites")), node("p", t("manager_additionalWebsitesNote")));
    records(form, item, "additionalUrls", entry => { const card = node("div"); if (!["exact", "origin"].includes(entry.match)) { card.append(node("p", t("manager_unsupportedUrlRule"))); return card; } input(card, t("manager_httpsUrl"), entry, "url", "url"); const label = node("label", t("manager_match")), mode = node("select"); options(mode, [["origin", t("manager_wholeOrigin")], ["exact", t("manager_exactAddress")]]); mode.value = entry.match; mode.addEventListener("change", () => entry.match = mode.value); label.append(mode); card.append(label); return card; }, () => ({ id: crypto.randomUUID(), url: "", match: "origin" }));
  }
}
function records(parent, item, key, renderRecord, create) {
  const list = node("div");
  const draw = () => { list.replaceChildren(); (item[key] || []).forEach((record, index) => { const card = renderRecord(record); card.classList.add("record"); card.append(button(t("manager_remove"), () => { item[key].splice(index, 1); draw(); }, "danger")); list.append(card); }); };
  draw(); parent.append(list, button(key === "addresses" ? t("manager_addAddress") : key === "additionalUrls" ? t("manager_addWebsite") : t("manager_addField"), () => { (item[key] ||= []).push(create()); draw(); }));
}
function renderEditor(readOnly = false, isNew = false) {
  const item = editing; if (!item) return; editorDirty = false; resetSecretTimer(); const root = $("editor"); root.replaceChildren();
  const form = node("form"); root.append(form); form.append(node("h2", isNew ? t("manager_newItemTitle") : t("manager_editItemTitle")));
  input(form, t("manager_name"), item, "name").required = true;
  if (isNew) { const label = node("label", t("manager_type")), kind = node("select"); options(kind, [["login", t("manager_kindLogin")], ["creditCard", t("manager_kindCard")], ["secureNote", t("manager_kindNote")], ["identity", t("manager_kindIdentity")]]); kind.value = item.item_type; kind.addEventListener("change", () => newItem(kind.value)); label.append(kind); form.append(label); }
  const type = item.item_type;
  const supported = ["login", "creditCard", "secureNote", "identity"].includes(type);
  const base = type === "login" ? [["url", t("manager_website"), "url"], ["username", t("manager_username")], ["password", t("manager_password"), "password"], ["totp", t("manager_totpSecret"), "password"]] : type === "creditCard" ? [["cardholder_name", t("manager_cardholder")], ["number", t("manager_cardNumber"), "password"], ["exp", t("manager_expiry")], ["cvv", t("manager_securityCode"), "password"], ["pin", t("manager_pin"), "password"]] : type === "identity" ? [["first_name", t("manager_firstName")], ["last_name", t("manager_lastName")], ["ssn", t("manager_ssn"), "password"]] : type === "secureNote" ? [["content", t("manager_note"), "textarea"]] : [];
  base.forEach(([key, label, kind]) => input(form, label, item, key, kind));
  input(form, t("manager_notes"), item, "notes", "textarea");
  if (type === "identity") {
    const details = item.identityDetails ||= {}; form.append(node("h3", t("manager_contactDetails")));
    for (const [key, label] of [["middleName", t("manager_middleName")], ["preferredName", t("manager_preferredName")], ["email", t("manager_email")], ["phone", t("manager_phone")], ["company", t("manager_company")], ["jobTitle", t("manager_jobTitle")]]) input(form, label, details, key);
    form.append(node("h3", t("manager_addresses")));
    records(form, details, "addresses", address => { const card = node("div"); for (const [key, label] of [["label", t("manager_label")], ["line1", t("manager_street")], ["line2", t("manager_addressLine2")], ["city", t("manager_city")], ["region", t("manager_region")], ["postalCode", t("manager_postalCode")], ["countryCode", t("manager_countryCodeExample")]]) input(card, label, address, key); return card; }, () => ({ id: crypto.randomUUID() }));
  }
  if (snapshot.collections.enabled) richEditor(form, item);
  if (!supported) form.append(node("p", t("manager_editUnsupported")));
  if (readOnly) form.append(node("p", t("manager_sharedReadOnly")));
  if (!readOnly && supported) {
    const save = node("button", isNew ? t("manager_createItem") : t("manager_saveChanges"), "primary"); save.type = "submit"; form.append(save);
    if (!isNew) form.append(button(t("manager_deleteItem"), run(async () => { if (!confirm(t("manager_confirmDeleteItem"))) return; await request("delete", { id: item.id }); editing = null; root.replaceChildren(node("p", t("manager_itemDeleted"))); await refresh(); }), "danger"));
  } else { form.querySelectorAll("input,select,textarea,button").forEach(el => el.disabled = true); }
  form.addEventListener("submit", event => { event.preventDefault(); run(async () => { if (readOnly || !supported) return; if (type === "secureNote") item.title = item.name; await request(isNew ? "create" : "update", { item }); editing = null; editorDirty = false; root.replaceChildren(node("p", t("manager_savedToVault"))); await refresh(); })(); });
}
function newItem(type = "login") {
  const now = new Date().toISOString();
  editing = { item_type: type, id: crypto.randomUUID(), name: "", createdAt: now, updatedAt: now, favorite: false, shared: false,
    ...(type === "login" ? { url: "", username: "", password: "", totp: null } : type === "creditCard" ? { number: "", exp: "", cvv: "" } : type === "identity" ? { first_name: "", last_name: "", ssn: "" } : { title: "", content: "" }) };
  renderEditor(false, true);
}
$("refresh").addEventListener("click", run(refresh)); $("search").addEventListener("input", render);
$("allItems").addEventListener("click", () => setFilter(null)); $("unfiled").addEventListener("click", () => setFilter({ kind: "unfiled" }));
$("newFolder").addEventListener("click", () => editCollection("folder")); $("newTag").addEventListener("click", () => editCollection("tag"));
$("newItem").addEventListener("click", () => newItem()); $("activate").addEventListener("click", run(async () => { await request("activate"); await refresh(); }));
$("collectionCancel").addEventListener("click", () => $("collectionDialog").close());
$("collectionForm").addEventListener("submit", event => { event.preventDefault(); run(async () => {
  const { kind, record } = collection;
  const action = { operation: kind === "folder" ? record ? "updateFolder" : "createFolder" : record ? "renameTag" : "createTag", name: $("collectionName").value };
  if (record) action.id = record.id; if (kind === "folder") action.parentId = $("collectionParent").value || null;
  $("collectionDialog").close(); await request("mutate", { action }); await refresh();
})(); });
const assign = changes => run(async () => { await request("assign", { changes: { ids: [...selected], folderId: null, addTags: [], removeTags: [], ...changes } }); await refresh(); });
$("move").addEventListener("click", () => {
  if ($("bulkFolder").selectedIndex < 0) { message(t("manager_chooseDestination"), true); return; }
  assign({ folderId: $("bulkFolder").value })();
});
$("tagAdd").addEventListener("click", () => { if ($("bulkTag").value) assign({ addTags: [$("bulkTag").value] })(); });
$("tagRemove").addEventListener("click", () => { if ($("bulkTag").value) assign({ removeTags: [$("bulkTag").value] })(); });
$("theme").addEventListener("change", () => VelaInstrument.setTheme($("theme").value));
$("openDesktop").addEventListener("click", () => browser.runtime.sendMessage({ command: "openVault" }));
run(refresh)();

function clearEditor() {
  editing = null; editorDirty = false; clearTimeout(secretTimer);
  $("editor").replaceChildren(node("p", t("manager_editorCleared"), "empty"));
}
function maskSecrets() {
  $("editor").querySelectorAll("[data-secret]").forEach(el => {
    el.type = "password";
    const toggle = el.nextElementSibling; if (toggle?.tagName === "BUTTON") toggle.textContent = t("common_show");
  });
}
// Idle: an untouched editor is cleared; unsaved work is kept with secrets masked.
function onEditorIdle() {
  if (!editorDirty) { clearEditor(); return; }
  maskSecrets();
  message(t("manager_secretsHidden"));
}
function resetSecretTimer() { clearTimeout(secretTimer); if (editing) secretTimer = setTimeout(onEditorIdle, 120000); }
for (const type of ["input", "change"]) document.addEventListener(type, event => {
  if ($("editor").contains(event.target)) editorDirty = true;
  resetSecretTimer();
});
document.addEventListener("click", event => {
  const button = event.target.closest?.("button");
  if (button && $("editor").contains(button) && ![t("common_show"), t("common_hide")].includes(button.textContent)) editorDirty = true;
}, true); // Capture removals before their handlers detach the edited record.
window.addEventListener("beforeunload", event => { if (editing && editorDirty) event.preventDefault(); });
document.addEventListener("click", resetSecretTimer);
window.addEventListener("pagehide", clearEditor);
