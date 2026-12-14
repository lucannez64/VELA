if (typeof browser === "undefined") {
  try { importScripts("../shared/browser-polyfill.js"); } catch (e) {}
}
// Chrome's service worker loads the language helper here; Firefox lists it
// before this script in the manifest.
if (typeof importScripts === "function" && !globalThis.VelaI18n) {
  try { importScripts("../shared/i18n.js"); } catch (e) {}
}

const AUTOFILL_PORT = "injected-script";
const NATIVEMessaging_PORT = "com.vela.desktop";
const LOGIN_REQUEST_DEDUP_MS = 1500;

const { runtime, tabs, contextMenus, commands, action } = browser;
const t = (key, substitutions) =>
  globalThis.VelaI18n ? globalThis.VelaI18n.t(key, substitutions) : browser.i18n.getMessage(key, substitutions) || key;

let desktopConnection = null;
let activeTabId = null;
const loginRequestCache = new Map();

function base32ToBytes(base32) {
  const base32Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  base32 = base32.replace(/[\s=]/g, "").toUpperCase();
  const bytes = [];
  let buffer = 0;
  let bitsLeft = 0;
  for (const char of base32) {
    const value = base32Chars.indexOf(char);
    if (value === -1) continue;
    buffer = (buffer << 5) | value;
    bitsLeft += 5;
    if (bitsLeft >= 8) {
      bytes.push((buffer >>> (bitsLeft - 8)) & 0xff);
      bitsLeft -= 8;
    }
  }
  return new Uint8Array(bytes);
}

async function generateTOTP(secret, algorithm = "SHA-1", digits = 6, period = 30) {
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      base32ToBytes(secret),
      { name: "HMAC", hash: { name: algorithm } },
      false,
      ["sign"]
    );
    let time = Math.floor(Date.now() / 1000 / period);
    const timeBytes = new Uint8Array(8);
    for (let i = 7; i >= 0; i--) {
      timeBytes[i] = time & 0xff;
      time >>>= 8;
    }
    const hmac = await crypto.subtle.sign("HMAC", key, timeBytes);
    const hash = new Uint8Array(hmac);
    const offset = hash[hash.length - 1] & 0x0f;
    const code =
      ((hash[offset] & 0x7f) << 24) |
      ((hash[offset + 1] & 0xff) << 16) |
      ((hash[offset + 2] & 0xff) << 8) |
      (hash[offset + 3] & 0xff);
    return String(code % Math.pow(10, digits)).padStart(digits, "0");
  } catch (e) {
    return "";
  }
}

function parseOtpauthUri(uri) {
  try {
    const parsed = new URL(uri);
    if (parsed.protocol !== "otpauth:") return null;
    const type = parsed.hostname;
    if (type !== "totp") return null;
    const secret = parsed.searchParams.get("secret");
    if (!secret) return null;
    const alg = (parsed.searchParams.get("algorithm") || "SHA1").toUpperCase();
    const algMap = { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" };
    // Clamp to sane ranges: an unbounded `digits` feeds Math.pow(10, digits)
    // and String.padStart(digits, ...) below, so a malicious/corrupt
    // otpauth:// URI (from imported/synced/shared vault data, processed
    // automatically with no user interaction) could allocate a
    // hundreds-of-megabytes string. An unbounded/zero `period` divides by
    // zero in generateTOTP's time-step calculation.
    const rawDigits = parseInt(parsed.searchParams.get("digits") || "6", 10);
    const rawPeriod = parseInt(parsed.searchParams.get("period") || "30", 10);
    const digits = Number.isFinite(rawDigits) ? Math.min(Math.max(rawDigits, 6), 10) : 6;
    const period = Number.isFinite(rawPeriod) ? Math.min(Math.max(rawPeriod, 5), 300) : 30;
    return {
      secret,
      algorithm: algMap[alg] || "SHA-1",
      digits,
      period
    };
  } catch (e) {
    return null;
  }
}

async function computeLoginTOTP(item) {
  if (item.totp_code) return item.totp_code;
  if (item.totp) {
    const otp = parseOtpauthUri(item.totp);
    if (otp) {
      return await generateTOTP(otp.secret, otp.algorithm, otp.digits, otp.period);
    }
    return await generateTOTP(item.totp);
  }
  return "";
}

/// Guarded, because this is called three ways and they overlap.
///
/// A service worker runs its top-level code every time it wakes, and
/// `onInstalled` / `onStartup` fire in that same instance — so at install and at
/// browser start, `init()` ran twice and every listener was registered twice.
/// Every message was then handled twice.
///
/// That was survivable while the handlers were idempotent: two identical
/// `getLogins` calls return the same thing and the second `sendResponse` is
/// dropped. It stopped being survivable with in-core login, which asks a human
/// for permission — the desktop put up two approval dialogs for one click, and
/// answering one left the other on screen. The same doubling applies to passkey
/// ceremonies, which prompt for the same reason.
let initialised = false;

function init() {
  if (initialised) {
    return;
  }
  initialised = true;

  setupConnectionListeners();
  // Menu titles follow the "Language" setting, so build them once it is
  // loaded and again whenever it changes.
  if (globalThis.VelaI18n) {
    globalThis.VelaI18n.ready.then(setupContextMenus);
    globalThis.VelaI18n.onChange(setupContextMenus);
  } else {
    setupContextMenus();
  }
  setupMessageListeners();
  setupCommandListeners();
}

function setupConnectionListeners() {
  runtime.onConnect.addListener((port) => {
    if (port.name === AUTOFILL_PORT) {
      setupAutofillPortListeners(port);
    }
  });

  // A parked capture belongs to one tab; when the tab dies, the stash dies.
  tabs.onRemoved.addListener((tabId) => {
    clearPendingCapture(tabId);
  });
}

function setupAutofillPortListeners(port) {
  port.onMessage.addListener((message) => {
    handleAutofillMessage(message, port);
  });

  port.onDisconnect.addListener(() => {
  });
}

async function setupContextMenus() {
  await contextMenus.removeAll();

  await contextMenus.create({
    id: "vela-autofill",
    title: t("bg_autofillMenu"),
    contexts: ["all"]
  });

  await contextMenus.create({
    id: "vela-copy-username",
    title: t("bg_copyUsernameMenu"),
    contexts: ["all"]
  });

  await contextMenus.create({
    id: "vela-copy-password",
    title: t("bg_copyPasswordMenu"),
    contexts: ["all"]
  });

  await contextMenus.create({
    id: "vela-open-vault",
    title: t("bg_openVaultMenu"),
    contexts: ["all"]
  });

  contextMenus.onClicked.addListener((info, tab) => {
    handleContextMenuClick(info, tab);
  });
}

function handleContextMenuClick(info, tab) {
  switch (info.menuItemId) {
    case "vela-autofill":
      triggerAutofill(tab.id);
      break;
    case "vela-copy-username":
      copyUsername(tab.id);
      break;
    case "vela-copy-password":
      copyPassword(tab.id);
      break;
    case "vela-open-vault":
      openVault();
      break;
  }
}

function setupMessageListeners() {
  runtime.onMessage.addListener((message, sender, sendResponse) => {
    handleExtensionMessage(message, sender, sendResponse);
    return true;
  });
}

function handleExtensionMessage(message, sender, sendResponse) {
  const { command, ...data } = message;

  switch (command) {
    case "vaultManage": {
      const managerPath = browser.runtime.getManifest().action?.default_popup?.replace(/popup\.html$/, "manager.html")
        || browser.runtime.getManifest().browser_action?.default_popup?.replace(/popup\.html$/, "manager.html");
      if (sender.id !== browser.runtime.id || !managerPath || sender.url !== browser.runtime.getURL(managerPath)) {
        sendResponse({ success: false, error: t("bg_vaultManageOnlyEditor") });
        return false;
      }
      sendNativeMessage({ action: "vaultManage", request: data.request }, 120000)
        .then(sendResponse).catch(() => sendResponse({ success: false, error: t("bg_couldNotReachDesktop") }));
      return true;
    }
    case "collectPageDetails":
      handleCollectPageDetails(data, sender, sendResponse);
      break;
    case "fillForm":
      handleFillForm(data, sender, sendResponse);
      break;
    case "getLogins":
      handleGetLogins(data, sender, sendResponse);
      break;
    case "getAvailableLogins":
      handleGetAvailableLogins(data, sender, sendResponse);
      break;
    case "getIdentities":
      handleGetIdentities(data, sender, sendResponse);
      return true;
    case "fillVaultItem":
      handleFillVaultItem(data, sender, sendResponse);
      return true;
    case "fillCardInFrames":
      handleFillCardInFrames(data, sender, sendResponse);
      return true;
    case "getCards":
      handleGetCards(data, sender, sendResponse);
      return true;
    case "getTotpCode":
      handleGetTotpCode(data, sender, sendResponse);
      return true;
    case "setTotpPending":
      handleSetTotpPending(data, sender, sendResponse);
      return true;
    case "getTotpPending":
      handleGetTotpPending(data, sender, sendResponse);
      return true;
    case "clearTotpPending":
      handleClearTotpPending(sender, sendResponse);
      return true;
    case "checkDesktopConnection":
      checkDesktopConnection(sendResponse);
      return true;
    case "saveCredentials":
      handleSaveCredentials(data, sender, sendResponse);
      break;
    case "stashPendingCapture":
      handleStashPendingCapture(data, sender, sendResponse);
      return true;
    case "getPendingCapture":
      handleGetPendingCapture(data, sender, sendResponse);
      return true;
    case "clearPendingCapture":
      handleClearPendingCapture(sender, sendResponse);
      return true;
    case "getAliasProvider":
      handleGetAliasProvider(sendResponse);
      return true;
    case "createEmailAlias":
      handleCreateEmailAlias(data, sender, sendResponse);
      return true;
    case "openPopup":
      openPopup();
      sendResponse({ success: true });
      return true;
    case "passkeyList":
      handlePasskeyList(data, sender, sendResponse);
      return true;
    case "passkeyGet":
      handlePasskeyCeremony("passkeyGet", data, sender, sendResponse);
      return true;
    case "passkeyCreate":
      handlePasskeyCeremony("passkeyCreate", data, sender, sendResponse);
      return true;
    case "inCoreLoginCandidates":
      handleInCoreLoginCandidates(sendResponse);
      return true;
    case "inCoreLogin":
      handleInCoreLogin(data, sendResponse);
      return true;
    case "loginArtifactsReady":
      // The content script lifted a captcha token out of the page (or gave up
      // waiting). Finish the pending recipe login.
      handleLoginArtifactsReady(data, sender);
      sendResponse({ success: true });
      return true;
    case "openVault":
    case "openSettings":
      handleOpenDesktop(command, sendResponse);
      return true;
    case "velaLocaleMessages":
      // Public UI strings for content scripts when the "Language" setting
      // differs from the browser language.
      Promise.resolve(globalThis.VelaI18n?.messagesFor(data.language))
        .then(messages => sendResponse(messages || null), () => sendResponse(null));
      return true;
    case "triggerAutofillWithLogin":
      handleTriggerAutofillWithLogin(data, sender, sendResponse);
      return true;
    default:
      sendResponse({ success: false, error: t("bg_unknownCommand") });
  }
}

function setupCommandListeners() {
  commands.onCommand.addListener((command, tab) => {
    switch (command) {
      case "_execute_action":
        openPopup();
        break;
    }
  });
}

async function handleCollectPageDetails(data, sender, sendResponse) {
  try {
    const tabId = sender.tab?.id || activeTabId;
    if (!tabId) {
      sendResponse({ success: false, error: t("bg_noTabFound") });
      return;
    }

    sendResponse({ success: true });
  } catch (error) {
    sendResponse({ success: false, error: error.message });
  }
}

async function handleFillForm(data, sender, sendResponse) {
  try {
    const { fillScript, url } = data;
    const tabId = sender.tab?.id || activeTabId;

    if (tabId) {
      try {
        const response = await tabs.sendMessage(tabId, {
          command: "performFill",
          fillScript
        });
        sendResponse(response || { success: false });
      } catch {
        sendResponse({ success: false });
      }
    } else {
      sendResponse({ success: false, error: t("bg_noTabFound") });
    }
  } catch (error) {
    sendResponse({ success: false, error: error.message });
  }
}

async function handleGetLogins(data, sender, sendResponse) {
  try {
    const auth = await authorizeCredentialRequest(data, sender);
    if (!auth.ok) {
      sendResponse({ success: false, error: auth.error, logins: [] });
      return;
    }
    // Honor the caller's userInitiated flag (default passive). A passive
    // request (page-load / form-detection dropdown) must NOT receive
    // passwords — the desktop returns metadata-only until the user explicitly
    // picks an entry, at which point the content script re-requests with
    // userInitiated=true. Mirrors handleGetAvailableLogins.
    const userInitiated = data.userInitiated === true;
    const response = await requestLogins(auth.url, userInitiated);

    if (response && response.success && Array.isArray(response.logins)) {
      const logins = await Promise.all(
        response.logins.map(async item => ({
          ...item,
          totp: await computeLoginTOTP(item)
        }))
      );
      console.log("[VELA] handleGetLogins found logins:", logins.length);
      sendResponse({ success: true, logins });
    } else if (response && response.requires_biometric) {
      sendResponse({ success: false, requires_biometric: true, logins: [] });
    } else {
      sendResponse({ success: false, logins: [] });
    }
  } catch (error) {
    console.log("[VELA] handleGetLogins error:", error.message);
    sendResponse({ success: false, error: error.message, logins: [] });
  }
}

async function handleGetAvailableLogins(data, sender, sendResponse) {
  try {
    const auth = await authorizeCredentialRequest(data, sender);
    if (!auth.ok) {
      sendResponse({ success: false, error: auth.error, logins: [] });
      return;
    }
    const userInitiated = data.userInitiated === true;
    const response = await requestLogins(auth.url, userInitiated);

    if (response && response.success && Array.isArray(response.logins)) {
      const logins = await Promise.all(
        response.logins.map(async item => ({
          ...item,
          totp: await computeLoginTOTP(item)
        }))
      );
      console.log("[VELA] Found logins:", logins.length);
      sendResponse({ success: true, logins });
    } else if (response && response.requires_biometric) {
      sendResponse({ success: false, requires_biometric: true, logins: [] });
    } else {
      sendResponse({ success: false, logins: [] });
    }
  } catch (error) {
    console.log("[VELA] handleGetAvailableLogins error:", error.message);
    sendResponse({ success: false, error: error.message, logins: [] });
  }
}

async function handleGetCards(data, sender, sendResponse) {
  try {
    // Same authorisation as a login request: only the active, top-frame page
    // may ask. Unlike logins there is no domain to match — a card works at any
    // merchant — so the page is the *release target* the desktop audits, not
    // the card's identity. Focus gets metadata; selection gets full details.
    const auth = await authorizeCredentialRequest(data, sender);
    if (!auth.ok) {
      sendResponse({ success: false, error: auth.error, cards: [] });
      return;
    }
    // Metadata unless the caller explicitly marks a user-chosen fill.
    const response = await sendNativeMessage({ action: "getCards", url: data.url || "", userInitiated: data.userInitiated === true });
    if (response && response.success && Array.isArray(response.cards)) {
      sendResponse({ success: true, cards: response.cards });
    } else if (response && response.requires_biometric) {
      sendResponse({ success: false, requires_biometric: true, cards: [] });
    } else {
      sendResponse({ success: false, cards: [] });
    }
  } catch (error) {
    sendResponse({ success: false, error: error.message, cards: [] });
  }
}

async function handleGetIdentities(data, sender, sendResponse) {
  try {
    const auth = await authorizeCredentialRequest(data, sender);
    if (!auth.ok) { sendResponse({success:false, error:auth.error, identities:[]}); return; }
    const response = await sendNativeMessage({action:"getIdentities", url:data.url, userInitiated:data.userInitiated === true});
    sendResponse(response || {success:false, identities:[]});
  } catch (error) { sendResponse({success:false, error:error.message, identities:[]}); }
}

async function handleFillVaultItem(data, sender, sendResponse) {
  try {
    const auth = await authorizeCredentialRequest(data, sender);
    if (!auth.ok) { sendResponse({success:false, error:auth.error}); return; }
    if (!["card", "identity"].includes(data.itemType)) { sendResponse({success:false}); return; }
    // Resolve by ID again rather than trusting a credential supplied by UI code.
    const key = data.itemType === "card" ? "cards" : "identities";
    const response = await sendNativeMessage({action:data.itemType === "card" ? "getCards" : "getIdentities", url:data.url, userInitiated:true});
    const item = response?.success && response[key]?.find(i => String(i.id) === String(data.itemId));
    if (!item) { sendResponse({success:false, error:t("common_unlockDesktopRetry")}); return; }
    const active = await getActiveTab();
    if (active?.id !== auth.tabId || active.url !== data.url) { sendResponse({success:false, error:t("content_pageChanged")}); return; }
    sendResponse(await tabs.sendMessage(auth.tabId, {command:"fillVaultItem", itemType:data.itemType, item, addressId:data.addressId, url:data.url}, {frameId:0}) || {success:false});
  } catch (error) { sendResponse({success:false, error:error.message}); }
}

/**
 * After a card is picked in one frame, fill the card fields of the other
 * frames of the same tab that share the picking frame's origin or the top
 * page's origin (hosted payment fields: number, expiry and CVC each live in
 * their own frame from the payment provider). The card is resolved again by
 * ID from the desktop, never taken from the content script.
 */
async function handleFillCardInFrames(data, sender, sendResponse) {
  try {
    const auth = await authorizeCredentialRequest(data, sender);
    if (!auth.ok || !sender?.tab) { sendResponse({success:false, error:auth.error}); return; }
    const response = await sendNativeMessage({action:"getCards", url:data.url, userInitiated:true});
    const item = response?.success && response.cards?.find(c => String(c.id) === String(data.itemId));
    if (!item) { sendResponse({success:false}); return; }
    const origins = [sender.url, sender.tab.url].map((u) => { try { return new URL(u).origin; } catch (_) { return null; } }).filter(Boolean);
    await tabs.sendMessage(sender.tab.id, {command:"fillCardPeer", item, allowedOrigins:[...new Set(origins)]}).catch(() => {});
    sendResponse({success:true});
  } catch (error) { sendResponse({success:false, error:error.message}); }
}

function getHttpDomain(url) {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed.hostname.replace(/^www\./, "");
  } catch (_) {
    return null;
  }
}

// ── Passkeys ─────────────────────────────────────────────────────────────────
//
// A ceremony waits for the desktop to put a confirmation in front of a person,
// so it gets a far longer budget than an ordinary request.
const PASSKEY_CEREMONY_TIMEOUT_MS = 121000;

/**
 * Is this sender allowed to ask about this relying party?
 *
 * The shim checks the RP ID against the page's own location, but the shim runs
 * in the page's world and anything there is under the page's control. This is
 * the check that counts, because `sender.url` and `sender.frameId` come from
 * the browser rather than from the content it is rendering.
 *
 * Top frame only. Cross-origin iframe WebAuthn exists and is gated on a
 * permissions policy the extension cannot read from here; refusing is the
 * conservative answer, and it matches how `authorizeCredentialRequest` already
 * treats credential requests from subframes.
 */
async function authorizePasskeyRequest(rpId, sender) {
  if (typeof rpId !== "string" || !rpId) {
    return { ok: false, error: t("bg_missingRelyingParty") };
  }
  if (!sender?.tab) {
    return { ok: false, error: t("bg_passkeyFromPage") };
  }
  if (sender.frameId !== undefined && sender.frameId !== 0) {
    return { ok: false, error: t("bg_passkeyTopFrame") };
  }

  const senderDomain = getHttpDomain(sender.url || "");
  if (!senderDomain) {
    return { ok: false, error: t("bg_unsupportedUrl") };
  }

  const wanted = rpId.replace(/^www\./, "").toLowerCase();
  const host = senderDomain.toLowerCase();
  // The relying party ID must be the sender's own domain or a parent of it —
  // the same rule the browser applies, restated where it cannot be spoofed.
  if (host !== wanted && !host.endsWith(`.${wanted}`)) {
    return { ok: false, error: t("bg_relyingPartyMismatch") };
  }

  const active = await getActiveTab();
  if (!active || active.id !== sender.tab.id) {
    return { ok: false, error: t("bg_senderTabNotActive") };
  }

  return { ok: true };
}

async function handlePasskeyList(data, sender, sendResponse) {
  try {
    const auth = await authorizePasskeyRequest(data?.rp_id, sender);
    if (!auth.ok) {
      sendResponse({ success: false, credentials: [], error: auth.error });
      return;
    }
    const response = await sendNativeMessage({ action: "passkeyList", rp_id: data.rp_id });
    sendResponse(response || { success: false, credentials: [] });
  } catch (error) {
    sendResponse({ success: false, credentials: [], error: error.message });
  }
}

async function handlePasskeyCeremony(action, data, sender, sendResponse) {
  try {
    const auth = await authorizePasskeyRequest(data?.rp_id, sender);
    if (!auth.ok) {
      sendResponse({ success: false, error: auth.error });
      return;
    }
    const response = await sendNativeMessage(
      { action, ...data },
      PASSKEY_CEREMONY_TIMEOUT_MS
    );
    sendResponse(response || { success: false, error: t("bg_noResponseDesktop") });
  } catch (error) {
    sendResponse({ success: false, error: error.message });
  }
}

// ── In-core login (M9a) ──────────────────────────────────────────────────────
//
// The autofill path puts a password into the page. This one never has the
// password at all: the desktop signs in over its own connection and sends back
// the cookies the site issued, which get installed here.
//
// Two consequences worth being explicit about. The extension needs the
// `cookies` permission and host access to write them, which is a real increase
// in what it can do — so both are *optional* permissions, requested at the
// moment of use and for one origin, rather than held over every site forever.
// And the session that lands in the browser is a genuine credential for that
// site: better than a password because it expires and can be revoked, but not
// nothing. `residualNote` from the desktop says which of those two cases the
// site is in, and the popup shows it.

/// Only ever act on the tab the user is looking at.
async function resolveActiveHttpTab() {
  const active = await getActiveTab();
  if (!active?.id) {
    return { ok: false, error: t("bg_noActiveTab") };
  }
  const domain = getHttpDomain(active.url || "");
  if (!domain) {
    return { ok: false, error: t("bg_notWebsiteCanSignIn") };
  }
  return { ok: true, tab: active, domain };
}

async function handleInCoreLoginCandidates(sendResponse) {
  try {
    const active = await resolveActiveHttpTab();
    if (!active.ok) {
      sendResponse({ success: false, candidates: [], error: active.error });
      return;
    }
    const response = await sendNativeMessage({
      action: "inCoreLoginCandidates",
      url: active.tab.url
    });
    sendResponse(response || { success: false, candidates: [] });
  } catch (error) {
    sendResponse({ success: false, candidates: [], error: error.message });
  }
}

async function handleInCoreLogin(data, sendResponse) {
  try {
    const active = await resolveActiveHttpTab();
    if (!active.ok) {
      sendResponse({ success: false, error: active.error });
      return;
    }
    if (!data?.itemId) {
      sendResponse({ success: false, error: t("bg_noLoginChosen") });
      return;
    }

    const origin = new URL(active.tab.url).origin + "/*";
    const granted = await browser.permissions.contains({
      permissions: ["cookies"],
      origins: [origin]
    });
    if (!granted) {
      // Requesting from here would fail anyway: `permissions.request` needs a
      // user gesture, and a service worker has none. The popup asks.
      sendResponse({
        success: false,
        needsPermission: true,
        origin,
        error: t("popup_needsCookiePermission")
      });
      return;
    }

    // The popup tells us how this site signs in (it learned it from the
    // candidates, which carry the core's `login_mode`). "recipe_captcha"
    // means a human has to solve the site's captcha in the tab first; that
    // flow survives the popup closing, because the solve happens on the page.
    const mode = data.mode === "recipe" || data.mode === "recipe_captcha" ? data.mode : "form";

    if (mode === "recipe_captcha") {
      await beginCaptchaWatch(data.itemId, active);
      sendResponse({ success: true, waitingForCaptcha: true });
      return;
    }

    // A recipe without a captcha (Steam) carries the browser's pre-session
    // cookie jar along. The tab's cookies are gathered for every login: a
    // plain-form site ignores them, but a site that falls back to the
    // disposable browser (bot wall, or a JS-only page like Riot's) needs them
    // seeded into the window before it loads — many login pages only render
    // for an established session.
    const artifacts = await gatherBrowserCookies(active.tab.url);
    const result = await finishInCoreLogin(active.tab, data.itemId, artifacts);
    sendResponse(result);
  } catch (error) {
    sendResponse({ success: false, error: error.message });
  }
}

/**
 * Park a captcha-gated recipe login and ask the content script to watch for
 * the token. The pending request lives in session storage so it survives a
 * service-worker restart; the popup closes and the solve happens on the page.
 */
async function beginCaptchaWatch(itemId, active) {
  await savePendingInCoreLogin({ itemId, tabId: active.tab.id, url: active.tab.url });
  try {
    // The content script reports the token via `loginArtifactsReady` whether
    // it was already there or the human has to solve the widget first. Sent to
    // the top frame only: the captcha's response textarea lives there, and a
    // message to every frame would start one watch per frame.
    await tabs.sendMessage(active.tab.id, { command: "watchLoginArtifacts" }, { frameId: 0 });
  } catch (error) {
    // The content script was not reachable (a page about to navigate, say).
    // Drop the park rather than let it fire later against the wrong page.
    console.warn("VELA: could not start the captcha watch:", error.message);
    await clearPendingInCoreLogin();
  }
}

/**
 * Finish a captcha-gated recipe login once the token is in hand: lift the
 * browser's cookie jar, ask the core to submit, install the session it brings
 * back, and navigate the tab.
 */
async function continueCaptchaLogin(tab, captchaToken) {
  const saved = await loadPendingInCoreLogin();
  await clearPendingInCoreLogin();
  if (!saved || saved.tabId !== tab.id || !captchaToken) {
    return;
  }

  const cookies = await gatherBrowserCookies(tab.url);
  const result = await finishInCoreLogin(tab, saved.itemId, { captchaToken, ...cookies });
  if (!result?.success) {
    notifyUser(result?.error || t("bg_couldNotFinishSignIn"));
    return;
  }
  if (result.awaitingSecondFactor) {
    notifyUser(t("bg_passwordAcceptedFinish", [result.awaitingSecondFactor]));
  } else if (result.looksAuthenticated) {
    notifyUser(result.residualNote || t("bg_signedIn"));
  } else {
    notifyUser(t("bg_siteDidNotAccept"));
  }
}

/**
 * The content script reported a captcha token (or gave up waiting, in which
 * case the token is null and the parked login lapses).
 */
async function handleLoginArtifactsReady(data, sender) {
  if (!data?.captchaToken) {
    await clearPendingInCoreLogin();
    notifyUser(t("bg_captchaNotCompleted"));
    return;
  }
  const tab = sender?.tab || (await getActiveTab());
  if (!tab?.id) {
    return;
  }
  await continueCaptchaLogin(tab, data.captchaToken);
}

// The pending captcha login. Session storage when the browser has it (so the
// park survives a service-worker restart); a module-level slot otherwise, which
// is all an older Firefox can give us.
let pendingInCoreLoginFallback = null;

async function savePendingInCoreLogin(pending) {
  if (browser.storage?.session) {
    try {
      await browser.storage.session.set({ pendingInCoreLogin: pending });
      return;
    } catch (error) {
      console.warn("VELA: session storage unavailable, parking in memory:", error.message);
    }
  }
  pendingInCoreLoginFallback = pending;
}

async function loadPendingInCoreLogin() {
  if (browser.storage?.session) {
    try {
      const saved = await browser.storage.session.get("pendingInCoreLogin");
      if (saved.pendingInCoreLogin) {
        return saved.pendingInCoreLogin;
      }
    } catch (error) {
      console.warn("VELA: session storage unavailable, reading memory:", error.message);
    }
  }
  return pendingInCoreLoginFallback;
}

async function clearPendingInCoreLogin() {
  if (browser.storage?.session) {
    try {
      await browser.storage.session.remove("pendingInCoreLogin");
    } catch (error) {
      // Nothing to do: the module-level fallback is cleared below either way.
    }
  }
  pendingInCoreLoginFallback = null;
}

/**
 * Ask the browser for the tab's cookie jar, shaped for the core.
 *
 * Only cookies whose scope covers the tab's origin come back from
 * `getAll({url})`, so this cannot hand the core a cookie for a sibling domain
 * the page is not under.
 */
async function gatherBrowserCookies(url) {
  try {
    const cookies = await browser.cookies.getAll({ url });
    return {
      browserCookies: cookies.map((cookie) => ({
        name: cookie.name,
        value: cookie.value,
        domain: cookie.domain,
        path: cookie.path || "/",
        secure: Boolean(cookie.secure),
        http_only: Boolean(cookie.httpOnly),
        same_site: mapSameSiteForCore(cookie.sameSite),
        // Chromium includes fractional seconds. The core stores cookie expiry
        // at whole-second precision, so normalize it at the IPC boundary too.
        expires_at: Number.isFinite(cookie.expirationDate)
          ? Math.trunc(cookie.expirationDate)
          : null,
        host_only: Boolean(cookie.hostOnly)
      }))
    };
  } catch (error) {
    console.warn("VELA: could not gather the browser cookie jar:", error.message);
    return {};
  }
}

/**
 * Send the in-core login, install the session the core brought back, and
 * navigate the tab to where the site landed.
 */
async function finishInCoreLogin(tab, itemId, browserArtifacts) {
  const response = await sendNativeMessage(
    { action: "inCoreLogin", itemId, url: tab.url, ...browserArtifacts },
    PASSKEY_CEREMONY_TIMEOUT_MS
  );
  if (!response?.success) {
    return response || { success: false, error: t("bg_noResponseDesktop") };
  }

  const installed = await installSessionCookies(response.cookies || [], tab.url);
  const wroteLocal = await replicateLocalSession(tab.id, response.localSession);
  const wroteDb = await replicateStoredDb(tab.id, response.cachedDb);
  if (installed === 0 && !wroteLocal && !wroteDb) {
    return {
      success: false,
      error: t("bg_didNotIssueSession")
    };
  }

  // Navigate only within the site we just signed in to. The desktop already
  // refuses to follow a redirect off the site, so a landing URL elsewhere
  // means something is wrong, not that the user should be sent there.
  let target = tab.url;
  if (response.landingUrl && getHttpDomain(response.landingUrl) === getHttpDomain(tab.url)) {
    target = response.landingUrl;
  }
  await tabs.update(tab.id, { url: target });

  return {
    success: true,
    cookiesInstalled: installed,
    looksAuthenticated: Boolean(response.looksAuthenticated),
    siteMode: response.siteMode,
    residualNote: response.residualNote,
    usedSecondFactor: Boolean(response.usedSecondFactor),
    awaitingSecondFactor: response.awaitingSecondFactor || null,
    secondFactorDowngraded: Boolean(response.secondFactorDowngraded),
    usedBrowser: Boolean(response.usedBrowser)
  };
}

function notifyUser(message) {
  try {
    browser.notifications.create({
      type: "basic",
      iconUrl: browser.runtime.getURL("icons/icon128.png"),
      title: "VELA",
      message: String(message || "").slice(0, 250)
    });
  } catch (error) {
    console.warn("VELA: could not show a notification:", error.message);
  }
}

/**
 * Install the session the desktop brought back.
 *
 * Every cookie is written relative to the *tab's* origin rather than to
 * whatever domain the response named. That matters: it means the browser's own
 * rules — a cookie cannot be set for a domain the URL is not under, and never
 * for a public suffix — are applied to the origin the user is actually on. A
 * response asking us to plant a cookie on another site fails the domain check
 * below and never reaches `cookies.set`.
 */
async function installSessionCookies(cookies, tabUrl) {
  const tab = new URL(tabUrl);
  const host = tab.hostname.toLowerCase();
  let installed = 0;

  for (const cookie of cookies) {
    if (!cookie?.name) {
      continue;
    }
    // A leading dot on a cookie domain means "any subdomain of" — the browser
    // reports domain-scoped cookies that way. Strip it for the scope check,
    // or a `.lolesports.com` session cookie is refused against the
    // `lolesports.com` tab it belongs to.
    const domain = String(cookie.domain || "").toLowerCase();
    const bareDomain = domain.startsWith(".") ? domain.slice(1) : domain;
    const scoped = cookie.host_only
      ? host === bareDomain
      : host === bareDomain || host.endsWith(`.${bareDomain}`);
    if (!scoped) {
      console.warn(`VELA: refused a session cookie scoped to ${domain}`);
      continue;
    }

    const details = {
      url: `${tab.protocol}//${host}${cookie.path || "/"}`,
      name: cookie.name,
      value: cookie.value ?? "",
      path: cookie.path || "/",
      secure: Boolean(cookie.secure),
      httpOnly: Boolean(cookie.http_only),
      sameSite: mapSameSite(cookie.same_site)
    };
    // Omitting `domain` is what makes a cookie host-only; sending the host
    // explicitly would widen it to every subdomain.
    if (!cookie.host_only) {
      details.domain = bareDomain;
    }
    if (typeof cookie.expires_at === "number") {
      details.expirationDate = cookie.expires_at;
    }

    try {
      await browser.cookies.set(details);
      installed += 1;
    } catch (error) {
      console.warn(`VELA: could not install cookie ${cookie.name}: ${error.message}`);
    }
  }

  return installed;
}

/**
 * Replicate an auth SDK's IndexedDB records (Firebase's indexedDB persistence
 * — monkeytype with "remember me") from the disposable browser into the
 * user's own tab. The content script writes them into the tab's own IndexedDB
 * for the same database/object store, so only that site's storage is touched.
 */
async function replicateStoredDb(tabId, cachedDb) {
  if (!cachedDb || typeof cachedDb !== "object") {
    return false;
  }
  const keys = Object.keys(cachedDb);
  if (keys.length === 0) {
    return false;
  }
  console.log(`[VELA] Replicating ${keys.length} IndexedDB records into tab ${tabId}`);
  try {
    await tabs.sendMessage(tabId, { command: "writeStoredDb", records: cachedDb });
    return true;
  } catch (error) {
    console.warn("VELA: could not replicate the site's IndexedDB session:", error.message);
    return false;
  }
}

/**
 * Replicate a token-session site's localStorage (Firebase Auth keeps the
 * session token there, not in a cookie) from the disposable browser into the
 * user's own tab. The content script writes the keys scoped to the tab's own
 * origin, so only that site's storage is touched.
 */
async function replicateLocalSession(tabId, localSession) {
  if (!localSession || typeof localSession !== "object") {
    return false;
  }
  const keys = Object.keys(localSession);
  if (keys.length === 0) {
    return false;
  }
  console.log(`[VELA] Replicating ${keys.length} localStorage keys into tab ${tabId}`);
  try {
    await tabs.sendMessage(tabId, { command: "writeLocalSession", entries: localSession });
    return true;
  } catch (error) {
    console.warn("VELA: could not replicate the site's local session:", error.message);
    return false;
  }
}

function mapSameSite(value) {
  switch (String(value || "").toLowerCase()) {
    case "strict":
      return "strict";
    case "lax":
      return "lax";
    // The site said `SameSite=None`, which Chrome spells differently.
    case "none":
      return "no_restriction";
    default:
      return "unspecified";
  }
}

// browser.cookies calls SameSite=None "no_restriction", while CDP and the
// core use the wire spelling "none". Keep this direction separate from
// mapSameSite(), which maps core cookies back into the extension API.
function mapSameSiteForCore(value) {
  switch (String(value || "").toLowerCase()) {
    case "strict":
      return "strict";
    case "lax":
      return "lax";
    case "none":
    case "no_restriction":
      return "none";
    default:
      return null;
  }
}

async function authorizeCredentialRequest(data, sender) {
  const requestedUrl = data?.url || "";
  const requestedDomain = getHttpDomain(requestedUrl);
  if (!requestedDomain) {
    return { ok: false, error: t("bg_unsupportedUrl") };
  }

  const active = await getActiveTab();
  if (!active || !active.id || !active.url) {
    return { ok: false, error: t("bg_noActiveTab") };
  }

  if (sender?.tab) {
    if (sender.tab.id !== active.id) {
      return { ok: false, error: t("bg_senderTabNotActive") };
    }
    // A sub-frame (an embedded sign-in, a hosted payment field) may ask, but
    // only about its own address: `sender.url` comes from the browser, so a
    // frame can never request another site's logins. Its logins are matched
    // to the frame's domain, not the top page's. Page-load auto-fill never
    // runs in cross-origin frames (content script); these requests follow a
    // user's choice in the frame itself.
    const subFrame = sender.frameId !== undefined && sender.frameId !== 0;
    if (!subFrame && !sameHttpDomain(active.url, requestedUrl)) {
      return { ok: false, error: t("bg_requestedUrlMismatch") };
    }
    if (subFrame && !sender.url) {
      return { ok: false, error: t("bg_unknownFrame") };
    }
    if (sender.url && !sameHttpDomain(sender.url, requestedUrl)) {
      return { ok: false, error: t("bg_senderUrlMismatch") };
    }
    const trustedUrl = stripUrlFragment(subFrame ? sender.url : (sender.url || active.url));
    if (!trustedUrl) {
      return { ok: false, error: t("bg_unsupportedUrl") };
    }
    return { ok: true, tabId: active.id, url: trustedUrl };
  }

  if (!sameHttpDomain(active.url, requestedUrl)) {
    return { ok: false, error: t("bg_requestedUrlMismatch") };
  }

  const extensionOrigin = runtime.getURL("");
  if (!sender?.url?.startsWith(extensionOrigin)) {
    return { ok: false, error: t("bg_credentialRequestsRequire") };
  }
  const trustedUrl = stripUrlFragment(active.url);
  if (!trustedUrl) {
    return { ok: false, error: t("bg_unsupportedUrl") };
  }
  return { ok: true, tabId: active.id, url: trustedUrl };
}

function stripUrlFragment(url) {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    parsed.hash = "";
    return parsed.href;
  } catch (_) {
    return null;
  }
}

function sameHttpDomain(left, right) {
  const leftDomain = getHttpDomain(left);
  const rightDomain = getHttpDomain(right);
  return !!leftDomain && leftDomain === rightDomain;
}

async function getActiveTab() {
  try {
    const queryTabs = await tabs.query({ active: true, currentWindow: true });
    return queryTabs && queryTabs.length ? queryTabs[0] : null;
  } catch {
    return null;
  }
}

function requestLogins(domain, userInitiated) {
  const key = `${domain}:${userInitiated ? "explicit" : "passive"}`;
  const now = Date.now();
  const cached = loginRequestCache.get(key);
  if (cached && now - cached.startedAt < LOGIN_REQUEST_DEDUP_MS) {
    return cached.promise;
  }

  const promise = sendNativeMessage({
    action: userInitiated ? "getLogins" : "getAvailableLogins",
    url: domain,
    userInitiated
  }).finally(() => {
    const current = loginRequestCache.get(key);
    if (current && current.promise === promise) {
      setTimeout(() => {
        const latest = loginRequestCache.get(key);
        if (latest && latest.promise === promise) {
          loginRequestCache.delete(key);
        }
      }, LOGIN_REQUEST_DEDUP_MS);
    }
  });

  loginRequestCache.set(key, { startedAt: now, promise });
  return promise;
}

// `nativeMessage` / `getNativeMessage` used to live here: they forwarded an
// arbitrary caller-supplied payload straight to the native messaging host,
// skipping `authorizeCredentialRequest` that every other credential path goes
// through — so anything able to reach the extension's message API could ask the
// desktop app for whatever those handlers would carry (audit E-1). Nothing in
// this extension sent them. If a future feature needs a native call, give it a
// named command that authorizes like `handleGetLogins` does, rather than a
// general-purpose passthrough.

async function handleOpenDesktop(command, sendResponse) {
  try {
    const response = await sendNativeMessage({ action: command });
    sendResponse(response || { success: false });
  } catch (error) {
    sendResponse({ success: false, error: error.message });
  }
}

async function handleTriggerAutofillWithLogin(data, sender, sendResponse) {
  const { login } = data;
  if (!login) { sendResponse({ success: false }); return; }

  const active = await getActiveTab();
  const tabId = sender?.tab?.id || active?.id;

  if (!tabId) { sendResponse({ success: false, error: t("bg_noTabFound") }); return; }
  if (active?.url && login.url && !sameHttpDomain(active.url, login.url)) {
    const trustedUrl = stripUrlFragment(active.url);
    const verified = trustedUrl ? await requestLogins(trustedUrl, false) : null;
    const allowed = !!(
      verified
      && verified.success
      && Array.isArray(verified.logins)
      && verified.logins.some((item) => String(item.id) === String(login.id))
    );
    if (!allowed) {
      sendResponse({ success: false, error: t("bg_loginDoesNotMatchTab") });
      return;
    }
  }
  if (sender?.tab && sender.frameId !== undefined && sender.frameId !== 0) {
    sendResponse({ success: false, error: t("bg_autofillTopFrame") });
    return;
  }

  // Record the pending context here, on the durable side, before the page can
  // navigate away: the content script's own set can lose the race with an
  // immediate OTP redirect (issue: auto TOTP on the second step).
  if (login.id && login.totp) {
    await savePendingTotp(tabId, {
      loginId: String(login.id),
      url: active?.url || login.url || "",
      at: Date.now()
    });
  }

  try {
    const response = await tabs.sendMessage(tabId, { command: "fillWithLogin", login });
    sendResponse(response || { success: true });
  } catch {
    sendResponse({ success: false });
  }
}

async function handleSaveCredentials(data, sender, sendResponse) {
  try {
    // Content-script (page-originated) saves must be authorized against the
    // active tab URL, exactly like getLogins — otherwise a malicious page can
    // pollute the vault or overwrite an entry's URL (phishing / credential
    // confusion). Saves originating from the popup/extension UI (no
    // sender.tab) are user-driven and need no origin check.
    if (sender && sender.tab) {
      const auth = await authorizeCredentialRequest(data, sender);
      if (!auth.ok) {
        sendResponse({ success: false, error: auth.error });
        return;
      }
    }
    // Store the site, not the page: a full href carries paths, query strings
    // and fragments (session ids, reset tokens, tracking params) that must
    // not land in the vault and make the entry overly specific.
    const origin = safeUrlOrigin(data?.url || "");
    if (!origin) {
      sendResponse({ success: false, error: "Unsupported URL" });
      return;
    }
    const response = await sendNativeMessage({ action: "saveCredentials", ...data, url: origin });
    if (response && response.success) {
      sendResponse({ success: true });
    } else {
      sendResponse(response || { success: false });
    }
  } catch (error) {
    sendResponse({ success: false, error: error.message });
  }
}

// ── Pending capture (save-on-submit that survives navigation) ────────────────
//
// When a page with typed credentials goes away before VELA could ask about
// them, the content script parks them here so the page the navigation lands
// on can still offer to save. The stash lives in `storage.session`, keyed by
// tab: extension-private — the page's own JavaScript can never read it, unlike
// the page's sessionStorage — and it dies with the tab or the browser session,
// never touching disk.

const PENDING_CAPTURE_PREFIX = "velaPendingCapture:";
const PENDING_CAPTURE_MAX_AGE_MS = 120000;
const pendingCaptureFallback = new Map();

function pendingCaptureKey(tabId) {
  return `${PENDING_CAPTURE_PREFIX}${tabId}`;
}

async function savePendingCapture(tabId, pending) {
  if (browser.storage?.session) {
    try {
      await browser.storage.session.set({ [pendingCaptureKey(tabId)]: pending });
      return;
    } catch (error) {
      console.warn("VELA: session storage unavailable, parking capture in memory:", error.message);
    }
  }
  pendingCaptureFallback.set(tabId, pending);
}

async function loadPendingCapture(tabId) {
  if (browser.storage?.session) {
    try {
      const saved = await browser.storage.session.get(pendingCaptureKey(tabId));
      if (saved[pendingCaptureKey(tabId)]) {
        return saved[pendingCaptureKey(tabId)];
      }
    } catch (error) {
      console.warn("VELA: session storage unavailable, reading capture from memory:", error.message);
    }
  }
  return pendingCaptureFallback.get(tabId);
}

async function clearPendingCapture(tabId) {
  if (browser.storage?.session) {
    try {
      await browser.storage.session.remove(pendingCaptureKey(tabId));
    } catch (error) {
      // The in-memory fallback is cleared below either way.
    }
  }
  pendingCaptureFallback.delete(tabId);
}

async function handleStashPendingCapture(data, sender, sendResponse) {
  try {
    if (!sender?.tab || !data?.creds?.password) {
      sendResponse({ success: false });
      return;
    }
    await savePendingCapture(sender.tab.id, {
      url: data.url,
      at: data.at || Date.now(),
      creds: data.creds
    });
    sendResponse({ success: true });
  } catch (error) {
    sendResponse({ success: false, error: error.message });
  }
}

async function handleGetPendingCapture(data, sender, sendResponse) {
  try {
    if (!sender?.tab) {
      sendResponse({ success: false });
      return;
    }
    const pending = await loadPendingCapture(sender.tab.id);
    await clearPendingCapture(sender.tab.id);
    if (!pending?.creds?.password) {
      sendResponse({ success: false });
      return;
    }
    // Only a recent capture from the origin the tab is on now. Anything else
    // is stale context, not this page's login attempt.
    const storedOrigin = safeUrlOrigin(pending.url);
    const currentOrigin = safeUrlOrigin(sender.url || data?.url || "");
    if (!storedOrigin || !currentOrigin || storedOrigin !== currentOrigin) {
      sendResponse({ success: false });
      return;
    }
    if (Date.now() - (pending.at || 0) > PENDING_CAPTURE_MAX_AGE_MS) {
      sendResponse({ success: false });
      return;
    }
    sendResponse({ success: true, creds: pending.creds });
  } catch (error) {
    sendResponse({ success: false, error: error.message });
  }
}

async function handleClearPendingCapture(sender, sendResponse) {
  try {
    if (sender?.tab) {
      await clearPendingCapture(sender.tab.id);
    }
    sendResponse({ success: true });
  } catch (error) {
    sendResponse({ success: false, error: error.message });
  }
}

// ── Pending authenticator code (auto-fill on the OTP step) ───────────────────
//
// After a VELA-initiated login fill, the site usually navigates to a second
// page that asks for a one-time code. The content script's JS context dies on
// that navigation, so the fact that *this tab* just filled login X is parked
// in extension-private session storage. The next page checks it, asks the
// desktop for a fresh code (never the standing secret), and fills it. Bounded
// to a short window and the same site, so it is not a general "release codes"
// channel.

const PENDING_TOTP_PREFIX = "velaPendingTotp:";
const PENDING_TOTP_MAX_AGE_MS = 300000;
const pendingTotpFallback = new Map();

function pendingTotpKey(tabId) {
  return `${PENDING_TOTP_PREFIX}${tabId}`;
}

async function savePendingTotp(tabId, pending) {
  if (browser.storage?.session) {
    try {
      await browser.storage.session.set({ [pendingTotpKey(tabId)]: pending });
      return;
    } catch (error) {
      console.warn("VELA: session storage unavailable, parking TOTP in memory:", error.message);
    }
  }
  pendingTotpFallback.set(tabId, pending);
}

async function loadPendingTotp(tabId) {
  if (browser.storage?.session) {
    try {
      const saved = await browser.storage.session.get(pendingTotpKey(tabId));
      if (saved[pendingTotpKey(tabId)]) {
        return saved[pendingTotpKey(tabId)];
      }
    } catch (error) {
      console.warn("VELA: session storage unavailable, reading TOTP from memory:", error.message);
    }
  }
  return pendingTotpFallback.get(tabId);
}

async function clearPendingTotp(tabId) {
  if (browser.storage?.session) {
    try {
      await browser.storage.session.remove(pendingTotpKey(tabId));
    } catch (error) {
      // The in-memory fallback is cleared below either way.
    }
  }
  pendingTotpFallback.delete(tabId);
}

async function handleSetTotpPending(data, sender, sendResponse) {
  try {
    if (!sender?.tab || !data?.loginId) {
      sendResponse({ success: false });
      return;
    }
    await savePendingTotp(sender.tab.id, {
      loginId: String(data.loginId),
      url: data.url || sender.url || "",
      at: Date.now()
    });
    sendResponse({ success: true });
  } catch (error) {
    sendResponse({ success: false, error: error.message });
  }
}

async function handleGetTotpPending(data, sender, sendResponse) {
  try {
    if (!sender?.tab) {
      sendResponse({ success: false });
      return;
    }
    const pending = await loadPendingTotp(sender.tab.id);
    if (!pending?.loginId) {
      sendResponse({ success: false });
      return;
    }
    // Only the same site the fill happened on: a navigation to an unrelated
    // origin must not inherit the pending context.
    const storedOrigin = safeUrlOrigin(pending.url);
    const currentOrigin = safeUrlOrigin(sender.url || data?.url || "");
    if (!storedOrigin || !currentOrigin || storedOrigin !== currentOrigin) {
      sendResponse({ success: false });
      return;
    }
    if (Date.now() - (pending.at || 0) > PENDING_TOTP_MAX_AGE_MS) {
      await clearPendingTotp(sender.tab.id);
      sendResponse({ success: false });
      return;
    }
    sendResponse({ success: true, loginId: pending.loginId });
  } catch (error) {
    sendResponse({ success: false, error: error.message });
  }
}

async function handleClearTotpPending(sender, sendResponse) {
  try {
    if (sender?.tab) {
      await clearPendingTotp(sender.tab.id);
    }
    sendResponse({ success: true });
  } catch (error) {
    sendResponse({ success: false, error: error.message });
  }
}

async function handleGetTotpCode(data, sender, sendResponse) {
  try {
    // Same authorization as every other credential path: only the active,
    // top-frame page (or the popup on its behalf) may ask, and the desktop
    // still scopes the code to the login's own domain.
    const auth = await authorizeCredentialRequest(data, sender);
    if (!auth.ok) {
      sendResponse({ success: false, error: auth.error });
      return;
    }
    const response = await sendNativeMessage({
      action: "getTotpCode",
      itemId: data.loginId,
      item_id: data.loginId,
      url: auth.url,
    });
    sendResponse(response || { success: false });
  } catch (error) {
    sendResponse({ success: false, error: error.message });
  }
}

function safeUrlOrigin(url) {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    return parsed.origin;
  } catch (_) {
    return null;
  }
}

// ── Email aliases (addy.io, SimpleLogin, Firefox Relay) ─────────────────────
//
// Proton-style capture aid: the generator can mint a fresh alias alongside a
// generated password, so the user never hands a site their real address.
//
// The API tokens live in `storage.local` — browser-local, never in the vault,
// never sent anywhere but the provider the user chose. The network calls run
// here, in the background, under an optional per-provider host permission the
// popup requests at connect time: the extension holds no provider origin
// access until the user turns the feature on, and can revoke it with the
// provider.

const ALIAS_CONFIG_KEY = "velaAliasConfig";
const ALIAS_FETCH_TIMEOUT_MS = 15000;

const ALIAS_PROVIDERS = {
  addyio: {
    label: "addy.io",
    defaultBase: "https://app.addy.io",
    keyLabel: "API token",
    keyHint: "Settings → API → create a token on app.addy.io"
  },
  simplelogin: {
    label: "SimpleLogin",
    defaultBase: "https://app.simplelogin.io",
    keyLabel: "API key",
    keyHint: "Settings → API keys on app.simplelogin.io"
  },
  relay: {
    label: "Firefox Relay",
    defaultBase: "https://relay.firefox.com",
    keyLabel: "API token",
    keyHint: "relay.firefox.com → Settings → generate API token"
  }
};

function normalizeAliasBase(baseUrl, providerKey) {
  const fallback = ALIAS_PROVIDERS[providerKey]?.defaultBase;
  const raw = String(baseUrl || "").trim().replace(/\/+$/, "");
  if (!raw) return fallback;
  try {
    const parsed = new URL(raw);
    // A non-https alias server would carry the API key — and every alias it
    // mints — in plaintext, and let a network attacker mint/destroy at will.
    if (parsed.protocol !== "https:") return null;
    return parsed.origin;
  } catch (_) {
    return null;
  }
}

async function getAliasConfig() {
  try {
    const data = await browser.storage.local.get(ALIAS_CONFIG_KEY);
    const config = data[ALIAS_CONFIG_KEY];
    if (config && ALIAS_PROVIDERS[config.provider] && config.apiKey) {
      return {
        provider: config.provider,
        apiKey: config.apiKey,
        baseUrl: normalizeAliasBase(config.baseUrl, config.provider)
      };
    }
  } catch (error) {
    console.warn("VELA: could not read the alias provider config:", error.message);
  }
  return null;
}

function aliasOriginFor(baseUrl) {
  try {
    return new URL(baseUrl).origin + "/*";
  } catch (_) {
    return null;
  }
}

function handleGetAliasProvider(sendResponse) {
  getAliasConfig().then((config) => {
    if (!config) {
      sendResponse({ configured: false });
      return;
    }
    sendResponse({
      configured: true,
      provider: config.provider,
      label: ALIAS_PROVIDERS[config.provider].label,
      baseUrl: config.baseUrl
    });
  });
  return true;
}

async function handleCreateEmailAlias(data, sender, sendResponse) {
  try {
    // Two callers: the generator on a web page (content script — a page may
    // only mint aliases for itself, and only while the user is looking at
    // it) and the popup/extension UI (user-driven, no origin check). The
    // alias itself is harmless, but each one consumes the user's provider
    // quota, so an unsandboxed or background-tab page must not be able to
    // spam creation.
    if (sender && sender.tab) {
      const auth = await authorizeCredentialRequest(
        { url: data?.url || sender.url || "" },
        sender
      );
      if (!auth.ok) {
        sendResponse({ success: false, error: auth.error });
        return;
      }
    } else {
      const extensionOrigin = runtime.getURL("");
      if (!sender?.url?.startsWith(extensionOrigin)) {
        sendResponse({ success: false, error: t("bg_aliasCreationRequiresPopup") });
        return;
      }
    }

    const config = await getAliasConfig();
    if (!config) {
      sendResponse({ success: false, error: t("bg_noAliasProvider") });
      return;
    }

    const origin = aliasOriginFor(config.baseUrl);
    let granted = false;
    try {
      granted = await browser.permissions.contains({ origins: [origin] });
    } catch (_) {}
    if (!granted) {
      sendResponse({ success: false, needsPermission: true, origin, error: t("bg_needsAliasPermission") });
      return;
    }

    const alias = await createAliasWithProvider(config, data);
    sendResponse({ success: true, alias });
  } catch (error) {
    sendResponse({ success: false, error: error.message });
  }
}

async function createAliasWithProvider(config, data) {
  const hostname = safeUrlOrigin(data?.url || "")
    ? (new URL(data.url)).hostname.replace(/^www\./, "")
    : "";
  // The site the alias is minted for, kept as the provider-side label/description
  // so the user can tell the aliases apart in the provider's dashboard.
  const label = hostname || "VELA";

  const base = config.baseUrl;
  let url;
  let init;
  const jsonHeaders = { "Accept": "application/json", "Content-Type": "application/json" };

  switch (config.provider) {
    case "addyio":
      url = `${base}/api/v1/aliases`;
      init = {
        method: "POST",
        headers: {
          ...jsonHeaders,
          "Authorization": `Bearer ${config.apiKey}`,
          // addy.io's API examples require this header; without it some
          // deployments answer with a redirect page instead of JSON.
          "X-Requested-With": "XMLHttpRequest"
        },
        body: JSON.stringify({ description: label, format: "random_characters" })
      };
      break;
    case "simplelogin":
      url = `${base}/api/v3/alias/random/new?hostname=${encodeURIComponent(hostname || "extension")}`;
      init = {
        method: "POST",
        headers: {
          ...jsonHeaders,
          // SimpleLogin's header is spelled "Authentication", not "Authorization".
          "Authentication": config.apiKey
        },
        body: JSON.stringify({ note: label })
      };
      break;
    case "relay":
      url = `${base}/api/v1/relayaddresses/`;
      init = {
        method: "POST",
        headers: {
          ...jsonHeaders,
          "Authorization": `Token ${config.apiKey}`
        },
        body: JSON.stringify({ label: label.slice(0, 50) })
      };
      break;
    default:
      throw new Error(t("bg_unknownAliasProvider"));
  }

  const response = await fetchAlias(url, init);
  const bodyText = await response.text();
  let body = null;
  try { body = bodyText ? JSON.parse(bodyText) : null; } catch (_) {}

  if (!response.ok) {
    const detail =
      body?.message || body?.error?.message || body?.detail ||
      (Array.isArray(body?.errors) ? body.errors.join(", ") : null) ||
      `HTTP ${response.status}`;
    throw new Error(detail);
  }

  const alias =
    body?.data?.email ||   // addy.io
    body?.alias ||         // SimpleLogin
    body?.full_relay_address || // Firefox Relay
    null;
  if (!alias || typeof alias !== "string") {
    throw new Error(t("bg_providerNoAlias"));
  }
  return alias;
}

async function fetchAlias(url, init) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ALIAS_FETCH_TIMEOUT_MS);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } catch (error) {
    if (error.name === "AbortError") {
      throw new Error(t("bg_aliasTimeout"));
    }
    throw new Error(t("bg_couldNotReachAliasProvider", [error.message]));
  } finally {
    clearTimeout(timer);
  }
}

function checkDesktopConnection(sendResponse) {  // Trust a recent successful ping for a few seconds (avoids a native
  // round-trip on rapid successive calls), but never cache "connected"
  // indefinitely — the desktop may have been closed since the last check.
  if (
    desktopConnection &&
    desktopConnection.disconnected === false &&
    desktopConnection.checkedAt &&
    Date.now() - desktopConnection.checkedAt < 5000
  ) {
    sendResponse({ connected: true });
    return true;
  }

  console.log("[VELA] Checking desktop connection...");

  let resultReceived = false;

  const checkResult = (response) => {
    if (resultReceived) return;

    const connected = isConnectedResponse(response);
    console.log("[VELA] Connection check response:", JSON.stringify(response), "connected:", connected);

    if (connected) {
      resultReceived = true;
      desktopConnection = { disconnected: false, checkedAt: Date.now() };
      sendResponse({ connected: true });
    }
  };

  sendNativeMessage({ action: "ping" }).then(checkResult);

  setTimeout(() => {
    if (!resultReceived) {
      resultReceived = true;
      console.log("[VELA] Connection check timeout, assuming disconnected");
      desktopConnection = { disconnected: true };
      sendResponse({ connected: false });
    }
  }, 3000);

  return true;
}

function isConnectedResponse(response) {
  if (!response) return false;
  if (response.success === true) return true;
  if (response.msg_type === "Pong") return true;
  if (response.connected === true) return true;
  return false;
}

function sendNativeMessage(message, timeoutMs = 10000) {
  console.log("[VELA] Trying native messaging...");
  return new Promise((resolve) => {
    const timeoutId = setTimeout(() => {
      console.log("[VELA] Native messaging timeout");
      resolve({ success: false, error: t("bg_nativeMessagingTimeout") });
    }, timeoutMs);

    runtime.sendNativeMessage(NATIVEMessaging_PORT, message)
      .then((response) => {
        clearTimeout(timeoutId);
        console.log("[VELA] Native messaging response received");
        resolve(response || { success: false });
      })
      .catch((error) => {
        clearTimeout(timeoutId);
        console.log("[VELA] Native messaging error:", error.message);
        resolve({ success: false, error: error.message });
      });
  });
}

function handleAutofillMessage(message, port) {
  const { command, ...data } = message;

  switch (command) {
    case "collectPageDetails":
      port.postMessage({ command: "collectPageDetailsResponse", ...data });
      break;
    case "fillForm":
      port.postMessage({ command: "fillFormResponse", ...data });
      break;
  }
}

async function triggerAutofill(tabId) {
  try {
    await tabs.sendMessage(tabId, { command: "triggerAutofill" });
  } catch {}
}

async function copyUsername(tabId) {
  try {
    await tabs.sendMessage(tabId, { command: "copyUsername" });
  } catch {}
}

async function copyPassword(tabId) {
  try {
    await tabs.sendMessage(tabId, { command: "copyPassword" });
  } catch {}
}

async function openVault() {
  try {
    await action.openPopup();
  } catch {
    await tabs.create({ url: "popup/popup.html" });
  }
}

async function openPopup() {
  try {
    await action.openPopup();
  } catch {
    await tabs.create({ url: "popup/popup.html" });
  }
}

runtime.onInstalled.addListener(() => {
  init();
});

runtime.onStartup.addListener(() => {
  init();
});

init();

// Test seam: expose the pure TOTP generator so a Node harness can check it
// against the RFC 6238 test vectors. Harmless in the extension — a service
// worker has no CommonJS `module`, so this branch never runs there.
if (typeof module !== "undefined" && typeof module.exports !== "undefined") {
  module.exports = { generateTOTP, base32ToBytes };
}
