import './styles.css';
import QRCode from 'qrcode';
import {
  initVela,
  generateEphemeralKeypair,
  generateSigningKeypair,
  createAuthSignature,
  openShare,
  admitVaultChunk,
  encryptVaultChunk,
  bytesToB64,
  b64ToBytes,
  randomB64,
} from './vela';
import { startSession, pollSession, getChallenge, getSessionToken, AuthedSession, type PollResponse } from './api';
import { mountLanguagePicker, t, unmountLanguagePicker } from './i18n';

// ── In-memory session secrets (never persisted) ─────────────────────────────────
let shareDk = '';
let signingSk = '';
// Per-chunk vault keys the approver granted (`chunk_id → base64 32B`). This
// browser never receives the RMS they were derived from (audit D-2), so it can
// only ever touch the chunks it was handed keys for.
let chunkKeys: Record<string, string> = {};
let sessionId = '';
// Proof that a poller is this browser: the server stores only its SHA-256, and
// it never travels in the QR (audit S-2).
let pollSecret = '';
let linkPayload = { ephemeral_pk: '', web_vk: '', link_nonce: '', approver_user_id: '', poll_secret_hash: '' };
let polling = false;

// RW state
let authed: AuthedSession | null = null;
let items: Record<string, unknown>[] = [];
let vaultEnvelope: Record<string, unknown> = {};
let dirty = false;
/** Expiry of the current RW grant, reused when the watcher re-renders. */
let rwExpiresAt: string | undefined;
/** Aborts the vault event stream when the session ends. */
let rwWatcher: AbortController | null = null;
let remoteRefreshInFlight = false;
let remoteRefreshPending = false;

// RW session storage key — kept only as a purge target; the resume-with-PIN
// feature has been removed (clearRwStore is called in beforeunload so the blob
// never survives a navigation or close).
const RW_STORE_KEY = 'vela.rw.v1';
function clearRwStore() {
  sessionStorage.removeItem(RW_STORE_KEY);
}

// Vault chunking — must match the apps (Android `VaultSyncManager` / desktop sync):
// the vault JSON is split across `vault-data-NNNNNN` chunks (≤ 1 MiB − 4 KiB each),
// with `vault-main` as a legacy single chunk and `vault` as the iOS single chunk.
const VAULT_CHUNK_PLAINTEXT_SIZE = 1024 * 1024 - 4096;
const DATA_PREFIX = 'vault-data-';
function dataChunkId(i: number): string {
  return DATA_PREFIX + String(i).padStart(6, '0');
}
const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();
function splitUtf8(s: string, maxBytes: number): string[] {
  if (s.length === 0) return [''];
  const bytes = utf8Encoder.encode(s);
  if (bytes.length <= maxBytes) return [s];
  const out: string[] = [];
  let start = 0;
  while (start < bytes.length) {
    let end = Math.min(start + maxBytes, bytes.length);
    if (end < bytes.length) {
      // Never split a multi-byte UTF-8 sequence (continuation bytes are 10xxxxxx).
      while (end > start && (bytes[end] & 0xc0) === 0x80) {
        end--;
      }
      if (end === start) {
        end = start + 1;
        while (end < bytes.length && (bytes[end] & 0xc0) === 0x80) {
          end++;
        }
      }
    }
    out.push(utf8Decoder.decode(bytes.subarray(start, end)));
    start = end;
  }
  return out;
}

const app = document.getElementById('app')!;

/** Drop the in-memory secrets (keys / RMS / token) but keep what's on screen. */
function wipeKeys() {
  stopRwWatcher();
  shareDk = '';
  signingSk = '';
  chunkKeys = {};
  pollSecret = '';
  authed = null;
}
/** Full wipe: secrets and the decrypted vault. */
function wipe() {
  wipeKeys();
  items = [];
  vaultEnvelope = {};
}
// Clear the RW session blob on every navigation/close — prevents the Argon2-wrapped
// RMS from lingering in sessionStorage on shared machines.
window.addEventListener('beforeunload', () => { clearRwStore(); wipe(); });
// beforeunload is unreliable on mobile browsers — it frequently does not
// fire when the user backgrounds the tab/app or force-quits, so on mobile
// the wipe above often never runs. visibilitychange fires reliably when the
// page is hidden and is the standard mitigation for this. A full reload
// (already used elsewhere in this file to reset state) clears both the
// in-memory secrets and any already-rendered decrypted content in the DOM
// in one step. Given this file's own threat model is shared/public
// machines, locking on backgrounding is the intended posture here, matching
// how the other VELA clients auto-lock when backgrounded.
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'hidden' && (authed || Object.keys(chunkKeys).length)) {
    clearRwStore();
    location.reload();
  }
});

// ── DOM helpers ─────────────────────────────────────────────────────────────────
function el(html: string): HTMLElement {
  const t = document.createElement('template');
  t.innerHTML = html.trim();
  return t.content.firstElementChild as HTMLElement;
}
function render(node: HTMLElement) {
  app.replaceChildren(node);
}
function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
}
function sleep(ms: number) {
  return new Promise((r) => setTimeout(r, ms));
}
function toast(msg: string) {
  document.querySelector('.toast')?.remove();
  const t = el(`<div class="toast">${esc(msg)}</div>`);
  document.body.appendChild(t);
  setTimeout(() => t.remove(), 2200);
}
const brand = `<div class="brand"><div class="mark">V</div><div class="name">VE<span>LA</span></div></div>`;

// ── Screens ─────────────────────────────────────────────────────────────────────

function showSplash(text: string) {
  render(el(`<div class="splash"><div><div class="mark-lg">V</div><p class="spinner">${esc(text)}</p></div></div>`));
}

function showError(message: string) {
  polling = false;
  const node = el(`<div>${brand}
    <h1>${t('web.errorTitle')}</h1>
    <div class="card"><p class="error">${esc(message)}</p></div>
    <button class="primary" id="retry">${t('common.startOver')}</button>
  </div>`);
  render(node);
  node.querySelector<HTMLButtonElement>('#retry')!.onclick = () => location.reload();
}

// ── Key fingerprint ─────────────────────────────────────────────────────────────
// The QR embeds `{sessionId}#{base32(sha256(share_ek)[0:8])}` so the approver
// app can verify that the key returned by the server matches what the browser
// registered — preventing a compromised server from silently substituting its
// own key (§ key-substitution threat).
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Encode(bytes: Uint8Array): string {
  let bits = 0, value = 0, out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) { out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}
/** base64(SHA-256(base64-decoded input)) — used for the poll-secret commitment. */
async function sha256B64(valueB64: string): Promise<string> {
  const bytes = b64ToBytes(valueB64);
  const hash = await crypto.subtle.digest('SHA-256', bytes);
  return bytesToB64(new Uint8Array(hash));
}

async function ekFingerprint(ekB64: string): Promise<string> {
  const hash = await crypto.subtle.digest('SHA-256', b64ToBytes(ekB64));
  return base32Encode(new Uint8Array(hash).slice(0, 8));
}

// ── Account screen ──────────────────────────────────────────────────────────────
// The session is bound to an account *before* the QR exists: the server only lets
// that account read the browser's keys or grant the session. Without it, the
// bearer token of anyone who saw the QR could grant this browser an
// attacker-controlled vault (audit S-1/S-4).
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function showAccountScreen(error?: string) {
  const node = el(`<div>${brand}
    <h1>${t('web.openVaultTitle')}</h1>
    <p class="sub">${t('web.openVaultSub')}</p>
    <div class="card">
      <h2>${t('web.accountIdTitle')}</h2>
      <p class="muted">${t('web.accountHelp')}</p>
      <input class="text-input" id="uid" placeholder="00000000-0000-0000-0000-000000000000"
             autocomplete="off" autocapitalize="off" spellcheck="false" />
      ${error ? `<p class="error">${esc(error)}</p><div class="gap-sm"></div>` : ''}
      <button class="primary" id="go">${t('web.continue')}</button>
    </div>
  </div>`);
  render(node);
  const input = node.querySelector<HTMLInputElement>('#uid')!;
  const submit = () => {
    const uid = input.value.trim().toLowerCase();
    if (!UUID_RE.test(uid)) {
      return showAccountScreen(t('web.badAccountId'));
    }
    void beginSession(uid);
  };
  node.querySelector<HTMLButtonElement>('#go')!.onclick = submit;
  input.onkeydown = (e) => { if (e.key === 'Enter') submit(); };
  input.focus();
}

async function showLinkScreen() {
  // QR = "{sessionId}#{base32 fingerprint of share_ek}#{link_nonce}" — the approver
  // fetches share_ek from the server, verifies it matches the fingerprint, and echoes
  // the link_nonce back in the grant so the server can bind approval to this browser.
  const fingerprint = await ekFingerprint(linkPayload.ephemeral_pk);
  const linkCode = `${sessionId}#${fingerprint}#${linkPayload.link_nonce}`;
  const qrDataUrl = await QRCode.toDataURL(linkCode, { errorCorrectionLevel: 'M', margin: 1, width: 232 });
  const node = el(`<div>${brand}
    <h1>${t('web.openVaultTitle')}</h1>
    <p class="sub">${t('web.openVaultSub')}</p>
    <div class="card">
      <h2>${t('web.velaAppTitle')}</h2>
      <p class="muted">${t('web.scanHelp')}</p>
      <div class="qr"><img src="${qrDataUrl}" alt="${t('web.linkCodeAlt')}" /></div>
      <div class="gap-md"></div>
      <div class="code" id="code">${esc(linkCode)}</div>
      <div class="gap-sm"></div>
      <button class="small" id="copy">${t('web.copyCode')}</button>
    </div>
    <div class="card center"><span class="spinner">${t('web.waitingApproval')}</span></div>
  </div>`);
  render(node);
  node.querySelector<HTMLButtonElement>('#copy')!.onclick = async () => {
    await navigator.clipboard.writeText(linkCode);
    node.querySelector<HTMLButtonElement>('#copy')!.textContent = t('common.copiedCheck');
  };
}

// ── Item rendering (shared by RO and RW) ────────────────────────────────────────

function displayName(it: Record<string, unknown>): string {
  const meta = it.meta as Record<string, unknown> | undefined;
  return (meta?.name as string) ?? (it.name as string) ?? (it.title as string) ?? t('web.untitledItem');
}
function itemType(it: Record<string, unknown>): string {
  return (it.type as string) ?? (it.kind as string) ?? Object.keys(it).find((k) => k !== 'meta') ?? t('web.itemTypeFallback');
}
const SECRET = /pass|pin|cvv|secret|totp|seed|key|cvc/i;
// Internal/metadata fields — never shown or edited (only real content is).
const META_HIDE = new Set([
  'id', 'type', 'kind', 'item_type', 'createdat', 'updatedat', 'created_at', 'updated_at',
  'lastmodifieddevice', 'last_modified_device', 'favorite', 'shared', 'sharerecipient',
  'share_recipient', 'version', 'lamport', 'conflictrefs', 'conflict_refs',
]);

interface Leaf { path: string; key: string; value: string; isString: boolean; }
function leaves(it: Record<string, unknown>): Leaf[] {
  const out: Leaf[] = [];
  const visit = (obj: Record<string, unknown>, prefix: string) => {
    for (const [k, v] of Object.entries(obj)) {
      if (META_HIDE.has(k.toLowerCase())) continue;
      const path = prefix ? `${prefix}.${k}` : k;
      if (typeof v === 'string' || typeof v === 'number') {
        if (String(v).length) out.push({ path, key: k, value: String(v), isString: typeof v === 'string' });
      } else if (v && typeof v === 'object' && !Array.isArray(v)) {
        visit(v as Record<string, unknown>, path);
      }
    }
  };
  visit(it, '');
  return out;
}
function setByPath(obj: Record<string, unknown>, path: string, value: string) {
  const segs = path.split('.');
  let cur: Record<string, unknown> = obj;
  for (let i = 0; i < segs.length - 1; i++) cur = cur[segs[i]] as Record<string, unknown>;
  cur[segs[segs.length - 1]] = value;
}

/** Stamp an edited item so the apps' merge (which compares `updatedAt`) keeps it. */
function touchItem(it: Record<string, unknown>) {
  const now = new Date().toISOString();
  const meta = it.meta as Record<string, unknown> | undefined;
  if ('updatedAt' in it) it.updatedAt = now;
  if (meta && 'updatedAt' in meta) meta.updatedAt = now;
  if ('lastModifiedDevice' in it) it.lastModifiedDevice = 'web';
  if (meta && 'lastModifiedDevice' in meta) meta.lastModifiedDevice = 'web';
}

function fieldRow(ii: number, leaf: Leaf, editable: boolean): string {
  const secret = SECRET.test(leaf.key);
  const id = `f${ii}_${leaf.path.replace(/\W/g, '_')}`;
  if (editable && leaf.isString) {
    return `<div class="field">
      <span class="k">${esc(leaf.key)}</span>
      <input class="v" id="${id}" type="${secret ? 'password' : 'text'}" value="${esc(leaf.value)}"
             data-ii="${ii}" data-path="${esc(leaf.path)}" autocomplete="off" spellcheck="false" />
      ${secret ? `<button class="small ghost reveal" data-for="${id}">👁</button>` : ''}
    </div>`;
  }
  const shown = secret ? '••••••••' : esc(leaf.value);
  return `<div class="field">
    <span class="k">${esc(leaf.key)}</span>
    <span class="v" id="${id}" data-secret="${esc(leaf.value)}" data-masked="${secret}">${shown}</span>
    ${secret ? `<button class="small ghost reveal" data-for="${id}">${t('common.reveal')}</button>` : ''}
    <button class="small ghost copy" data-for="${id}">${t('common.copy')}</button>
  </div>`;
}

function itemCard(it: Record<string, unknown>, ii: number, editable: boolean): string {
  const name = displayName(it);
  const fields = leaves(it);
  const sub = fields.find((f) => /user|email|url|login/i.test(f.key) && !SECRET.test(f.key))?.value ?? itemType(it);
  return `<div class="item" data-name="${esc(name.toLowerCase())} ${esc(sub.toLowerCase())}">
    <div class="item-head">
      <div class="avatar">${esc((name[0] ?? '?').toUpperCase())}</div>
      <div class="item-main"><div class="item-name">${esc(name)}</div><div class="item-sub">${esc(sub)}</div></div>
      <div class="chev">›</div>
    </div>
    <div class="item-body">${fields.map((f) => fieldRow(ii, f, editable)).join('')}</div>
  </div>`;
}

function wireItemEvents(node: HTMLElement, editable: boolean, onDirty: () => void) {
  node.querySelectorAll<HTMLElement>('.item-head').forEach((h) => {
    h.onclick = () => h.parentElement!.classList.toggle('open');
  });
  node.querySelectorAll<HTMLButtonElement>('.reveal').forEach((b) => {
    b.onclick = (e) => {
      e.stopPropagation();
      const v = node.querySelector<HTMLElement>(`#${b.dataset.for}`)!;
      if (v instanceof HTMLInputElement) {
        v.type = v.type === 'password' ? 'text' : 'password';
      } else {
        const masked = v.dataset.masked === 'true';
        v.textContent = masked ? v.dataset.secret! : '••••••••';
        v.dataset.masked = masked ? 'false' : 'true';
        b.textContent = masked ? t('common.hide') : t('common.reveal');
      }
    };
  });
  node.querySelectorAll<HTMLButtonElement>('.copy').forEach((b) => {
    b.onclick = async (e) => {
      e.stopPropagation();
      const v = node.querySelector<HTMLElement>(`#${b.dataset.for}`)!;
      await navigator.clipboard.writeText(v.dataset.secret ?? v.textContent ?? '');
      toast(t('common.copied'));
    };
  });
  if (editable) {
    node.querySelectorAll<HTMLInputElement>('input.v').forEach((inp) => {
      inp.onclick = (e) => e.stopPropagation();
      inp.oninput = () => {
        const ii = Number(inp.dataset.ii);
        setByPath(items[ii], inp.dataset.path!, inp.value);
        touchItem(items[ii]);
        onDirty();
      };
    });
  }
}

function showVault(opts: { editable: boolean; expiresAt?: string }) {
  unmountLanguagePicker();
  if (Number(vaultEnvelope.schemaVersion ?? 1) >= 2) opts = {...opts,editable:false};
  const until = opts.expiresAt ? new Date(opts.expiresAt).toLocaleTimeString() : '';
  const node = el(`<div>${brand}
    <div class="banner ${opts.editable ? 'rw' : ''}">
      <span class="pill"><span class="dot"></span>${esc(opts.editable ? t('web.readWrite') : t('web.readOnly'))}${until ? esc(t('web.until', { time: until })) : ''}</span>
      <span class="actions">
        ${opts.editable ? `<button class="small primary" id="save" disabled>${t('web.saved')}</button>` : ''}
        <button class="small ghost" id="end">${t('web.end')}</button>
      </span>
    </div>
    <h1>${t('web.yourVault')}</h1>
    ${Number(vaultEnvelope.schemaVersion ?? 1) >= 2 ? `<p class="muted">${t('web.richVaultReadOnly')}</p>` : ''}
    <input class="search" id="search" placeholder="${t('web.search')}" autocomplete="off" />
    <div class="card" id="list">${
      items.length ? items.map((it, i) => itemCard(it, i, opts.editable)).join('') : `<p class="muted">${t('web.noItems')}</p>`
    }</div>
  </div>`);
  render(node);

  node.querySelector<HTMLButtonElement>('#end')!.onclick = () => {
    clearRwStore();
    wipe();
    location.reload();
  };
  const search = node.querySelector<HTMLInputElement>('#search')!;
  search.oninput = () => {
    const q = search.value.trim().toLowerCase();
    node.querySelectorAll<HTMLElement>('.item').forEach((it) => {
      it.style.display = !q || (it.dataset.name ?? '').includes(q) ? '' : 'none';
    });
  };

  const saveBtn = node.querySelector<HTMLButtonElement>('#save');
  const markDirty = () => {
    dirty = true;
    if (saveBtn) {
      saveBtn.disabled = false;
      saveBtn.textContent = t('web.save');
    }
  };
  wireItemEvents(node, opts.editable, markDirty);

  if (saveBtn) {
    saveBtn.onclick = async () => {
      if (!dirty) return;
      saveBtn.disabled = true;
      saveBtn.textContent = t('web.saving');
      try {
        await saveVault();
        dirty = false;
        saveBtn.textContent = t('web.saved');
        toast(t('web.vaultSaved'));
      } catch (e) {
        saveBtn.disabled = false;
        saveBtn.textContent = t('web.save');
        toast((e as Error).message);
      }
    };
  }
}

// ── RW: authenticate, fetch live vault, save ────────────────────────────────────

/**
 * The key granted for `id`. A read-write grant covers a fixed set of chunk ids;
 * anything outside it is simply unreachable from this session, which is the
 * point — the browser holds keys, not the seed they came from.
 */
function chunkKeyFor(id: string): string {
  const key = chunkKeys[id];
  if (!key) {
    throw new Error(t('web.chunkAccessDenied', { id }));
  }
  return key;
}

async function loadReadWrite(expiresAt?: string) {
  showSplash(t('web.connecting'));
  const challenge = await getChallenge();
  const signature = createAuthSignature(signingSk, sessionId, challenge);
  const tok = await getSessionToken(sessionId, challenge, signature);
  authed = new AuthedSession(tok.token);

  items = await pullRemoteVault();
  rwExpiresAt = expiresAt;
  showVault({ editable: true, expiresAt });
  startRwWatcher();
}

/** Fetch and decrypt the server's current vault into `items`. */
async function pullRemoteVault(): Promise<Record<string, unknown>[]> {
  if (!authed) throw new Error(t('web.sessionEnded'));
  const man = await authed.manifest();

  // Read the chunks the user's apps actually wrote (current → legacy → iOS).
  const dataIds = [...man.keys()].filter((k) => k.startsWith(DATA_PREFIX)).sort();
  let readIds: string[];
  if (dataIds.length) readIds = dataIds;
  else if (man.has('vault-main')) readIds = ['vault-main'];
  else if (man.has('vault')) readIds = ['vault'];
  else readIds = [];

  let json = '';
  for (const id of readIds) {
    const ct = await authed.getChunk(id);
    if (!ct) continue;
    let admitted: { vaultJson: string };
    try {
      // The WASM bridge, not this page, decides whether the chunk may be
      // admitted: sealed format, the epoch this tab pinned, and its own
      // per-chunk revision floor (U-27).
      admitted = admitVaultChunk(
        chunkKeyFor(id),
        bytesToB64(ct),
        id,
        man.get(id)?.lamport ?? 0,
        authed.epoch,
      );
    } catch (e) {
      throw new Error(t('web.cannotOpenChunk', { id, message: (e as Error).message }));
    }
    json += admitted.vaultJson;
  }
  vaultEnvelope = json ? JSON.parse(json) : {};
  return (vaultEnvelope.items as Record<string, unknown>[] | undefined) ?? [];
}

/**
 * Follow the server's vault change stream so writes from the user's apps show
 * up without a manual reload. Own writes are ignored: the server echoes them
 * with this web session's id as the writer, and they are already applied here.
 */
function stopRwWatcher() {
  rwWatcher?.abort();
  rwWatcher = null;
}

function startRwWatcher() {
  stopRwWatcher();
  if (!authed) return;
  const controller = new AbortController();
  rwWatcher = controller;
  void (async () => {
    let backoff = 1000;
    while (!controller.signal.aborted && authed) {
      try {
        await authed.streamEvents((event) => {
          if (controller.signal.aborted || !authed) return;
          // `hello` carries no kind and asks for nothing.
          if (event.kind === undefined) return;
          if (event.writer && event.writer === sessionId) return; // our own write
          scheduleRemoteRefresh();
        }, controller.signal);
        backoff = 1000;
        if (controller.signal.aborted) return;
        // A clean end means the server closed the stream; reconnect after a
        // beat so a flushing connection cannot spin.
        await sleep(1000);
      } catch {
        if (controller.signal.aborted || !authed) return;
        // Server restart / network change / token expiry: back off, reconnect.
        await sleep(backoff);
        backoff = Math.min(backoff * 2, 30000);
      }
    }
  })();
}

/** Coalesce a burst of change events into at most one refresh plus one queued. */
function scheduleRemoteRefresh() {
  if (remoteRefreshInFlight) {
    remoteRefreshPending = true;
    return;
  }
  void refreshFromServer();
}

async function refreshFromServer() {
  if (!authed || remoteRefreshInFlight) return;
  if (dirty) {
    toast(t('web.vaultChangedUnsaved'));
    return;
  }
  remoteRefreshInFlight = true;
  try {
    items = await pullRemoteVault();
    showVault({ editable: true, expiresAt: rwExpiresAt });
    toast(t('web.vaultUpdated'));
  } catch (e) {
    toast((e as Error).message);
  } finally {
    remoteRefreshInFlight = false;
  }
  if (remoteRefreshPending) {
    remoteRefreshPending = false;
    void refreshFromServer();
  }
}

async function saveVault() {
  if (!authed) throw new Error(t('web.sessionEnded'));
  const man = await authed.manifest(); // fresh versions for optimistic concurrency
  const pieces = splitUtf8(JSON.stringify({ ...vaultEnvelope, items }), VAULT_CHUNK_PLAINTEXT_SIZE);

  let lamport = Math.max(0, ...[...man.values()].map((m) => m.lamport));
  for (let i = 0; i < pieces.length; i++) {
    const id = dataChunkId(i);
    // The clock has to be settled before sealing: it is bound into the
    // ciphertext, so numbering afterwards would upload something unreadable.
    const existing = man.get(id);
    lamport = Math.max(lamport, existing?.lamport ?? 0) + 1;
    const ct = b64ToBytes(encryptVaultChunk(chunkKeyFor(id), pieces[i], id, lamport, authed.epoch));
    await authed.putChunk(id, ct, existing?.version ?? 0, lamport);
  }

  // Drop stale chunks: extra data chunks if the vault shrank, plus any legacy /
  // iOS single chunks so future reads resolve to `vault-data-*`.
  for (const [id, meta] of man) {
    if (id.startsWith(DATA_PREFIX)) {
      const idx = parseInt(id.slice(DATA_PREFIX.length), 10);
      if (idx >= pieces.length) await authed.deleteChunk(id, meta.version);
    } else if (id === 'vault-main' || id === 'vault') {
      await authed.deleteChunk(id, meta.version);
    }
  }
}

// ── Flow ────────────────────────────────────────────────────────────────────────

async function onGranted(res: PollResponse) {
  if (!res.capsule) return showError(t('web.noCapsule'));
  let envelope: {
    mode: string;
    vault?: { items?: Record<string, unknown>[] };
    chunk_keys?: Record<string, string>;
    rms_b64?: string;
  };
  try {
    envelope = JSON.parse(openShare(shareDk, res.capsule));
  } catch (e) {
    return showError(t('web.cannotOpenVault', { message: (e as Error).message }));
  }

  if (envelope.mode === 'rw') {
    // A v1 grant carried the raw RMS. Refuse it rather than accept the root of
    // the key hierarchy into a browser (audit D-2).
    if (envelope.rms_b64) {
      return showError(t('web.outdatedGrant'));
    }
    chunkKeys = envelope.chunk_keys ?? {};
    shareDk = ''; // KEM key no longer needed
    if (!Object.keys(chunkKeys).length) return showError(t('web.missingKeys'));
    try {
      await loadReadWrite(res.expires_at);
    } catch (e) {
      showError((e as Error).message);
    }
  } else {
    vaultEnvelope = envelope.vault ?? {};
    items = (envelope.vault?.items ?? []) as Record<string, unknown>[];
    wipeKeys(); // RO snapshot is self-contained — drop keys but keep the items
    showVault({ editable: false, expiresAt: res.expires_at });
  }
}

async function pollLoop() {
  polling = true;
  let consecutiveErrors = 0;
  while (polling) {
    let res: PollResponse;
    try {
      res = await pollSession(sessionId, pollSecret);
      consecutiveErrors = 0;
    } catch {
      // A dead/recovering server was retried at a fixed 2.5s forever, with
      // no cap — one client is a nuisance, many stuck clients retrying a
      // recovering server in lockstep is a thundering herd, and the user
      // never learns anything is wrong. Back off exponentially (capped at
      // 30s) and give up with a message after sustained failure.
      consecutiveErrors++;
      if (consecutiveErrors >= 8) {
        polling = false;
        return showError(t('web.lostConnection'));
      }
      const backoffMs = Math.min(2500 * Math.pow(2, consecutiveErrors - 1), 30000);
      await sleep(backoffMs);
      continue;
    }
    if (res.status === 'pending') {
      await sleep(2000);
      continue;
    }
    polling = false;
    if (res.status === 'revoked') return showError(t('web.requestDeclined'));
    if (res.status === 'expired') return showError(t('web.requestExpired'));
    if (res.status === 'granted') return onGranted(res);
  }
}

/** Mint the ephemeral keys and open a pending session bound to `approverUserId`. */
async function beginSession(approverUserId: string) {
  showSplash(t('web.startingSession'));
  try {
    const kem = generateEphemeralKeypair();
    const sign = generateSigningKeypair();
    shareDk = kem.share_dk_b64;
    signingSk = sign.sk_b64;
    pollSecret = randomB64(32);
    linkPayload = {
      ephemeral_pk: kem.share_ek_b64,
      web_vk: sign.vk_b64,
      link_nonce: randomB64(32),
      approver_user_id: approverUserId,
      poll_secret_hash: await sha256B64(pollSecret),
    };
    sessionId = await startSession(linkPayload);
    await showLinkScreen();
    void pollLoop();
  } catch (e) {
    showError((e as Error).message);
  }
}

async function start() {
  mountLanguagePicker();
  showSplash(t('web.loadingCore'));
  clearRwStore(); // purge any stale blob from a previous session
  try {
    await initVela();
    showAccountScreen();
  } catch (e) {
    showError((e as Error).message);
  }
}

void start();
