// Recipient page for a one-off VELA share link.
//
// The decryption key arrives in the URL fragment (`#…`), which the browser never
// sends to the server. We strip it from the address bar immediately, fetch the
// opaque ciphertext, and decrypt locally in WASM. The server cannot read either
// half.
import { initVela, openLink } from './vela';
import { mountLanguagePicker, t } from './i18n';
import './send.css';

interface SendPayload {
  ciphertext: string;
  has_passphrase: boolean;
  kdf_salt?: string;
  view_once: boolean;
  max_views?: number;
  views_remaining?: number;
  expires_at: string;
}

interface Secret {
  custom_fields?: {label:string;type:string;value:unknown}[];
  additional_urls?: {url:string;match:string}[];
  v?: number;
  kind?: string;
  name?: string;
  username?: string;
  password?: string;
  url?: string;
  notes?: string;
  totp?: string;
}

const app = document.getElementById('app')!;

const params = new URLSearchParams(location.search);
const id = params.get('id') ?? '';
let linkKey = location.hash.replace(/^#/, '');

// Never leave the key in the address bar or the browser's session history.
if (linkKey) {
  history.replaceState(null, '', location.pathname + location.search);
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Partial<HTMLElementTagNameMap[K]> & { class?: string } = {},
  children: (Node | string)[] = [],
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  const { class: className, ...rest } = props as Record<string, unknown>;
  if (className) node.className = className as string;
  Object.assign(node, rest);
  for (const child of children) {
    node.append(typeof child === 'string' ? document.createTextNode(child) : child);
  }
  return node;
}

function brand(): HTMLElement {
  return el('div', { class: 'brand' }, [
    el('span', { innerHTML: '<svg width="26" height="26" viewBox="0 0 24 24" fill="none"><path d="M12 2L3 7v5c0 5.25 3.75 10.15 9 11.35C17.25 22.15 21 17.25 21 12V7l-9-5z" fill="currentColor"/></svg>' }),
    el('span', { class: 'brand-name' }, ['VELA']),
  ]);
}

function card(...children: (Node | string)[]): HTMLElement {
  return el('div', { class: 'card' }, [brand(), ...children]);
}

function render(...children: (Node | string)[]): void {
  app.replaceChildren(card(...children));
}

function renderMessage(title: string, message: string, isError = false): void {
  render(
    el('h1', { class: 'title' }, [title]),
    el('p', { class: isError ? 'error' : 'subtitle' }, [message]),
  );
}

function field(label: string, value: string, opts: { secret?: boolean; copy?: boolean } = {}): HTMLElement {
  const valueEl = el('span', { class: opts.secret ? 'field-value secret' : 'field-value' });
  valueEl.textContent = value;

  if (opts.copy) {
    const btn = el('button', { class: 'ghost', type: 'button' }, [t('common.copy')]);
    btn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(value);
        btn.textContent = t('common.copied');
        setTimeout(() => (btn.textContent = t('common.copy')), 1500);
      } catch {
        /* clipboard unavailable; the value is visible to select manually */
      }
    });
    valueEl.append(btn);
  }

  return el('div', { class: 'field' }, [
    el('div', { class: 'field-label' }, [label]),
    valueEl,
  ]);
}

function renderSecret(secret: Secret, meta: SendPayload): void {
  const children: (Node | string)[] = [];
  const title = secret.name || secret.username || t('send.sharedSecret');
  children.push(el('h1', { class: 'title' }, [title]));
  children.push(
    el('p', { class: 'subtitle' }, [t('send.intro')]),
  );

  if (secret.username) children.push(field(t('send.username'), secret.username, { copy: true }));
  if (secret.password) children.push(field(t('send.password'), secret.password, { secret: true, copy: true }));
  if (secret.totp) children.push(field(t('send.oneTimeCode'), secret.totp, { secret: true, copy: true }));
  if (secret.url) {
    const link = el('a', { class: 'field-value secret', href: secret.url, rel: 'noopener noreferrer', target: '_blank' });
    link.textContent = secret.url;
    children.push(el('div', { class: 'field' }, [el('div', { class: 'field-label' }, [t('send.website')]), link]));
  }
  if (secret.notes) children.push(field(t('send.notes'), secret.notes));
  for (const entry of secret.custom_fields ?? []) {
    if (['text','concealed','boolean'].includes(entry.type)) {
      const node=field(entry.label,entry.type==='concealed'?'••••••••':String(entry.value ?? ''),{copy:entry.type!=='concealed'});
      if(entry.type==='concealed'){const reveal=el('button',{type:'button',class:'ghost'},[t('common.reveal')]);let shown=false;reveal.onclick=()=>{shown=!shown;node.querySelector('.field-value')!.textContent=shown?String(entry.value ?? ''):'••••••••';reveal.textContent=shown?t('common.hide'):t('common.reveal');};node.append(reveal);}
      children.push(node);
    }
  }
  for (const site of secret.additional_urls ?? []) children.push(field(t('send.additionalSite', { match: site.match }),site.url,{copy:true}));

  const notices: string[] = [];
  if (meta.view_once) notices.push(t('send.viewOnceNotice'));
  else if (typeof meta.views_remaining === 'number') notices.push(t('send.viewsRemaining', { count: meta.views_remaining }));
  notices.push(t('send.expires', { date: new Date(meta.expires_at).toLocaleString() }));
  children.push(el('div', { class: 'notice' }, [notices.join(' ')]));

  render(...children);
}

async function load(): Promise<void> {
  if (!id || !linkKey) {
    renderMessage(
      t('send.linkIncompleteTitle'),
      t('send.linkIncomplete'),
      true,
    );
    return;
  }

  render(el('h1', { class: 'title' }, [t('send.loading')]), el('div', { class: 'spinner' }));

  let payload: SendPayload;
  try {
    const response = await fetch(`/send/${encodeURIComponent(id)}`);
    if (response.status === 404) {
      renderMessage(
        t('send.linkUnavailableTitle'),
        t('send.linkUnavailable'),
        true,
      );
      return;
    }
    if (!response.ok) {
      renderMessage(t('send.couldNotLoadTitle'), t('send.httpStatus', { status: response.status }), true);
      return;
    }
    payload = (await response.json()) as SendPayload;
  } catch {
    renderMessage(t('send.couldNotLoadTitle'), t('send.serverUnreachable'), true);
    return;
  }

  try {
    await initVela();
  } catch {
    renderMessage(t('send.cannotOpenTitle'), t('send.cannotOpen'), true);
    return;
  }

  const tryDecrypt = (passphrase: string | null): Secret | null => {
    try {
      const json = openLink(linkKey, passphrase, payload.kdf_salt ?? null, payload.ciphertext);
      return JSON.parse(json) as Secret;
    } catch {
      return null;
    }
  };

  if (!payload.has_passphrase) {
    const secret = tryDecrypt(null);
    if (secret) renderSecret(secret, payload);
    else
      renderMessage(
        t('send.cannotDecryptTitle'),
        t('send.cannotDecrypt'),
        true,
      );
    return;
  }

  // Passphrase-protected: prompt, and retry locally against the ciphertext we
  // already hold (a wrong passphrase does not refetch).
  const input = el('input', { type: 'password', placeholder: t('send.passphrasePlaceholder') });
  const error = el('p', { class: 'error hidden' }, [t('send.badPassphrase')]);
  const submit = el('button', { class: 'primary', type: 'button' }, [t('send.decrypt')]);
  const attempt = () => {
    const secret = tryDecrypt(input.value);
    if (secret) {
      renderSecret(secret, payload);
    } else {
      error.classList.remove('hidden');
      input.focus();
    }
  };
  submit.addEventListener('click', attempt);
  input.addEventListener('keydown', (event) => {
    if (event.key === 'Enter') attempt();
  });

  render(
    el('h1', { class: 'title' }, [t('send.protectedTitle')]),
    el('p', { class: 'subtitle' }, [t('send.protectedSub')]),
    el('div', { class: 'field' }, [input]),
    error,
    el('div', { class: 'actions' }, [submit]),
  );
  input.focus();
}

mountLanguagePicker();
void load();
