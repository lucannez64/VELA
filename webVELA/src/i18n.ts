// Lightweight in-app translations. English is the default; French is used only
// when the browser/system language starts with "fr". No dependency needed: the
// catalog is plain objects and `t` interpolates `{name}` placeholders.

const en = {
  // HTML entry points
  'html.titleWeb': 'VELA — Temporary Web Access',
  'lang.label': 'Language',
  'lang.system': 'System',
  'html.titleSend': 'VELA — Shared secret',

  // Shared bits
  'common.copy': 'Copy',
  'common.copied': 'Copied',
  'common.copiedCheck': 'Copied ✓',
  'common.reveal': 'Reveal',
  'common.hide': 'Hide',
  'common.startOver': 'Start over',

  // Temporary web access (main.ts)
  'web.errorTitle': 'Web Access',
  'web.openVaultTitle': 'Open your vault here',
  'web.openVaultSub': 'Temporary, expiring, revocable access — no install, no permanent device.',
  'web.accountIdTitle': 'Your account ID',
  'web.accountHelp': 'In the VELA app, open <b>Settings → Account</b> and copy your account ID. Only that account can approve this browser.',
  'web.continue': 'Continue',
  'web.badAccountId': 'That does not look like a VELA account ID. Copy it from Settings → Account.',
  'web.velaAppTitle': 'In the VELA app',
  'web.scanHelp': 'Open <b>Devices&nbsp;/&nbsp;Settings → Web access</b>, scan this code (or paste it), pick a duration, and approve.',
  'web.linkCodeAlt': 'link code',
  'web.copyCode': 'Copy code',
  'web.waitingApproval': 'Waiting for approval…',
  'web.untitledItem': '(item)',
  'web.itemTypeFallback': 'item',
  'web.readWrite': 'Read & write',
  'web.readOnly': 'Read-only',
  'web.until': ' · until {time}',
  'web.saved': 'Saved',
  'web.end': 'End',
  'web.yourVault': 'Your vault',
  'web.richVaultReadOnly': 'This richer vault is read-only in the browser during rollout. Use the updated desktop app to edit folders, tags and fields.',
  'web.search': 'Search…',
  'web.noItems': 'This vault has no items.',
  'web.save': 'Save',
  'web.saving': 'Saving…',
  'web.vaultSaved': 'Vault saved',
  'web.chunkAccessDenied': 'This session was not granted access to "{id}". Your vault may be larger than a web session supports — reopen it from your app.',
  'web.connecting': 'Connecting to your vault…',
  'web.sessionEnded': 'Session ended',
  'web.cannotOpenChunk': 'Could not safely open "{id}" from the server: {message}',
  'web.vaultChangedUnsaved': 'This vault changed on another device. Save your edits, then reload.',
  'web.vaultUpdated': 'Vault updated from another device',
  'web.noCapsule': 'No capsule delivered — try again.',
  'web.cannotOpenVault': 'Could not open your vault: {message}',
  'web.outdatedGrant': 'Your VELA app granted access in an outdated, less safe format. Update the app, then try again.',
  'web.missingKeys': 'Read-write grant was missing the vault keys.',
  'web.lostConnection': 'Lost connection to the server. Check your connection and try again.',
  'web.requestDeclined': 'This request was declined.',
  'web.requestExpired': 'This request expired. Start over.',
  'web.startingSession': 'Starting session…',
  'web.loadingCore': 'Loading secure core…',

  // Share link recipient page (send.ts)
  'send.sharedSecret': 'Shared secret',
  'send.intro': 'This is a secret shared with you through VELA. It stays encrypted until this page opens it, in your browser.',
  'send.username': 'Username',
  'send.password': 'Password',
  'send.oneTimeCode': 'One-time code secret',
  'send.website': 'Website',
  'send.notes': 'Notes',
  'send.additionalSite': 'Additional site ({match})',
  'send.viewOnceNotice': 'This link was view-once, so the server has already deleted it.',
  'send.viewsRemaining': 'This link allows {count} more view(s).',
  'send.expires': 'Expires {date}.',
  'send.linkIncompleteTitle': 'Link is incomplete',
  'send.linkIncomplete': 'This share link is missing its key or id. Ask the sender for a fresh link — the part after "#" is required.',
  'send.loading': 'Loading shared secret…',
  'send.linkUnavailableTitle': 'Link unavailable',
  'send.linkUnavailable': 'This link has expired, been revoked, or already been viewed. Ask the sender for a new one.',
  'send.couldNotLoadTitle': 'Could not load',
  'send.httpStatus': 'The server returned HTTP {status}.',
  'send.serverUnreachable': 'The server could not be reached. Check your connection and try again.',
  'send.cannotOpenTitle': 'Cannot open',
  'send.cannotOpen': 'This browser could not start the VELA decryption module.',
  'send.cannotDecryptTitle': 'Cannot decrypt',
  'send.cannotDecrypt': 'The key in this link does not match the encrypted secret. Ask the sender for a new link.',
  'send.passphrasePlaceholder': 'Passphrase',
  'send.badPassphrase': 'That passphrase did not work.',
  'send.decrypt': 'Decrypt',
  'send.protectedTitle': 'Protected link',
  'send.protectedSub': 'The sender protected this secret with a passphrase. Enter it to decrypt.',

  // Server/API errors (api.ts) that reach the user
  'api.startSessionFailed': 'Could not start session (HTTP {status})',
  'api.pollFailed': 'Poll failed (HTTP {status})',
  'api.challengeFailed': 'Challenge failed (HTTP {status})',
  'api.tokenFailed': 'Token request failed (HTTP {status})',
  'api.syncFailed': 'Sync failed (HTTP {status})',
  'api.invalidEpoch': 'Server returned an invalid vault epoch.',
  'api.epochDowngrade': 'The server offered vault key epoch {offered} after this page had already pinned epoch {pinned}; refusing the downgrade.',
  'api.epochChanged': 'The vault key epoch changed to {current} while this page was open (it was {previous}); reload this page and approve access again.',
  'api.chunkFetchFailed': 'Chunk fetch failed (HTTP {status})',
  'api.vaultChanged': 'The vault changed on another device — reload to get the latest.',
  'api.saveFailed': 'Save failed (HTTP {status})',
  'api.eventStreamFailed': 'Event stream failed (HTTP {status})',
} as const;

export type TranslationKey = keyof typeof en;

const fr: Record<TranslationKey, string> = {
  'html.titleWeb': 'VELA — Accès web temporaire',
  'lang.label': 'Langue',
  'lang.system': 'Système',
  'html.titleSend': 'VELA — Secret partagé',

  'common.copy': 'Copier',
  'common.copied': 'Copié',
  'common.copiedCheck': 'Copié ✓',
  'common.reveal': 'Afficher',
  'common.hide': 'Masquer',
  'common.startOver': 'Recommencer',

  'web.errorTitle': 'Accès web',
  'web.openVaultTitle': 'Ouvrez votre coffre-fort ici',
  'web.openVaultSub': 'Accès temporaire, limité dans le temps et révocable — sans installation, sans appareil permanent.',
  'web.accountIdTitle': 'ID de votre compte',
  'web.accountHelp': 'Dans l’application VELA, ouvrez <b>Paramètres → Compte</b> et copiez l’ID de votre compte. Seul ce compte peut approuver ce navigateur.',
  'web.continue': 'Continuer',
  'web.badAccountId': 'Cela ne ressemble pas à un ID de compte VELA. Copiez-le depuis Paramètres → Compte.',
  'web.velaAppTitle': 'Dans l’application VELA',
  'web.scanHelp': 'Ouvrez <b>Appareils&nbsp;/&nbsp;Paramètres → Accès web</b>, scannez ce code (ou collez-le), choisissez une durée et approuvez.',
  'web.linkCodeAlt': 'code de lien',
  'web.copyCode': 'Copier le code',
  'web.waitingApproval': 'En attente d’approbation…',
  'web.untitledItem': '(élément)',
  'web.itemTypeFallback': 'élément',
  'web.readWrite': 'Lecture-écriture',
  'web.readOnly': 'Lecture seule',
  'web.until': ' · jusqu’à {time}',
  'web.saved': 'Enregistré',
  'web.end': 'Terminer',
  'web.yourVault': 'Votre coffre-fort',
  'web.richVaultReadOnly': 'Ce coffre-fort enrichi est en lecture seule dans le navigateur pendant le déploiement. Utilisez l’application de bureau mise à jour pour modifier les dossiers, les étiquettes et les champs.',
  'web.search': 'Rechercher…',
  'web.noItems': 'Ce coffre-fort ne contient aucun élément.',
  'web.save': 'Enregistrer',
  'web.saving': 'Enregistrement…',
  'web.vaultSaved': 'Coffre-fort enregistré',
  'web.chunkAccessDenied': 'Cette session n’a pas reçu l’accès à «\u00A0{id}\u00A0». Votre coffre-fort est peut-être plus volumineux qu’une session web ne le prend en charge — rouvrez-le depuis votre application.',
  'web.connecting': 'Connexion à votre coffre-fort…',
  'web.sessionEnded': 'Session terminée',
  'web.cannotOpenChunk': 'Impossible d’ouvrir «\u00A0{id}\u00A0» en toute sécurité depuis le serveur\u00A0: {message}',
  'web.vaultChangedUnsaved': 'Ce coffre-fort a changé sur un autre appareil. Enregistrez vos modifications, puis rechargez.',
  'web.vaultUpdated': 'Coffre-fort mis à jour depuis un autre appareil',
  'web.noCapsule': 'Aucune capsule reçue — réessayez.',
  'web.cannotOpenVault': 'Impossible d’ouvrir votre coffre-fort\u00A0: {message}',
  'web.outdatedGrant': 'Votre application VELA a accordé l’accès dans un format obsolète et moins sûr. Mettez l’application à jour, puis réessayez.',
  'web.missingKeys': 'L’autorisation de lecture-écriture ne contenait pas les clés du coffre-fort.',
  'web.lostConnection': 'Connexion au serveur perdue. Vérifiez votre connexion et réessayez.',
  'web.requestDeclined': 'Cette demande a été refusée.',
  'web.requestExpired': 'Cette demande a expiré. Recommencez.',
  'web.startingSession': 'Démarrage de la session…',
  'web.loadingCore': 'Chargement du noyau sécurisé…',

  'send.sharedSecret': 'Secret partagé',
  'send.intro': 'Il s’agit d’un secret partagé avec vous via VELA. Il reste chiffré jusqu’à ce que cette page l’ouvre, dans votre navigateur.',
  'send.username': 'Nom d’utilisateur',
  'send.password': 'Mot de passe',
  'send.oneTimeCode': 'Code à usage unique',
  'send.website': 'Site web',
  'send.notes': 'Notes',
  'send.additionalSite': 'Site supplémentaire ({match})',
  'send.viewOnceNotice': 'Ce lien était à vue unique, le serveur l’a donc déjà supprimé.',
  'send.viewsRemaining': 'Affichages restants pour ce lien\u00A0: {count}.',
  'send.expires': 'Expiration\u00A0: {date}.',
  'send.linkIncompleteTitle': 'Lien incomplet',
  'send.linkIncomplete': 'Ce lien de partage n’a pas de clé ou d’id. Demandez un nouveau lien à l’expéditeur — la partie après «\u00A0#\u00A0» est nécessaire.',
  'send.loading': 'Chargement du secret partagé…',
  'send.linkUnavailableTitle': 'Lien indisponible',
  'send.linkUnavailable': 'Ce lien a expiré, a été révoqué ou a déjà été consulté. Demandez-en un nouveau à l’expéditeur.',
  'send.couldNotLoadTitle': 'Impossible de charger',
  'send.httpStatus': 'Le serveur a renvoyé HTTP {status}.',
  'send.serverUnreachable': 'Le serveur est injoignable. Vérifiez votre connexion et réessayez.',
  'send.cannotOpenTitle': 'Impossible d’ouvrir',
  'send.cannotOpen': 'Ce navigateur n’a pas pu démarrer le module de déchiffrement VELA.',
  'send.cannotDecryptTitle': 'Impossible de déchiffrer',
  'send.cannotDecrypt': 'La clé de ce lien ne correspond pas au secret chiffré. Demandez un nouveau lien à l’expéditeur.',
  'send.passphrasePlaceholder': 'Phrase secrète',
  'send.badPassphrase': 'Cette phrase secrète n’a pas fonctionné.',
  'send.decrypt': 'Déchiffrer',
  'send.protectedTitle': 'Lien protégé',
  'send.protectedSub': 'L’expéditeur a protégé ce secret par une phrase secrète. Saisissez-la pour déchiffrer.',

  'api.startSessionFailed': 'Impossible de démarrer la session (HTTP {status})',
  'api.pollFailed': 'Échec de l’interrogation (HTTP {status})',
  'api.challengeFailed': 'Échec de l’obtention du défi (HTTP {status})',
  'api.tokenFailed': 'Échec de la demande de jeton (HTTP {status})',
  'api.syncFailed': 'Échec de la synchronisation (HTTP {status})',
  'api.invalidEpoch': 'Le serveur a renvoyé une époque de clé de coffre-fort non valide.',
  'api.epochDowngrade': 'Le serveur a proposé l’époque de clé {offered} alors que cette page avait déjà épinglé l’époque {pinned}\u00A0; refus de la rétrogradation.',
  'api.epochChanged': 'L’époque de clé du coffre-fort est passée à {current} pendant que cette page était ouverte (elle était {previous})\u00A0; rechargez cette page et approuvez à nouveau l’accès.',
  'api.chunkFetchFailed': 'Échec de la récupération du bloc (HTTP {status})',
  'api.vaultChanged': 'Le coffre-fort a changé sur un autre appareil — rechargez pour obtenir la dernière version.',
  'api.saveFailed': 'Échec de l’enregistrement (HTTP {status})',
  'api.eventStreamFailed': 'Échec du flux d’événements (HTTP {status})',
};

export type Language = 'en' | 'fr';

/** The language picker's choice: follow the browser, or a fixed language. */
export type LanguagePreference = 'system' | Language;

const STORAGE_KEY = 'vela.language';

function storedPreference(): LanguagePreference {
  try {
    const value = localStorage.getItem(STORAGE_KEY);
    if (value === 'en' || value === 'fr') return value;
  } catch {
    // Storage unavailable: follow the browser.
  }
  return 'system';
}

const navLanguage = typeof navigator !== 'undefined' ? navigator.language : 'en';
const preference = typeof window !== 'undefined' ? storedPreference() : 'system';

/** The chosen language, or French when the browser language starts with "fr". */
export const language: Language =
  preference !== 'system' ? preference : navLanguage.toLowerCase().startsWith('fr') ? 'fr' : 'en';

const catalog: Record<TranslationKey, string> = language === 'fr' ? fr : en;

/** Translate `key`, replacing `{name}` placeholders with `vars.name`. */
export function t(key: TranslationKey, vars?: Record<string, string | number>): string {
  let out = catalog[key];
  if (vars) {
    for (const [name, value] of Object.entries(vars)) {
      out = out.split(`{${name}}`).join(String(value));
    }
  }
  return out;
}

/** Set <html lang> and fill every `[data-i18n]` element from the catalog. */
export function applyI18n(root: ParentNode = document): void {
  if (typeof document !== 'undefined') document.documentElement.lang = language;
  root.querySelectorAll<HTMLElement>('[data-i18n]').forEach((node) => {
    const key = node.dataset.i18n as TranslationKey | undefined;
    if (key && key in en) node.textContent = t(key);
  });
}

/**
 * Show the language picker in the page corner. Changing it reloads the page,
 * so only call this where a reload loses nothing (before vault access).
 */
export function mountLanguagePicker(): void {
  if (typeof document === 'undefined' || document.getElementById('lang-picker')) return;
  const select = document.createElement('select');
  select.id = 'lang-picker';
  select.className = 'lang-picker';
  select.setAttribute('aria-label', t('lang.label'));
  const options: [LanguagePreference, string, string][] = [
    ['system', t('lang.system'), language],
    ['en', 'English', 'en'],
    ['fr', 'Français', 'fr'],
  ];
  for (const [value, label, lang] of options) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent = label;
    option.lang = lang;
    select.appendChild(option);
  }
  select.value = preference;
  select.addEventListener('change', () => {
    try {
      if (select.value === 'system') localStorage.removeItem(STORAGE_KEY);
      else localStorage.setItem(STORAGE_KEY, select.value);
    } catch {
      return;
    }
    location.reload();
  });
  document.body.appendChild(select);
}

/** Hide the picker once a reload would cost something (vault open). */
export function unmountLanguagePicker(): void {
  document.getElementById('lang-picker')?.remove();
}

// Module scripts run after the document is parsed, so the entry HTML can be
// localized as soon as the catalog is imported.
if (typeof document !== 'undefined') applyI18n();
