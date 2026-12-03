# Glossaire et règles de traduction française (fr)

Référence pour toute chaîne visible par l'utilisateur dans `androidVELA`,
`iosVELA`, `extension`, `desktopVELA` (Tauri et GPUI) et `webVELA`.
Le nom de marque **VELA** n'est jamais traduit.

## 1. Glossaire

| Terme anglais | Terme français | Remarque |
|---|---|---|
| VELA | VELA | Marque, toujours en majuscules. |
| vault | coffre-fort | Nom masculin. Ne pas écrire « vault ». |
| vault item, item | élément (du coffre-fort) | « élément » suffit quand le contexte est clair. |
| login | identifiant | L'élément qui contient un nom d'utilisateur et un mot de passe. |
| sign in | se connecter | L'action ; ne pas confondre avec « identifiant ». |
| sign out | se déconnecter | |
| password | mot de passe | |
| master password | mot de passe principal | Terme utilisé par Bitwarden FR. |
| passphrase | phrase secrète | |
| passkey | clé d'accès | Terme Apple/Google FR. Ne pas garder « passkey ». |
| security key | clé de sécurité | Clé matérielle FIDO2. |
| authenticator code, TOTP code | code d'authentification, code TOTP | Application d'authentification. |
| one-time code | code à usage unique | |
| verification code | code de vérification | |
| enrollment code | code d'inscription | |
| PIN | code PIN | |
| username | nom d'utilisateur | |
| user ID | ID utilisateur | « ID » reste invariable. |
| account ID | ID de compte | |
| VELA ID | ID VELA | |
| e-mail, email | e-mail | Choix retenu : « e-mail », jamais « courriel ». Pluriel « e-mails ». |
| recovery | récupération | |
| recovery share | part de récupération | Au sens de partage de secret (Shamir) : « part ». |
| recovery code | code de récupération | |
| recovery passkey | clé d'accès de récupération | |
| share (an item), sharing | partager, partage | Verbe et nom ; ne pas confondre avec « part ». |
| shared item | élément partagé | |
| share link | lien de partage | |
| trusted contact | contact de confiance | |
| device | appareil | |
| enroll (a device), enrollment | inscrire (un appareil), inscription | Éviter « enrôler / enrôlement ». |
| lock, unlock | verrouiller, déverrouiller | « Verrouiller le coffre-fort », « Déverrouiller ». |
| sync | synchroniser | Nom : « synchronisation ». |
| rotate key, key rotation | renouveler la clé, rotation des clés | « Rotation en cours… » |
| key epoch | époque de clé | Garder « epoch » seulement si le contexte est purement technique. |
| seed, master seed | graine, graine maîtresse | Terme cryptographique consacré. |
| autofill | remplissage automatique | Verbe : « remplir automatiquement ». |
| web access | accès web | |
| temporary web access | accès web temporaire | |
| web session | session web | |
| session | session | |
| read-only | lecture seule | |
| read-write | lecture-écriture | |
| audit log | journal d'audit | |
| activity log | journal d'activité | |
| breach | violation de données | « fuite » toléré à l'oral ; statut : « exposé ». |
| breach monitor | surveillance des violations | |
| dark web monitor | surveillance du dark web | « dark web » est d'usage courant en français. |
| compromised password | mot de passe compromis | |
| password strength | force du mot de passe | |
| weak password | mot de passe faible | |
| password generator | générateur de mot de passe | |
| biometrics | biométrie | « Déverrouillage biométrique ». |
| fingerprint | empreinte | « Empreinte de clé » pour une clé. |
| clipboard | presse-papiers | |
| secure note | note sécurisée | |
| card | carte | |
| identity | identité | |
| custom field | champ personnalisé | |
| folder | dossier | |
| tag | étiquette | |
| collection | collection | |
| organization | organisation | |
| unfiled | non classé | |
| favourite | favori | |
| browser | navigateur | |
| trusted browser | navigateur de confiance | |
| tab | onglet | |
| popup | fenêtre contextuelle | « popup » toléré entre parenthèses au premier emploi. |
| extension | extension | |
| server | serveur | |
| self-hosted | auto-hébergé | |
| zero-knowledge | à connaissance nulle | |
| end-to-end encrypted | chiffré de bout en bout | |
| encryption | chiffrement | Ne pas écrire « encryptage ». |
| post-quantum | post-quantique | |
| signing key | clé de signature | |
| public key | clé publique | |
| vault key | clé du coffre-fort | |
| master key | clé principale | |
| backup | sauvegarde | Verbe : « sauvegarder ». |
| restore | restaurer | |
| import, export | importer, exporter | |
| conflict | conflit | « Résoudre les conflits ». |
| revoke | révoquer | |
| approve | approuver | |
| decline | refuser | |
| quick search | recherche rapide | |
| global shortcut | raccourci global | |
| system tray | zone de notification | |
| always on top | toujours au premier plan | |
| title bar | barre de titre | |
| theme | thème | |
| appearance | apparence | |
| view once | vue unique | |
| max views | nombre maximal d'affichages | |
| alias (e-mail) | alias (e-mail) | |
| vault health | santé du coffre-fort | |
| security score | score de sécurité | |
| active protection | protection active | |
| phishing | hameçonnage | « phishing » toléré entre parenthèses. |
| lookalike site | site d'apparence trompeuse | |
| relying party | partie de confiance | Terme WebAuthn. |
| origin | origine | |
| allowlist | liste d'autorisation | |
| background worker | service d'arrière-plan | |
| native messaging | messagerie native | |
| first name | prénom | |
| middle name | deuxième prénom | |
| last name | nom | |
| preferred name | prénom d'usage | |
| full name | nom complet | |
| job title | intitulé du poste | |
| address line 1, 2 | ligne d'adresse 1, 2 | |
| postal code | code postal | |
| country code | code pays | |
| cardholder name | nom du titulaire | |
| expiry | expiration | Format « MM/AA ». |
| CVV | cryptogramme (CVV) | |

## 2. Règles de style

- **Vouvoiement** : toujours « vous » (votre, vos, verbes à la 2e personne du
  pluriel). Jamais « tu ». Les textes d'aide et les messages d'erreur emploient
  aussi le vouvoiement : « Saisissez votre mot de passe principal. »
- **Casse de phrase** : une seule majuscule initiale par libellé, titre,
  bouton ou message. Les noms propres, les acronymes (URL, ID, TOTP, PIN) et
  VELA gardent leur casse. Exemple : « Ajouter un élément », pas
  « Ajouter Un Élément ».
- **Boutons et actions** : verbe à l'infinitif, casse de phrase : « Enregistrer »,
  « Annuler », « Supprimer », « Partager », « Déverrouiller ». Jamais
  « Enregistrez ». Les points de suspension signalent une action qui ouvre une
  boîte de dialogue : « Enregistrer… ».
- **Typographie française** :
  - espace insécable (U+00A0) avant `:` et à l'intérieur des guillemets
    « texte » ; espace insécable fine (U+202F) avant `;`, `!` et `?` quand la
    police/pipeline la prend en charge, sinon U+00A0 ;
  - pas d'espace avant la virgule et le point ;
  - guillemets français « » (avec espace insécable), jamais `"` pour citer un
    libellé ;
  - apostrophe typographique ’ et points de suspension … ;
  - virgule décimale (`8,5`), espace insécable pour les milliers (`10 000`) et
    entre un nombre et son unité (`20 s`, `5 min`, `8 caractères`).
- **e-mail ou courriel** : on retient **« e-mail »** (invariable au singulier,
  « e-mails » au pluriel). Raison : usage majoritaire en France et cohérence
  avec l'interface existante. « courriel » n'est pas utilisé.
- **Accords** : « un coffre-fort », « une clé », « une part », « une session »,
  « un élément », « une étiquette », « un appareil ». Éviter les tournures
  genrées inutiles ; préférer le neutre quand c'est naturel.
- **Anglicismes** : traduire dès qu'un terme français est établi ; ne garder un
  terme anglais que s'il figure à la section 3.
- **Interpolations** : ne jamais traduire, renommer, réordonner ni supprimer un
  jeton de variable ; le laisser exactement tel quel dans la phrase française.
- **Parité** : conserver la ponctuation finale et les sauts de ligne `\n` de la
  chaîne source. Une chaîne vide ou un libellé purement technique reste tel quel.
- **Accessibilité** : les libellés `contentDescription`, `aria-label` et
  `accessibilityLabel` suivent les mêmes règles que le texte visible.

## 3. Chaînes à ne pas traduire

**Marques et produits**
- VELA (ainsi que « VELA Desktop » et les noms de fonctions qui contiennent
  VELA : garder VELA, traduire le reste), VELA ID.
- Bitwarden, 1Password, KeePass, Proton Pass, Pwned Passwords,
  Have I Been Pwned.
- Chrome, Edge, Safari, Firefox, Google Drive, iCloud, Android, iOS, iPhone,
  iPad, Windows, macOS, Linux, Wayland, Hyprland, rclone, addy.io, SimpleLogin,
  Firefox Relay.
- Noms de thèmes et de polices : Catppuccin Latte, Catppuccin Macchiato,
  JetBrains Mono, Space Grotesk, Material Symbols Outlined.

**Protocoles, formats et primitives**
- HTTP, HTTPS, URL, UUID, JSON, CSV, QR (QR code), TOTP, OTPAUTH, Base32,
  Base64, SHA-1, AES-256-GCM, WebAuthn, FIDO2, KEM, AEAD, SSO, API, ID, PIN,
  WebAssembly/WASM, CVV.

**Noms de fichiers et extensions**
- `.vela`, `.1pif`, `.1pux`, `.json`, `.csv`.

**Codes, commandes et identifiants**
- Le mot `DELETE` à saisir pour confirmer une suppression : il reste `DELETE`.
- Noms de paquets, en-têtes HTTP/techniques (`X-Vela-Epoch`), commandes
  (`hyprctl`), identifiants de thème ou de composant, versions (`0.1.0`),
  codes d'erreur et statuts HTTP (`404`, `HTTP 404` : garder le code, traduire
  le message qui l'accompagne).

**Valeurs jamais traduites**
- URL et adresses IP, adresses e-mail, chemins de fichiers, UUID, empreintes
  de clé, clés Base64, numéros d'époque, identifiants de session.

**Espaces réservés (placeholders)**
- `{name}`, `{count}`, `{}`, `{:.2}`, `${...}`, `$name`, `%s`, `%1$s`,
  `\(...)`, `#{...}`, `\n`, `\u{a0}`.
