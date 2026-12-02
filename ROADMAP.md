# Peeky — feuille de route détection

Légende : ✅ fait · **P0** indispensable avant publication · **P1** forte valeur · **P2** plus tard
🌐 = demande un accès réseau (casse la promesse « rien ne quitte l'ordinateur » si mal fait : préférer des listes téléchargées et une vérification locale, ou des préfixes de hash).

## 1. Où on récupère les mails
- ✅ Gmail (contenu brut via la session de l'utilisateur)
- P0 Outlook web (outlook.live.com, outlook.office.com) : MIME via l'API interne d'OWA ou Graph
- P1 Yahoo Mail, iCloud Mail, Proton Mail (déchiffré seulement dans la page : analyse du DOM, pas du brut)
- P1 Webmails FR : Orange, SFR, Free (Zimbra), La Poste, GMX/Web.de
- P2 Roundcube / Zimbra / OWA auto-hébergés (détection générique)
- P1 Extension Thunderbird (l'API MailExtensions donne le brut proprement)
- ✅ Dépôt manuel d'un `.eml` ; P1 ajouter `.msg` (format Outlook)

## 2. Authentification et en-têtes
- ✅ SPF / DKIM / DMARC (en-tête du serveur de réception) + alignement avec le domaine affiché. DMARC pass suffit (un SPF softfail ou une 2e signature cassée ne comptent plus) ; signé seulement par la plateforme d'envoi = alerte simple, note si l'expéditeur est déjà connu ; DMARC fail fort seulement si rien ne passe ou si c'est le domaine officiel d'une marque
- ✅ Expéditeur vérifié : horloge décalée, Date / Message-ID absents, Return-Path de la plateforme d'envoi, Reply-To vers un service d'assistance = notes ; Reply-To vers une messagerie gratuite = alerte
- ✅ Liens via les traceurs de clic des plateformes (Mailchimp, Sendgrid, Brevo, Klaviyo, HubSpot…) ou le domaine de l'expéditeur : pas d'alerte si l'expéditeur est vérifié ; noms de fichiers (« rapport.pdf ») plus pris pour des domaines ; deux domaines officiels d'une même marque (amazon.fr → amazon.com) acceptés
- ✅ Chaîne ARC (mails transférés / listes de diffusion qui cassent DKIM), via le `arc=pass` du serveur de réception
- ✅ BIMI : logo de marque vérifié = signal positif (si le serveur de réception l'indique)
- ✅ Chaîne `Received` : horodatages impossibles, transit > 24 h ; nombre de sauts et serveur d'origine en mode expert
- P1 IP d'origine privée / suspecte, pays d'origine (🌐 ou base GeoIP locale)
- ✅ `Date` absente ou dans le futur, `Message-ID` absent (ou inventé par Gmail) ; domaine du `Message-ID` en mode expert
- P1 `Sender` / `X-Original-From` différent de `From`, enveloppe ≠ en-tête
- ✅ Logiciels d'envoi : outils d'envoi de masse (alerte), PHPMailer / scripts PHP (note)
- P2 Anomalies MIME : frontières malformées, encodages abusifs dans l'objet, parties dupliquées (techniques d'évasion)

## 3. Identité de l'expéditeur
- ✅ Nom affiché contenant une autre adresse, domaines en punycode
- ✅ **Usurpation de marque** : nom affiché (ou début d'adresse) « PayPal », « Impots.gouv », « Ameli »… envoyé depuis un domaine qui n'est pas celui de la marque. Registre de 167 marques (`extension/brands.js`) généré depuis `scripts/brands-seed.json` + Wikidata ; noms déguisés ramenés à leur squelette (accents, cyrillique, `0`→`o`, `I`→`l`, `rn`→`m`, ponctuation)
- P1 Coche bleue BIMI de Gmail lue dans la page comme confirmation positive
- P1 Plus de marques : tirer la liste des cibles de phishing d'OpenPhish / PhishTank, et les domaines secondaires des journaux de certificats (crt.sh)
- ✅ **Domaines sosies** (expéditeur, Reply-To, liens) : lettres trompeuses / punycode et domaine officiel en sous-domaine → toujours ; fautes de frappe et marque + mot piège → seulement si le mail parle de la marque ; jamais de faute de frappe sur les noms courts ou courants ; domaines accentués légitimes (bücher.de) ignorés, alerte générique seulement si un domaine mélange les alphabets
- ✅ Messagerie gratuite (gmail, outlook.com…) qui se fait passer pour un service (nom d'affichage fait uniquement de mots comme « Mailbox Notice », « IT Support », « Webmail Care Team ») ou pour une marque (marque + mot d'affaire + n° de référence ou ® dans l'objet : « PayPal Billing Service 6428 ») ; note seulement si l'expéditeur est déjà connu
- P0 **Fraude au président / BEC** : nom d'un collègue ou du dirigeant, envoyé depuis l'extérieur
- ✅ Adresse ou domaine du destinataire dans l'objet (« Your jose@monkey.org storage… ») ; marque dans le nom du Reply-To (partages Google Drive détournés)
- P1 Nom de l'organisation du destinataire dans l'objet ou le nom d'expéditeur (« Monkey Payroll Report », monkey-hr@xserver.jp) — risque de faux positifs avec les partenaires, à doser
- P1 Premier contact : jamais reçu de mail de cet expéditeur (historique local, rien n'est envoyé)
- P1 `Reply-To` vers une messagerie gratuite
- P1 🌐 Âge du domaine (RDAP) : domaine créé il y a moins de 30 jours = très suspect
- P2 🌐 Vérifications DNS (MX, SPF, DMARC publiés) via DNS-over-HTTPS

## 4. Liens
- ✅ Texte du lien ≠ vraie destination, lien vers une IP, punycode, redirections Google
- ✅ Redirections dépliées : Microsoft Safe Links, Proofpoint v2/v3, Google, Facebook et tout traceur qui porte la destination en paramètre (jusqu'à 5 niveaux)
- P1 🌐 Mimecast et outils d'emailing (Mailchimp, Sendgrid…) : liens opaques, il faut suivre la redirection
- ✅ Raccourcisseurs (bit.ly, t.co, tinyurl…) : note ; P1 🌐 suivre la redirection pour voir la destination finale
- ✅ `user@host` dans l'URL (alerte forte si la partie avant @ ressemble à un domaine), `data:text/html` (forte), `javascript:` / `vbscript:` (alerte, sauf `void(0)`), marque en sous-domaine d'un autre site (paypal.secure-verify.ru, si le mail parle de la marque), marque dans le chemin + mot de connexion (alerte)
- P2 Nombre de sous-domaines excessif : les traceurs de clic en ont autant que les phishings, peu discriminant
- ✅ Hébergements gratuits (Firebase, pages.dev, workers.dev, Netlify, Vercel, Google Forms/Sites, Microsoft Forms…) : alerte seulement si le mail parle de connexion / compte / d'une marque, sinon note ; tunnels (ngrok, trycloudflare) et IPFS : toujours alerte
- ✅ URL dans le texte brut analysées aussi
- P1 Extensions de domaine à risque (.zip, .mov, .top, .xyz, .click…)
- P0 **QR codes dans les images** (« quishing ») : décodage local avec `BarcodeDetector` (natif dans Chrome), puis analyse de l'URL
- P1 Formulaires HTML dans le mail, mots-clés de connexion dans l'URL (login, verify, secure, update)
- P1 🌐 Réputation d'URL : Google Safe Browsing (préfixes de hash, la vraie URL n'est jamais envoyée), listes OpenPhish / PhishTank / URLhaus téléchargées et vérifiées en local

## 5. Pièces jointes
- ✅ Extensions dangereuses
- ✅ Double extension (`facture.pdf.exe`), caractère Unicode qui inverse l'affichage (RTLO)
- ✅ Type réel ≠ extension (premiers octets : programme, page web ou archive déguisés en document / image)
- **Le reste des pièces jointes (archives, macros, PDF, HTML smuggling, réputation par hash) passera par l'intégration mlab** : analyse côté Cyber Dream, plus simple et les fichiers restent chez nous
- P0 Archives : lire la liste des fichiers d'un ZIP en local (exécutable caché dedans), ZIP protégé par mot de passe avec le mot de passe dans le texte
- P1 Office avec macros (VBA dans les .docm/.xlsm et les vieux .doc/.xls), OneNote `.one`
- P1 PDF avec JavaScript / OpenAction / liens externes
- P0 Pièces jointes HTML/SVG : formulaires, scripts, « HTML smuggling » (fichier reconstruit en JavaScript)
- P1 Invitations `.ics` piégées (liens de phishing dans l'agenda)
- P2 🌐 Réputation par hash (MalwareBazaar, VirusTotal) : seul le hash part, jamais le fichier

## 6. Contenu du message
Principe : le contenu seul fait rarement un verdict. Urgence, menaces, demande d'identifiants, discrétion, faux RE:, image seule = **note** pour un expéditeur vérifié ET déjà vu, **alerte** sinon.
- ✅ Phrases d'urgence, de menace, de demande d'identifiants, de discrétion — 10 langues (`extension/phrases.js`, à faire relire par des natifs)
- ✅ **Changement de coordonnées bancaires** : alerte, forte si un IBAN valide (clé mod 97 vérifiée) est présent ; reste actif même pour un expéditeur de confiance (comptes piratés)
- ✅ Cartes cadeaux : seulement si le mail demande les codes, ou pousse discrétion + urgence
- ✅ Sextorsion : script de chantage + adresse crypto (checksum bech32 vérifié) ; adresse seule = note
- ✅ Texte invisible : caractères de largeur nulle qui cassent un nom de marque (fort), gros blocs cachés (seuil réglable, le « preheader » des newsletters ne déclenche pas)
- ✅ Faux « RE: » sans en-têtes de réponse, mail en image seule (seuil réglable), faux support à rappeler (téléphone + renouvellement / prélèvement, sans lien)
- ✅ **IA locale** (Gemini Nano intégré à Chrome, option) : classe l'intention (vol d'identifiants, fraude au paiement, chantage, malware, arnaque) ; ne peut qu'ajouter une alerte, jamais blanchir un mail ; message traduit, pas de texte libre
- ✅ **Mails commerciaux** : newsletter / pub reconnue (List-Unsubscribe, Precedence: bulk, lien « se désabonner » en 10 langues ; les listes de discussion avec List-Post n'en sont pas). Expéditeur vérifié = titre « Newsletter ou envoi commercial », sinon « Probablement du spam ». Dans un envoi en masse, urgence / texte caché / mail en image = notes
- P2 Langue du mail incohérente avec l'expéditeur

## 7. Contexte personnel (tout en local, IndexedDB)
- ✅ Historique des expéditeurs vus (premier contact = note, et rend les signaux de contenu plus sévères)
- ✅ Domaines de l'organisation (+ domaine de l'utilisateur automatiquement) : nom complet d'un collègue écrivant de l'extérieur → alerte forte
- ✅ Liste de confiance (s'applique seulement si l'identité est vérifiée) / liste noire / mots-clés d'alerte personnalisés
- ✅ Personnes protégées (VIP) : leur nom depuis une autre adresse → alerte forte
- ✅ Page Paramètres : niveau de chaque vérification (désactivé / note / alerte / forte), seuils, listes, expéditeurs connus (faire confiance / bloquer / oublier), IA, export / import / réinitialisation

## 8. Protection active
- ✅ **Avertissement au clic** : clics sur un lien à risque dans Gmail interceptés, page d'avertissement
- P1 Badges dans la liste de la boîte de réception (avant même d'ouvrir le mail)
- P1 Bouton « Signaler » : vers Gmail (Signaler comme hameçonnage), Signal-Spam (FR), PHAROS, Microsoft, APWG
- P2 Alerte si l'utilisateur tape son mot de passe sur un site ouvert depuis un mail suspect (demande l'accès à tous les sites : permission lourde)

## 9. Score et expérience
- P0 Modèle de score pondéré et documenté, niveau de confiance, « pourquoi c'est sûr » aussi
- P0 Bouton « Peeky s'est trompé » (ajuste en local, liste d'exceptions)
- ✅ Cache des résultats (24 h par défaut, réglable, vidé dès qu'on change une détection, une liste ou l'IA ; clé = identifiant Gmail du message, impossible à choisir par un expéditeur)
- P1 Historique des mails analysés et petit tableau de bord
- P1 Accessibilité complète (clavier, lecteurs d'écran), langues en plus : arabe (droite à gauche), russe, turc, coréen, hindi, indonésien

## 10. Entreprise
- P1 Politique gérée par l'admin (`chrome.storage.managed`) : réglages imposés, domaine de l'organisation, liste VIP
- P2 🌐 Remontée d'alertes vers le SOC / SIEM (webhook) — serveur nécessaire
- P2 Déploiement MDM / Google Admin / Intune

## 11. Qualité et publication
- ✅ `npm run corpus -- export.mbox` : passe une boîte réelle (export Google Takeout) en local et liste tout ce qui n'est pas « ok » ; `--verified` simule un DMARC valide (vieux corpus), `--self=adresse` active les règles liées au destinataire.
  Mesure actuelle (SpamAssassin ham 2002–2003 en mode vérifié / phishing Nazario 2024) : 1 397 / 1 400 et 228 / 250 mails légitimes « ok » (avant : 0) ; 91 / 403 phishings jugés « ok » (avant : 56, mais dont une bonne partie attrapée par erreur, via « DMARC absent = échec » et « fichier.pdf = domaine »)
- P0 Corpus de test : vrais phishings (corpus Nazario, PhishTank) et vrais mails légitimes (SpamAssassin ham, newsletters) pour mesurer les faux positifs à chaque version
- P0 Intégration continue (tests à chaque commit), fuzzing du parseur, performance sur les gros mails
- P0 Politique de confidentialité, captures pour les stores, publication Chrome Web Store / Firefox Add-ons / Edge Add-ons
