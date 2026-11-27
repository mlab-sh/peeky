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
- ✅ SPF / DKIM / DMARC (en-tête du serveur de réception) + alignement avec le domaine affiché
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
- P0 **Usurpation de marque** : nom affiché « PayPal », « Impots.gouv », « Ameli »… envoyé depuis un domaine qui n'est pas celui de la marque (registre local marque → domaines légitimes)
- P0 **Domaines sosies** : typosquatting (distance d'édition), homoglyphes Unicode (table des « confusables »), domaines cousins (`paypal-secure-login.com`, `paypal.com.evil.ru`)
- P0 Messagerie gratuite (gmail, outlook.com…) qui se fait passer pour une entreprise ou une administration
- P0 **Fraude au président / BEC** : nom d'un collègue ou du dirigeant, envoyé depuis l'extérieur
- P1 Premier contact : jamais reçu de mail de cet expéditeur (historique local, rien n'est envoyé)
- P1 `Reply-To` vers une messagerie gratuite
- P1 🌐 Âge du domaine (RDAP) : domaine créé il y a moins de 30 jours = très suspect
- P2 🌐 Vérifications DNS (MX, SPF, DMARC publiés) via DNS-over-HTTPS

## 4. Liens
- ✅ Texte du lien ≠ vraie destination, lien vers une IP, punycode, redirections Google
- P0 Redirections connues : Microsoft Safe Links, Proofpoint urldefense, Mimecast, outils d'emailing (Mailchimp, Sendgrid…)
- P0 Raccourcisseurs (bit.ly, tinyurl…) ; P1 🌐 suivre la redirection pour voir la destination finale
- P0 `user@host` dans l'URL, `javascript:` / `data:` URI, nombre de sous-domaines excessif, nom de marque dans un sous-domaine ou le chemin
- P0 Hébergements gratuits très utilisés par les fraudeurs : Firebase, web.app, pages.dev, workers.dev, Netlify, Vercel, ngrok, passerelles IPFS, Google Forms/Sites, formulaires SharePoint/OneDrive
- P1 Extensions de domaine à risque (.zip, .mov, .top, .xyz, .click…)
- P0 **QR codes dans les images** (« quishing ») : décodage local avec `BarcodeDetector` (natif dans Chrome), puis analyse de l'URL
- P1 Formulaires HTML dans le mail, mots-clés de connexion dans l'URL (login, verify, secure, update)
- P1 🌐 Réputation d'URL : Google Safe Browsing (préfixes de hash, la vraie URL n'est jamais envoyée), listes OpenPhish / PhishTank / URLhaus téléchargées et vérifiées en local

## 5. Pièces jointes
- ✅ Extensions dangereuses
- P0 Double extension (`facture.pdf.exe`), caractère Unicode qui inverse l'affichage (RTLO : `fichierexe.pdf` qui est en fait un `.exe`)
- P0 Type réel ≠ extension (signature du fichier : un « PDF » qui commence par `MZ` est un exécutable)
- P0 Archives : lire la liste des fichiers d'un ZIP en local (exécutable caché dedans), ZIP protégé par mot de passe avec le mot de passe dans le texte
- P1 Office avec macros (VBA dans les .docm/.xlsm et les vieux .doc/.xls), OneNote `.one`
- P1 PDF avec JavaScript / OpenAction / liens externes
- P0 Pièces jointes HTML/SVG : formulaires, scripts, « HTML smuggling » (fichier reconstruit en JavaScript)
- P1 Invitations `.ics` piégées (liens de phishing dans l'agenda)
- P2 🌐 Réputation par hash (MalwareBazaar, VirusTotal) : seul le hash part, jamais le fichier

## 6. Contenu du message
- P0 Mots-clés d'urgence, de menace, de demande d'identifiants, multilingues (10 langues)
- P0 **Changement d'IBAN / de coordonnées bancaires** (fraude au virement), cartes cadeaux, demande de discrétion
- P0 Adresses crypto + modèle « sextorsion » (« j'ai piraté votre webcam »)
- P1 Numéro de téléphone à rappeler sans lien (« callback phishing » / faux support)
- P0 Texte invisible : caractères de largeur nulle, texte caché en CSS, police minuscule (techniques pour tromper les filtres)
- P1 Mail composé uniquement d'une image (texte dans l'image), logos de marque sans domaine de la marque
- P1 Faux fil de discussion : objet « RE: » / « TR: » sans `In-Reply-To` ni `References`
- P2 Langue du mail incohérente avec l'expéditeur
- P1 **IA locale** : petit classifieur dans le navigateur (ONNX / TF.js), ou l'IA intégrée de Chrome (Gemini Nano, sur l'appareil), pour juger le ton et l'intention et expliquer en une phrase

## 7. Contexte personnel (tout en local)
- P1 Historique des expéditeurs déjà vus, « vous avez déjà échangé avec cette personne »
- P1 Domaine de l'organisation de l'utilisateur : alerte si un « collègue » écrit depuis l'extérieur
- P1 Liste de confiance / liste noire gérée par l'utilisateur
- P2 Liste VIP (dirigeants, banque, comptable) protégée contre l'usurpation

## 8. Protection active
- P0 **Avertissement au clic** : intercepter les clics sur un lien à risque dans Gmail et afficher une page d'avertissement
- P1 Badges dans la liste de la boîte de réception (avant même d'ouvrir le mail)
- P1 Bouton « Signaler » : vers Gmail (Signaler comme hameçonnage), Signal-Spam (FR), PHAROS, Microsoft, APWG
- P2 Alerte si l'utilisateur tape son mot de passe sur un site ouvert depuis un mail suspect (demande l'accès à tous les sites : permission lourde)

## 9. Score et expérience
- P0 Modèle de score pondéré et documenté, niveau de confiance, « pourquoi c'est sûr » aussi
- P0 Bouton « Peeky s'est trompé » (ajuste en local, liste d'exceptions)
- P1 Historique des mails analysés et petit tableau de bord
- P1 Accessibilité complète (clavier, lecteurs d'écran), langues en plus : arabe (droite à gauche), russe, turc, coréen, hindi, indonésien

## 10. Entreprise
- P1 Politique gérée par l'admin (`chrome.storage.managed`) : réglages imposés, domaine de l'organisation, liste VIP
- P2 🌐 Remontée d'alertes vers le SOC / SIEM (webhook) — serveur nécessaire
- P2 Déploiement MDM / Google Admin / Intune

## 11. Qualité et publication
- P0 Corpus de test : vrais phishings (corpus Nazario, PhishTank) et vrais mails légitimes (SpamAssassin ham, newsletters) pour mesurer les faux positifs à chaque version
- P0 Intégration continue (tests à chaque commit), fuzzing du parseur, performance sur les gros mails
- P0 Politique de confidentialité, captures pour les stores, publication Chrome Web Store / Firefox Add-ons / Edge Add-ons
