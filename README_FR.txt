WINCASH 2.2.0 — VERSION DE DÉVELOPPEMENT RENFORCÉE
==================================================

Cette archive poursuit le développement séparé de WinCash. Elle ne modifie pas l'ancien dépôt ni l'ancien service Render. Elle n'est pas déclarée prête pour la production : aucun test PostgreSQL réel, navigateur multi-appareils, test de charge ou pentest indépendant n'a été exécuté dans cet environnement.

PRÉREQUIS
- Node.js 20 ou supérieur
- PostgreSQL 14 ou supérieur
- Un secret SESSION_SECRET long et aléatoire (32 caractères minimum)

INSTALLATION / CONTRÔLES
1. Copier .env.example vers .env et renseigner les variables dans un environnement privé.
2. Installer les dépendances : npm install
3. Vérifier le code : npm run check
4. Créer une base PostgreSQL de TEST distincte de toute base utilisée par un service réel.
5. Définir WINCASH_TEST_DATABASE_URL dans l'environnement de test.
6. Lancer les tests de base : npm run test:pg
7. Lancer l'application : npm start

Ne jamais envoyer les mots de passe, les clés S3, les identifiants Twilio ou les URL de base de données dans une conversation ou dans Git.

CONFIGURATION PRINCIPALE
DATABASE_URL       URL PostgreSQL de l'application
SESSION_SECRET     Secret de session (obligatoire en production)
ADMIN_EMAIL        E-mail de l'administrateur initial
ADMIN_PASSWORD     Mot de passe administrateur initial
APP_BASE_URL       URL publique canonique pour les liens e-mail
SMTP_HOST/PORT/USER/PASS/SECURE, EMAIL_FROM   Fournisseur e-mail
TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM   SMS
S3_BUCKET, S3_REGION, S3_ACCESS_KEY_ID, S3_SECRET_ACCESS_KEY
S3_ENDPOINT, S3_PUBLIC_URL   Stockage S3 compatible / CDN

L'administrateur initial est créé ou mis à jour au démarrage lorsque ADMIN_EMAIL et ADMIN_PASSWORD sont configurés. Le portail admin est accessible à /admin et reste séparé du parcours public par sa route et son contrôle de rôle.

TRAVAUX EFFECTUÉS DANS CETTE VERSION 2.2.0

1) Traductions et langues
- Dictionnaire d'interface FR/PT/EN chargé sur le site public, l'administration et les pages de vérification/réinitialisation.
- Langue choisie conservée dans le navigateur ; langue de profil utilisée lors de la connexion et de la mise à jour du profil.
- En-tête Accept-Language transmis par les interfaces.
- Localisation serveur de nombreuses erreurs/réponses, notifications e-mail/SMS et textes de vérification/récupération.
- Les contenus écrits par les membres (publications, messages, noms, descriptions) restent dans leur langue d'origine et ne sont pas traduits automatiquement.

2) Interface
- Ajustements responsive mobile : navigation, formulaires, tableaux, médias et cibles tactiles.
- États de focus clavier visibles et retours d'affichage mieux adaptés aux petits écrans.
- Sélecteur de langue sur le portail public et l'administration.
- Libellés des statistiques administrateur et panneaux plus cohérents.

3) Administration et modération
- Portail de gestion des membres, rôles administrateur, boutiques, produits, commandes, retraits, signalements, publicités, groupes, publications, support, paramètres et journal d'audit.
- Prévention de la suppression du dernier administrateur actif, avec verrou transactionnel.
- Actions de visibilité des groupes et modération des publications/signalements.
- Gestion des médias téléversés : liste des objets, propriétaire, type, taille et suppression via stockage S3 configuré.
- Gestion des modérateurs de groupe par le propriétaire ; les modérateurs actifs peuvent gérer les demandes/membres selon les droits prévus.

4) Sécurité
- CSP Helmet réactivée avec politique restrictive compatible avec les scripts inline actuels ; frame-ancestors none, object-src none, base-uri self.
- Cookies de session HttpOnly, SameSite=Lax et Secure en production.
- Vérification de l'origine, rejet des requêtes cross-site déclarées par Fetch Metadata, réponses API privées sans cache.
- Limitation de débit générale, authentification et vérification e-mail/SMS.
- Validation renforcée des champs de profil et des pièces jointes.
- Invalidation des sessions après réinitialisation du mot de passe.
- Revue statique consignée dans SECURITY_REVIEW_FR.txt.

5) Stockage externe
- Création d'URL S3 pré-signée, confirmation après transfert, vérification de la taille et de la signature des premiers octets, et suppression d'objets via S3/AWS/R2 compatible.
- L'administration et le propriétaire peuvent supprimer les objets suivis dans media_assets lorsque le stockage est configuré.
- Le mode base64 reste un secours de compatibilité : migration complète et nettoyage des médias orphelins restent à planifier.

CONTRÔLES LOCAUX EFFECTUÉS
- node --check server.js : réussi.
- node --check services/integrations.js : réussi.
- node --check services/locales.js : réussi.
- node --check public/i18n.js : réussi.
- npm run check : réussi (audit structurel, routes/tables attendues, scripts inline, traduction statique des quatre pages et vérifications utilitaires des pièces jointes).
- npm test : réussi (audit structurel, localisation et contrôles de sécurité utilitaires).
- Test unitaire manuel du module de localisation serveur FR/PT/EN : réussi.

CE QUI N'A PAS ÉTÉ VALIDÉ
- Exécution SQL et intégration sur PostgreSQL réel.
- Fonctionnement réel SMTP, Twilio, S3/R2, CORS du bucket et suppression des objets.
- Tests navigateur réels sur Android/iOS/desktop et parcours de bout en bout.
- Tests de charge, test d'intrusion, analyse antivirus des médias, restauration de sauvegarde.
- La CSP autorise encore unsafe-inline en raison du JavaScript/CSS inline existant. Une étape supplémentaire devra déplacer ces blocs vers des fichiers séparés et utiliser des nonces/hashes.
- Les traductions couvrent les libellés et messages courants codés dans cette version. Les contenus membres ne sont pas traduits et certaines chaînes ponctuelles encore intégrées dans des composants dynamiques peuvent rester en français : une revue linguistique écran par écran reste nécessaire avant d'annoncer une localisation exhaustive.

PAIEMENT
- Paiement en espèces au lancement. Aucun paiement intégré n'est activé dans cette version.

SÉCURITÉ ET EXPLOITATION
- Configurer les secrets uniquement dans le gestionnaire de variables de l'hébergeur.
- Activer HTTPS, sauvegardes automatiques et restauration vérifiée.
- Définir CORS du bucket pour le domaine WinCash, quotas, durée de conservation et antivirus/antimalware.
- Ne pas utiliser une base de production pour npm run test:pg.
- Consulter SECURITY_REVIEW_FR.txt avant tout déploiement.


CONTRÔLE DES INTÉGRATIONS ET DES FICHIERS
- Le portail administrateur > Intégrations affiche les services configurés et permet de vérifier SMTP, l'authentification Twilio (sans envoyer de SMS) et l'accès au compartiment S3.
- Les médias S3 ne sont enregistrés comme médias confirmés qu'après contrôle de la taille, du type déclaré et de la signature binaire initiale. Les fichiers en attente utilisent le préfixe members/<id>/pending/.
- Scanner antivirus optionnel : AV_SCAN_URL doit accepter POST JSON {bucket,key,region,endpoint} avec Authorization Bearer AV_SCAN_TOKEN et répondre JSON {"clean":true} uniquement après analyse. Si le service est configuré, un refus ou une panne empêche la validation du média. Définir AV_SCAN_REQUIRED=true pour interdire toute validation tant que le scanner n'est pas configuré.
- Les tests de connexion réels nécessitent les clés secrètes du propriétaire dans les variables privées de l'hébergeur. Ne pas les publier dans Git ni les envoyer dans le chat.


FINITIONS 2.2.0
- Le portail admin propose maintenant un filtre sur la section active, un export CSV des tableaux et listes, un état des intégrations et un bouton de vérification.
- Le diagnostic SMTP vérifie la connexion sans envoyer d'e-mail ; Twilio est vérifié par lecture du compte sans envoyer de SMS ; S3 est vérifié par HeadBucket.
- Le scanner antivirus est optionnel et configurable : AV_SCAN_URL + AV_SCAN_TOKEN. Contrat attendu : POST JSON {bucket,key,region,endpoint} avec réponse JSON {"clean":true}. AV_SCAN_REQUIRED=true bloque la validation de fichiers si le scanner n'est pas configuré.
- Les textes statiques des quatre pages et les clés T() des écrans sont contrôlés automatiquement en portugais et en anglais. Les contenus libres des membres ne sont pas traduits automatiquement.
- Le contrôle responsive est statique. Une capture réelle sur appareil physique n'a pas pu être réalisée dans l'environnement de développement.

À NE PAS CONFONDRE AVEC UNE VALIDATION DE PRODUCTION
Les connexions aux services externes ne peuvent être réellement vérifiées que lorsque les identifiants du propriétaire sont ajoutés aux variables secrètes de l'hébergeur. La sécurité n'a pas fait l'objet d'un pentest indépendant, et aucun test PostgreSQL réel n'a été exécuté.


SECURITE - CONFIGURATION DE LA VERSION 2.2.1
En production, PostgreSQL distant utilise TLS avec validation du certificat. Pour une autorite privee, definir DATABASE_SSL_CA (PEM, avec retours a la ligne representes par \\n). Ne pas desactiver la validation TLS.
Le scanner antivirus doit etre configure en production (AV_SCAN_URL et AV_SCAN_TOKEN). Les televersements sont bloques tant que le scanner n'est pas disponible.
