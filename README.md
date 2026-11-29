# Suivi Verger — version serveur (Render)

Cartographie et suivi des arbres d'un verger : carte, fiches d'arbres, photo de profil, couches (GeoJSON, CSV, GeoTIFF), analyse, position GPS et guidage.
Cette version ajoute un **serveur** : comptes avec rôles, **base de données partagée** entre tous les appareils, photos stockées sur le serveur, mises à jour en direct et **réplication des données dans un stockage externe gratuit**.

## Contenu du dépôt

| Élément | Rôle |
|---|---|
| `public/` | L'application (page web) |
| `server.js` | Serveur Node : connexion, API, mises à jour en direct, photos |
| `db.js` | Base de données SQLite (utilisateurs, données, photos) |
| `package.json` | Démarrage (`npm start`). **Aucune dépendance à installer** |
| `render.yaml` | Configuration Render (service web gratuit + variables du stockage externe) |

## Déployer sur Render (plan gratuit, données conservées)

Le disque de Render gratuit est **effacé à chaque redémarrage**. Pour que rien ne se perde, l'application **réplique automatiquement toutes les données** (comptes, fiches, couches, photos) dans un stockage externe gratuit, et **se restaure toute seule au démarrage**. Vous créez ce stockage une fois (étape 1).

### Étape 1 — Stockage externe gratuit (Filebase, 5 Go gratuits, sans carte bancaire)
1. Créez un compte sur [filebase.com](https://filebase.com) (offre gratuite, sans carte bancaire selon leur [page](https://filebase.com/free/)). Confirmez votre e-mail.
2. Créez un **bucket** (stockage « Object Storage », nom au choix, ex. `verger-donnees`, **privé**).
3. Ouvrez **Access Keys** et copiez la **clé d'accès** et la **clé secrète**.
4. Endpoint : `https://s3.filebase.io` — région : `auto` (si Render affiche une erreur de signature, essayez `us-east-1`).

> Autres choix possibles, mêmes 5 variables : Supabase Storage (1 Go gratuit, fichiers de 50 Mo maximum, endpoint `https://<projet>.supabase.co/storage/v1/s3`) ou Cloudflare R2 (endpoint `https://<compte>.r2.cloudflarestorage.com`, région `auto`). Tout stockage compatible S3 fonctionne.

### Étape 2 — Render
1. Créez un dépôt GitHub et déposez-y tout le contenu de ce dossier **à la racine** (`public` à côté de `server.js`).
2. Sur [render.com](https://render.com) : **New +** → **Blueprint** → choisissez le dépôt → **Apply**. Render demande les 5 variables :

| Variable | Valeur |
|---|---|
| `S3_ENDPOINT` | `https://s3.filebase.io` (avec `https://`) |
| `S3_REGION` | `auto` |
| `S3_BUCKET` | nom du bucket |
| `S3_KEY_ID` | clé d'accès (Access Key) |
| `S3_SECRET` | clé secrète (Secret Key) |

3. Une fois déployé, ouvrez l'adresse `https://suivi-verger.onrender.com` (ou celle indiquée par Render).
4. Au **premier accès**, créez le **compte administrateur** (nom, e-mail, mot de passe de 8 caractères minimum).
5. Vérification : connectez-vous en administrateur, onglet **Administration → Sauvegarde externe**, puis « Vérifier maintenant » : le nombre de fiches sur le serveur doit égaler celui du stockage externe (« tout est bien sauvegardé »). Un bandeau rouge s'affiche en haut si la sauvegarde externe n'est pas configurée ou en erreur. Dans le bucket vous verrez `suivi-verger/docs/`, `users/`, `settings/` et `assets/` (un fichier par fiche). Journal Render : ligne `[sync] démarrage : N document(s)… récupérés`.
   - Chaque modification n'envoie que la fiche concernée ; au démarrage, les données externes sont fusionnées sans jamais rien supprimer. Un ancien `state.json` est converti automatiquement.
   - **Si des données semblent perdues** : ne redéployez pas, ne restaurez pas de sauvegarde ; vérifiez d'abord le bucket (dates des fichiers) et le journal Render.

### Comment la protection fonctionne
- Chaque modification est envoyée au stockage externe en quelques secondes (photos : immédiatement). À l'arrêt du service, tout ce qui est en attente est envoyé avant la fermeture.
- Au démarrage, si le disque est vide, tout est rechargé depuis le stockage externe. **Si ce stockage est injoignable au démarrage, l'application refuse de démarrer** plutôt que de repartir vide et d'écraser vos données ; Render réessaie.
- Limite : une coupure brutale (panne) dans les secondes qui suivent une modification peut perdre cette dernière modification.

### À savoir sur le plan gratuit de Render
- Le service **s'endort après environ 15 minutes sans visite** et met **de 30 secondes à 1 minute** à se réveiller. Plus il y a de photos, plus la restauration prolonge ce réveil.
- Pour garder le service éveillé, un plan payant est nécessaire ; vos données, elles, n'en dépendent pas.
- Sans les variables `S3_*`, l'application fonctionne quand même mais **perd tout à chaque redémarrage** : ne l'utilisez pas ainsi pour de vraies données.

## Les modules (onglets)

Carte · Liste · Bilan · Analyse · **Gestion des données** · **Administration** · bouton **Déconnexion** (en haut à droite).
L'application démarre **vide** : aucune donnée d'exemple.

### Carte — fiche d'un arbre
**Identification** : espèce, variété, âge (en années) et taille (très petite, petite, moyenne, grande, très grande). La parcelle est dans « Emplacement » (elle sert à la numérotation).

### Gestion des données
- **Nom du verger** : se modifie ici ; il s'affiche en haut de toutes les pages.
- **Import et export** : importer arbres, image du drone et couches ; exporter les arbres (CSV, GeoJSON).
- **Données importées** : remplacer ou supprimer les arbres, l'image, les couches ; symbologie des arbres.
- **Sauvegarde et restauration** (administrateur) : sauvegarde complète avec photos.
- **Numérotation des arbres** : format, compteur, champs obligatoires, codes, validation en lot.

### Administration (administrateur)
- **Comptes** : créer, modifier (nom, e-mail, rôle), **réinitialiser le mot de passe** (un mot de passe provisoire est généré et affiché une seule fois), désactiver / réactiver, supprimer. Dernière connexion affichée.
- **Accès par rôle** : pour chaque action (modifier les fiches, photos, validation, suppression, import, export), choisir à partir de quel rôle elle est permise.
- On ne peut ni supprimer ni désactiver son propre compte ; il reste toujours au moins un administrateur actif. Le serveur applique ces rôles.

| Rôle | Par défaut |
|---|---|
| Administrateur | Tout |
| Contributeur | Fiches, photos, validation, export |
| Lecture seule | Consultation uniquement |

## Sur la carte : rotation, cap et guidage

- **Pivoter la carte** : tournez avec **deux doigts**, ou touchez **↺ / ↻** (15° par pas) ; sur ordinateur, **Maj + glisser** ou **Alt + molette**. La boussole en haut à droite de la carte (ou le bouton **N↑**) remet le **nord en haut**.
- **Carte orientée selon votre direction** : touchez **N↑** une fois (localisation activée). La carte tourne avec votre cap ; touchez de nouveau pour revenir au nord en haut. Le cap vient de la boussole du téléphone, ou à défaut de votre déplacement. Sur iPhone, acceptez l'accès aux capteurs de mouvement.
- **Pendant « Me guider »** : un cadran affiche une **flèche vers la cible** qui tourne quand vous tournez, avec votre cap, la distance et la consigne (« tournez à droite de 40° », « tout droit », « faites demi-tour »). Un faisceau bleu sur la carte montre où vous regardez. La carte ne se recentre jamais seule.

## Sauvegardes

- **Gestion des données → Sauvegarde et restauration** (administrateur) : télécharge un fichier JSON avec toutes les données et photos.
- **Restaurer une sauvegarde…** remplace tout le contenu du serveur par ce fichier.
- Faites une sauvegarde avant chaque changement important : c'est une seconde protection, indépendante du stockage externe.
- Les sauvegardes de la **version autonome** (un seul fichier HTML) ont un autre format : elles ne se restaurent pas ici. Réimportez plutôt vos arbres (CSV ou GeoJSON) et vos couches.

## Sur le terrain (téléphone, tablette)

- Ouvrez l'adresse **https** de Render dans Chrome ou Safari, puis « Ajouter à l'écran d'accueil ».
- La localisation, la boussole et le guidage exigent HTTPS (fourni par Render), l'autorisation de localisation pour le site et le GPS activé.
- Les modifications de chaque personne apparaissent en direct chez les autres. Une connexion réseau est nécessaire pour enregistrer.

## Lancer en local

```bash
node server.js          # Node 22.13 ou plus récent
# puis ouvrir http://localhost:3000
```
Variables facultatives : `PORT` (3000 par défaut), `DATA_DIR` (dossier de la base, `./data` par défaut), `S3_*` (réplication externe, voir plus haut ; absentes = disque local seul), `SESSION_SECRET` (clé de signature des sessions ; générée et mémorisée dans la base si absente).

## Sécurité et limites

- Mots de passe hachés (scrypt), session par cookie `HttpOnly`, 10 essais de connexion ratés maximum par 15 minutes et par adresse, protection contre les requêtes depuis d'autres sites, en-têtes de sécurité (CSP, HSTS).
- Les photos ne sont servies qu'aux utilisateurs connectés. Formats acceptés : JPEG, PNG, WebP, GIF, 25 Mo maximum par photo.
- Fonds de plan OpenStreetMap et Google : chargés directement par le navigateur ; respectez leurs conditions d'utilisation (usage intensif : prévoir un fournisseur de tuiles avec clé).
- SQLite est fourni avec Node (module `node:sqlite`, encore signalé « expérimental » par Node : un avertissement s'affiche dans les journaux, c'est normal).
- Un seul serveur écrit dans la base : ne mettez pas plusieurs instances du service.
- Gardez la clé `S3_SECRET` secrète (elle ne doit jamais figurer dans le dépôt GitHub : elle se saisit uniquement dans Render).
- Le stockage externe a été testé ici avec un faux serveur S3 et le vecteur de signature officiel d'AWS, pas avec un vrai compte Filebase : au premier démarrage, contrôlez le journal Render (étape 5).


## Export / import d'arbres avec photos

Gestion des données → « Arbres avec leurs photos » : un fichier `.json` unique contient les arbres (fiches, numéros, validation) et leurs photos. À l'import, seuls les arbres et photos du fichier sont chargés (image du drone et couches inchangées) : « Ajouter / mettre à jour » (même identifiant = remplacé) ou « Remplacer tous les arbres ».
