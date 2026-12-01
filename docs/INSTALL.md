# Installation & prise en main — DotGitV2

Méthode pas à pas pour installer l'extension depuis une *release*, l'activer et
vérifier qu'elle fonctionne. Les captures sont des exemples anonymisés (adresses
de test `192.0.2.x` / `198.51.100.x` et domaines `example.com`).

---

## 1. Télécharger la release

1. Ouvrir la page **[Releases](https://github.com/natrasta2dev/DotGitV2/releases)**
   du dépôt.
2. Dans la dernière version, section **Assets**, télécharger le fichier
   `DotGit-vX.Y.Z.zip`.
3. **Décompresser** l'archive. On obtient un dossier contenant `manifest.json`
   (c'est ce dossier qu'on chargera, pas le `.zip`).

---

## 2. Charger l'extension dans Chrome / Edge / Brave

1. Aller à l'adresse `chrome://extensions` (ou `edge://extensions`).
2. Activer le **Mode développeur** (interrupteur en haut à droite).
3. Cliquer sur **Charger l'extension non empaquetée**.
4. Sélectionner le dossier décompressé à l'étape 1 (celui qui contient
   `manifest.json`).
5. L'extension apparaît dans la liste. L'épingler via l'icône puzzle de la barre
   d'outils pour y accéder en un clic.

> **Mise à jour :** pour installer une nouvelle version, remplacer le dossier par
> celui de la nouvelle release puis cliquer sur la flèche ↻ de la fiche de
> l'extension dans `chrome://extensions`.

### Firefox

Firefox charge un module temporaire via `about:debugging` →
**Ce Firefox** → **Charger un module complémentaire temporaire…**, puis
sélectionner le `manifest.json` du dossier décompressé. (Un module temporaire
est retiré à la fermeture de Firefox.)

---

## 3. Vérifier le popup

Cliquer sur l'icône DotGit. Tant qu'aucune exposition n'a été trouvée, la liste
est vide. Après avoir navigué sur un site exposé, chaque ligne montre un badge de
type, l'URL, et les actions disponibles :

![Popup DotGitV2 avec des exemples de détections](screenshots/popup.png)

| Badge | Signification |
|-------|---------------|
| `GIT` `SVN` `HG` `BZR` `CVS` `FOSSIL` | dépôt de gestion de versions exposé |
| `ENV` | fichier `.env` exposé |
| `DS` | fichier `.DS_Store` exposé |
| `MAP` | source map exposée |
| `KEY` | secret / clé d'API en clair dans la page |
| `FORM` | formulaire de mot de passe envoyé en clair (`http`) |
| `NOTE` | commentaire HTML sensible |
| `HTTP` | contenu mixte (ressource `http` sur une page `https`) |
| `LINK` | la page pointe vers un dépôt ou une archive de sauvegarde |

Seul le badge `GIT` propose le bouton de téléchargement du dépôt.

---

## 4. Régler les options

Clic droit sur l'icône → **Options**. Par défaut, les détections à coût réseau
nul et les cinq checks de base sont activés ; Bazaar / CVS / Fossil sont
désactivés (chacun ajoute une requête par site).

![Page d'options de DotGitV2](screenshots/options.png)

- **Enable functions** — active/désactive chaque détection.
- **Passive checks** — lisent la page déjà chargée, sans requête réseau
  supplémentaire.
- **Blacklist hostname** — hôtes à ne jamais analyser (`localhost` par défaut).
- **Request timeout**, **Maximum sites shown**, **Download** — réglages de scan
  et de téléchargement.

---

## 5. Utilisation responsable

DotGit lit des fichiers déjà servis publiquement par les sites visités. Ne
l'utilisez que sur des sites qui vous appartiennent, ou dans un périmètre
explicitement autorisé (programme de bug bounty, mandat de test d'intrusion).
Récupérer la configuration, le code source ou des secrets d'un site tiers sans
autorisation est illégal dans de nombreuses juridictions.

---

## 6. Construire le zip soi-même (optionnel)

Depuis une copie du dépôt :

```bash
bash scripts/package.sh
# -> dist/DotGit-<version>.zip
```

Le script n'inclut que les fichiers de l'extension (pas la doc, les captures ni
la configuration CI).
