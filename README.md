# RMountShield

[![CI](https://github.com/chrishue/RMountShield/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/chrishue/RMountShield/actions/workflows/ci.yml)
[![Sécurité](https://github.com/chrishue/RMountShield/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/chrishue/RMountShield/actions/workflows/security.yml)
[![Couverture](https://codecov.io/gh/chrishue/RMountShield/branch/main/graph/badge.svg)](https://codecov.io/gh/chrishue/RMountShield)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/chrishue/RMountShield/badge)](https://scorecard.dev/viewer/?uri=github.com/chrishue/RMountShield)
[![Release](https://img.shields.io/github/v/release/chrishue/RMountShield?sort=semver)](https://github.com/chrishue/RMountShield/releases)
[![Image GHCR](https://img.shields.io/badge/ghcr.io-rmountshield-2496ED?logo=docker&logoColor=white)](https://github.com/chrishue/RMountShield/pkgs/container/rmountshield)
[![Licence](https://img.shields.io/badge/licence-MIT%20OR%20Apache--2.0-blue)](#licence)
[![REUSE](https://img.shields.io/badge/REUSE-conforme-green)](https://reuse.software)
[![MSRV](https://img.shields.io/badge/MSRV-1.75-orange?logo=rust)](Cargo.toml)
[![Conventional Commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-fe5196?logo=conventionalcommits&logoColor=white)](https://www.conventionalcommits.org/fr/v1.0.0/)
[![semantic-release](https://img.shields.io/badge/semantic--release-conventionalcommits-e10079?logo=semantic-release)](https://github.com/semantic-release/semantic-release)
[![Dependabot](https://img.shields.io/badge/Dependabot-activé-025E8C?logo=dependabot)](.github/dependabot.yml)

## L’idée

RMountShield rend **un dossier de ton poste local visible sur un serveur distant** (VPS), comme s’il y était, sans copier les données et sans ouvrir de port sur le poste.

Usage type : un service ou un agent tourne sur le VPS et doit travailler sur des fichiers qui restent chez toi. Tu lances une commande sur le poste, le dossier apparaît sur le VPS, et il disparaît dès qu’on le démonte ou qu’on arrête la commande.

```bash
RMountShield ~/share-test ops@144.91.95.11:/home/ops/share-test        # rw ou ro selon tes droits
RMountShield ~/share-test ops@144.91.95.11:/home/ops/share-test ro     # lecture seule imposée
```

Ce qui le distingue d’un simple `sshfs` lancé depuis le VPS :

- **La connexion part du poste**, en SSH sortant. Le VPS n’a aucun accès au poste, ni compte ni clé.
- **Le VPS ne voit que le dossier demandé.** Côté poste, le serveur SFTP tourne dans une sandbox Linux (namespaces, Landlock, seccomp, cgroups), conçue pour enfermer un serveur SFTP même compromis.
- **Lecture seule réelle en `ro`**, imposée à trois niveaux : `sftp-server -R`, montage en lecture seule et Landlock.
- **Rien n’est installé à demeure** : un rootfs temporaire est créé à chaque lancement puis supprimé.

![Architecture générale d’RMountShield](docs/architecture.drawio.svg)

Prototype non audité : ne pas considérer le confinement comme une garantie absolue.

## Installation

Deux machines, deux rôles. La procédure complète, les réglages par distribution et le diagnostic sont dans **[docs/installation.md](docs/installation.md)**.

### Côté client : poste local qui possède les fichiers

- Linux x86_64, noyau **6.2+** avec Landlock, user namespaces autorisés
- cgroups v2 et session `systemd --user` (contrôleurs `memory`, `cpu`, `pids` délégués)
- `openssh-client`, `openssh-sftp-server`, `libseccomp` 2.5.5+
- pour compiler : Rust 1.75+, `build-essential`, `pkg-config`, `libseccomp-dev`

```bash
sudo apt install build-essential pkg-config libseccomp-dev cargo rustc \
                 openssh-client openssh-sftp-server
bash apps/RMountShield/build.sh                        # compile et vérifie PIE/RELRO/NX
install -Dm 0755 apps/RMountShield/dist/RMountShield ~/.local/bin/RMountShield
```

Il faut aussi un accès SSH **par clé, sans saisie** vers le VPS, avec sa clé d’hôte déjà acceptée (`ssh USER@HÔTE true` doit réussir).

### Côté serveur : VPS qui voit le dossier

- `sshd` avec authentification par clé
- `sshfs` et `fuse3`, `/dev/fuse` utilisable
- un point de montage existant, appartenant à l’utilisateur SSH

```bash
sudo apt install sshfs fuse3
mkdir -p ~/share-test
```

### Vérifier : les contrôles sont dans le binaire

```bash
RMountShield --check                                        # poste local
RMountShield --check ops@144.91.95.11:/home/ops/share-test  # poste local + VPS
```

Chaque prérequis est contrôlé et affiché (`[OK]`, `[ÉCHEC]` avec la correction à faire, `[INFO]`). Le dernier contrôle local démarre la vraie sandbox et vérifie que `sftp-server` confiné répond au protocole SFTP. Code de sortie : `0` si tout est prêt, `1` sinon.

```text
Poste local (lanceur RMountShield, client ssh, serveur SFTP confiné)
  [OK]     Landlock : ABI 6
  [OK]     portée systemd --user et limites : mémoire 64 Mio, CPU 50 %, 8 tâches, sans swap
  [OK]     sandbox complète : sftp-server confiné répond, protocole SFTP v3
Serveur distant (sshd, sshfs, FUSE)
  [OK]     connexion SSH par clé vers ops@144.91.95.11
  [ÉCHEC]  point de montage /home/ops/share-test : absent : mkdir -p '/home/ops/share-test'
```

## Utilisation

```bash
RMountShield PARTAGE USER@HÔTE:/POINT_DE_MONTAGE [ro|rw]
```

Le mode est facultatif : RMountShield choisit `rw` si l’utilisateur qui le lance peut écrire dans le répertoire local, et `ro` sinon. Les droits de chaque fichier ou sous-dossier continuent de s’appliquer. Pour garantir la lecture seule, préciser `ro`.

La commande reste au premier plan. Pour la terminer proprement, démonter depuis le VPS, ou faire Ctrl-C sur le poste :

```bash
ssh ops@144.91.95.11 'fusermount3 -u /home/ops/share-test'
```

À chaque lancement, RMountShield :

1. crée un rootfs temporaire avec `sftp-server` et ses bibliothèques ;
2. démarre le serveur confiné dans une portée systemd limitée à 64 Mio, 50 % d’un CPU et 8 tâches ;
3. lance `sshfs` sur le VPS par SSH.

Il supprime tout à la fin de la connexion, ou à la réception de SIGINT, SIGTERM ou SIGHUP. Après un SIGKILL ou un arrêt brutal, un dossier `/tmp/rmountshield.*` peut rester. Les diagnostics vont sur stderr, préfixés `ssh:` ou `sandbox:`, et débarrassés des caractères de contrôle.

## Sécurité

Le VPS est considéré comme non fiable.

- En `rw`, toute personne ayant accès au montage sur le VPS peut modifier ou supprimer les fichiers partagés. En `ro`, l’écriture est refusée. Prévoir des sauvegardes indépendantes.
- RMountShield refuse un partage qui contient le répertoire personnel, qui se trouve dans `~/.ssh` ou qui contient `/tmp`. En `rw`, il refuse aussi un partage qui contient le binaire RMountShield. Éviter en `rw` tout dossier dont le contenu est exécuté sur l’hôte (scripts, binaires).
- Les bits setuid/setgid sont refusés. La création de liens symboliques ou physiques est refusée. Les sous-montages du partage ne sont pas exposés.
- SSH est lancé sans redirection d’agent, de X11 ou de ports, et sans réutiliser une connexion multiplexée existante.
- Le dossier partagé et les composants de son chemin doivent rester fiables pendant le démarrage.

## Limites

- Le profil seccomp est une liste candidate qui dépend des versions de Linux, glibc et OpenSSH : toutes les opérations SFTP n’ont pas été validées. Relancer `RMountShield --check` après chaque mise à jour. L’exécution reste autorisée, limitée par Landlock à `sftp-server` et au chargeur dynamique.
- Pas de quota disque, pas de limite I/O, et pas de garantie de cohérence pour des bases de données actives sur SSHFS.

## Qualité et CI

Le développement se fait sur `develop` ; `main` ne reçoit que des promotions et chaque fusion y publie une version. Détails dans [CONTRIBUTING.md](CONTRIBUTING.md).

| Étape | Outils |
| --- | --- |
| Linters | rustfmt, clippy (`-D warnings`), super-linter : shellcheck, markdownlint, yamllint, actionlint, hadolint, ruff, editorconfig |
| Commits | Conventional Commits : commitlint sur chaque commit, titre de PR vérifié |
| Licences | REUSE (chaque fichier), cargo-deny (licences, avis RustSec, sources), cohérence des fichiers de licence |
| Tests | unitaires et CLI avec couverture (cargo-llvm-cov → Codecov), fonctionnels (rw, ro, confinement, `--check`, montage sshfs réel), non-régression des failles corrigées |
| SAST et sécurité | CodeQL (Rust, Actions), Semgrep, Gitleaks, Trivy, OpenSSF Scorecard ; actions figées par SHA |
| Dépendances | Dependabot (cargo, Actions, npm, Docker) vers `develop` |
| Release | semantic-release : version, `CHANGELOG.md`, tag `vX.Y.Z`, release GitHub avec binaire et attestation de provenance |
| Distribution | image `ghcr.io/chrishue/rmountshield` signée par attestation, SBOM et analyse Trivy |

Récupérer un binaire publié et vérifier sa provenance :

```bash
# Binaire attaché à la release GitHub
gh release download --repo chrishue/RMountShield --pattern 'RMountShield*'
sha256sum -c RMountShield.sha256
gh attestation verify RMountShield --repo chrishue/RMountShield

# Ou depuis l'image GHCR
gh attestation verify oci://ghcr.io/chrishue/rmountshield:latest --repo chrishue/RMountShield
docker create --name rms ghcr.io/chrishue/rmountshield:latest
docker cp rms:/usr/local/bin/RMountShield . && docker rm rms
```

## Documentation

- [Installation détaillée et diagnostic](docs/installation.md)
- [Fonctionnement : sandbox, flux SFTP, montage SSHFS](docs/fonctionnement.md). Le schéma est modifiable avec [Draw.io](docs/architecture.drawio).
- [Corrections de sécurité et refactorisation](src.update.md)
- [Journal des modifications](CHANGELOG.md), [contribuer](CONTRIBUTING.md), [politique de sécurité](SECURITY.md)

## Licence

RMountShield est distribué sous l’une ou l’autre de ces licences, au choix :

- [Apache License, version 2.0](LICENSE-APACHE)
- [MIT](LICENSE-MIT)

Sauf mention contraire explicite, toute contribution soumise pour inclusion dans RMountShield, au sens de la licence Apache-2.0, est placée sous cette même double licence, sans condition supplémentaire.
