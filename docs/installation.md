# Installation d’RMountShield

RMountShield s’installe sur deux machines aux rôles bien distincts :

| Machine | Rôle | Ce qui y tourne |
| --- | --- | --- |
| **Poste local** (côté client) | possède les fichiers, lance la commande | `RMountShield`, le client `ssh`, `sftp-server` confiné |
| **Serveur distant** (VPS, côté serveur) | voit les fichiers dans un dossier monté | `sshd`, `sshfs`, FUSE |

Attention au sens : le poste local est client SSH mais serveur SFTP. Le VPS est serveur SSH mais client SFTP, puisque c’est `sshfs` qui envoie les requêtes. Rien n’est à ouvrir en entrée sur le poste local : la connexion part toujours du poste local vers le VPS.

Toutes les vérifications ci-dessous sont faites par le binaire lui-même :

```bash
RMountShield --check                               # poste local seulement
RMountShield --check USER@HÔTE:/POINT_DE_MONTAGE   # poste local + serveur distant
```

---

## 1. Poste local (côté client)

### Prérequis système

| Élément | Minimum | Pourquoi |
| --- | --- | --- |
| Linux x86_64 | noyau **6.2** | Landlock ABI 3, nouvelle API de montage |
| Landlock | activé dans `lsm=` | restriction des chemins |
| User namespaces non privilégiés | autorisés | sandbox sans root |
| cgroups v2 + session `systemd --user` | contrôleurs `memory`, `cpu`, `pids` délégués | limites mémoire, CPU et processus |
| libseccomp | **2.5.5** | filtre d’appels système (connaît `fchmodat2`) |
| OpenSSH | `ssh` et `sftp-server` | transport et serveur SFTP |

### Paquets (Debian 13, Ubuntu 24.04 et dérivées)

```bash
sudo apt install build-essential pkg-config libseccomp-dev \
                 openssh-client openssh-sftp-server
# Rust 1.75 ou plus récent : paquets cargo/rustc, ou rustup
sudo apt install cargo rustc
```

### Réglages selon la distribution

- **User namespaces refusés** (`[ÉCHEC] user namespaces`) :

  ```bash
  sudo sysctl -w kernel.unprivileged_userns_clone=1                 # Debian ancien
  ```

- **Ubuntu 23.10+ (AppArmor)** : `unshare` réussit, mais les droits sont retirés ensuite. Dans ce cas, le contrôle `sandbox complète` échoue. Autoriser les user namespaces pour le seul binaire RMountShield, ce qui est préférable à une désactivation globale :

  ```bash
  sudo tee /etc/apparmor.d/rmountshield <<EOF
  abi <abi/4.0>,
  include <tunables/global>
  profile rmountshield $HOME/.local/bin/RMountShield flags=(unconfined) {
    userns,
  }
  EOF
  sudo apparmor_parser -r /etc/apparmor.d/rmountshield
  ```

  À défaut, réglage global : `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`.
- **Landlock désactivé** (`[ÉCHEC] Landlock : désactivé`) : ajouter `landlock` en tête du paramètre `lsm=` du noyau, par exemple `lsm=landlock,lockdown,yama,apparmor,bpf` dans `GRUB_CMDLINE_LINUX`, puis `sudo update-grub` et redémarrer.
- **Limites cgroup non appliquées** (`[ÉCHEC] portée systemd --user et limites`) : la session doit être ouverte via systemd-logind (pas seulement `su`), et les contrôleurs doivent être délégués :

  ```bash
  sudo mkdir -p /etc/systemd/system/user@.service.d
  printf '[Service]\nDelegate=cpu cpuset io memory pids\n' | \
    sudo tee /etc/systemd/system/user@.service.d/delegate.conf
  sudo systemctl daemon-reload   # puis se reconnecter
  ```

- `/tmp` ne doit pas être monté `noexec` : la racine temporaire de la sandbox y est créée.

### Construction et installation du binaire

```bash
bash apps/RMountShield/build.sh                      # compile, vérifie PIE/RELRO/NX, écrit dist/
install -Dm 0755 apps/RMountShield/dist/RMountShield ~/.local/bin/RMountShield
sha256sum ~/.local/bin/RMountShield; cat apps/RMountShield/dist/RMountShield.sha256
```

Ne jamais placer le binaire dans un dossier partagé en `rw` : RMountShield le refuse.

### Clé SSH dédiée (recommandé)

RMountShield se connecte en `BatchMode` : aucune saisie n’est possible, il faut donc une clé utilisable sans phrase de passe (ou chargée dans l’agent local). L’agent n’est jamais transmis au VPS. Une clé dédiée limite l’impact si le VPS est compromis :

```bash
ssh-keygen -t ed25519 -f ~/.ssh/rmountshield -C rmountshield
cat >> ~/.ssh/config <<'EOF'
Host vps-rmountshield
    HostName 144.91.95.11
    User ops
    IdentityFile ~/.ssh/rmountshield
    IdentitiesOnly yes
EOF
ssh-copy-id -i ~/.ssh/rmountshield.pub vps-rmountshield
ssh vps-rmountshield true      # première connexion : accepter la clé d’hôte (known_hosts)
```

La destination peut ensuite s’écrire `ops@vps-rmountshield:/home/ops/share-test`.

### Contrôle du poste local

```bash
RMountShield --check
```

Exemple sur une machine prête :

```text
RMountShield 0.1.0 — contrôle de l'installation

Poste local (lanceur RMountShield, client ssh, serveur SFTP confiné)
  [OK]     système : Linux 6.12.117+deb13-amd64 x86_64
  [OK]     Landlock : ABI 6
  [OK]     seccomp : libseccomp 2.6.0
  [OK]     user namespaces
  [OK]     cgroups v2
  [OK]     client ssh : OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.9 29 Sep 2026
  [OK]     portée systemd --user et limites : mémoire 64 Mio, CPU 50 %, 8 tâches, sans swap
  [OK]     sftp-server et bibliothèques : /usr/lib/openssh/sftp-server
  [OK]     sandbox complète : sftp-server confiné répond, protocole SFTP v3
```

Le dernier contrôle démarre la vraie sandbox en lecture seule sur un dossier vide, et vérifie la réponse de `sftp-server` à une ouverture de session SFTP. Il valide donc ensemble les namespaces, les montages, Landlock, seccomp et les limites cgroup. Il n’est lancé que si tous les contrôles précédents réussissent.

---

## 2. Serveur distant (côté serveur, VPS)

### Paquets

```bash
sudo apt install sshfs fuse3          # Debian / Ubuntu
sudo dnf install fuse-sshfs fuse3     # Fedora / RHEL
```

`sshd` doit accepter l’authentification par clé pour l’utilisateur choisi. Ni compte root, ni port supplémentaire, ni `allow_other` ne sont nécessaires.

### FUSE et point de montage

```bash
ls -l /dev/fuse              # crw-rw-rw- attendu ; sinon : sudo modprobe fuse
mkdir -p ~/share-test        # le point de montage doit exister et appartenir à l’utilisateur
```

Le point de montage peut être non vide : son contenu est alors masqué pendant le montage (signalé en `[INFO]`).

### Contrôle du serveur distant

Depuis le poste local :

```bash
RMountShield --check ops@vps-rmountshield:/home/ops/share-test
```

```text
Serveur distant (sshd, sshfs, FUSE)
  [OK]     connexion SSH par clé vers ops@vps-rmountshield
  [OK]     sshfs installé
  [OK]     fusermount3 installé
  [OK]     /dev/fuse utilisable
  [OK]     point de montage /home/ops/share-test
  [OK]     point de montage accessible en écriture
  [OK]     point de montage libre
  [INFO]   version sshfs : SSHFS version 3.7.3

Résultat : prêt.
```

Le contrôle passe par la même connexion SSH que le montage, avec les mêmes options : ni redirection, ni multiplexage. La sortie du VPS est considérée comme non fiable : seules des clés attendues sont lues, et tous les caractères de contrôle sont retirés avant affichage.

---

## 3. Diagnostic des échecs

| Message `[ÉCHEC]` | Action |
| --- | --- |
| `Landlock : ABI n ; 3 minimum` | mettre à jour le noyau (6.2+) |
| `user namespaces : refusés` | voir les sysctl ci-dessus |
| `portée systemd --user et limites` | session logind active, délégation des contrôleurs |
| `seccomp : … ne connaît pas fchmodat2` | mettre à jour libseccomp (2.5.5+) puis recompiler |
| `sftp-server et bibliothèques` | `sudo apt install openssh-sftp-server` |
| `sandbox complète : aucune réponse SFTP` | lire les lignes `sandbox:` affichées ; sous Ubuntu, voir AppArmor |
| `connexion SSH par clé` | `ssh USER@HÔTE true` doit réussir sans saisie ; vérifier la clé et `known_hosts` |
| `sshfs installé` / `fusermount3 installé` | installer `sshfs` / `fuse3` sur le VPS |
| `/dev/fuse utilisable` | `sudo modprobe fuse` ; sur un conteneur LXC/OpenVZ, activer FUSE côté hyperviseur |
| `point de montage …` | `mkdir -p CHEMIN` en tant qu’utilisateur SSH |
| `point de montage libre` | `fusermount3 -u CHEMIN` (montage précédent resté actif) |

Code de sortie de `--check` : `0` si tout est prêt, `1` si au moins un contrôle échoue. Il est donc utilisable dans un script.

## 4. Après une mise à jour

Relancer `RMountShield --check` après toute mise à jour du noyau, de glibc, d’OpenSSH ou de libseccomp. Le profil seccomp est une liste candidate : le contrôle `sandbox complète` valide le démarrage et l’ouverture de session SFTP, pas chaque opération SFTP.

## 5. Désinstallation

```bash
rm ~/.local/bin/RMountShield
rm -rf /tmp/rmountshield.*                # reste seulement après un arrêt brutal (SIGKILL, coupure)
# VPS : fusermount3 -u CHEMIN si un montage est resté actif
```
