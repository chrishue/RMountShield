# Fonctionnement d’RMountShield

RMountShield présente un répertoire de l’hôte local à un utilisateur connecté sur une machine distante. La machine distante porte le montage FUSE : le serveur SFTP s’exécute localement, tandis que le client SSHFS s’exécute sur la machine distante. SSH transporte le protocole SFTP entre les deux.

![Architecture générale](architecture.drawio.svg)

## Mise en place

0. Une fois, `RMountShield --check USER@HOTE:/POINT_DE_MONTAGE` vérifie les prérequis des deux machines (voir [installation](installation.md)).
1. L’utilisateur lance `RMountShield DOSSIER USER@HOTE:/POINT_DE_MONTAGE [ro|rw]`. Le point de montage doit déjà exister sur la machine distante. Si le mode est omis, RMountShield vérifie si l’utilisateur local peut écrire dans le répertoire et choisit `rw` ou `ro` en conséquence.
2. RMountShield crée un répertoire temporaire privé sous `/tmp/rmountshield.*`. Il y construit une racine minimale à partir de `/usr/lib/openssh/sftp-server` et de ses bibliothèques, ainsi qu’un répertoire de montage temporaire.
3. Il démarre le serveur SFTP dans une portée systemd utilisateur avec des limites cgroup v2 : mémoire maximale de 64 Mio, seuil haut de 48 Mio, pas de swap, 50 % d’un CPU et huit processus au maximum. Le serveur a aussi des limites de descripteurs et de taille des fichiers core.
4. Une connexion SSH sortante lance `sshfs :/share POINT_DE_MONTAGE -o slave -f` sur la machine distante. En mode `ro`, l’option `ro` est ajoutée. SSHFS utilise FUSE et reste au premier plan ; il ne lance pas sa propre connexion SSH dans ce mode.
5. La commande reste active tant que le transfert fonctionne. Le démontage distant termine normalement les flux ; RMountShield arrête les processus et supprime les fichiers temporaires. Il tente également ce nettoyage à la réception de SIGINT ou SIGTERM.

## Flux SFTP

Il ne faut pas confondre les deux directions :

- **Requêtes** : l’application distante accède au montage FUSE → SSHFS émet des requêtes SFTP sur sa sortie standard → SSH les transporte jusqu’à l’hôte local → un tube anonyme les transmet à l’entrée standard de `sftp-server`.
- **Réponses** : `sftp-server` écrit ses réponses SFTP sur sa sortie standard → un tube anonyme les transmet à l’entrée standard du client SSH local → SSH les transporte jusqu’à l’entrée standard de SSHFS.

Le serveur SFTP ne contacte pas directement le réseau. SSH tourne sur l’hôte local, hors de la sandbox, et lance SSHFS à distance avec l’identité et les clés SSH de l’utilisateur local, sans redirection d’agent, X11 ou ports, sans commande locale et sans réutiliser une connexion multiplexée existante. Les deux flux SFTP passent par des tubes anonymes, sans fichier sur le disque. Les diagnostics de SSH (donc du VPS) et de la sandbox sont relayés sur stderr après suppression des caractères de contrôle, pour qu’aucune séquence d’échappement n’atteigne le terminal local.

## Sandbox native Linux

RMountShield utilise une **sandbox de processus native Linux**, sans conteneur Podman, et partage le noyau de l’hôte. Les couches en place sont :

- **Namespaces** utilisateur, montage, réseau, IPC, UTS, PID et cgroup. L’UID/GID de l’appelant est mappé dans le namespace utilisateur ; la sandbox réseau n’a pas de connexion réseau configurée.
- **Système de fichiers isolé** : une racine temporaire est montée en lecture seule, le répertoire local est monté sous `/share`, puis `pivot_root` remplace la racine visible. Chaque montage est cloné détaché (`open_tree`), restreint (`mount_setattr`) puis attaché (`move_mount`) : il n’est jamais visible sans ses restrictions, et sa source est résolue une seule fois sans lien symbolique. Le montage du partage est non récursif et porte `nosuid`, `nodev` et `noexec` ; ses sous-montages ne sont donc pas inclus. Un `/dev/null` est également monté.
- **Privilèges** : `no_new_privs` est activé, les capabilities sont supprimées et les securebits verrouillés avant le lancement du serveur, qui est tué si son parent disparaît, et seuls stdin, stdout et stderr sont conservés.
- **Landlock** limite les accès : la racine minimale est lisible, seuls `sftp-server` et le chargeur dynamique sont exécutables, et les accès d’écriture au partage ne sont accordés qu’en mode `rw`.
- **Seccomp** filtre les appels système par liste d’autorisation. La création de sockets est refusée et les mappings simultanément inscriptibles et exécutables sont interdits. Les bits setuid/setgid sont refusés (`EPERM`) à la création comme au `chmod`, pour qu’un fichier déposé par le VPS ne devienne pas un exécutable privilégié sur l’hôte. En `ro`, les appels d’écriture sont absents du filtre. Les options SFTP interdisent aussi les requêtes de création de liens symboliques et physiques ; `link()` renvoie `EXDEV`, ce qui fait basculer le renommage SFTP classique sur `rename()`.
- **Cgroups v2** limitent les ressources utilisées par la portée systemd qui exécute la sandbox. La connexion SSH locale est un processus séparé, en dehors de cette portée.

Le mode `ro` ajoute le refus des opérations d’écriture dans `sftp-server` et monte également le partage en lecture seule côté serveur et côté SSHFS distant. En `rw`, les permissions effectives de l’utilisateur local continuent de s’appliquer ; toute personne ayant accès en écriture au montage distant peut modifier ou supprimer les fichiers accessibles.

## Frontières et limites

La sandbox et son profil seccomp sont expérimentaux et non audités. L’exécution reste autorisée, limitée par Landlock au serveur et au chargeur ; aucun second filtre n’est installé après l’initialisation d’OpenSSH. Les contrôles supposent que les composants du chemin local ne sont pas modifiés par un acteur hostile pendant le démarrage. Les fichiers partagés restent exposés au VPS selon le mode choisi ; prévoir des sauvegardes indépendantes.

Les opérations SFTP, ACL, métadonnées, comportements de panne et compatibilités après mise à jour ne sont pas tous validés. SSHFS ne doit pas être supposé offrir les garanties nécessaires aux bases de données actives. Il n’y a pas de quota disque ni de limitation I/O. Après une coupure, un montage FUSE distant peut subsister ou bloquer des accès : vérifier le montage et le démonter sur la machine distante avant de relancer. Après SIGKILL ou une panne de l’hôte, les fichiers temporaires peuvent nécessiter un nettoyage manuel.
