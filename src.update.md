# RMountShield — audit de sécurité et refactorisation de src/main.rs

Nom : IronFS a été renommé RMountShield (binaire, paquet Cargo, dossier apps/RMountShield, /tmp/rmountshield.*).
Date : 2026-11-28
Cible : src/main.rs (+ README.md, docs/fonctionnement.md, docs/installation.md, dist/ reconstruit par build.sh)
Version d'origine : historique git (premier commit `f06f2de`).

Modèle de menace retenu : le VPS (et tout ce qui parle SFTP via le montage) est
non fiable. Il ne doit pas sortir du partage, ni obtenir d'exécution de code sur
l'hôte, ni piloter le terminal local, ni faire tomber le service à volonté.

Légende : [C] critique, [H] haute, [M] moyenne, [B] basse.
"Vérifié" = reproduit sur l'original puis corrigé sur la nouvelle version, avec
un banc local (sftp -D + client SFTP brut en Python).

## 1. VULNÉRABILITÉS CORRIGÉES

### [H] V1 — Bits setuid/setgid posés sur les fichiers de l'hôte (vérifié)

Avant : en rw, `chmod 4755` (SETSTAT) ou une création OPEN avec le mode
04755 produisait un vrai fichier `-rwsr-xr-x` sur l'hôte. Le montage nosuid
ne protège que la vue dans la sandbox, pas le fichier réel. Tout autre
utilisateur local qui l'exécute tourne avec l'UID du propriétaire du partage
(élévation de privilèges entre utilisateurs).
Correction : seccomp, apply_seccomp() —
  chmod/fchmod/fchmodat/fchmodat2 : autorisés si mode & 06000 == 0, sinon EPERM ;
  openat : autorisé sans O_CREAT/O_TMPFILE, ou avec un mode sans 06000, sinon EPERM.
Résultat : « Permission denied » côté client, aucun bit setuid sur l'hôte.

### [H] V2 — Course TOCTOU sur les sources de montage, fd de contrôle inutilisés

Avant : open_trusted_directory() ouvrait rootfs et partage sans lien
symbolique, mais ces fd n'étaient jamais utilisés : les montages se
faisaient ensuite à partir des chemins texte, résolus une seconde fois.
Un lien symbolique inséré entre-temps pouvait détourner le montage. En plus,
le bind puis le remount laissaient une fenêtre où le montage était visible
sans RDONLY/NOEXEC. Le commentaire « clone un montage détaché » ne
correspondait pas au code.
Correction : bind_restricted() — openat2(RESOLVE_NO_SYMLINKS|NO_MAGICLINKS)
puis open_tree(OPEN_TREE_CLONE) sur ce fd, mount_setattr(RDONLY/NOSUID/
NODEV/NOEXEC) sur l'arbre détaché, puis move_mount. Une seule résolution du
chemin, et aucun état intermédiaire non restreint. Les fd sont ouverts après
unshare(CLONE_NEWNS) : c'est requis par open_tree.

### [H] V3 — Injection de séquences d'échappement dans le terminal local (vérifié)

Avant : ssh relaie le stderr distant (sshfs, shell du VPS) directement au
terminal ; le stderr de la sandbox y était aussi relié. Le VPS pouvait
envoyer des séquences ESC/OSC (titre, presse-papiers OSC 52, couleurs,
caractères bidi U+202E pour maquiller l'affichage). Selon le terminal, cela
va du faux message à des primitives plus graves.
Correction : relay_stderr() — stderr de ssh et de la sandbox passent par des
tubes ; les caractères de contrôle et de direction sont retirés, les lignes
sont bornées à 4 Kio (pas de croissance mémoire) et préfixées « ssh: » ou
« sandbox: ». Effet de bord utile : fd 2 n'est plus un tty dans la sandbox
(plus de surface TIOCSTI, même si ioctl est déjà interdit par seccomp).

### [H] V4 — Redirections SSH héritées de ~/.ssh/config

Avant : seuls BatchMode et des délais étaient fixés. Si la configuration de
l'utilisateur active ForwardAgent, ForwardX11, LocalForward/RemoteForward,
LocalCommand ou un ControlMaster partagé pour cet hôte, le VPS obtenait
l'agent SSH (connexion à d'autres serveurs avec les clés de l'utilisateur),
l'affichage X11, des ports, ou une connexion multiplexée existante.
Correction : SSH_OPTIONS — -a -x -e none, ClearAllForwardings=yes,
PermitLocalCommand=no, ControlPath=none, RemoteCommand=none, et « -- »
avant la destination.

### [M] V5 — Partage du répertoire personnel ou du lanceur

Avant : partager $HOME (ou un ancêtre) exposait ~/.ssh/id_* au VPS, même en
ro. En rw, cela permettait une exécution de code persistante sur l'hôte
(~/.bashrc, ~/.ssh/authorized_keys, ~/.config/autostart…). Partager le
dossier de dist/RMountShield en rw permettait de remplacer le lanceur lui-même.
Correction : check_share() refuse un partage qui contient $HOME, qui se
trouve dans ~/.ssh, qui chevauche le répertoire temporaire, ou qui contient
le binaire RMountShield en rw.                                          (vérifié)

### [M] V6 — Déni de service par un simple RENAME SFTP (vérifié)

Avant : le renommage SFTP classique (SSH2_FXP_RENAME) fait appeler link() à
sftp-server. Cet appel absent de la liste seccomp tuait le serveur : un
client pouvait faire tomber le montage à volonté.
Correction : link/linkat → EXDEV. OpenSSH bascule alors sur rename(). Les
liens physiques restent impossibles.

### [M] V7 — Exécution trop large autorisée par Landlock

Avant : EXECUTE accordé sur tout /lib et /lib64 ; execve est autorisé par
seccomp. Un serveur compromis pouvait exécuter tout fichier de ces arbres.
Correction : apply_landlock() — EXECUTE seulement sur sftp-server et
/lib64/ld-linux-x86-64.so.2. Les bibliothèques n'ont besoin que de
READ_FILE (Landlock ne contrôle EXECUTE que pour execve et le chargeur).
La racine entière, minimale et montée en lecture seule, devient lisible.
Cela évite de coder en dur /lib et /lib64, mais un client peut maintenant
lister « / » (dev, etc, lib, lib64, share, usr : rien de sensible).

### [M] V8 — Mode ro : défense en profondeur incomplète

Avant : en ro, seccomp autorisait encore mkdir, unlink, rename, chmod,
truncate, utimes… Seuls -R et le montage RDONLY protégeaient.
Correction : ces appels ne sont ajoutés qu'en rw. En ro, openat refuse
O_CREAT/O_TRUNC/O_TMPFILE.

### [B] V9 — Durcissement des privilèges

- Securebits complets et verrouillés : NOROOT, NO_SETUID_FIXUP,
  KEEP_CAPS_LOCKED, NO_CAP_AMBIENT_RAISE (avant : NOROOT seul).
- PR_SET_PDEATHSIG(SIGKILL) : le serveur meurt si son parent disparaît.
- prctl appelé avec des arguments c_ulong (avant : int passés en variadique
  là où le noyau lit des unsigned long).

### [B] V10 — SIGHUP non géré

Avant : à la fermeture du terminal, RMountShield mourait sans nettoyage
(/tmp/rmountshield.* conservé, processus orphelins). Aussi, eprintln! panique si
stderr est fermé ; avec panic=abort, cela coupait le nettoyage.
Correction : SIGHUP traité comme SIGINT/SIGTERM ; écriture sur stderr sans
panique (writeln! ignoré en cas d'erreur).

### [B] V11 — FIFO sur le disque

Avant : une FIFO dans /tmp/rmountshield.*, avec ouverture non bloquante puis
remise en mode bloquant via fcntl.
Correction : les sorties de ssh sont branchées directement sur la sandbox
(tubes anonymes de std::process). Plus d'objet sur le disque ni de code fcntl.

## 2. REFACTORISATION / SIMPLIFICATION

- Plus de nombres magiques : constantes libc (PR_*, SECBIT_*, MOUNT_ATTR_*,
  RESOLVE_*, SYS_*) et constantes nommées LL_* (Landlock) et SCMP_* (seccomp).
- Une seule table LIMITS sert à la fois aux propriétés systemd-run et à la
  vérification du cgroup : avant, les valeurs étaient dupliquées.
- Assistants communs : cvt() (errno), cstr() (remplace c_string avec unwrap et
  path_to_c_string), owned_fd() (OwnedFd : plus de close() manuel ni de fuite
  de fd sur erreur), prctl(), wait_status() (deux boucles waitpid fusionnées).
- Macro c!("…") pour les littéraux C, sans allocation.
- enum Mode { Ro, Rw } au lieu de chaînes ou booléens mélangés.
- Seccomp : un type RAII (seccomp_release garanti) et une méthode rule()
  pour une liste de noms ; arg_eq/arg_masked remplacent les ArgCmp écrits à la main.
- Suppression d'un fork : la phase --isolated faisait fork → unshare → fork,
  seulement pour supprimer stage, ce que TempDir fait déjà.
- Groups (RAII) : arrêt SIGTERM puis SIGKILL des groupes de processus sur tous
  les chemins de sortie, y compris les erreurs (avant : seulement le chemin nominal).
- Arguments analysés par motif sur args.as_slice().
- prepare_root : dépendances dédupliquées (BTreeSet), et le chargeur doit être présent.
- Le fichier passe de 497 à 690 lignes. Ce n'est pas une baisse : l'original
  tassait plusieurs instructions par ligne, et la nouvelle version ajoute des
  contrôles (V1, V3, V5, V8). Il y a moins de logique dupliquée et moins de code
  unsafe dispersé : chaque appel unsafe est encapsulé dans un assistant.

## 3. TESTS RÉALISÉS (noyau 6.12, Debian 13, libseccomp 2.6.0)

```text
                                    original            nouveau
  ls / get / put / mkdir / rmdir    OK                  OK
  posix-rename                      OK                  OK
  chmod 4755 (rw)                   -rwsr-xr-x hôte     EPERM, fichier intact
  OPEN création mode 04755          setuid créé         EPERM
  RENAME classique (link)           serveur tué         OK, serveur vivant
  écritures en ro                   refusées            refusées
  symlink / hardlink                refusés             refusés
  stderr ESC/OSC/bidi du VPS        transmis tels quels filtrés
  SIGTERM                           nettoyage OK        nettoyage OK
  partage = $HOME, ~/.ssh, /tmp     $HOME accepté       refusés
  build.sh (PIE, RELRO, NX)         OK                  OK
  Non testé : un montage SSHFS de bout en bout avec un vrai VPS.
  À faire avant la mise en service.
```

## 3 bis. CONTRÔLES D'INSTALLATION INTÉGRÉS : RMountShield --check [USER@HÔTE:/CHEMIN]

Ajouté pour vérifier et afficher l'installation depuis le binaire lui-même
(documenté dans docs/installation.md et README.md).

- Poste local : noyau, ABI Landlock, version de libseccomp (et support de
  fchmodat2), user namespaces (essai réel dans un processus jetable), cgroups v2,
  client ssh, portée systemd. Pour la portée, RMountShield se relance en
  --check-scope sous systemd-run et réutilise verify_cgroup() : on vérifie que
  les limites sont réellement appliquées, pas seulement demandées. Ensuite
  viennent sftp-server et ses bibliothèques (prepare_root() réutilisé), puis la
  sandbox complète : la vraie sandbox démarre en ro sur un dossier vide et doit
  répondre SSH_FXP_VERSION à un paquet SSH_FXP_INIT.
- VPS : connexion SSH par clé (mêmes SSH_OPTIONS que le montage), sshfs,
  fusermount3, /dev/fuse, puis le point de montage : existe, accessible en
  écriture, non déjà monté, vide (INFO). Le script distant passe par « sh -c »,
  pour fonctionner quel que soit le shell de connexion. La sortie distante est
  traitée comme non fiable : lecture bornée à 16 Kio, seules des clés connues
  sont lues, et tout est filtré par sanitize() avant affichage.
- Chaque [ÉCHEC] indique la correction à faire. Code de sortie 0 si tout est
  prêt, 1 sinon (utilisable en script).
- Factorisations associées : sanitize(), shell_quote(), scoped_self() et
  sandbox_command() (commande systemd-run unique pour le montage et le
  contrôle), landlock_abi().
- Arguments : tout premier argument commençant par « - » est traité comme une
  option, jamais comme un partage.
- Testé : poste local (tout OK), hôte inexistant (échec SSH clair), faux ssh
  local (point de montage vide, non vide et absent).

## 3 ter. DÉCOUPAGE DE main.rs EN MODULES (lisibilité)

Un module par responsabilité ; le comportement est inchangé (mêmes tests rw/ro,
SFTP brut, lanceur, signaux, --check ; cargo build et clippy sans avertissement).

```text
  src/main.rs              107  arguments (enum Cli), aiguillage, carte du code
  src/config.rs             60  SFTP_SERVER, LOADER, LIMITS, SSH_OPTIONS, Mode
  src/sys.rs                85  c!(), cvt, cstr, owned_fd, prctl, fork,
                                wait_status, sanitize, shell_quote
  src/launcher/            phase 1, hors sandbox
    mod.rs                  78  run() : déroulé du montage, wait_for_end()
    validate.rs             81  Request (share/host/path/mode), check_share
    rootfs.rs               44  racine minimale (ldd)
    process.rs             165  signaux, TempDir, ProcessGroup, relay_stderr,
                                ssh_command, scoped_self, sandbox_command
  src/sandbox/             phase 2, dans la portée systemd
    mod.rs                 115  run(), verify_cgroup, confine_and_exec (ordre
                                des couches documenté en tête)
    mount.rs                79  build_root, open_nofollow, bind_restricted
    privileges.rs           40  drop_all, clear_capability_sets
    landlock.rs             74  abi(), apply() (table des règles en doc)
    seccomp.rs             169  BASE / WRITE, Filter RAII, règles setid, ro, W^X
  src/check.rs             276  RMountShield --check (REMOTE_SCRIPT en constante,
                                contrôles distants en table)
```

Améliorations de lecture faites au passage :

- main : `enum Cli` + `Cli::parse` / `Cli::run` au lieu d'un match qui
  mélangeait l'analyse des arguments et l'exécution.
- Lanceur : `ProcessGroup` (un enfant par groupe, Deref vers Child) remplace
  `Groups(Vec<Child>)` et ses `groups.0[0]` / `groups.0[1]` : on écrit
  maintenant `ssh` et `sandbox`. Les tubes sont nommés `sftp_requests` et
  `sftp_responses`. La boucle d'attente est isolée dans `wait_for_end()`.
- `Request::new` regroupe canonicalisation, mode et destination.
- `sys::fork()` renvoie `Option<pid>` (None dans l'enfant) : les deux fork lisent
  comme un match.
- seccomp : listes `BASE` et `WRITE` en constantes ; règles regroupées en
  fonctions nommées (allow_permissions_without_setid, allow_read_only_open,
  forbid_write_and_execute) ; constantes `CMP_*` et `RULE_*` nommées.
- Les commentaires de doc des modules donnent les tables clés : montages et
  attributs, règles Landlock, ordre du confinement.
- Total de 1 373 lignes contre 943 pour le fichier unique : en-têtes de modules,
  imports et documentation. La logique est la même.

## 4. RISQUES RÉSIDUELS / RECOMMANDATIONS (non appliqués)

- execve reste autorisé par seccomp : il est nécessaire au lancement. Landlock
  le limite à sftp-server et au chargeur ; ré-exécuter sftp-server n'apporte
  rien de plus, puisque Landlock, le montage et seccomp sont hérités.
- W^X est vérifié appel par appel : mmap RW puis mprotect RX reste possible.
  Il faudrait un second filtre après l'initialisation, impossible sans modifier
  sftp-server.
- Landlock ABI 5/6 (IOCTL_DEV, scopes signal/socket abstraite) non utilisés :
  déjà couverts par seccomp et les namespaces.
- En rw, le VPS peut toujours écrire des scripts ou exécutables dans le partage.
  Ne pas partager en rw un dossier dont le contenu est exécuté sur l'hôte.
- Un /tmp monté noexec sur l'hôte empêcherait le lancement : le rootfs vit dans
  /tmp et le drapeau est verrouillé dans le userns.
- sshfs « -o slave » est un alias obsolète de « -o passive » ; garder slave pour
  les vieux sshfs, ou passer à passive si le VPS est récent.
- Fichiers devenus inutiles, non supprimés faute de git (à confirmer) :
  prepare-rootfs.sh (doublon de prepare_root) et le dossier rootfs/ (ancienne
  racine générée).
- [Fait] docs/architecture.drawio(.svg) : « FIFO privée » remplacée par
  « Tube anonyme », et le nom par RMountShield.

## 5. Dépôt, CI et release

- Branches : `develop` (intégration, squash) et `main` (versions publiées, merge commit), protégées par des rulesets (`scripts/github/configure-repo.sh`).
- CI (`.github/workflows/ci.yml`) : rustfmt, clippy `-D warnings`, MSRV 1.75, super-linter (shellcheck, markdownlint, yamllint, actionlint, hadolint, ruff, editorconfig), commitlint et titre de PR, REUSE et cargo-deny, build durci, tests unitaires avec couverture Codecov, tests fonctionnels (dont montage sshfs réel) et de non-régression.
- Sécurité (`security.yml`, `scorecard.yml`) : CodeQL (Rust, Actions), Semgrep, Gitleaks, Trivy, OpenSSF Scorecard ; toutes les actions figées par SHA.
- Release (`release.yml`, `publish.yml`, `promote.yml`) : semantic-release met à jour `CHANGELOG.md`, `Cargo.toml` et l'année de copyright des licences, crée le tag et la release (binaire et attestation), publie l'image sur ghcr.io, puis reporte `main` sur `develop`.
- Tests : 24 tests unitaires, 8 tests de CLI, 5 scénarios fonctionnels et 3 de non-régression (V1, V3, V6). Un test de mutation a vérifié que le retour de V1 fait échouer la suite.
- Nouvelle commande `--serve PARTAGE [ro|rw]` (serveur confiné sur stdin/stdout), qui remplace `prepare-rootfs.sh`.
