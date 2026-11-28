// SPDX-License-Identifier: MIT OR Apache-2.0
//! RMountShield --check [USER@HÔTE:/CHEMIN] : contrôle et affiche l'installation.
//!
//! Chaque contrôle renvoie `Ok(détail)` ou `Err(correction à faire)`. Le code de
//! sortie vaut 0 si tout est prêt, 1 sinon.

use crate::config::{Mode, LIMITS_SUMMARY, SFTP_SERVER};
use crate::launcher::process::{relay_stderr, sandbox_command, scoped_self, ssh_command, ProcessGroup, TempDir};
use crate::launcher::{rootfs, validate::parse_destination};
use crate::sandbox::{landlock, seccomp};
use crate::sys::{cvt, fork, sanitize, shell_quote, wait_status, R};
use libc::c_char;
use std::{
    collections::BTreeMap,
    ffi::{CStr, OsStr},
    fs,
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
};

pub fn run(destination: Option<&OsStr>) -> R<i32> {
    let mut report = Report { failures: 0 };
    println!("RMountShield {} — contrôle de l'installation", env!("CARGO_PKG_VERSION"));

    report.section("Poste local (lanceur RMountShield, client ssh, serveur SFTP confiné)");
    report.check("système", kernel());
    report.check("Landlock", landlock_abi());
    report.check("seccomp", libseccomp());
    report.check("user namespaces", user_namespaces());
    report.check("cgroups v2", cgroup_v2());
    report.check("client ssh", ssh_client());
    report.check("portée systemd --user et limites", systemd_scope());
    let temp = TempDir::new()?;
    report.check(
        "sftp-server et bibliothèques",
        rootfs::prepare(&temp.path().join("rootfs")).map(|()| SFTP_SERVER.to_owned()),
    );
    if report.failures == 0 {
        report.check("sandbox complète", sandbox_handshake(temp.path()));
    } else {
        report.info("sandbox complète", "non testée tant que les contrôles précédents échouent");
    }

    report.section("Serveur distant (sshd, sshfs, FUSE)");
    match destination {
        Some(destination) => {
            if let Err(e) = remote(&mut report, destination) {
                report.check("destination", Err(e));
            }
        }
        None => report.info("non contrôlé", "ajouter USER@HÔTE:/CHEMIN à --check"),
    }

    println!();
    if report.failures == 0 {
        println!("Résultat : prêt.");
        Ok(0)
    } else {
        println!("Résultat : {} contrôle(s) en échec.", report.failures);
        Ok(1)
    }
}

/// Affiche chaque contrôle sur stdout et compte les échecs.
struct Report {
    failures: u32,
}

impl Report {
    fn section(&self, title: &str) {
        println!("\n{title}");
    }

    fn check(&mut self, label: &str, result: R<String>) {
        match result {
            Ok(detail) if detail.is_empty() => println!("  [OK]     {label}"),
            Ok(detail) => println!("  [OK]     {label} : {detail}"),
            Err(e) => {
                self.failures += 1;
                println!("  [ÉCHEC]  {label} : {e}");
            }
        }
    }

    fn info(&self, label: &str, detail: &str) {
        println!("  [INFO]   {label} : {detail}");
    }
}

// ───────────────────────────── Poste local ─────────────────────────────

fn kernel() -> R<String> {
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    cvt(unsafe { libc::uname(&mut uts) })?;
    let field = |f: &[c_char]| unsafe { CStr::from_ptr(f.as_ptr()) }.to_string_lossy().into_owned();
    Ok(format!("{} {} {}", field(&uts.sysname), field(&uts.release), field(&uts.machine)))
}

fn landlock_abi() -> R<String> {
    match landlock::abi() {
        Ok(abi) if abi >= 3 => Ok(format!("ABI {abi}")),
        Ok(abi) => Err(format!("ABI {abi} ; 3 minimum (noyau 6.2+)").into()),
        Err(e) if e.raw_os_error() == Some(libc::EOPNOTSUPP) => {
            Err("désactivé : ajouter landlock au paramètre lsm= du noyau".into())
        }
        Err(e) => Err(e.into()),
    }
}

fn libseccomp() -> R<String> {
    let v = seccomp::version();
    let version = format!("libseccomp {}.{}.{}", v.major, v.minor, v.micro);
    if !seccomp::knows_fchmodat2() {
        return Err(format!("{version} ne connaît pas fchmodat2 ; 2.5.5 minimum").into());
    }
    Ok(version)
}

/// Essai réel dans un processus jetable : sysctl ou AppArmor peuvent les interdire.
fn user_namespaces() -> R<String> {
    match fork()? {
        None => {
            let ok = unsafe { libc::unshare(libc::CLONE_NEWUSER) } == 0;
            unsafe { libc::_exit(if ok { 0 } else { 1 }) }
        }
        Some(child) if wait_status(child)? == 0 => Ok(String::new()),
        Some(_) => Err(concat!(
            "refusés : vérifier kernel.unprivileged_userns_clone=1 ",
            "et kernel.apparmor_restrict_unprivileged_userns=0"
        )
        .into()),
    }
}

fn cgroup_v2() -> R<String> {
    fs::metadata("/sys/fs/cgroup/cgroup.controllers").map_err(|_| "cgroups v2 unifiés requis")?;
    Ok(String::new())
}

fn ssh_client() -> R<String> {
    let output = Command::new("ssh").arg("-V").output().map_err(|e| format!("ssh introuvable : {e}"))?;
    Ok(sanitize(&output.stderr).trim().to_owned())
}

/// Relance RMountShield --check-scope dans la même portée que la sandbox : les limites
/// demandées à systemd doivent être réellement appliquées par le cgroup.
fn systemd_scope() -> R<String> {
    let output = scoped_self(&[OsStr::new("--check-scope")])?
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("systemd-run introuvable : {e}"))?;
    if !output.status.success() {
        let reason = sanitize(&output.stderr);
        return Err(format!(
            "{} ; session systemd --user active et contrôleurs memory, cpu, pids délégués requis",
            reason.trim()
        )
        .into());
    }
    Ok(LIMITS_SUMMARY.into())
}

/// Démarre la vraie sandbox (ro, dossier vide) et attend la réponse VERSION à un
/// paquet SFTP INIT : valide ensemble namespaces, montages, Landlock et seccomp.
fn sandbox_handshake(temp: &Path) -> R<String> {
    const SSH_FXP_INIT_V3: [u8; 9] = [0, 0, 0, 5, 1, 0, 0, 0, 3]; // longueur 5, type 1, version 3
    const SSH_FXP_VERSION: u8 = 2;

    let (root, share, stage) = (temp.join("rootfs"), temp.join("probe"), temp.join("stage"));
    fs::create_dir(&share)?;
    fs::create_dir(&stage)?;
    let mut sandbox = ProcessGroup::spawn(
        sandbox_command(&root, &share, Mode::Ro, &stage)?
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )?;

    let mut stdin = sandbox.stdin.take().ok_or("flux sandbox")?;
    stdin.write_all(&SSH_FXP_INIT_V3)?;
    // Lire avant de fermer l'entrée : sftp-server quitte sur EOF sans vider sa sortie.
    let mut reply = [0u8; 9];
    let read = sandbox.stdout.take().ok_or("flux sandbox")?.read_exact(&mut reply);
    drop(stdin);
    let status = sandbox.wait()?;

    let mut errors = Vec::new();
    if let Some(stderr) = sandbox.stderr.take() {
        let _ = stderr.take(4096).read_to_end(&mut errors);
    }
    match read {
        Ok(()) if reply[4] == SSH_FXP_VERSION => {
            let version = u32::from_be_bytes([reply[5], reply[6], reply[7], reply[8]]);
            Ok(format!("sftp-server confiné répond, protocole SFTP v{version}"))
        }
        _ => Err(format!("aucune réponse SFTP ({status}) {}", sanitize(&errors).trim()).into()),
    }
}

// ───────────────────────────── Serveur distant ─────────────────────────────

/// Script POSIX exécuté sur le VPS ; `$p` est le point de montage. Chaque test
/// affiche `clé=ok` ou `clé=ko`.
const REMOTE_SCRIPT: &str = r#"
t() { if eval "$2" >/dev/null 2>&1; then echo "$1=ok"; else echo "$1=ko"; fi; }
t sshfs 'command -v sshfs'
t fusermount 'command -v fusermount3 || command -v fusermount'
t fuse '[ -c /dev/fuse ] && [ -r /dev/fuse ] && [ -w /dev/fuse ]'
t dir '[ -d "$p" ]'
t write '[ -w "$p" ]'
t free '! mountpoint -q "$p"'
t empty '[ -z "$(ls -A "$p")" ]'
echo "version=$(sshfs --version 2>&1 | grep -i sshfs | head -n 1)"
"#;

/// Contrôles sur le VPS, par une connexion SSH identique à celle du montage.
fn remote(report: &mut Report, destination: &OsStr) -> R<()> {
    let (host, path) = parse_destination(destination)?;
    let (status, values) = run_remote_script(host, path)?;
    let value = |key: &str| values.get(key).map(String::as_str);

    let connected = status.success() && value("sshfs").is_some();
    report.check(
        &format!("connexion SSH par clé vers {host}"),
        if connected {
            Ok(String::new())
        } else {
            Err(format!("échec ({status}) : tester « ssh {host} true », la clé et known_hosts").into())
        },
    );
    if !connected {
        return Ok(());
    }

    let quoted = shell_quote(path);
    // (clé du script, libellé, correction)
    let checks = [
        ("sshfs", "sshfs installé".to_owned(), "installer le paquet sshfs".to_owned()),
        ("fusermount", "fusermount3 installé".to_owned(), "installer le paquet fuse3".to_owned()),
        (
            "fuse",
            "/dev/fuse utilisable".to_owned(),
            "charger le module fuse (modprobe fuse) et vérifier les droits de /dev/fuse".to_owned(),
        ),
        ("dir", format!("point de montage {path}"), format!("absent : mkdir -p {quoted}")),
        (
            "write",
            "point de montage accessible en écriture".to_owned(),
            "le dossier doit appartenir à l'utilisateur SSH".to_owned(),
        ),
        ("free", "point de montage libre".to_owned(), format!("déjà monté : fusermount3 -u {quoted}")),
    ];
    for (key, label, fix) in checks {
        report.check(&label, if value(key) == Some("ok") { Ok(String::new()) } else { Err(fix.into()) });
    }

    if let Some(version) = value("version").filter(|v| !v.is_empty()) {
        report.info("version sshfs", version);
    }
    if value("dir") == Some("ok") && value("empty") == Some("ko") {
        report.info("point de montage", "non vide : son contenu sera masqué pendant le montage");
    }
    Ok(())
}

/// Exécute REMOTE_SCRIPT via `sh -c` (quel que soit le shell de connexion) et
/// renvoie les paires clé=valeur. La sortie distante est non fiable : lecture
/// bornée à 16 Kio, et chaque ligne passe par sanitize().
fn run_remote_script(host: &str, path: &str) -> R<(std::process::ExitStatus, BTreeMap<String, String>)> {
    let mut child = ssh_command(host, &format!("sh -c {}", shell_quote(&remote_script(path))))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let relay = relay_stderr(child.stderr.take().ok_or("flux ssh")?, "ssh");
    let mut output = Vec::new();
    child.stdout.take().ok_or("flux ssh")?.take(16 * 1024).read_to_end(&mut output)?;
    let status = child.wait()?;
    let _ = relay.join(); // messages ssh affichés avant le rapport

    Ok((status, parse_key_values(&output)))
}

/// Script distant complet, avec le point de montage cité pour le shell.
fn remote_script(path: &str) -> String {
    format!("p={}\n{REMOTE_SCRIPT}", shell_quote(path))
}

/// Lignes `clé=valeur` d'une sortie non fiable, filtrées par sanitize().
fn parse_key_values(output: &[u8]) -> BTreeMap<String, String> {
    output
        .split(|&b| b == b'\n')
        .filter_map(|line| {
            let line = sanitize(line);
            line.split_once('=').map(|(k, v)| (k.to_owned(), v.trim().to_owned()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rapport_compte_les_echecs() {
        let mut report = Report { failures: 0 };
        report.check("ok", Ok(String::new()));
        report.check("détail", Ok("x".into()));
        report.check("échec", Err("corriger".into()));
        report.info("info", "sans effet");
        assert_eq!(report.failures, 1);
    }

    #[test]
    fn analyse_sortie_distante_hostile() {
        let output = b"sshfs=ok\n\x1b]0;pirate\x07fuse=ko\nsans-egal\nversion=SSHFS \x1b[31m3.7\r\n";
        let values = parse_key_values(output);
        assert_eq!(values.get("sshfs").map(String::as_str), Some("ok"));
        assert_eq!(values.get("]0;piratefuse").map(String::as_str), Some("ko"));
        assert_eq!(values.get("version").map(String::as_str), Some("SSHFS [31m3.7"));
        assert!(!values.contains_key("sans-egal"));
        assert!(values.values().chain(values.keys()).all(|s| !s.chars().any(char::is_control)));
    }

    #[test]
    fn script_distant_execute_localement() {
        let dir = TempDir::new().unwrap();
        let mount_point = dir.path().join("point d'montage");
        fs::create_dir(&mount_point).unwrap();
        let run = |path: &Path| {
            let output = Command::new("sh").arg("-c").arg(remote_script(path.to_str().unwrap())).output().unwrap();
            parse_key_values(&output.stdout)
        };

        let values = run(&mount_point);
        for (key, expected) in [("dir", "ok"), ("write", "ok"), ("free", "ok"), ("empty", "ok")] {
            assert_eq!(values.get(key).map(String::as_str), Some(expected), "clé {key}");
        }
        fs::write(mount_point.join("f"), "x").unwrap();
        assert_eq!(run(&mount_point).get("empty").map(String::as_str), Some("ko"));
        assert_eq!(run(&dir.path().join("absent")).get("dir").map(String::as_str), Some("ko"));
    }
}
