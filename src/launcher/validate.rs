// SPDX-License-Identifier: MIT OR Apache-2.0
//! Validation des arguments du lanceur.

use crate::config::Mode;
use crate::sys::{cstr, R};
use std::{
    env,
    ffi::OsStr,
    fs, io,
    path::{Path, PathBuf},
};

/// Partage local validé.
pub struct LocalShare {
    /// Chemin canonique d'un répertoire.
    pub path: PathBuf,
    pub mode: Mode,
}

impl LocalShare {
    /// Canonicalise le partage et fixe le mode (`rw` si l'utilisateur peut écrire,
    /// `ro` sinon, quand il n'est pas imposé).
    pub fn resolve(share: &OsStr, mode: Option<&OsStr>) -> R<Self> {
        let path = fs::canonicalize(share)?;
        if !path.is_dir() {
            return Err("le partage doit être un répertoire".into());
        }
        let mode = match mode {
            Some(m) => Mode::parse(m)?,
            None => detect_mode(&path)?,
        };
        Ok(LocalShare { path, mode })
    }
}

/// Demande de montage validée.
pub struct Request<'a> {
    pub share: LocalShare,
    /// USER@HÔTE, sans caractère pouvant devenir une option ssh.
    pub host: &'a str,
    /// Point de montage distant, absolu, sans caractère de contrôle.
    pub path: &'a str,
}

impl<'a> Request<'a> {
    pub fn new(share: &OsStr, destination: &'a OsStr, mode: Option<&OsStr>) -> R<Self> {
        let share = LocalShare::resolve(share, mode)?;
        let (host, path) = parse_destination(destination)?;
        Ok(Request { share, host, path })
    }
}

/// Mode par défaut : `rw` si l'utilisateur peut écrire dans le répertoire, `ro` sinon.
fn detect_mode(share: &Path) -> R<Mode> {
    let path = cstr(share)?;
    if unsafe { libc::faccessat(libc::AT_FDCWD, path.as_ptr(), libc::W_OK, libc::AT_EACCESS) } == 0 {
        return Ok(Mode::Rw);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::EACCES | libc::EROFS | libc::EPERM) => Ok(Mode::Ro),
        _ => Err(format!("vérification des droits du partage : {error}").into()),
    }
}

/// Découpe USER@HÔTE:/CHEMIN ; l'utilisateur et l'hôte ne peuvent pas devenir des options.
pub fn parse_destination(destination: &OsStr) -> R<(&str, &str)> {
    const EXPECTED: &str = "destination attendue : USER@HÔTE:/CHEMIN";
    let destination = destination.to_str().ok_or("destination invalide")?;
    let (host, path) = destination.split_once(':').ok_or(EXPECTED)?;
    let (user, hostname) = host.split_once('@').ok_or(EXPECTED)?;
    let safe = |s: &str| {
        !s.is_empty() && !s.starts_with('-') && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    };
    if !safe(user) || !safe(hostname) || !path.starts_with('/') || path.chars().any(char::is_control) {
        return Err("utilisateur, hôte ou chemin distant invalide".into());
    }
    Ok((host, path))
}

/// Refuse un partage qui exposerait au VPS la sandbox elle-même, le répertoire
/// personnel (clés SSH, fichiers d'initialisation du shell) ou, en `rw`, le lanceur.
pub fn check_share(share: &Path, temp: &Path, mode: Mode) -> R<()> {
    let home = env::var_os("HOME").and_then(|h| fs::canonicalize(h).ok());
    check_share_with(share, temp, mode, home.as_deref(), &env::current_exe()?)
}

fn check_share_with(share: &Path, temp: &Path, mode: Mode, home: Option<&Path>, exe: &Path) -> R<()> {
    if temp.starts_with(share) || share.starts_with(temp) {
        return Err("le partage ne doit pas contenir le répertoire temporaire de la sandbox".into());
    }
    if let Some(home) = home {
        if home.starts_with(share) || share.starts_with(home.join(".ssh")) {
            return Err("le partage ne doit contenir ni le répertoire personnel ni ~/.ssh".into());
        }
    }
    if mode == Mode::Rw && exe.starts_with(share) {
        return Err("en rw, le partage ne doit pas contenir le binaire RMountShield".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launcher::process::TempDir;
    use std::os::unix::fs::PermissionsExt;

    fn destination(s: &str) -> R<(String, String)> {
        parse_destination(OsStr::new(s)).map(|(h, p)| (h.to_owned(), p.to_owned()))
    }

    #[test]
    fn destination_valide() {
        let (host, path) = destination("ops@vps-1.example.org:/home/ops/partage test").unwrap();
        assert_eq!(host, "ops@vps-1.example.org");
        assert_eq!(path, "/home/ops/partage test");
    }

    #[test]
    fn destination_refuse_injections_et_formes_invalides() {
        for invalid in [
            "ops@vps",                       // pas de chemin
            "vps:/x",                        // pas d'utilisateur
            "-oProxyCommand=x@vps:/x",       // option ssh
            "ops@-oProxyCommand=x:/x",       // option ssh dans l'hôte
            "ops@vps;id:/x",                 // métacaractère shell
            "ops@vps:relatif",               // chemin relatif
            "ops@vps:/x\n/y",                // caractère de contrôle
            "ops@vps:/x\u{1b}]0;titre\u{7}", // séquence d'échappement
            "@vps:/x",                       // utilisateur vide
        ] {
            assert!(destination(invalid).is_err(), "devrait être refusé : {invalid:?}");
        }
    }

    #[test]
    fn partage_refuse_temp_home_ssh_et_binaire() {
        let home = Path::new("/home/alice");
        let exe = Path::new("/opt/rms/bin/RMountShield");
        let temp = Path::new("/tmp/rmountshield.abc");
        let check = |share: &str, mode| check_share_with(Path::new(share), temp, mode, Some(home), exe);

        assert!(check("/tmp", Mode::Ro).is_err(), "contient le répertoire temporaire");
        assert!(check("/tmp/rmountshield.abc/x", Mode::Ro).is_err(), "dans le répertoire temporaire");
        assert!(check("/home/alice", Mode::Ro).is_err(), "répertoire personnel");
        assert!(check("/home", Mode::Ro).is_err(), "ancêtre du répertoire personnel");
        assert!(check("/home/alice/.ssh", Mode::Ro).is_err(), "~/.ssh");
        assert!(check("/opt/rms", Mode::Rw).is_err(), "binaire en rw");
        assert!(check("/opt/rms", Mode::Ro).is_ok(), "binaire en ro autorisé");
        assert!(check("/home/alice/partage", Mode::Rw).is_ok(), "sous-dossier du répertoire personnel");
    }

    #[test]
    fn mode_detecte_selon_les_droits() {
        let dir = TempDir::new().unwrap();
        assert!(LocalShare::resolve(dir.path().as_os_str(), None).unwrap().mode == Mode::Rw);

        if unsafe { libc::geteuid() } != 0 {
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
            let mode = LocalShare::resolve(dir.path().as_os_str(), None).unwrap().mode;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
            assert!(mode == Mode::Ro);
        }
        let forced = LocalShare::resolve(dir.path().as_os_str(), Some(OsStr::new("ro"))).unwrap();
        assert!(forced.mode == Mode::Ro);
    }

    #[test]
    fn partage_doit_etre_un_repertoire() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("fichier");
        fs::write(&file, "x").unwrap();
        assert!(LocalShare::resolve(file.as_os_str(), None).is_err());
        assert!(LocalShare::resolve(dir.path().join("absent").as_os_str(), None).is_err());
    }
}
