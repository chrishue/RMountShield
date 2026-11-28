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

/// Demande de montage validée.
pub struct Request<'a> {
    /// Partage local, chemin canonique.
    pub share: PathBuf,
    /// USER@HÔTE, sans caractère pouvant devenir une option ssh.
    pub host: &'a str,
    /// Point de montage distant, absolu, sans caractère de contrôle.
    pub path: &'a str,
    pub mode: Mode,
}

impl<'a> Request<'a> {
    pub fn new(share: &OsStr, destination: &'a OsStr, mode: Option<&OsStr>) -> R<Self> {
        let share = fs::canonicalize(share)?;
        if !share.is_dir() {
            return Err("le partage doit être un répertoire".into());
        }
        let mode = match mode {
            Some(m) => Mode::parse(m)?,
            None => detect_mode(&share)?,
        };
        let (host, path) = parse_destination(destination)?;
        Ok(Request { share, host, path, mode })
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
    if temp.starts_with(share) || share.starts_with(temp) {
        return Err("le partage ne doit pas contenir le répertoire temporaire de la sandbox".into());
    }
    if let Some(home) = env::var_os("HOME").and_then(|h| fs::canonicalize(h).ok()) {
        if home.starts_with(share) || share.starts_with(home.join(".ssh")) {
            return Err("le partage ne doit contenir ni le répertoire personnel ni ~/.ssh".into());
        }
    }
    if mode == Mode::Rw && env::current_exe()?.starts_with(share) {
        return Err("en rw, le partage ne doit pas contenir le binaire RMountShield".into());
    }
    Ok(())
}
