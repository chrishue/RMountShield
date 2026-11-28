// SPDX-License-Identifier: MIT OR Apache-2.0
//! Assistants bas niveau : appels système, descripteurs, processus, texte non fiable.

use libc::{c_int, c_ulong};
use std::{
    error::Error,
    ffi::{CString, OsStr},
    io,
    os::{
        fd::{FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
};

pub type R<T> = Result<T, Box<dyn Error>>;

/// Littéral C terminé par NUL, sans allocation : `c!("/")`.
macro_rules! c {
    ($s:literal) => {
        concat!($s, "\0").as_ptr().cast::<::libc::c_char>()
    };
}
pub(crate) use c;

/// Convention noyau/libc : une valeur négative signale une erreur dans errno.
pub fn cvt<T: Into<i64>>(n: T) -> io::Result<i64> {
    let n = n.into();
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n)
    }
}

/// Chaîne C à partir d'un chemin ou d'un texte (refuse un NUL intérieur).
pub fn cstr<S: AsRef<OsStr> + ?Sized>(s: &S) -> R<CString> {
    Ok(CString::new(s.as_ref().as_bytes())?)
}

/// Prend possession d'un descripteur renvoyé par un appel système (fermé au drop).
pub fn owned_fd(n: i64) -> OwnedFd {
    unsafe { OwnedFd::from_raw_fd(n as c_int) }
}

/// prctl(2) avec des arguments de la largeur attendue par le noyau.
pub fn prctl(option: c_int, a: c_ulong, b: c_ulong) -> io::Result<()> {
    cvt(unsafe { libc::prctl(option, a, b, 0 as c_ulong, 0 as c_ulong) }).map(drop)
}

/// Fixe les limites souple et dure à la même valeur.
pub fn set_rlimit(resource: libc::__rlimit_resource_t, n: u64) -> io::Result<()> {
    let limit = libc::rlimit { rlim_cur: n, rlim_max: n };
    cvt(unsafe { libc::setrlimit(resource, &limit) }).map(drop)
}

/// fork(2) : `None` dans l'enfant, `Some(pid)` dans le parent.
pub fn fork() -> io::Result<Option<libc::pid_t>> {
    let pid = cvt(unsafe { libc::fork() })? as libc::pid_t;
    Ok(if pid == 0 { None } else { Some(pid) })
}

/// Attend un enfant et renvoie son code de sortie, ou 128 + signal.
pub fn wait_status(pid: libc::pid_t) -> io::Result<i32> {
    let mut status = 0;
    while unsafe { libc::waitpid(pid, &mut status, 0) } != pid {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    Ok(if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { 128 + libc::WTERMSIG(status) })
}

/// Texte non fiable rendu affichable : ni caractères de contrôle ni de direction,
/// pour qu'aucune séquence d'échappement n'atteigne le terminal local.
pub fn sanitize(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .filter(|&c| !c.is_control() && !matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
        .collect()
}

/// Argument entre apostrophes pour le shell distant ; aucune interpolation locale.
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}
