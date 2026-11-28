// SPDX-License-Identifier: MIT OR Apache-2.0
//! Phase 2 : exécutée par RMountShield --isolated, dans la portée systemd.
//!
//! ```text
//!   run              contrôle du cgroup, namespaces, fork (PID 1 du namespace)
//!   confine_and_exec dans l'enfant, dans cet ordre :
//!     1. montages détachés et pivot_root      (mount.rs, exige encore les capabilities)
//!     2. descripteurs et rlimits
//!     3. suppression des privilèges           (privileges.rs)
//!     4. Landlock                             (landlock.rs)
//!     5. seccomp, en dernier pour couvrir     (seccomp.rs)
//!        aussi le chargeur dynamique
//!     6. execve(sftp-server)
//! ```

pub mod landlock;
mod mount;
mod privileges;
pub mod seccomp;

use crate::config::{Mode, LIMITS, SFTP_SERVER};
use crate::sys::{c, cstr, cvt, fork, prctl, set_rlimit, wait_status, R};
use libc::{c_char, c_ulong};
use std::{
    convert::Infallible,
    fs,
    io::{self, Write},
    path::Path,
    ptr::null,
};

/// Refuse un lancement interne hors d'une portée portant exactement les limites de LIMITS.
pub fn verify_cgroup() -> R<()> {
    let cgroup = fs::read_to_string("/proc/self/cgroup")?;
    let relative = cgroup.lines().find_map(|line| line.strip_prefix("0::")).ok_or("cgroup v2 requis")?;
    let dir = Path::new("/sys/fs/cgroup").join(relative.trim_start_matches('/'));
    for (_, file, expected) in LIMITS {
        if fs::read_to_string(dir.join(file))?.trim() != expected {
            return Err(format!("limite cgroup incorrecte : {file}").into());
        }
    }
    // En cas de manque de mémoire, tuer toute la portée plutôt qu'un seul processus.
    fs::write(dir.join("memory.oom.group"), "1")?;
    Ok(())
}

/// Crée les namespaces puis lance le serveur confiné dans un enfant, et l'attend.
pub fn run(root: &Path, share: &Path, mode: Mode, stage: &Path) -> R<i32> {
    verify_cgroup()?;
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    if uid == 0 {
        return Err("exécuter RMountShield sans les droits root".into());
    }
    let last_cap: c_ulong = fs::read_to_string("/proc/sys/kernel/cap_last_cap")?.trim().parse()?;

    enter_user_namespace(uid, gid)?;
    let namespaces = libc::CLONE_NEWNS
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWCGROUP;
    cvt(unsafe { libc::unshare(namespaces) })?;
    // Aucun montage ne se propage vers l'hôte.
    cvt(unsafe { libc::mount(null(), c!("/"), null(), libc::MS_REC | libc::MS_PRIVATE, null()) })?;

    // Le namespace PID ne s'applique qu'aux enfants : fork indispensable.
    match fork()? {
        Some(child) => Ok(wait_status(child)?),
        None => {
            match confine_and_exec(root, share, stage, mode, last_cap) {
                Ok(never) => match never {},
                Err(e) => {
                    let _ = writeln!(io::stderr(), "sandbox: {e}");
                }
            }
            unsafe { libc::_exit(125) }
        }
    }
}

/// Namespace utilisateur d'abord, pour obtenir les droits locaux : seuls l'UID et
/// le GID réels de l'appelant sont mappés (sur 0), sans groupes supplémentaires.
fn enter_user_namespace(uid: libc::uid_t, gid: libc::gid_t) -> R<()> {
    cvt(unsafe { libc::unshare(libc::CLONE_NEWUSER) })?;
    fs::write("/proc/self/setgroups", "deny")?;
    fs::write("/proc/self/uid_map", format!("0 {uid} 1\n"))?;
    fs::write("/proc/self/gid_map", format!("0 {gid} 1\n"))?;
    Ok(())
}

/// Enfant (PID 1 du namespace) : construit la racine, se verrouille, puis exécute
/// sftp-server. Ne revient qu'en cas d'erreur.
fn confine_and_exec(root: &Path, share: &Path, stage: &Path, mode: Mode, last_cap: c_ulong) -> R<Infallible> {
    // Le serveur ne survit pas au processus qui l'attend.
    prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as c_ulong, 0)?;
    mount::build_root(root, share, stage, mode)?;

    // Ne conserve que stdin, stdout et stderr.
    cvt(unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) })?;
    set_rlimit(libc::RLIMIT_CORE, 0)?;
    set_rlimit(libc::RLIMIT_NOFILE, 128)?;

    privileges::drop_all(last_cap)?;
    landlock::apply(mode)?;

    // Arguments préparés avant seccomp : plus aucune allocation imprévue ensuite.
    let mut args = vec![SFTP_SERVER, "-e", "-d", "/share", "-P", "symlink,hardlink"];
    if mode == Mode::Ro {
        args.push("-R");
    }
    let args = args.into_iter().map(cstr).collect::<R<Vec<_>>>()?;
    let mut argv: Vec<*const c_char> = args.iter().map(|a| a.as_ptr()).collect();
    argv.push(null());
    let envp: [*const c_char; 1] = [null()]; // aucune variable de l'hôte

    seccomp::apply(mode)?;
    unsafe { libc::execve(argv[0], argv.as_ptr(), envp.as_ptr()) };
    Err(io::Error::last_os_error().into())
}
