// SPDX-License-Identifier: MIT OR Apache-2.0
//! Seccomp : liste blanche d'appels système, via libseccomp.
//!
//! Tout appel absent tue le processus. Profil candidat pour sftp-server
//! Debian x86_64, à revalider après mise à jour d'OpenSSH ou de glibc.

use crate::config::Mode;
use crate::sys::{c, cstr, R};
use libc::{c_char, c_int, c_uint, c_void};
use std::io;

/// Appels nécessaires dans les deux modes (chargeur, glibc, lecture SFTP).
const BASE: &str = concat!(
    "read write readv writev pread64 pwrite64 close lseek ",
    "access faccessat faccessat2 fstat newfstatat statx statfs fstatfs ",
    "getdents64 readlink readlinkat getcwd chdir fchdir fcntl dup dup2 dup3 ",
    "poll ppoll select pselect6 brk munmap mremap madvise ",
    "arch_prctl set_tid_address set_robust_list rseq futex ",
    "rt_sigaction rt_sigprocmask rt_sigreturn sigaltstack ",
    "clock_gettime gettimeofday getrandom getpid getppid getuid geteuid ",
    "getgid getegid getgroups uname prlimit64 umask fsync fdatasync ",
    "exit exit_group execve",
);

/// Appels d'écriture, ajoutés seulement en `rw`.
const WRITE: &str = concat!(
    "mkdir mkdirat unlink unlinkat rmdir rename renameat renameat2 ",
    "truncate ftruncate utimensat utimes futimesat",
);

// ── Interface libseccomp ──

#[repr(C)]
struct ArgCmp {
    arg: c_uint,
    op: c_uint,
    a: u64,
    b: u64,
} // struct scmp_arg_cmp

#[repr(C)]
pub struct Version {
    pub major: c_uint,
    pub minor: c_uint,
    pub micro: c_uint,
} // struct scmp_version

#[link(name = "seccomp")]
extern "C" {
    fn seccomp_init(def_action: u32) -> *mut c_void;
    fn seccomp_syscall_resolve_name(name: *const c_char) -> c_int;
    fn seccomp_rule_add_array(
        ctx: *mut c_void,
        action: u32,
        syscall: c_int,
        arg_cnt: c_uint,
        args: *const ArgCmp,
    ) -> c_int;
    fn seccomp_load(ctx: *mut c_void) -> c_int;
    fn seccomp_release(ctx: *mut c_void);
    fn seccomp_version() -> *const Version;
}

const KILL_PROCESS: u32 = 0x8000_0000;
const ALLOW: u32 = 0x7fff_0000;
const fn errno(e: c_int) -> u32 {
    0x0005_0000 | e as u32
}

const CMP_EQ: c_uint = 4;
const CMP_MASKED_EQ: c_uint = 7;
/// Argument `arg` égal à `value`.
const fn arg_eq(arg: c_uint, value: u64) -> ArgCmp {
    ArgCmp { arg, op: CMP_EQ, a: value, b: 0 }
}
/// Argument `arg` tel que `arg & mask == value`.
const fn arg_masked(arg: c_uint, mask: u64, value: u64) -> ArgCmp {
    ArgCmp { arg, op: CMP_MASKED_EQ, a: mask, b: value }
}

/// Version de la bibliothèque chargée.
pub fn version() -> &'static Version {
    unsafe { &*seccomp_version() }
}

/// libseccomp connaît-elle cet appel système ?
pub fn knows_fchmodat2() -> bool {
    unsafe { seccomp_syscall_resolve_name(c!("fchmodat2")) >= 0 }
}

/// Contexte libseccomp, libéré au drop.
struct Filter(*mut c_void);

impl Drop for Filter {
    fn drop(&mut self) {
        unsafe { seccomp_release(self.0) }
    }
}

impl Filter {
    fn new() -> R<Self> {
        let ctx = unsafe { seccomp_init(KILL_PROCESS) };
        if ctx.is_null() {
            return Err("seccomp_init".into());
        }
        Ok(Filter(ctx))
    }

    /// Ajoute la même règle à chaque appel système nommé (séparés par des espaces).
    fn rule(&self, action: u32, names: &str, args: &[ArgCmp]) -> R<()> {
        for name in names.split_whitespace() {
            let nr = unsafe { seccomp_syscall_resolve_name(cstr(name)?.as_ptr()) };
            if nr < 0 {
                return Err(format!("appel système inconnu : {name}").into());
            }
            let rc = unsafe { seccomp_rule_add_array(self.0, action, nr, args.len() as c_uint, args.as_ptr()) };
            if rc < 0 {
                return Err(format!("seccomp {name} : {}", io::Error::from_raw_os_error(-rc)).into());
            }
        }
        Ok(())
    }

    fn load(self) -> R<()> {
        let rc = unsafe { seccomp_load(self.0) };
        if rc < 0 {
            return Err(format!("seccomp_load : {}", io::Error::from_raw_os_error(-rc)).into());
        }
        Ok(())
    }
}

/// Construit et charge le filtre du mode demandé.
pub fn apply(mode: Mode) -> R<()> {
    build(mode)?.load()
}

/// Construit le filtre sans le charger.
fn build(mode: Mode) -> R<Filter> {
    let filter = Filter::new()?;
    filter.rule(ALLOW, BASE, &[])?;
    match mode {
        Mode::Rw => {
            filter.rule(ALLOW, WRITE, &[])?;
            allow_permissions_without_setid(&filter)?;
        }
        Mode::Ro => allow_read_only_open(&filter)?,
    }
    // Un renommage SFTP classique tente link() : EXDEV le fait basculer sur rename().
    filter.rule(errno(libc::EXDEV), "link linkat", &[])?;
    // OpenSSH tente syslog même avec -e : refuser la socket sans tuer le serveur.
    filter.rule(errno(libc::EPERM), "socket", &[])?;
    filter.rule(ALLOW, "prctl", &[arg_eq(0, libc::PR_SET_DUMPABLE as u64), arg_eq(1, 0)])?;
    forbid_write_and_execute(&filter)?;
    Ok(filter)
}

/// Mode `rw` : chmod et création de fichiers autorisés, mais jamais avec les bits
/// setuid/setgid (refus EPERM), pour qu'un fichier déposé par le VPS ne devienne
/// pas un exécutable privilégié sur l'hôte.
fn allow_permissions_without_setid(filter: &Filter) -> R<()> {
    const SETID: u64 = (libc::S_ISUID | libc::S_ISGID) as u64;
    const CREATE: u64 = (libc::O_CREAT | (libc::O_TMPFILE & !libc::O_DIRECTORY)) as u64;
    const O_CREAT: u64 = libc::O_CREAT as u64;
    let eperm = errno(libc::EPERM);
    let has = |arg, bit: libc::mode_t| arg_masked(arg, bit as u64, bit as u64);

    // (appels, position de l'argument mode)
    for (names, mode_arg) in [("chmod fchmod", 1), ("fchmodat fchmodat2", 2)] {
        filter.rule(ALLOW, names, &[arg_masked(mode_arg, SETID, 0)])?;
        filter.rule(eperm, names, &[has(mode_arg, libc::S_ISUID)])?;
        filter.rule(eperm, names, &[has(mode_arg, libc::S_ISGID)])?;
    }
    // openat(dirfd, path, flags, mode) : ouverture simple, ou création sans setuid/setgid.
    filter.rule(ALLOW, "openat", &[arg_masked(2, CREATE, 0)])?;
    filter.rule(ALLOW, "openat", &[arg_masked(3, SETID, 0)])?;
    filter.rule(eperm, "openat", &[arg_masked(2, O_CREAT, O_CREAT), has(3, libc::S_ISUID)])?;
    filter.rule(eperm, "openat", &[arg_masked(2, O_CREAT, O_CREAT), has(3, libc::S_ISGID)])?;
    Ok(())
}

/// Mode `ro` : openat sans création ni troncature.
fn allow_read_only_open(filter: &Filter) -> R<()> {
    let forbidden = (libc::O_CREAT | libc::O_TRUNC | (libc::O_TMPFILE & !libc::O_DIRECTORY)) as u64;
    filter.rule(ALLOW, "openat", &[arg_masked(2, forbidden, 0)])
}

/// Le chargeur a besoin de pages exécutables : mmap et mprotect refusent seulement
/// une protection à la fois inscriptible et exécutable.
fn forbid_write_and_execute(filter: &Filter) -> R<()> {
    let wx = (libc::PROT_WRITE | libc::PROT_EXEC) as u64;
    for prot in [0, libc::PROT_WRITE as u64, libc::PROT_EXEC as u64] {
        filter.rule(ALLOW, "mmap mprotect", &[arg_masked(2, wx, prot)])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filtre_constructible_dans_les_deux_modes() {
        // Chaque nom d'appel système doit être connu de libseccomp, et les règles
        // avec arguments (setuid, W^X, ro) acceptées. Le filtre n'est pas chargé.
        build(Mode::Ro).unwrap();
        build(Mode::Rw).unwrap();
    }

    #[test]
    fn appels_d_ecriture_absents_de_la_base() {
        for name in WRITE.split_whitespace() {
            assert!(!BASE.split_whitespace().any(|base| base == name), "{name} ne doit pas être autorisé en ro");
        }
        for forbidden in ["socket", "connect", "ptrace", "clone", "fork", "symlink", "link", "ioctl", "mount"] {
            assert!(!BASE.split_whitespace().chain(WRITE.split_whitespace()).any(|n| n == forbidden));
        }
    }

    #[test]
    fn version_et_fchmodat2() {
        let v = version();
        assert!(v.major >= 2);
        assert!(knows_fchmodat2(), "libseccomp >= 2.5.5 requise");
    }
}
