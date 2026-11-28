// SPDX-License-Identifier: MIT OR Apache-2.0
//! Landlock : restriction des chemins accessibles, héritée par execve.

use super::mount::open_nofollow;
use crate::config::{Mode, LOADER, SFTP_SERVER};
use crate::sys::{cvt, owned_fd, R};
use libc::c_void;
use std::{io, mem::size_of, os::fd::AsRawFd, path::Path, ptr::null};

// Droits sur les fichiers (include/uapi/linux/landlock.h).
const EXECUTE: u64 = 1 << 0;
const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const REMOVE_DIR: u64 = 1 << 4;
const REMOVE_FILE: u64 = 1 << 5;
const MAKE_DIR: u64 = 1 << 7;
const MAKE_REG: u64 = 1 << 8;
const REFER: u64 = 1 << 13;
const TRUNCATE: u64 = 1 << 14;
/// Tous les droits de l'ABI 3 (EXECUTE à TRUNCATE) sont contrôlés.
const HANDLED: u64 = (1 << 15) - 1;

const READ: u64 = READ_FILE | READ_DIR;
const WRITE: u64 = WRITE_FILE | REMOVE_DIR | REMOVE_FILE | MAKE_DIR | MAKE_REG | REFER | TRUNCATE;

const RULE_PATH_BENEATH: u32 = 1;
const CREATE_RULESET_VERSION: u32 = 1;

/// Version de l'ABI Landlock du noyau.
pub fn abi() -> io::Result<i64> {
    cvt(unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, null::<c_void>(), 0usize, CREATE_RULESET_VERSION) })
}

/// Règles, après pivot_root :
///
/// | chemin        | droits                                       |
/// |---------------|----------------------------------------------|
/// | `/`           | lecture (racine minimale, en lecture seule)  |
/// | `/share`      | lecture, + écriture en `rw` seulement        |
/// | `/dev/null`   | lecture, écriture                            |
/// | `sftp-server` | lecture, exécution                           |
/// | chargeur      | lecture, exécution                           |
///
/// Les bibliothèques n'ont besoin que de la lecture : Landlock ne contrôle
/// EXECUTE que pour execve et pour le chargeur ouvert par le noyau.
pub fn apply(mode: Mode) -> R<()> {
    #[repr(C, packed)]
    struct PathBeneath {
        allowed_access: u64,
        parent_fd: i32,
    } // struct landlock_path_beneath_attr

    let version = abi()?;
    if version < 3 {
        return Err(format!("Landlock ABI {version} ; 3 minimum requis").into());
    }
    // struct landlock_ruleset_attr réduite à son premier champ (handled_access_fs).
    let ruleset =
        owned_fd(cvt(unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, &HANDLED, size_of::<u64>(), 0u32) })?);

    let share = if mode == Mode::Rw { READ | WRITE } else { READ };
    let rules = [
        ("/", READ),
        ("/share", share),
        ("/dev/null", READ_FILE | WRITE_FILE),
        (SFTP_SERVER, READ_FILE | EXECUTE),
        (LOADER, READ_FILE | EXECUTE),
    ];
    for (path, access) in rules {
        let parent = open_nofollow(Path::new(path))?;
        let rule = PathBeneath { allowed_access: access, parent_fd: parent.as_raw_fd() };
        cvt(unsafe {
            libc::syscall(libc::SYS_landlock_add_rule, ruleset.as_raw_fd(), RULE_PATH_BENEATH, &rule, 0u32)
        })?;
    }
    cvt(unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0u32) })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn droits_controles_couvrent_les_droits_accordes() {
        for access in [READ, WRITE, EXECUTE, READ_FILE | WRITE_FILE] {
            assert_eq!(access & HANDLED, access);
        }
        // Le partage n'est jamais exécutable, même en rw.
        assert_eq!((READ | WRITE) & EXECUTE, 0);
    }

    #[test]
    fn abi_lisible_ou_absente() {
        match abi() {
            Ok(version) => assert!(version >= 1),
            Err(e) => assert!(matches!(e.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOSYS))),
        }
    }
}
