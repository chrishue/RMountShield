// SPDX-License-Identifier: MIT OR Apache-2.0
//! Racine de la sandbox : montages détachés (open_tree / mount_setattr / move_mount)
//! puis pivot_root.

use crate::config::Mode;
use crate::sys::{c, cstr, cvt, owned_fd, R};
use libc::{
    c_uint, MOUNT_ATTR_NODEV as NODEV, MOUNT_ATTR_NOEXEC as NOEXEC, MOUNT_ATTR_NOSUID as NOSUID,
    MOUNT_ATTR_RDONLY as RDONLY,
};
use std::{
    mem::size_of,
    os::fd::{AsRawFd, OwnedFd},
    path::Path,
};

/// Monte la racine minimale sur `stage`, puis `/dev/null` et le partage, et en fait
/// la racine visible :
///
/// | cible       | source  | attributs                          |
/// |-------------|---------|------------------------------------|
/// | `/`         | rootfs  | ro, nosuid, nodev                  |
/// | `/dev/null` | hôte    | nosuid, noexec                     |
/// | `/share`    | partage | nosuid, nodev, noexec (+ ro en ro) |
pub fn build_root(root: &Path, share: &Path, stage: &Path, mode: Mode) -> R<()> {
    let share_ro = if mode == Mode::Ro { RDONLY } else { 0 };
    bind_restricted(root, stage, RDONLY | NOSUID | NODEV)?;
    bind_restricted(Path::new("/dev/null"), &stage.join("dev/null"), NOSUID | NOEXEC)?;
    bind_restricted(share, &stage.join("share"), NOSUID | NODEV | NOEXEC | share_ro)?;
    enter_root(stage)
}

/// Ouvre un chemin absolu en O_PATH sans suivre aucun lien symbolique (openat2).
pub fn open_nofollow(path: &Path) -> R<OwnedFd> {
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    } // struct open_how

    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS,
    };
    let p = cstr(path)?;
    let fd = cvt(unsafe { libc::syscall(libc::SYS_openat2, libc::AT_FDCWD, p.as_ptr(), &how, size_of::<OpenHow>()) })
        .map_err(|e| format!("ouverture de {} : {e}", path.display()))?;
    Ok(owned_fd(fd))
}

/// Clone `src` (sans ses sous-montages) en montage détaché, lui impose `attrs`,
/// puis l'attache sur `dst`. Le montage n'est jamais visible sans ses restrictions,
/// et la source est résolue une seule fois, sans lien symbolique.
fn bind_restricted(src: &Path, dst: &Path, attrs: u64) -> R<()> {
    #[repr(C)]
    struct MountAttr {
        attr_set: u64,
        attr_clr: u64,
        propagation: u64,
        userns_fd: u64,
    } // struct mount_attr

    let source = open_nofollow(src)?;
    let clone = libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC | libc::AT_EMPTY_PATH as c_uint;
    let tree = owned_fd(cvt(unsafe { libc::syscall(libc::SYS_open_tree, source.as_raw_fd(), c!(""), clone) })?);

    let attr = MountAttr { attr_set: attrs, attr_clr: 0, propagation: 0, userns_fd: 0 };
    cvt(unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree.as_raw_fd(),
            c!(""),
            libc::AT_EMPTY_PATH as c_uint,
            &attr,
            size_of::<MountAttr>(),
        )
    })?;

    let target = cstr(dst)?;
    cvt(unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            tree.as_raw_fd(),
            c!(""),
            libc::AT_FDCWD,
            target.as_ptr(),
            libc::MOVE_MOUNT_F_EMPTY_PATH,
        )
    })
    .map_err(|e| format!("montage sur {} : {e}", dst.display()))?;
    Ok(())
}

/// Fait de `stage` la racine visible et détache l'ancienne.
fn enter_root(stage: &Path) -> R<()> {
    let stage = cstr(stage)?;
    unsafe {
        cvt(libc::chdir(stage.as_ptr()))?;
        cvt(libc::syscall(libc::SYS_pivot_root, c!("."), c!("oldroot")))?;
        cvt(libc::chdir(c!("/")))?;
        cvt(libc::umount2(c!("/oldroot"), libc::MNT_DETACH))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launcher::process::TempDir;
    use std::os::unix::fs::symlink;

    #[test]
    fn open_nofollow_refuse_tout_lien_symbolique() {
        let dir = TempDir::new().unwrap();
        let real = dir.path().join("reel");
        std::fs::create_dir(&real).unwrap();
        symlink(&real, dir.path().join("lien")).unwrap();
        symlink("/etc", real.join("etc")).unwrap();

        assert!(open_nofollow(&real).is_ok());
        assert!(open_nofollow(&dir.path().join("lien")).is_err(), "lien en dernier composant");
        assert!(open_nofollow(&dir.path().join("lien/x")).is_err(), "lien en composant intermédiaire");
        assert!(open_nofollow(&real.join("etc/passwd")).is_err(), "lien vers l'extérieur");
    }
}
