// SPDX-License-Identifier: MIT OR Apache-2.0
//! Suppression définitive des privilèges obtenus dans le namespace utilisateur.

use crate::sys::{cvt, prctl, R};
use libc::{c_int, c_ulong};

/// no_new_privs, capabilities ambiantes, bounding set, securebits verrouillés,
/// puis ensembles effective/permitted/inheritable vides.
pub fn drop_all(last_cap: c_ulong) -> R<()> {
    prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0)?;
    prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as c_ulong, 0)?;

    // Le bounding set se vide avant de perdre CAP_SETPCAP.
    for cap in 0..=last_cap {
        prctl(libc::PR_CAPBSET_DROP, cap, 0)?;
    }

    // L'UID 0 du namespace ne redonne jamais de capabilities, même après execve.
    let securebits = libc::SECBIT_NOROOT
        | libc::SECBIT_NOROOT_LOCKED
        | libc::SECBIT_NO_SETUID_FIXUP
        | libc::SECBIT_NO_SETUID_FIXUP_LOCKED
        | libc::SECBIT_KEEP_CAPS_LOCKED
        | libc::SECBIT_NO_CAP_AMBIENT_RAISE
        | libc::SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED;
    prctl(libc::PR_SET_SECUREBITS, securebits as c_ulong, 0)?;

    clear_capability_sets()
}

/// capset(2) avec trois ensembles vides (format _LINUX_CAPABILITY_VERSION_3).
fn clear_capability_sets() -> R<()> {
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: c_int,
    }
    #[repr(C)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    let header = CapHeader { version: LINUX_CAPABILITY_VERSION_3, pid: 0 };
    let empty = || CapData { effective: 0, permitted: 0, inheritable: 0 };
    let data = [empty(), empty()]; // deux mots de 32 bits par ensemble
    cvt(unsafe { libc::syscall(libc::SYS_capset, &header, &data) })?;
    Ok(())
}
