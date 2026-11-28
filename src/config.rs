// SPDX-License-Identifier: MIT OR Apache-2.0
//! Constantes partagées par le lanceur, la sandbox et les contrôles.

use crate::sys::R;
use std::ffi::OsStr;

pub const SFTP_SERVER: &str = "/usr/lib/openssh/sftp-server";

/// Chargeur dynamique imposé par l'ABI x86_64 : seul fichier exécutable avec le serveur.
pub const LOADER: &str = "/lib64/ld-linux-x86-64.so.2";

/// Limites cgroup : (propriété systemd, fichier cgroup v2, valeur attendue).
/// Une seule table sert au lancement (systemd-run) et à la vérification dans la portée.
pub const LIMITS: [(&str, &str, &str); 5] = [
    ("MemoryMax=64M", "memory.max", "67108864"),
    ("MemoryHigh=48M", "memory.high", "50331648"),
    ("MemorySwapMax=0", "memory.swap.max", "0"),
    ("CPUQuota=50%", "cpu.max", "50000 100000"),
    ("TasksMax=8", "pids.max", "8"),
];

/// Résumé lisible de LIMITS, pour l'affichage.
pub const LIMITS_SUMMARY: &str = "mémoire 64 Mio, CPU 50 %, 8 tâches, sans swap";

/// Options SSH : ni redirection d'agent, X11 ou ports, ni commande locale, ni
/// réutilisation d'une connexion multiplexée existante ; échec si une saisie est requise.
pub const SSH_OPTIONS: &[&str] = &[
    "-T",
    "-a",
    "-x",
    "-e",
    "none",
    "-o",
    "BatchMode=yes",
    "-o",
    "ClearAllForwardings=yes",
    "-o",
    "PermitLocalCommand=no",
    "-o",
    "ControlPath=none",
    "-o",
    "RemoteCommand=none",
    "-o",
    "ConnectTimeout=15",
    "-o",
    "ServerAliveInterval=30",
    "-o",
    "ServerAliveCountMax=3",
];

/// Mode d'accès au partage.
#[derive(Clone, Copy, PartialEq)]
pub enum Mode {
    Ro,
    Rw,
}

impl Mode {
    pub fn parse(s: &OsStr) -> R<Self> {
        match s.to_str() {
            Some("ro") => Ok(Mode::Ro),
            Some("rw") => Ok(Mode::Rw),
            _ => Err("mode attendu : ro ou rw".into()),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Ro => "ro",
            Mode::Rw => "rw",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_aller_retour() {
        for mode in [Mode::Ro, Mode::Rw] {
            assert!(Mode::parse(OsStr::new(mode.as_str())).unwrap() == mode);
        }
        for invalid in ["", "RO", "rwx", "readonly"] {
            assert!(Mode::parse(OsStr::new(invalid)).is_err());
        }
    }

    #[test]
    fn options_ssh_sans_redirection() {
        let options = SSH_OPTIONS.join(" ");
        for expected in
            ["-a", "-x", "ClearAllForwardings=yes", "ControlPath=none", "BatchMode=yes", "PermitLocalCommand=no"]
        {
            assert!(options.contains(expected), "option manquante : {expected}");
        }
    }

    #[test]
    fn limites_coherentes() {
        assert_eq!(LIMITS.len(), 5);
        assert!(LIMITS
            .iter()
            .all(|(property, file, value)| property.contains('=') && !file.is_empty() && !value.is_empty()));
    }
}
