// SPDX-License-Identifier: MIT OR Apache-2.0
//! Processus enfants, signaux d'arrêt et répertoire temporaire.

use crate::config::{Mode, LIMITS, SSH_OPTIONS};
use crate::sys::{sanitize, R};
use libc::c_int;
use std::{
    env,
    ffi::{CStr, OsStr},
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    ops::{Deref, DerefMut},
    os::unix::{ffi::OsStrExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::atomic::{AtomicI32, Ordering},
    thread,
    time::Duration,
};

// ── Signaux d'arrêt ──

static STOP_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_stop(signal: c_int) {
    STOP_SIGNAL.store(signal, Ordering::SeqCst);
}

/// SIGINT, SIGTERM et SIGHUP demandent un arrêt propre au lieu de tuer le lanceur.
pub fn stop_on_signals() {
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        unsafe { libc::signal(signal, on_stop as *const () as libc::sighandler_t) };
    }
}

/// Signal reçu, s'il y en a un.
pub fn stop_requested() -> Option<i32> {
    match STOP_SIGNAL.load(Ordering::SeqCst) {
        0 => None,
        signal => Some(signal),
    }
}

// ── Répertoire temporaire ──

/// Répertoire privé (0700) supprimé avec son contenu à la destruction.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> R<Self> {
        let mut template = *b"/tmp/rmountshield.XXXXXX\0";
        if unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null() {
            return Err(io::Error::last_os_error().into());
        }
        let path = CStr::from_bytes_with_nul(&template)?.to_bytes();
        Ok(TempDir(PathBuf::from(OsStr::from_bytes(path))))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            let _ = writeln!(io::stderr(), "RMountShield: nettoyage de {} : {e}", self.0.display());
        }
    }
}

// ── Groupes de processus ──

/// Enfant lancé dans son propre groupe de processus. À la destruction, le groupe
/// reçoit SIGTERM, puis SIGKILL après 2 s, et l'enfant est récolté.
pub struct ProcessGroup(Child);

impl ProcessGroup {
    pub fn spawn(command: &mut Command) -> R<Self> {
        Ok(ProcessGroup(command.process_group(0).spawn()?))
    }

    fn running(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(None))
    }

    /// Seulement tant que le chef de groupe n'est pas récolté : son PID, donc
    /// l'identifiant du groupe, ne peut pas encore être réutilisé.
    fn signal(&mut self, signal: c_int) {
        if self.running() {
            unsafe { libc::kill(-(self.0.id() as libc::pid_t), signal) };
        }
    }
}

impl Deref for ProcessGroup {
    type Target = Child;
    fn deref(&self) -> &Child {
        &self.0
    }
}

impl DerefMut for ProcessGroup {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.0
    }
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        self.signal(libc::SIGTERM);
        for _ in 0..20 {
            if !self.running() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        self.signal(libc::SIGKILL);
        let _ = self.0.wait();
    }
}

/// Recopie un flux d'erreur après sanitize() : le VPS (via ssh) ou un serveur
/// compromis ne doivent pas piloter le terminal local.
pub fn relay_stderr(source: impl Read + Send + 'static, label: &'static str) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut reader = BufReader::new(source);
        let mut line = Vec::new();
        // Lignes bornées : un flux sans fin de ligne ne fait pas grossir la mémoire.
        while matches!(reader.by_ref().take(4096).read_until(b'\n', &mut line), Ok(n) if n > 0) {
            let _ = writeln!(io::stderr(), "{label}: {}", sanitize(&line));
            line.clear();
        }
    })
}

// ── Commandes ──

/// ssh durci (voir SSH_OPTIONS) exécutant `remote_command` sur `host`.
pub fn ssh_command(host: &str, remote_command: &str) -> Command {
    let mut command = Command::new("ssh");
    command.args(SSH_OPTIONS).arg("--").arg(host).arg(remote_command);
    command
}

/// Relance RMountShield dans une portée systemd utilisateur portant les limites de LIMITS.
pub fn scoped_self(args: &[&OsStr]) -> R<Command> {
    let mut command = Command::new("systemd-run");
    command
        .args(["--user", "--scope", "--quiet", "--property=Delegate=yes"])
        .args(LIMITS.iter().map(|(property, _, _)| format!("--property={property}")))
        .arg(env::current_exe()?)
        .args(args);
    Ok(command)
}

/// RMountShield --isolated : serveur SFTP confiné sur stdin/stdout.
pub fn sandbox_command(root: &Path, share: &Path, mode: Mode, stage: &Path) -> R<Command> {
    scoped_self(&[
        OsStr::new("--isolated"),
        root.as_os_str(),
        share.as_os_str(),
        OsStr::new(mode.as_str()),
        stage.as_os_str(),
    ])
}
