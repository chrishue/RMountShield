// SPDX-License-Identifier: MIT OR Apache-2.0
//! Phase 1 : lanceur, hors sandbox.
//!
//! ```text
//!   validation (validate.rs) -> répertoire temporaire et rootfs (rootfs.rs)
//!   -> ssh "sshfs -o slave" et systemd-run RMountShield --isolated (process.rs)
//!   -> attente de la fin de l'un des deux, puis arrêt et nettoyage
//! ```
//!
//! Les deux enfants sont reliés directement par deux tubes anonymes :
//!   sortie de ssh (requêtes SFTP)    -> entrée de la sandbox
//!   sortie de la sandbox (réponses)  -> entrée de ssh
//!
//! `serve` fait la même chose sans ssh : le serveur confiné utilise directement
//! stdin/stdout, par exemple derrière `sftp -D` pour un test local.

pub mod process;
pub mod rootfs;
pub mod validate;

use crate::config::Mode;
use crate::sys::{shell_quote, R};
use process::{relay_stderr, sandbox_command, ssh_command, stop_on_signals, stop_requested, ProcessGroup, TempDir};
use std::{
    ffi::OsStr,
    fs,
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::Duration,
};
use validate::{LocalShare, Request};

/// RMountShield PARTAGE USER@HÔTE:/CHEMIN [ro|rw]
pub fn run(share: &OsStr, destination: &OsStr, mode: Option<&OsStr>) -> R<i32> {
    stop_on_signals();
    let request = Request::new(share, destination, mode)?;
    let prepared = PreparedSandbox::new(&request.share)?;

    let ro_option = if request.share.mode == Mode::Ro { ",ro" } else { "" };
    let remote = format!("exec sshfs :/share {} -o slave{ro_option} -f", shell_quote(request.path));
    let mut ssh = ProcessGroup::spawn(
        ssh_command(request.host, &remote).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()),
    )?;
    let sftp_requests = ssh.stdout.take().ok_or("flux ssh")?;
    let sftp_responses = ssh.stdin.take().ok_or("flux ssh")?;
    relay_stderr(ssh.stderr.take().ok_or("flux ssh")?, "ssh");

    let mut sandbox = prepared.spawn(Stdio::from(sftp_requests), Stdio::from(sftp_responses))?;

    eprintln!(
        "RMountShield: montage demandé sur {}:{} ({}). Démonter sur le VPS pour terminer.",
        request.host,
        request.path,
        request.share.mode.as_str()
    );
    wait_for_end(Some(&mut ssh), &mut sandbox)
    // Au retour : sandbox, ssh puis le répertoire temporaire sont détruits, dans cet ordre.
}

/// RMountShield --serve PARTAGE [ro|rw] : serveur confiné sur stdin/stdout.
pub fn serve(share: &OsStr, mode: Option<&OsStr>) -> R<i32> {
    stop_on_signals();
    let share = LocalShare::resolve(share, mode)?;
    let prepared = PreparedSandbox::new(&share)?;
    let mut sandbox = prepared.spawn(Stdio::inherit(), Stdio::inherit())?;
    wait_for_end(None, &mut sandbox)
}

/// Répertoire temporaire contenant la racine minimale et le point de montage
/// de la sandbox, pour un partage validé.
struct PreparedSandbox<'a> {
    share: &'a LocalShare,
    root: PathBuf,
    stage: PathBuf,
    // Détruit en dernier : les processus sont arrêtés avant la suppression des fichiers.
    _temp: TempDir,
}

impl<'a> PreparedSandbox<'a> {
    fn new(share: &'a LocalShare) -> R<Self> {
        let temp = TempDir::new()?;
        validate::check_share(&share.path, temp.path(), share.mode)?;
        let root = temp.path().join("rootfs");
        rootfs::prepare(&root)?;
        let stage = temp.path().join("stage");
        fs::create_dir(&stage)?;
        Ok(PreparedSandbox { share, root, stage, _temp: temp })
    }

    /// Lance le serveur confiné ; son stderr est relayé après filtrage.
    fn spawn(&self, stdin: Stdio, stdout: Stdio) -> R<ProcessGroup> {
        let mut command: Command = sandbox_command(&self.root, &self.share.path, self.share.mode, &self.stage)?;
        let mut sandbox = ProcessGroup::spawn(command.stdin(stdin).stdout(stdout).stderr(Stdio::piped()))?;
        relay_stderr(sandbox.stderr.take().ok_or("flux sandbox")?, "sandbox");
        Ok(sandbox)
    }
}

/// Attend la fin de ssh (s'il y en a un), de la sandbox, ou un signal d'arrêt ;
/// renvoie le code de sortie.
fn wait_for_end(mut ssh: Option<&mut ProcessGroup>, sandbox: &mut ProcessGroup) -> R<i32> {
    loop {
        if let Some(signal) = stop_requested() {
            return Ok(128 + signal);
        }
        if let Some(status) = ssh.as_deref_mut().map(|ssh| ssh.try_wait()).transpose()?.flatten() {
            return Ok(status.code().unwrap_or(1));
        }
        if let Some(status) = sandbox.try_wait()? {
            if !status.success() {
                eprintln!("RMountShield: serveur SFTP arrêté : {status}");
            }
            return Ok(status.code().unwrap_or(1));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn prepared_sandbox_builds_root_and_cleans_up() {
        if !Path::new(crate::config::SFTP_SERVER).exists() {
            eprintln!("ignoré : {} absent", crate::config::SFTP_SERVER);
            return;
        }
        let dir = TempDir::new().unwrap();
        let share = LocalShare { path: dir.path().join("partage"), mode: Mode::Ro };
        fs::create_dir(&share.path).unwrap();
        let temp_root;
        {
            let prepared = PreparedSandbox::new(&share).unwrap();
            temp_root = prepared.root.clone();
            assert!(temp_root.join("usr/lib/openssh/sftp-server").is_file());
            assert!(temp_root.join("lib64/ld-linux-x86-64.so.2").is_file());
            assert!(prepared.stage.is_dir());
        }
        assert!(!temp_root.exists(), "le répertoire temporaire doit être supprimé");
    }
}
