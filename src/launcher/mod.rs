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

pub mod process;
pub mod rootfs;
pub mod validate;

use crate::config::Mode;
use crate::sys::{shell_quote, R};
use process::{relay_stderr, sandbox_command, ssh_command, stop_on_signals, stop_requested, ProcessGroup, TempDir};
use std::{ffi::OsStr, fs, process::Stdio, thread, time::Duration};
use validate::Request;

/// RMountShield PARTAGE USER@HÔTE:/CHEMIN [ro|rw]
pub fn run(share: &OsStr, destination: &OsStr, mode: Option<&OsStr>) -> R<i32> {
    stop_on_signals();
    let request = Request::new(share, destination, mode)?;

    // Détruit en dernier : les processus sont arrêtés avant la suppression des fichiers.
    let temp = TempDir::new()?;
    validate::check_share(&request.share, temp.path(), request.mode)?;
    let root = temp.path().join("rootfs");
    rootfs::prepare(&root)?;
    let stage = temp.path().join("stage");
    fs::create_dir(&stage)?;

    let ro_option = if request.mode == Mode::Ro { ",ro" } else { "" };
    let remote = format!("exec sshfs :/share {} -o slave{ro_option} -f", shell_quote(request.path));
    let mut ssh = ProcessGroup::spawn(
        ssh_command(request.host, &remote).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()),
    )?;
    let sftp_requests = ssh.stdout.take().ok_or("flux ssh")?;
    let sftp_responses = ssh.stdin.take().ok_or("flux ssh")?;
    relay_stderr(ssh.stderr.take().ok_or("flux ssh")?, "ssh");

    let mut sandbox = ProcessGroup::spawn(
        sandbox_command(&root, &request.share, request.mode, &stage)?
            .stdin(Stdio::from(sftp_requests))
            .stdout(Stdio::from(sftp_responses))
            .stderr(Stdio::piped()),
    )?;
    relay_stderr(sandbox.stderr.take().ok_or("flux sandbox")?, "sandbox");

    eprintln!(
        "RMountShield: montage demandé sur {}:{} ({}). Démonter sur le VPS pour terminer.",
        request.host,
        request.path,
        request.mode.as_str()
    );
    wait_for_end(&mut ssh, &mut sandbox)
    // Au retour : sandbox, ssh puis temp sont détruits, dans cet ordre.
}

/// Attend la fin de ssh, de la sandbox, ou un signal d'arrêt ; renvoie le code de sortie.
fn wait_for_end(ssh: &mut ProcessGroup, sandbox: &mut ProcessGroup) -> R<i32> {
    loop {
        if let Some(signal) = stop_requested() {
            return Ok(128 + signal);
        }
        if let Some(status) = ssh.try_wait()? {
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
