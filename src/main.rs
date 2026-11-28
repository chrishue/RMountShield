// SPDX-License-Identifier: MIT OR Apache-2.0
//! # RMountShield — serveur SFTP local confiné, monté à distance par SSHFS
//!
//! Le lanceur, exécuté par un utilisateur Linux non privilégié, relie deux processus :
//!
//! ```text
//!   ssh USER@HÔTE "sshfs -o slave"  <== deux tubes ==>  sftp-server confiné
//! ```
//!
//! Modèle de menace : les requêtes SFTP viennent du VPS, considéré comme non fiable.
//! Le serveur local ne doit voir que le partage ; le VPS ne doit piloter ni le
//! terminal ni les fichiers de l'hôte au-delà du mode demandé.
//!
//! Organisation du code (un module par étape) :
//!
//! ```text
//!   main.rs            arguments et aiguillage (montage, --serve, --check)
//!   config.rs          constantes partagées (chemins, limites, options SSH, Mode)
//!   sys.rs             assistants autour des appels système et du texte non fiable
//!   launcher/          phase 1, hors sandbox : validation, rootfs, ssh + systemd-run
//!   sandbox/           phase 2, dans la portée : namespaces, montages, privilèges,
//!                      Landlock, seccomp, puis execve(sftp-server)
//!   check.rs           RMountShield --check : contrôle de l'installation
//! ```
//!
//! Hypothèses : Linux x86_64 >= 6.2 (Landlock ABI >= 3, nouvelle API de montage),
//! user namespaces autorisés, cgroups v2, rootfs construit par le lanceur.
//!
//! Limites : prototype non audité ; noyau partagé ; profil seccomp à revalider
//! après mise à jour d'OpenSSH/glibc ; execve reste autorisé (borné par Landlock
//! au seul serveur et au chargeur) ; W^X vérifié par appel, pas dans le temps.
//! Toute erreur de configuration empêche le lancement (fail closed).

#![allow(non_snake_case)] // Le nom public du binaire est RMountShield.

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("Linux x86_64 requis");

mod check;
mod config;
mod launcher;
mod sandbox;
mod sys;

use config::Mode;
use std::{
    ffi::{OsStr, OsString},
    io::{self, Write},
    os::unix::ffi::OsStrExt,
    path::Path,
};
use sys::R;

const USAGE: &str = "usage :
  RMountShield PARTAGE USER@HÔTE:/CHEMIN [ro|rw]   monter PARTAGE sur le serveur distant
  RMountShield --check [USER@HÔTE:/CHEMIN]         contrôler l'installation locale (et distante)
  RMountShield --serve PARTAGE [ro|rw]             serveur SFTP confiné sur stdin/stdout (sftp -D)";

/// Les commandes acceptées. `--isolated` et `--check-scope` sont internes :
/// RMountShield se relance lui-même avec ces options sous systemd-run.
enum Cli<'a> {
    Mount { share: &'a OsStr, destination: &'a OsStr, mode: Option<&'a OsStr> },
    Check { destination: Option<&'a OsStr> },
    Serve { share: &'a OsStr, mode: Option<&'a OsStr> },
    CheckScope,
    Isolated { root: &'a Path, share: &'a Path, mode: Mode, stage: &'a Path },
}

impl<'a> Cli<'a> {
    fn parse(args: &'a [OsString]) -> R<Self> {
        let is_option = |s: &OsString| s.as_bytes().starts_with(b"-");
        Ok(match args {
            [_, flag, root, share, mode, stage] if flag == "--isolated" => Cli::Isolated {
                root: Path::new(root),
                share: Path::new(share),
                mode: Mode::parse(mode)?,
                stage: Path::new(stage),
            },
            [_, flag] if flag == "--check-scope" => Cli::CheckScope,
            [_, flag] if flag == "--check" => Cli::Check { destination: None },
            [_, flag, destination] if flag == "--check" => Cli::Check { destination: Some(destination) },
            [_, flag, share] if flag == "--serve" => Cli::Serve { share, mode: None },
            [_, flag, share, mode] if flag == "--serve" => Cli::Serve { share, mode: Some(mode) },
            [_, share, destination] if !is_option(share) => Cli::Mount { share, destination, mode: None },
            [_, share, destination, mode] if !is_option(share) => Cli::Mount { share, destination, mode: Some(mode) },
            _ => return Err(USAGE.into()),
        })
    }

    /// Exécute la commande et renvoie le code de sortie du processus.
    fn run(self) -> R<i32> {
        match self {
            Cli::Mount { share, destination, mode } => launcher::run(share, destination, mode),
            Cli::Check { destination } => check::run(destination),
            Cli::Serve { share, mode } => launcher::serve(share, mode),
            Cli::CheckScope => sandbox::verify_cgroup().map(|()| 0),
            Cli::Isolated { root, share, mode, stage } => sandbox::run(root, share, mode, stage),
        }
    }
}

fn main() {
    let args: Vec<OsString> = std::env::args_os().collect();
    match Cli::parse(&args).and_then(Cli::run) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            let _ = writeln!(io::stderr(), "RMountShield: {e}");
            std::process::exit(125)
        }
    }
}
