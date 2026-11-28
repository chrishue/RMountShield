// SPDX-License-Identifier: MIT OR Apache-2.0
//! Tests d'intégration de la ligne de commande : le binaire réel est lancé, et
//! chaque refus doit intervenir avant tout lancement de ssh ou de la sandbox.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const BIN: &str = env!("CARGO_BIN_EXE_RMountShield");

/// Répertoire de test supprimé à la fin.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = env::temp_dir().join(format!("rms-cli-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str], home: &Path) -> Output {
    // PATH vide : si un refus manquait, ssh et systemd-run seraient introuvables
    // au lieu d'être réellement lancés.
    Command::new(BIN).args(args).env("HOME", home).env("PATH", "").output().unwrap()
}

fn assert_refused(output: &Output, message: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(125), "stderr : {stderr}");
    assert!(stderr.contains(message), "message attendu « {message} », reçu : {stderr}");
}

#[test]
fn sans_argument_affiche_l_usage() {
    let scratch = Scratch::new("usage");
    assert_refused(&run(&[], &scratch.0), "usage");
    assert_refused(&run(&["--inconnu"], &scratch.0), "usage");
    assert_refused(&run(&["-x", "u@h:/x"], &scratch.0), "usage");
}

#[test]
fn destination_invalide_refusee() {
    let scratch = Scratch::new("dest");
    let share = scratch.0.to_str().unwrap();
    let home = Path::new("/nonexistent");
    assert_refused(&run(&[share, "hote-sans-chemin"], home), "destination attendue");
    assert_refused(&run(&[share, "-oProxyCommand=id@h:/x"], home), "invalide");
    assert_refused(&run(&[share, "u@h;id:/x"], home), "invalide");
    assert_refused(&run(&[share, "u@h:relatif"], home), "invalide");
}

#[test]
fn mode_invalide_refuse() {
    let scratch = Scratch::new("mode");
    assert_refused(&run(&[scratch.0.to_str().unwrap(), "u@h:/x", "rwx"], Path::new("/nonexistent")), "mode attendu");
    assert_refused(&run(&["--isolated", "/r", "/s", "x", "/st"], Path::new("/nonexistent")), "mode attendu");
}

#[test]
fn partage_inexistant_ou_fichier_refuse() {
    let scratch = Scratch::new("fichier");
    let file = scratch.0.join("f");
    fs::write(&file, "x").unwrap();
    let home = Path::new("/nonexistent");
    assert_refused(&run(&[file.to_str().unwrap(), "u@h:/x"], home), "répertoire");
    assert_eq!(run(&[scratch.0.join("absent").to_str().unwrap(), "u@h:/x"], home).status.code(), Some(125));
}

#[test]
fn repertoire_personnel_et_ssh_refuses() {
    let scratch = Scratch::new("home");
    let home = scratch.0.join("home");
    fs::create_dir_all(home.join(".ssh/cles")).unwrap();
    for share in [home.clone(), scratch.0.clone(), home.join(".ssh"), home.join(".ssh/cles")] {
        assert_refused(&run(&[share.to_str().unwrap(), "u@h:/x", "ro"], &home), "répertoire personnel");
    }
}

#[test]
fn tmp_refuse() {
    assert_refused(&run(&["/tmp", "u@h:/x", "ro"], Path::new("/nonexistent")), "répertoire temporaire");
}

#[test]
fn binaire_dans_un_partage_rw_refuse() {
    let bin_dir = Path::new(BIN).parent().unwrap().to_str().unwrap().to_owned();
    assert_refused(&run(&[&bin_dir, "u@h:/x", "rw"], Path::new("/nonexistent")), "binaire RMountShield");
}

#[test]
fn verification_de_portee_hors_systemd_echoue() {
    // Hors d'une portée systemd-run portant les limites attendues, la phase isolée
    // doit refuser de démarrer.
    let output = run(&["--check-scope"], Path::new("/nonexistent"));
    assert_eq!(output.status.code(), Some(125));
}
