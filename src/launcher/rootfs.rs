// SPDX-License-Identifier: MIT OR Apache-2.0
//! Racine minimale de la sandbox, reconstruite à chaque lancement.

use crate::config::{LOADER, SFTP_SERVER};
use crate::sys::R;
use std::{collections::BTreeSet, fs, path::Path, process::Command};

/// Contenu : sftp-server, ses bibliothèques (selon ldd), un /etc factice, les
/// points de montage `share`, `oldroot` et `dev/null`.
pub fn prepare(root: &Path) -> R<()> {
    for dir in ["etc", "share", "oldroot", "dev"] {
        fs::create_dir_all(root.join(dir))?;
    }
    fs::write(root.join("dev/null"), "")?;

    for file in server_files()? {
        let target = root.join(Path::new(file.as_str()).strip_prefix("/")?);
        fs::create_dir_all(target.parent().ok_or("chemin invalide")?)?;
        fs::copy(&file, &target)?;
    }

    fs::write(root.join("etc/passwd"), "sandbox:x:0:0:Sandbox:/share:/nonexistent\n")?;
    fs::write(root.join("etc/group"), "sandbox:x:0:\n")?;
    fs::write(root.join("etc/nsswitch.conf"), "passwd: files\ngroup: files\n")?;
    Ok(())
}

/// sftp-server et les chemins absolus listés par ldd ; le chargeur doit en faire partie.
fn server_files() -> R<BTreeSet<String>> {
    let output = Command::new("ldd").arg(SFTP_SERVER).output()?;
    let listing = String::from_utf8(output.stdout)?;
    if !output.status.success() || listing.contains("not found") {
        return Err("dépendances de sftp-server introuvables (ldd)".into());
    }
    let files: BTreeSet<String> = listing
        .split_whitespace()
        .filter(|word| word.starts_with('/'))
        .chain([SFTP_SERVER])
        .map(str::to_owned)
        .collect();
    if !files.contains(LOADER) {
        return Err(format!("chargeur {LOADER} absent de la sortie de ldd").into());
    }
    Ok(files)
}
