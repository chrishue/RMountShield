#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Compilation native et vérification ELF de RMountShield (Linux x86_64).
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
export LC_ALL=C
umask 022
fail() { printf 'ERREUR : %s\n' "$*" >&2; exit 1; }
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || fail 'Linux x86_64 requis.'
[[ -f Cargo.toml && -f src/main.rs ]] || fail 'Placer build.sh à côté de Cargo.toml et main.rs dans src/.'
for cmd in cargo rustc cc pkg-config readelf sha256sum install; do
    command -v "$cmd" >/dev/null || fail "Commande manquante : $cmd"
done
pkg-config --exists libseccomp || fail 'Installer libseccomp-dev.'

# Fixer la résolution des dépendances dès le premier build.
if [[ ! -f Cargo.lock ]]; then
    cargo generate-lockfile
fi

# PIE, Full RELRO, pile non exécutable. Ne pas hériter de flags externes.
unset CARGO_ENCODED_RUSTFLAGS
export RUSTFLAGS='-C relocation-model=pic -C link-arg=-pie -C link-arg=-Wl,-z,relro,-z,now,-z,noexecstack'
export CARGO_TARGET_DIR="$PWD/target"
TARGET=x86_64-unknown-linux-gnu
cargo build --release --locked --target "$TARGET" --bin RMountShield
BIN="$CARGO_TARGET_DIR/$TARGET/release/RMountShield"

# Vérifier le résultat réel, pas seulement les options de compilation.
HEADER=$(readelf -hW "$BIN")
PROGRAM=$(readelf -lW "$BIN")
DYNAMIC=$(readelf -dW "$BIN")
grep -Eq 'Type:.*DYN' <<< "$HEADER" || fail 'ELF non PIE.'
grep -Eq 'FLAGS_1.*PIE' <<< "$DYNAMIC" || fail 'Indicateur PIE absent.'
grep -q GNU_RELRO <<< "$PROGRAM" || fail 'RELRO absent.'
grep -Eq 'BIND_NOW|FLAGS_1.*NOW' <<< "$DYNAMIC" || fail 'BIND_NOW absent.'
awk '$1=="GNU_STACK" { found=1; if ($7 ~ /E/) bad=1 } END { exit (!found || bad) }' <<< "$PROGRAM" || fail 'Pile exécutable ou GNU_STACK absent.'

mkdir -p dist
install -m 0755 "$BIN" dist/RMountShield
(cd dist && sha256sum RMountShield > RMountShield.sha256)
printf '\nCompilation et contrôles ELF réussis.\nBinaire : %s/dist/RMountShield\n' "$PWD"
cat dist/RMountShield.sha256

