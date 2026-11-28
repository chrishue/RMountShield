# shellcheck shell=bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Bibliothèque commune des tests fonctionnels et de non-régression.
# Le serveur est lancé par le vrai binaire (RMountShield --serve) derrière sftp -D.

set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
RMS_BIN=${RMS_BIN:-$ROOT_DIR/dist/RMountShield}
[[ -x $RMS_BIN ]] || { printf 'binaire introuvable : %s (lancer build.sh ou définir RMS_BIN)\n' "$RMS_BIN" >&2; exit 2; }

WORK=$(mktemp -d /tmp/rms-test.XXXXXX)
cleanup() {
    chmod -R u+w "$WORK" 2>/dev/null || true
    rm -rf -- "$WORK"
}
trap cleanup EXIT

# En CI GitHub, l'échec devient aussi une annotation, lisible sans les logs.
fail() {
    printf '  ÉCHEC : %s\n' "$*" >&2
    if [[ ${GITHUB_ACTIONS:-} == true ]]; then
        local message="$*"
        message=${message//'%'/'%25'}
        message=${message//$'\r'/'%0D'}
        message=${message//$'\n'/'%0A'}
        local script
        script=$(realpath -- "$0")
        printf '::error file=%s,title=%s::%s\n' "${script#"$ROOT_DIR"/}" "$(basename -- "$0")" "$message"
    fi
    exit 1
}
pass() { printf '  ok     %s\n' "$*"; }

# make_share NOM : partage contenant a.txt et sub/ ; affiche son chemin.
make_share() {
    local dir=$WORK/$1
    mkdir -p "$dir/sub"
    printf 'bonjour\n' > "$dir/a.txt"
    printf '%s\n' "$dir"
}

# server_wrapper PARTAGE MODE : script utilisable par sftp -D (chemin sans espace).
server_wrapper() {
    local wrapper
    wrapper=$(mktemp "$WORK/serve.XXXXXX")
    printf '#!/bin/sh\nexec "%s" --serve "%s" "%s"\n' "$RMS_BIN" "$1" "$2" > "$wrapper"
    chmod +x "$wrapper"
    printf '%s\n' "$wrapper"
}

# sftp_batch PARTAGE MODE COMMANDE... : exécute les commandes dans une session ;
# la sortie est dans $WORK/sftp.out ; le statut est celui de sftp (échec à la
# première commande refusée).
sftp_batch() {
    local share=$1 mode=$2
    shift 2
    printf '%s\n' "$@" > "$WORK/batch"
    sftp -q -b "$WORK/batch" -D "$(server_wrapper "$share" "$mode")" > "$WORK/sftp.out" 2>&1
}

# expect_ok / expect_refused DESCRIPTION PARTAGE MODE COMMANDE...
expect_ok() {
    local description=$1
    shift
    sftp_batch "$@" || fail "$description : $(cat "$WORK/sftp.out")"
    pass "$description"
}
expect_refused() {
    local description=$1
    shift
    if sftp_batch "$@"; then fail "$description : accepté à tort"; fi
    pass "$description"
}

# sftp_raw PARTAGE SCÉNARIO : client SFTP brut (paquets construits à la main).
sftp_raw() {
    python3 -I "$ROOT_DIR/tests/regression/sftp_raw.py" "$(server_wrapper "$1" rw)" "$2"
}
