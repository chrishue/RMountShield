#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# --check : tous les prérequis locaux sont validés, dont l'échange SFTP réel.
source "$(dirname -- "${BASH_SOURCE[0]}")/../lib.sh"

"$RMS_BIN" --check > "$WORK/check.out" 2>&1 || fail "--check en échec : $(cat "$WORK/check.out")"
grep -q 'sandbox complète : sftp-server confiné répond' "$WORK/check.out" || fail "échange SFTP non validé"
grep -q 'Résultat : prêt.' "$WORK/check.out" || fail "résultat inattendu"
pass "--check prêt"
