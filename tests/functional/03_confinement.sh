#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Confinement : seul le partage est visible ; les fichiers de l'hôte restent hors d'atteinte.
source "$(dirname -- "${BASH_SOURCE[0]}")/../lib.sh"

share=$(make_share confinement)
ln -s /etc/hostname "$share/lien-absolu"
ln -s ../../../../../../etc/hostname "$share/lien-relatif"

expect_ok "/etc/passwd factice" "$share" ro "get /etc/passwd $WORK/passwd"
[[ $(cat "$WORK/passwd") == "sandbox:x:0:0:Sandbox:/share:/nonexistent" ]] || fail "/etc/passwd de l'hôte visible"

expect_ok "racine minimale" "$share" ro "ls -1 /"
grep -qE '^/?(home|root|proc|sys|var)$' "$WORK/sftp.out" && fail "répertoire de l'hôte visible : $(cat "$WORK/sftp.out")"
pass "aucun répertoire de l'hôte à la racine"

expect_refused "lien absolu vers l'hôte" "$share" ro "get lien-absolu $WORK/x"
expect_refused "lien relatif vers l'hôte" "$share" ro "get lien-relatif $WORK/x"
expect_refused "remontée par .." "$share" ro "get ../../../../etc/hostname $WORK/x"
expect_refused "ancienne racine" "$share" ro "get /oldroot/etc/hostname $WORK/x"
expect_refused "écriture hors partage en rw" "$share" rw "put $WORK/passwd /etc/evil"
