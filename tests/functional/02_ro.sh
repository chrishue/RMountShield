#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Mode ro : lecture possible, toute modification refusée, hôte inchangé.
source "$(dirname -- "${BASH_SOURCE[0]}")/../lib.sh"

share=$(make_share ro)
printf 'x\n' > "$WORK/local.txt"
before=$(find "$share" -printf '%p %m %s\n' | sort)

expect_ok "lecture" "$share" ro "get a.txt $WORK/lu.txt"
expect_refused "écriture" "$share" ro "put $WORK/local.txt nouveau.txt"
expect_refused "écrasement" "$share" ro "put $WORK/local.txt a.txt"
expect_refused "création de dossier" "$share" ro "mkdir dossier"
expect_refused "suppression de fichier" "$share" ro "rm a.txt"
expect_refused "suppression de dossier" "$share" ro "rmdir sub"
expect_refused "renommage" "$share" ro "rename a.txt b.txt"
expect_refused "chmod" "$share" ro "chmod 600 a.txt"

[[ $(find "$share" -printf '%p %m %s\n' | sort) == "$before" ]] || fail "le partage a été modifié"
pass "partage inchangé"
