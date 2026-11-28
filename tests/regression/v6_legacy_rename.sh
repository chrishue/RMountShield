#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# V6 : un RENAME SFTP classique (link() côté serveur) ne doit pas tuer le serveur.
source "$(dirname -- "${BASH_SOURCE[0]}")/../lib.sh"

share=$(make_share rename)
sftp_raw "$share" legacy-rename
[[ -f $share/renomme.txt && ! -e $share/a.txt ]] || fail "renommage non appliqué sur l'hôte"
pass "renommage appliqué sur l'hôte"
