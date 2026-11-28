#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Mode rw : les opérations SFTP courantes aboutissent et se reflètent sur l'hôte.
source "$(dirname -- "${BASH_SOURCE[0]}")/../lib.sh"

share=$(make_share rw)
printf 'contenu envoyé\n' > "$WORK/local.txt"

expect_ok "lecture" "$share" rw "get a.txt $WORK/lu.txt"
cmp -s "$share/a.txt" "$WORK/lu.txt" || fail "contenu lu différent"

expect_ok "écriture" "$share" rw "put $WORK/local.txt envoye.txt"
cmp -s "$WORK/local.txt" "$share/envoye.txt" || fail "contenu écrit différent"

expect_ok "renommage" "$share" rw "rename envoye.txt renomme.txt"
[[ -f $share/renomme.txt && ! -e $share/envoye.txt ]] || fail "renommage non appliqué"

expect_ok "création de dossier" "$share" rw "mkdir dossier"
[[ -d $share/dossier ]] || fail "dossier absent"

expect_ok "suppression" "$share" rw "rm renomme.txt" "rmdir dossier"
[[ ! -e $share/renomme.txt && ! -e $share/dossier ]] || fail "suppression non appliquée"

expect_ok "chmod sans bit spécial" "$share" rw "chmod 640 a.txt"
[[ $(stat -c %a "$share/a.txt") == 640 ]] || fail "droits non appliqués"
