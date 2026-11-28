#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# V1 : aucun bit setuid/setgid ne doit apparaître sur les fichiers de l'hôte.
source "$(dirname -- "${BASH_SOURCE[0]}")/../lib.sh"

share=$(make_share setuid)
sftp_raw "$share" setuid
expect_refused "chmod 4755 via sftp" "$share" rw "chmod 4755 a.txt"
expect_refused "chmod 2755 via sftp" "$share" rw "chmod 2755 a.txt"
[[ -n $(find "$share" -perm /6000) ]] && fail "fichier setuid/setgid présent : $(find "$share" -perm /6000)"
pass "aucun fichier setuid/setgid sur l'hôte"
