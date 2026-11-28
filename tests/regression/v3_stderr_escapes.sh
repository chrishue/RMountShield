#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# V3 : les séquences d'échappement envoyées par le VPS (via ssh) n'atteignent
# pas le terminal local.
source "$(dirname -- "${BASH_SOURCE[0]}")/../lib.sh"

mkdir "$WORK/bin"
cat > "$WORK/bin/ssh" <<'FAKE'
#!/bin/sh
printf 'avant \033]0;titre-pirate\007\033[31mrouge\033[0m \342\200\256evil apres\n' >&2
exec sleep 30
FAKE
chmod +x "$WORK/bin/ssh"

share=$(make_share escapes)
PATH="$WORK/bin:$PATH" "$RMS_BIN" "$share" u@h:/x ro 2> "$WORK/stderr" &
pid=$!
sleep 2
kill -TERM "$pid"
wait "$pid" || true

grep -q 'ssh: avant' "$WORK/stderr" || fail "message ssh non relayé : $(cat -v "$WORK/stderr")"
grep -q $'\033' "$WORK/stderr" && fail "caractère ESC transmis"
grep -q $'\a' "$WORK/stderr" && fail "caractère BEL transmis"
grep -q $'\u202e' "$WORK/stderr" && fail "caractère bidi transmis"
pass "stderr distant filtré"
ls -d /tmp/rmountshield.* > /dev/null 2>&1 && fail "répertoire temporaire résiduel après SIGTERM"
pass "nettoyage après SIGTERM"
