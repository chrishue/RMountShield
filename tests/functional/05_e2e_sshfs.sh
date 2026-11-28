#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Bout en bout : sshd local (sans root) + vrai montage sshfs + démontage.
# Modifie ~/.ssh/config (entrée rms-e2e, retirée à la fin) : activé seulement
# avec RMS_E2E=1, par exemple en CI.
source "$(dirname -- "${BASH_SOURCE[0]}")/../lib.sh"

if [[ ${RMS_E2E:-0} != 1 ]]; then
    printf '  ignoré (RMS_E2E=1 pour l'"'"'activer)\n'
    exit 0
fi
for cmd in /usr/sbin/sshd sshfs fusermount3 ssh-keygen mountpoint; do
    command -v "$cmd" > /dev/null || fail "commande manquante : $cmd"
done

port=${RMS_E2E_PORT:-2222}
sshd_dir=$WORK/sshd
mkdir -m 700 "$sshd_dir"
ssh-keygen -q -t ed25519 -N '' -f "$sshd_dir/host_key"
ssh-keygen -q -t ed25519 -N '' -f "$sshd_dir/client_key"
cp "$sshd_dir/client_key.pub" "$sshd_dir/authorized_keys"
printf 'rms-e2e %s\n' "$(cut -d' ' -f1,2 "$sshd_dir/host_key.pub")" > "$sshd_dir/known_hosts"
cat > "$sshd_dir/sshd_config" <<CONF
Port $port
ListenAddress 127.0.0.1
HostKey $sshd_dir/host_key
AuthorizedKeysFile $sshd_dir/authorized_keys
PidFile $sshd_dir/sshd.pid
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
CONF
/usr/sbin/sshd -f "$sshd_dir/sshd_config" -E "$sshd_dir/sshd.log" || fail "sshd : $(cat "$sshd_dir/sshd.log")"

mkdir -p ~/.ssh && chmod 700 ~/.ssh
config=~/.ssh/config
touch "$config"
cp "$config" "$sshd_dir/config.bak"
cat >> "$config" <<CONF
# rms-e2e début
Host rms-e2e
    HostName 127.0.0.1
    Port $port
    IdentityFile $sshd_dir/client_key
    IdentitiesOnly yes
    HostKeyAlias rms-e2e
    UserKnownHostsFile $sshd_dir/known_hosts
    StrictHostKeyChecking yes
# rms-e2e fin
CONF
restore() {
    cp "$sshd_dir/config.bak" "$config"
    [[ -f $sshd_dir/sshd.pid ]] && kill "$(cat "$sshd_dir/sshd.pid")" 2> /dev/null
    mountpoint -q "$WORK/mnt" 2> /dev/null && fusermount3 -u "$WORK/mnt"
    cleanup
}
trap restore EXIT

share=$(make_share e2e)
mkdir "$WORK/mnt"
destination="$(id -un)@rms-e2e:$WORK/mnt"

"$RMS_BIN" --check "$destination" > "$WORK/check.out" 2>&1 \
    || fail "--check distant : $(cat "$WORK/check.out") ; sshd : $(tail -n 5 "$sshd_dir/sshd.log")"
pass "--check local et distant prêt"

"$RMS_BIN" "$share" "$destination" rw 2> "$WORK/rms.err" &
rms=$!
for _ in $(seq 100); do
    mountpoint -q "$WORK/mnt" && break
    kill -0 "$rms" 2> /dev/null || fail "RMountShield arrêté : $(cat "$WORK/rms.err")"
    sleep 0.2
done
mountpoint -q "$WORK/mnt" || fail "montage absent : $(cat "$WORK/rms.err") ; sshd : $(tail -n 5 "$sshd_dir/sshd.log")"
pass "montage sshfs actif"

[[ $(cat "$WORK/mnt/a.txt") == bonjour ]] || fail "lecture via le montage"
printf 'distant\n' > "$WORK/mnt/depuis-vps.txt"
[[ $(cat "$share/depuis-vps.txt") == distant ]] || fail "écriture via le montage"
pass "lecture et écriture via le montage"

if chmod 4755 "$WORK/mnt/depuis-vps.txt" 2> /dev/null; then :; fi
[[ ! -u $share/depuis-vps.txt ]] || fail "bit setuid posé sur l'hôte via le montage"
pass "setuid refusé via le montage"

fusermount3 -u "$WORK/mnt"
wait "$rms" || fail "code de sortie après démontage : $? ($(cat "$WORK/rms.err"))"
pass "démontage et arrêt propre"
ls -d /tmp/rmountshield.* > /dev/null 2>&1 && fail "répertoire temporaire résiduel"
pass "nettoyage"
