#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail
umask 077
root=$(realpath -m -- "${1:?rootfs path}")
mkdir -- "$root" # must not exist
mkdir -p "$root"/{etc,share,oldroot,lib,lib64,dev}
touch "$root/dev/null"
exe=/usr/lib/openssh/sftp-server
cp -L --parents "$exe" "$root"
ldd "$exe" | awk '{for(i=1;i<=NF;i++) if($i ~ /^\//) print $i}' | sort -u | while IFS= read -r lib; do cp -L --parents "$lib" "$root"; done
printf 'sandbox:x:0:0:Sandbox:/share:/nonexistent\n' > "$root/etc/passwd"
printf 'sandbox:x:0:\n' > "$root/etc/group"
printf 'passwd: files\ngroup: files\n' > "$root/etc/nsswitch.conf"
