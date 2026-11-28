#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Appelé par semantic-release (étape prepare) : version de Cargo, année du
# copyright des licences, puis build durci du binaire attaché à la release.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."

version=${1:?version attendue}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "version invalide : $version" >&2; exit 1; }

# Version du paquet (première occurrence, dans [package]) et du verrou.
sed -i "0,/^version = \".*\"$/s//version = \"$version\"/" Cargo.toml
cargo update --workspace

# Copyright : 2026, ou 2026-AAAA les années suivantes.
year=$(date -u +%Y)
first=2026
range=$first
((year > first)) && range="$first-$year"
for file in LICENSE-MIT LICENSES/MIT.txt; do
    sed -i -E "s/^Copyright \(c\) [0-9]{4}(-[0-9]{4})? /Copyright (c) $range /" "$file"
done

bash build.sh
