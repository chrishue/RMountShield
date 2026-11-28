#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Lance les suites de tests shell : tests/run.sh [functional|regression|all]
set -uo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")" || exit 2

case ${1:-all} in
    functional) suites=(functional) ;;
    regression) suites=(regression) ;;
    all) suites=(functional regression) ;;
    *) printf 'usage : %s [functional|regression|all]\n' "$0" >&2; exit 2 ;;
esac

failed=0 total=0
for suite in "${suites[@]}"; do
    for test in "$suite"/*.sh; do
        total=$((total + 1))
        [[ ${GITHUB_ACTIONS:-} == true ]] && printf '::group::%s\n' "$test"
        printf '▶ %s\n' "$test"
        status=0
        bash "$test" || status=$?
        [[ ${GITHUB_ACTIONS:-} == true ]] && printf '::endgroup::\n'
        if ((status != 0)); then
            failed=$((failed + 1))
            printf '✗ %s\n' "$test"
        fi
    done
done
printf '\n%d test(s), %d échec(s)\n' "$total" "$failed"
((failed == 0))
