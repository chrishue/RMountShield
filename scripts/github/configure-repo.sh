#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Configure le dépôt GitHub : rulesets protégeant main et develop, réglages de
# sécurité et permissions des workflows. Nécessite gh authentifié avec les
# droits d'administration du dépôt. Idempotent.
set -euo pipefail

repo=${1:-chrishue/RMountShield}
command -v gh > /dev/null || { echo "gh requis" >&2; exit 1; }

# Contrôles CI exigés avant fusion (noms des jobs).
checks=(
    "Rust (fmt, clippy)" "MSRV (Rust 1.75)" "Linters (super-linter)" "Conventional Commits"
    "Licences (REUSE, cargo-deny)" "Build (ELF durci)" "Tests unitaires et couverture"
    "Tests fonctionnels" "Tests de non-régression"
    "CodeQL (rust)" "CodeQL (actions)" "Semgrep" "Gitleaks"
)
checks_json=$(printf '%s\n' "${checks[@]}" | jq -R '{context: .}' | jq -s .)

ruleset() { # nom branche méthodes-de-fusion
    jq -n --arg name "$1" --arg ref "refs/heads/$2" --argjson methods "$3" --argjson checks "$checks_json" '{
      name: $name, target: "branch", enforcement: "active",
      conditions: {ref_name: {include: [$ref], exclude: []}},
      bypass_actors: [{actor_id: 5, actor_type: "RepositoryRole", bypass_mode: "always"}],
      rules: [
        {type: "deletion"},
        {type: "non_fast_forward"},
        {type: "pull_request", parameters: {
          required_approving_review_count: 0, dismiss_stale_reviews_on_push: true,
          require_code_owner_review: false, require_last_push_approval: false,
          required_review_thread_resolution: true, allowed_merge_methods: $methods}},
        {type: "required_status_checks", parameters: {
          strict_required_status_checks_policy: false, required_status_checks: $checks}}
      ]}'
}

apply_ruleset() { # nom json
    local id
    id=$(gh api "repos/$repo/rulesets" --jq ".[] | select(.name == \"$1\") | .id")
    if [[ -n $id ]]; then
        gh api -X PUT "repos/$repo/rulesets/$id" --input - <<< "$2" > /dev/null
    else
        gh api -X POST "repos/$repo/rulesets" --input - <<< "$2" > /dev/null
    fi
    echo "ruleset « $1 » appliqué"
}

apply_ruleset "Protection de main" "$(ruleset "Protection de main" main '["merge"]')"
apply_ruleset "Protection de develop" "$(ruleset "Protection de develop" develop '["squash","merge"]')"

# Dépôt : suppression des branches fusionnées, alertes et correctifs Dependabot,
# signalement privé de vulnérabilités, analyse des secrets.
gh api -X PATCH "repos/$repo" --input - > /dev/null <<'JSON'
{"delete_branch_on_merge": true, "allow_squash_merge": true, "allow_merge_commit": true,
 "allow_rebase_merge": false,
 "security_and_analysis": {"secret_scanning": {"status": "enabled"},
                           "secret_scanning_push_protection": {"status": "enabled"}}}
JSON
gh api -X PUT "repos/$repo/vulnerability-alerts" > /dev/null
gh api -X PUT "repos/$repo/automated-security-fixes" > /dev/null
gh api -X PUT "repos/$repo/private-vulnerability-reporting" > /dev/null
# Workflows : jeton en lecture seule par défaut, création de PR autorisée (promotion).
gh api -X PUT "repos/$repo/actions/permissions/workflow" \
    -F default_workflow_permissions=read -F can_approve_pull_request_reviews=true > /dev/null
echo "réglages du dépôt appliqués"
