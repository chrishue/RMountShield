// SPDX-License-Identifier: MIT OR Apache-2.0
// Conventional Commits : https://www.conventionalcommits.org/fr/v1.0.0/
export default {
  extends: ["@commitlint/config-conventional"],
  rules: {
    // Les descriptions sont en français : pas de contrainte de casse.
    "subject-case": [0],
  },
  // Les corps des PR Dependabot contiennent de longues URL.
  ignores: [(message) => /^Signed-off-by: dependabot\[bot\]/m.test(message)],
};
