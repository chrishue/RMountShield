# Contribuer à RMountShield

## Branches

| Branche | Rôle | Fusion |
| --- | --- | --- |
| `feat/…`, `fix/…` | travail en cours | PR vers `develop`, **squash** |
| `develop` | intégration | promotion vers `main` (workflow **Promotion**), **merge commit** |
| `main` | versions publiées | protégée ; chaque fusion déclenche la release |

`main` et `develop` sont protégées par des rulesets : pas de push direct, pas de force-push, CI verte obligatoire.

## Commits

Format [Conventional Commits](https://www.conventionalcommits.org/fr/v1.0.0/), vérifié en CI (commitlint et titre de PR) : `feat:`, `fix:`, `docs:`, `test:`, `ci:`, `build:`, `refactor:`, `perf:`, `style:`, `chore:`. Un `!` ou un pied `BREAKING CHANGE:` signale une rupture. La description peut être en français.

```bash
npm ci && npx commitlint --from origin/develop   # vérification locale
```

## Vérifications locales

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test                                 # tests unitaires et CLI
bash build.sh && bash tests/run.sh         # fonctionnels et non-régression
RMS_E2E=1 bash tests/run.sh functional     # + montage sshfs réel (modifie ~/.ssh/config)
```

## Release

Automatique sur `main` avec semantic-release : version calculée depuis les commits, `CHANGELOG.md` et `Cargo.toml` mis à jour, tag `vX.Y.Z`, release GitHub avec le binaire, image `ghcr.io/chrishue/rmountshield`, puis report de `main` sur `develop`.
