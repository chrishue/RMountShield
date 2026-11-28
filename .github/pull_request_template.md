<!-- Base : develop (la promotion vers main passe par le workflow « Promotion »). -->
<!-- Titre au format Conventional Commits : il devient le message du commit (squash). -->

## Objet

## Vérifications

- [ ] `cargo fmt`, `cargo clippy --all-targets -- -D warnings` et `cargo test` passent
- [ ] `bash build.sh && bash tests/run.sh` passent (tests fonctionnels et de non-régression)
- [ ] Documentation mise à jour si le comportement change
- [ ] Impact sécurité évalué (sandbox, seccomp, Landlock, entrées non fiables)
