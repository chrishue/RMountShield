# Politique de sécurité

## Signaler une vulnérabilité

Ne pas ouvrir d'issue publique. Utiliser le [signalement privé de GitHub](https://github.com/chrishue/RMountShield/security/advisories/new) en décrivant l'impact, la version (`RMountShield --check`) et les étapes de reproduction. Une réponse est donnée sous 7 jours.

## Périmètre

Sont notamment concernés : toute sortie du partage depuis le serveur SFTP confiné, toute action du VPS sur l'hôte au-delà du mode demandé (`ro`/`rw`), l'injection dans le terminal local, et le contournement de Landlock, seccomp ou des namespaces.

## Versions prises en charge

Seule la dernière version publiée reçoit des correctifs. RMountShield est un prototype non audité.
