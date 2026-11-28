# SPDX-License-Identifier: MIT OR Apache-2.0
"""Client SFTP brut pour les tests de non-régression.

Construit les paquets à la main pour envoyer des requêtes que le client sftp
d'OpenSSH ne sait pas produire (création avec mode setuid, RENAME classique).

Usage : sftp_raw.py SERVEUR SCÉNARIO ; code de sortie non nul en cas d'échec.
"""

import struct
import subprocess
import sys

SSH_FXP_INIT, SSH_FXP_VERSION = 1, 2
SSH_FXP_OPEN, SSH_FXP_SETSTAT, SSH_FXP_REALPATH, SSH_FXP_RENAME = 3, 9, 16, 18
SSH_FXP_STATUS, SSH_FXP_HANDLE, SSH_FXP_NAME = 101, 102, 104
SSH_FX_OK, SSH_FX_PERMISSION_DENIED = 0, 3
SSH_FXF_WRITE, SSH_FXF_CREAT = 0x02, 0x08
ATTR_PERMISSIONS = 0x04


def string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


class Session:
    def __init__(self, server: str) -> None:
        self.proc = subprocess.Popen([server], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.request_id = 0
        self.send(SSH_FXP_INIT, struct.pack(">I", 3))
        kind, _ = self.receive()
        assert kind == SSH_FXP_VERSION, f"réponse INIT inattendue : {kind}"

    def send(self, kind: int, payload: bytes) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(struct.pack(">IB", len(payload) + 1, kind) + payload)
        self.proc.stdin.flush()

    def receive(self) -> tuple[int, bytes]:
        assert self.proc.stdout is not None
        header = self.proc.stdout.read(5)
        if len(header) < 5:
            raise SystemExit("ÉCHEC : le serveur s'est arrêté")
        length, kind = struct.unpack(">IB", header)
        return kind, self.proc.stdout.read(length - 1)

    def request(self, kind: int, payload: bytes) -> tuple[int, bytes]:
        self.request_id += 1
        self.send(kind, struct.pack(">I", self.request_id) + payload)
        return self.receive()

    def status(self, kind: int, payload: bytes) -> int | str:
        reply, body = self.request(kind, payload)
        if reply == SSH_FXP_STATUS:
            return struct.unpack(">I", body[4:8])[0]
        return "HANDLE" if reply == SSH_FXP_HANDLE else f"type {reply}"

    def alive(self) -> bool:
        reply, _ = self.request(SSH_FXP_REALPATH, string(b"/share"))
        return reply == SSH_FXP_NAME

    def close(self) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.close()
        self.proc.wait(timeout=10)


def expect(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"ÉCHEC : {message}")
    print(f"  ok     {message}")


def setuid(session: Session) -> None:
    """V1 : ni création ni chmod ne posent de bit setuid/setgid sur l'hôte."""
    attrs = struct.pack(">II", ATTR_PERMISSIONS, 0o4755)
    flags = struct.pack(">I", SSH_FXF_WRITE | SSH_FXF_CREAT)
    result = session.status(SSH_FXP_OPEN, string(b"/share/suid.bin") + flags + attrs)
    expect(result == SSH_FX_PERMISSION_DENIED, f"création en mode 04755 refusée ({result})")
    for mode in (0o4755, 0o2755):
        attrs = struct.pack(">II", ATTR_PERMISSIONS, mode)
        result = session.status(SSH_FXP_SETSTAT, string(b"/share/a.txt") + attrs)
        expect(result == SSH_FX_PERMISSION_DENIED, f"chmod {mode:o} refusé ({result})")
    expect(session.alive(), "serveur toujours actif")


def legacy_rename(session: Session) -> None:
    """V6 : le RENAME classique (link puis unlink) ne tue plus le serveur."""
    result = session.status(SSH_FXP_RENAME, string(b"/share/a.txt") + string(b"/share/renomme.txt"))
    expect(result == SSH_FX_OK, f"RENAME classique accepté ({result})")
    expect(session.alive(), "serveur toujours actif")


SCENARIOS = {"setuid": setuid, "legacy-rename": legacy_rename}

if __name__ == "__main__":
    server, scenario = sys.argv[1], sys.argv[2]
    current = Session(server)
    SCENARIOS[scenario](current)
    current.close()
