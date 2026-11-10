"""
OpenSSH key files in the real wire format, filled with random bytes.

They are not usable keys (no private math behind them), but they parse like
real ones: `ssh-keygen -l` reports the right type, size and a fingerprint
that matches the public file. Used by ssh-keygen (fresh random bytes) and by
the VFS seed (a fixed seed, so every session shows the same keys).
"""

import base64
import struct


def ssh_string(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _mpint(b: bytes) -> bytes:
    if b and b[0] & 0x80:
        b = b"\x00" + b
    return ssh_string(b)


def public_blob(ktype: str, bits: int, randbytes):
    """(blob, ssh type name, display type); randbytes(n) -> bytes."""
    if ktype == "rsa":
        n = bytearray(randbytes(bits // 8))
        n[0] |= 0x80
        n[-1] |= 1
        return ssh_string(b"ssh-rsa") + _mpint(b"\x01\x00\x01") + _mpint(bytes(n)), "ssh-rsa", "RSA"
    if ktype == "ed25519":
        return ssh_string(b"ssh-ed25519") + ssh_string(randbytes(32)), "ssh-ed25519", "ED25519"
    curve = {256: "nistp256", 384: "nistp384", 521: "nistp521"}[bits]
    plen = {256: 65, 384: 97, 521: 133}[bits]
    name = f"ecdsa-sha2-{curve}"
    point = b"\x04" + randbytes(plen - 1)
    return ssh_string(name.encode()) + ssh_string(curve.encode()) + ssh_string(point), name, "ECDSA"


def private_pem(blob: bytes, comment: str, ktype: str, bits: int, randbytes) -> str:
    body = (b"openssh-key-v1\x00" + ssh_string(b"none") + ssh_string(b"none") + ssh_string(b"")
            + struct.pack(">I", 1) + ssh_string(blob))
    secret = {"rsa": bits // 8 * 4 + 40, "ed25519": 120, "ecdsa": bits // 8 * 3 + 40}[ktype]
    body += ssh_string(randbytes(secret) + comment.encode())
    enc = base64.b64encode(body).decode()
    lines = [enc[k:k + 70] for k in range(0, len(enc), 70)]
    return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END OPENSSH PRIVATE KEY-----"


def public_line(blob: bytes, name: str, comment: str) -> str:
    return f"{name} {base64.b64encode(blob).decode()} {comment}"
