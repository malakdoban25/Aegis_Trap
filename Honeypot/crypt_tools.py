"""
Password hash formats used by `openssl passwd` and Python's crypt module:
MD5-crypt ($1$), SHA-256-crypt ($5$) and SHA-512-crypt ($6$), pure Python
(the stdlib crypt module was removed in Python 3.13).

Only string literals typed by the attacker are hashed; nothing is executed.
"""

import hashlib
import secrets

_ITOA = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def salt(n: int) -> str:
    return "".join(secrets.choice(_ITOA) for _ in range(n))


def _b64(v: int, n: int) -> str:
    out = []
    for _ in range(n):
        out.append(_ITOA[v & 0x3f])
        v >>= 6
    return "".join(out)


def md5_crypt(pw: str, s: str, magic: str = "$1$") -> str:
    p, s = pw.encode(), s[:8].encode()
    alt = hashlib.md5(p + s + p).digest()
    ctx = p + magic.encode() + s
    ctx += (alt * (len(p) // 16 + 1))[:len(p)]
    i = len(p)
    while i:
        ctx += b"\0" if i & 1 else p[:1]
        i >>= 1
    final = hashlib.md5(ctx).digest()
    for r in range(1000):
        c = (p if r & 1 else final)
        if r % 3:
            c += s
        if r % 7:
            c += p
        c += final if r & 1 else p
        final = hashlib.md5(c).digest()
    f = final
    enc = (_b64((f[0] << 16) | (f[6] << 8) | f[12], 4) + _b64((f[1] << 16) | (f[7] << 8) | f[13], 4) +
           _b64((f[2] << 16) | (f[8] << 8) | f[14], 4) + _b64((f[3] << 16) | (f[9] << 8) | f[15], 4) +
           _b64((f[4] << 16) | (f[10] << 8) | f[5], 4) + _b64(f[11], 2))
    return f"{magic}{s.decode()}${enc}"


_SHA_ORDER = {
    "sha256": [(0, 10, 20), (21, 1, 11), (12, 22, 2), (3, 13, 23), (24, 4, 14), (15, 25, 5),
               (6, 16, 26), (27, 7, 17), (18, 28, 8), (9, 19, 29)],
    "sha512": [(0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45), (25, 46, 4), (47, 5, 26),
               (6, 27, 48), (28, 49, 7), (50, 8, 29), (9, 30, 51), (31, 52, 10), (53, 11, 32),
               (12, 33, 54), (34, 55, 13), (56, 14, 35), (15, 36, 57), (37, 58, 16), (59, 17, 38),
               (18, 39, 60), (40, 61, 19), (62, 20, 41)],
}


def sha_crypt(pw: str, s: str, algo: str = "sha512", rounds: int = 5000) -> str:
    H = getattr(hashlib, algo)
    size = H().digest_size
    p, s = pw.encode(), s[:16].encode()
    b = H(p + s + p).digest()
    a = p + s + (b * (len(p) // size + 1))[:len(p)]
    i = len(p)
    while i:
        a += b if i & 1 else p
        i >>= 1
    a = H(a).digest()
    dp = H(p * len(p)).digest()
    pseq = (dp * (len(p) // size + 1))[:len(p)]
    ds = H(s * (16 + a[0])).digest()
    sseq = (ds * (len(s) // size + 1))[:len(s)]
    c = a
    for r in range(rounds):
        x = pseq if r & 1 else c
        if r % 3:
            x += sseq
        if r % 7:
            x += pseq
        x += c if r & 1 else pseq
        c = H(x).digest()
    enc = "".join(_b64((c[i] << 16) | (c[j] << 8) | c[k], 4) for i, j, k in _SHA_ORDER[algo])
    enc += _b64((c[31] << 8) | c[30], 3) if algo == "sha256" else _b64(c[63], 2)
    magic = "$5$" if algo == "sha256" else "$6$"
    return f"{magic}{s.decode()}${enc}"
