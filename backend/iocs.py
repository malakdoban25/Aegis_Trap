"""
IOC extraction from one command line (code, not the model).

    extract("wget http://198.51.100.7/x.sh") ->
        [{"type": "url", "value": "http://198.51.100.7/x.sh", "source": "command"},
         {"type": "ipv4", "value": "198.51.100.7", "source": "command"}]

Types: ipv4, ipv6, url, domain, md5, sha1, sha256, pool, wallet_monero,
wallet_bitcoin, wallet_ethereum. source is "command" (seen as typed) or
"base64" (seen after decoding an inline base64 blob, e.g.
`echo <b64> | base64 -d`). Every IOC is only "seen in the command": nothing
is looked up, resolved or verified, and an attacker can type fake ones.

Mining (pool, wallet_*): a pool is "host:port" taken from a stratum URL or from
the value of -o / --url / --pool (port required there, so `ssh -o Opt=1` and
`curl -o file` are not pools); its host is also reported as ipv4/ipv6/domain.
Wallets: Monero (95 or 106 chars, base58 alphabet, starts with 4 or 8: no
checksum, Monero uses Keccak), Bitcoin legacy 1.../3... (Base58Check verified),
Ethereum 0x + 40 hex. Not covered: bech32 (bc1...), Litecoin, Ravencoin,
Zcash and other coins.

The input is hostile. Each pattern below is a single character class run
(no nested quantifiers), so matching stays linear even on a 16384-char line;
the candidates are then checked in plain Python. Output size is capped.
"""

import base64
import binascii
import hashlib
import ipaddress
import re

MAX_INPUT = 16384        # the honeypot's line limit
MAX_IOCS = 200
MAX_B64_BLOBS = 20
MAX_DEPTH = 2            # base64 inside base64
MAX_VALUE = 2048         # longer URLs are cut (and marked "truncated")
MIN_B64 = 16

_URL = re.compile(r"(?i)\b(?:https?|ftps?|tftp|sftp|wss?)://[^\s'\"<>`|;(){}\\]+")
_HOSTISH = re.compile(r"[A-Za-z0-9.-]+")
_IPV6ISH = re.compile(r"[0-9A-Fa-f:.]+")
_HEX = re.compile(r"[0-9A-Fa-f]+")
_B64 = re.compile(r"[A-Za-z0-9+/_-]+={0,2}")
_HASHES = {32: "md5", 40: "sha1", 64: "sha256"}
_ALNUM = re.compile(r"[A-Za-z0-9]+")
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_SET = frozenset(_B58)
# stratum+tcp://user:pass@host:3333/path  (group 1 = everything after "://")
_STRATUM = re.compile(r"(?i)\bstratum[0-9]*(?:\+[a-z]+)?://([^\s'\"<>`|;(){}\\]+)")
# miner flag: -o host:port | --url=host:port | --pool "tcp://host:port"
# (group 1 = host[:port], path cut off); each part is one character-class run.
_POOL_FLAG = re.compile(
    r"(?:^|\s)(?:-o|--url|--pool)(?:\s+|=)['\"]?"
    r"(?:(?:stratum[0-9]*(?:\+[a-z]+)?|tcp|ssl|tls)://)?"
    r"([^\s'\"<>`|;(){}\\/]+)")

# Two-letter TLDs are country codes; these ones are far more often file
# extensions (install.sh, x.py, Makefile.am, a.tar.gz), so outside a URL or
# user@host they are not taken as domains.
_EXTENSION_TLDS = {
    "sh", "py", "pl", "pm", "rb", "so", "md", "rs", "ps", "cc", "cs", "gz", "xz",
    "lz", "in", "am", "ac", "ai", "ml", "mk", "hs", "el", "ko", "db", "cf", "sc",
    "sv", "ex", "kt", "jl", "pk", "bz", "ts", "js", "mo", "po", "id",
}
# Longer TLDs accepted outside a URL (a URL's host is always taken).
_TLDS = {
    "com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "name", "pro",
    "xyz", "top", "online", "site", "club", "live", "shop", "store", "app", "dev",
    "cloud", "tech", "space", "fun", "host", "website", "icu", "vip", "work", "link",
    "click", "win", "bid", "stream", "download", "onion", "lol", "monster", "cyou",
    "buzz", "rest", "bar", "today", "world", "life", "network", "services", "email",
    "systems", "digital", "zone", "page", "blog", "news", "asia", "mobi", "tel",
    "travel", "cam", "ltd", "group", "art", "run", "one", "best",
}
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")


class _Collector:
    def __init__(self):
        self.items, self.seen = [], set()

    def add(self, kind, value, source):
        key = (kind, value)
        if key in self.seen or len(self.items) >= MAX_IOCS:
            return
        self.seen.add(key)
        item = {"type": kind, "value": value[:MAX_VALUE], "source": source}
        if len(value) > MAX_VALUE:
            item["truncated"] = True
        self.items.append(item)


def _ip(text):
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    return addr


def _domain(token, allow_any_tld):
    name = token.strip(".-").lower()
    if len(name) > 253 or "." not in name:
        return None
    labels = name.split(".")
    if any(not label or len(label) > 63 or not _LABEL.match(label) for label in labels):
        return None
    tld = labels[-1]
    if not tld.isalpha() or len(tld) < 2:
        return None
    if allow_any_tld:
        return name
    if len(tld) == 2:
        return None if tld in _EXTENSION_TLDS else name
    return name if tld in _TLDS else None


def _url_host(url):
    rest = url.split("://", 1)[1]
    host = re.split(r"[/?#]", rest, maxsplit=1)[0].rsplit("@", 1)[-1]
    if host.startswith("["):                      # http://[2001:db8::1]:8080/
        return host[1:].split("]", 1)[0]
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def _host_port(text, require_port):
    """(host, port) from 'user:pw@host:3333/x', '[::1]:3333' or 'host'; None if invalid."""
    text = re.split(r"[/?#]", text.rsplit("@", 1)[-1], maxsplit=1)[0]
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    elif text.count(":") <= 1:
        host, _, port = text.partition(":")
    else:
        return None
    if port and not (port.isascii() and port.isdigit() and 1 <= int(port) <= 65535):
        return None
    if require_port and not port:
        return None
    addr = _ip(host)
    if addr is not None:
        return str(addr), port
    name = _domain(host, allow_any_tld=True)       # a pool host is a domain by context
    return (name, port) if name else None


def _pools(text, source, out):
    candidates = [(m.group(1), False) for m in _STRATUM.finditer(text)]
    candidates += [(m.group(1), True) for m in _POOL_FLAG.finditer(text)]
    for raw, require_port in candidates:
        parsed = _host_port(raw.rstrip(".,:'\""), require_port)
        if parsed is None:
            continue
        host, port = parsed
        addr = _ip(host)
        shown = "[%s]" % host if addr is not None and addr.version == 6 else host
        out.add("pool", shown + (":" + port if port else ""), source)
        if addr is not None:
            out.add("ipv%d" % addr.version, host, source)
        else:
            out.add("domain", host, source)


def _btc_ok(addr):
    """Base58Check for legacy Bitcoin addresses (version byte 0 for '1', 5 for '3')."""
    num = 0
    for ch in addr:
        num = num * 58 + _B58.index(ch)
    try:
        raw = num.to_bytes(25, "big")
    except OverflowError:
        return False
    if raw[0] != (0 if addr[0] == "1" else 5):
        return False
    return hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]


def _wallets(text, source, out):
    for m in _ALNUM.finditer(text):
        run, n = m.group(0), len(m.group(0))
        if n == 42 and run[:2] in ("0x", "0X") and _HEX.fullmatch(run, 2):
            if len(set(run[2:].lower())) > 4:
                out.add("wallet_ethereum", run.lower(), source)
        elif n in (95, 106) and run[0] in ("48" if n == 95 else "4") and _B58_SET.issuperset(run):
            if len(set(run)) > 4:
                out.add("wallet_monero", run, source)
        elif 26 <= n <= 35 and run[0] in "13" and _B58_SET.issuperset(run) and _btc_ok(run):
            out.add("wallet_bitcoin", run, source)


def _scan(text, source, out, depth):
    for m in _URL.finditer(text):
        url = m.group(0).rstrip(".,:'\"")
        out.add("url", url, source)
        host = _url_host(url)
        addr = _ip(host)
        if addr is not None:
            out.add("ipv%d" % addr.version, str(addr), source)
        else:
            name = _domain(host, allow_any_tld=True)
            if name:
                out.add("domain", name, source)

    for m in _HOSTISH.finditer(text):
        token = m.group(0).strip(".-")
        if token.count(".") == 3 and token.replace(".", "").isdigit():
            addr = _ip(token)                     # 1.2.3.400 or 01.2.3.4: not an IP
            if addr is not None and addr.version == 4:
                out.add("ipv4", str(addr), source)
            continue
        after_at = m.start() > 0 and text[m.start() - 1] == "@"
        name = _domain(token, allow_any_tld=after_at)
        if name:
            out.add("domain", name, source)

    for m in _IPV6ISH.finditer(text):
        token = m.group(0).strip(".:") if "::" not in m.group(0) else m.group(0).rstrip(".")
        if token.count(":") < 2 or token == "::":
            continue
        addr = _ip(token)
        if addr is not None and addr.version == 6:
            out.add("ipv6", str(addr), source)

    for m in _HEX.finditer(text):
        token = m.group(0)
        kind = _HASHES.get(len(token))
        if kind == "sha1" and text[max(0, m.start() - 2):m.start()].lower() == "0x":
            continue                                  # 0x + 40 hex is an Ethereum wallet, not a SHA-1
        if kind and len(set(token.lower())) > 4 and not token.isdigit():
            out.add(kind, token.lower(), source)

    _pools(text, source, out)
    _wallets(text, source, out)

    if depth < MAX_DEPTH:
        for decoded in _base64_blobs(text):
            _scan(decoded, "base64", out, depth + 1)


def _base64_blobs(text):
    found = 0
    for m in _B64.finditer(text):
        blob = m.group(0)
        if len(blob) < MIN_B64 or _HEX.fullmatch(blob):
            continue
        found += 1
        if found > MAX_B64_BLOBS:
            return
        body = blob.rstrip("=")
        padded = body + "=" * (-len(body) % 4)
        try:
            if "-" in body or "_" in body:
                raw = base64.urlsafe_b64decode(padded)
            else:
                raw = base64.b64decode(padded, validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        printable = sum(ch.isprintable() or ch in "\t\n\r" for ch in decoded)
        if decoded and printable / len(decoded) >= 0.95:
            yield decoded[:MAX_INPUT]


def extract(command, decode_base64=True):
    """IOCs seen in one command line, deduplicated, in first-seen order.
    decode_base64=False only looks at the text as written (used to check the
    report model's prose, where long words are not base64 blobs)."""
    if not isinstance(command, str):
        return []
    out = _Collector()
    _scan(command[:MAX_INPUT], "command", out, 0 if decode_base64 else MAX_DEPTH)
    return out.items
