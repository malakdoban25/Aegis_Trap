"""
Deterministic curl emulation (curl 7.81.0, the Ubuntu 22.04 package).

The honeypot has no outbound network, so nothing here touches the network.
Every reply is computed from the command line, the session VFS and a few
persona facts:

  * loopback / own address  -> port 22 answers (SSH, so HTTP/0.9 error), every
                                other port is closed (matches `ss -tuln`)
  * reserved / dotless names -> DNS failure
  * other private addresses  -> unrouted inside the VPC: the connect hangs
                                until Ctrl+C
  * public hosts             -> HTTP 200 with an empty body. Output files are
                                created in the VFS (empty).

Each request that reaches a public host is reported through `on_request` so a
separate downloader (outside the honeypot) can fetch and store the file. The
attacker-facing reply never depends on that fetch.

Messages copied from real curl 7.81.0 output are marked [real]; the others
follow curl's source/format and still need checking on a 22.04 box [verify].
"""

import re
import shlex
from datetime import datetime, timezone

import text_tools

HANG_SENTINEL = "\x00__HANG__\x00"
USER_AGENT = "curl/7.81.0"

# [real] progress-meter header, printed to stderr when the body does not go to
# the terminal (-o/-O, stdout redirected or piped).
_METER_HEAD = (
    "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
    "                                 Dload  Upload   Total   Spent    Left  Speed\n"
)
_METER_EMPTY = "  0     0    0     0    0     0      0      0 --:--:-- --:--:-- --:--:--     0"

_TRY_HELP = "curl: try 'curl --help' or 'curl --manual' for more information"  # [real]

# Options that take a value. Anything not listed here or in _BOOL_* is
# rejected as unknown, like real curl does.
_SHORT_ARG = set("AbcCdDeEFHKmoPQrTtuUwxXyYz")
_SHORT_BOOL = set("0123456aBfgGhiIjJklLMnNOpqRsSvVZ#")
_LONG_ARG = {
    "abstract-unix-socket", "cacert", "capath", "cert", "cert-type", "ciphers",
    "config", "connect-timeout", "connect-to", "continue-at", "cookie",
    "cookie-jar", "create-file-mode", "data", "data-ascii", "data-binary",
    "data-raw", "data-urlencode", "dns-interface", "dns-ipv4-addr",
    "dns-ipv6-addr", "dns-servers", "dump-header", "engine", "expect100-timeout",
    "form", "form-string", "ftp-port", "header", "interface", "keepalive-time",
    "key", "key-type", "limit-rate", "local-port", "max-filesize", "max-redirs",
    "max-time", "noproxy", "oauth2-bearer", "output", "output-dir", "pass",
    "proto", "proto-redir", "proxy", "proxy-header", "proxy-user", "proxy1.0",
    "quote", "random-file", "range", "referer", "request", "request-target",
    "resolve", "retry", "retry-delay", "retry-max-time", "socks4", "socks4a",
    "socks5", "socks5-hostname", "speed-limit", "speed-time", "telnet-option",
    "time-cond", "tls-max", "trace", "trace-ascii", "unix-socket", "upload-file",
    "url", "user", "user-agent", "write-out",
}
_LONG_BOOL = {
    "anyauth", "append", "basic", "compressed", "create-dirs", "crlf", "digest",
    "disable", "disable-eprt", "disable-epsv", "fail", "fail-early",
    "fail-with-body", "false-start", "ftp-pasv", "get", "globoff", "head",
    "help", "http0.9", "http1.0", "http1.1", "http2", "http2-prior-knowledge",
    "ignore-content-length", "include", "insecure", "ipv4", "ipv6", "junk-session-cookies",
    "list-only", "location", "location-trusted", "manual", "negotiate", "netrc",
    "netrc-optional", "next", "no-buffer", "no-keepalive", "no-progress-meter",
    "no-sessionid", "ntlm", "path-as-is", "post301", "post302", "post303",
    "progress-bar", "proxy-insecure", "raw", "remote-header-name", "remote-name",
    "remote-name-all", "remote-time", "retry-all-errors", "retry-connrefused",
    "show-error", "silent", "ssl", "ssl-reqd", "styled-output", "suppress-connect-headers",
    "tcp-fastopen", "tcp-nodelay", "tr-encoding", "use-ascii", "verbose", "version",
    "xattr",
}
# Long aliases of the short flags this module acts on.
_LONG_TO_SHORT = {
    "output": "o", "remote-name": "O", "silent": "s", "show-error": "S",
    "verbose": "v", "include": "i", "head": "I", "request": "X", "header": "H",
    "data": "d", "data-ascii": "d", "data-binary": "d", "data-raw": "d",
    "data-urlencode": "d", "form": "F", "form-string": "F", "upload-file": "T",
    "user-agent": "A", "range": "r", "write-out": "w", "progress-bar": "#",
}

# Public-IP echo services attackers use to learn the box's address.
_IP_ECHO = {
    "ifconfig.me", "ifconfig.me/ip", "icanhazip.com", "ipv4.icanhazip.com",
    "ipinfo.io/ip", "api.ipify.org", "ident.me", "eth0.me", "ifconfig.co",
    "checkip.amazonaws.com", "ipecho.net/plain", "myexternalip.com/raw",
    "wtfismyip.com/text", "v4.ident.me",
}
# Protocols the Ubuntu 22.04 libcurl is built with, and their default ports.
_PROTOCOLS = {
    "http": 80, "https": 443, "ftp": 21, "ftps": 990, "sftp": 22, "scp": 22,
    "tftp": 69, "dict": 2628, "gopher": 70, "gophers": 70, "imap": 143,
    "imaps": 993, "ldap": 389, "ldaps": 636, "mqtt": 1883, "pop3": 110,
    "pop3s": 995, "rtmp": 1935, "rtsp": 554, "smb": 445, "smbs": 445,
    "smtp": 25, "smtps": 465, "telnet": 23,
}
_RESERVED_TLDS = {"invalid", "test", "local", "localdomain", "example", "onion", "internal"}


# Addresses captured on the real instance; every tool resolves these the same way.
KNOWN_A = {"example.com": ["104.18.26.120", "104.18.27.120"], "google.com": ["172.217.23.46"]}  # [real]


def _fake_ip(host: str) -> str:
    """Stable fake address for a public host name (same formula as wget)."""
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host):
        return host
    if host.lower() in KNOWN_A:
        return KNOWN_A[host.lower()][0]
    hv = sum(ord(c) for c in host)
    return f"104.{21 + hv % 200}.{hv % 256}.{(hv * 7) % 255 + 1}"


def _is_private(ip: str) -> bool:
    try:
        a, b = (int(x) for x in ip.split(".")[:2])
    except ValueError:
        return False
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or (a == 100 and 64 <= b <= 127)


class _Parsed:
    def __init__(self):
        self.opts = []          # (short_letter_or_long_name, value)
        self.urls = []
        self.error = None


def _parse(argv: list) -> _Parsed:
    p = _Parsed()
    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok.startswith("--") and len(tok) > 2:
            name, eq, val = tok[2:].partition("=")
            key = name[3:] if name.startswith("no-") and name[3:] in _LONG_BOOL else name
            if key in _LONG_ARG:
                if not eq:
                    if i + 1 >= len(argv):
                        p.error = f"curl: option {tok}: requires parameter\n{_TRY_HELP}"
                        return p
                    i += 1
                    val = argv[i]
                p.opts.append((_LONG_TO_SHORT.get(key, key), val))
            elif key in _LONG_BOOL:
                p.opts.append((_LONG_TO_SHORT.get(key, key), None))
            else:
                p.error = f"curl: option {tok}: is unknown\n{_TRY_HELP}"  # [real]
                return p
        elif tok.startswith("-") and len(tok) > 1:
            j = 1
            while j < len(tok):
                c = tok[j]
                if c in _SHORT_ARG:
                    val = tok[j + 1:]
                    if not val:
                        if i + 1 >= len(argv):
                            p.error = f"curl: option -{c}: requires parameter\n{_TRY_HELP}"  # [real]
                            return p
                        i += 1
                        val = argv[i]
                    p.opts.append((c, val))
                    break
                if c in _SHORT_BOOL:
                    p.opts.append((c, None))
                    j += 1
                    continue
                p.error = f"curl: option -{tok[j:]}: is unknown\n{_TRY_HELP}"
                return p
        else:
            p.urls.append(tok)
        i += 1
    return p


def _split_redirects(argv: list):
    """Drop shell redirections; report where stdout/stderr go."""
    out, stdout_to, stderr_hidden = [], None, False
    i = 0
    while i < len(argv):
        t = argv[i]
        nxt = argv[i + 1] if i + 1 < len(argv) else None
        if t in ("2>/dev/null", "2>>/dev/null"):
            stderr_hidden = True
        elif t in ("2>", "2>>") and nxt is not None:
            stderr_hidden = stderr_hidden or nxt == "/dev/null"
            i += 1
        elif t == "2>&1":
            pass
        elif t in ("&>/dev/null", ">&/dev/null"):
            stdout_to, stderr_hidden = "/dev/null", True
        elif t in (">", ">>", "1>", "1>>") and nxt is not None:
            stdout_to = nxt
            i += 1
        elif re.match(r"^1?>>?\S", t):
            stdout_to = re.sub(r"^1?>>?", "", t)
        else:
            out.append(t)
        i += 1
    return out, stdout_to, stderr_hidden


def _vfs_has_file(vfs, path: str) -> bool:
    d, name, _full = vfs._resolve_file(path)
    return bool(d is not None and name and name in d.files)


def _http_date() -> str:
    return datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")


def curl(cmdline: str, *, vfs, username: str, public_ip: str, on_request=None,
         pipe_out: bool = False, split: bool = False):
    """Return curl's terminal output for cmdline, or None to leave it to the caller.

    pipe_out: curl's stdout feeds the next pipeline stage (meter shown, body
    not printed). split: return (stderr_text, stdout_text) instead of one
    string, so a pipeline can pass the body on; early errors stay a string.
    """
    stages = text_tools.split_pipeline(cmdline)
    if not stages:
        return None
    piped = len(stages) > 1 or pipe_out
    try:
        argv = shlex.split(stages[0])
    except ValueError:
        return None
    if not argv or argv[0] != "curl":
        return None
    argv, stdout_to, stderr_hidden = _split_redirects(argv)

    if len(argv) == 1:
        return "" if stderr_hidden else _TRY_HELP  # [real]

    p = _parse(argv)
    if p.error:
        return "" if stderr_hidden else p.error
    flags = {k for k, _v in p.opts}
    if flags & {"h", "help", "manual", "V", "version"}:
        return None  # help/version text not modelled yet

    def val(k):
        vals = [v for kk, v in p.opts if kk == k]
        return vals[-1] if vals else None

    silent = "s" in flags
    show_error = ("S" in flags or not silent) and not stderr_hidden
    warn = not silent and not stderr_hidden  # -s also mutes warnings
    stderr = []

    def fail(msg: str) -> str:
        if show_error:
            stderr.append(msg)
        return "\n".join(stderr)

    if not p.urls:
        return "" if stderr_hidden else f"curl: no URL specified!\n{_TRY_HELP}"  # [real]

    # Only the first URL is modelled; attackers almost always pass one.
    url = p.urls[0]
    m = re.match(r"^(?:([a-zA-Z][a-zA-Z0-9+.-]*)://)?(\[[^\]]*\]|[^/:?#]*)(?::(\d*))?([^?#]*)(\?[^#]*)?", url)
    scheme = (m.group(1) or "http").lower()
    host = (m.group(2) or "").strip("[]").lower()
    if scheme == "file":
        # file:///etc/passwd reads the local (virtual) file.
        fpath = url.split("://", 1)[1]
        fpath = "/" + fpath.split("/", 1)[1] if not fpath.startswith("/") and "/" in fpath else fpath
        content, cat_err = vfs.do_cat([], [fpath])
        if cat_err or content is None:
            return fail(f"curl: (37) Couldn't open file {fpath}")  # [verify]
        return content.rstrip("\n")
    if not host:
        return fail("curl: (3) URL using bad/illegal format or missing URL")  # [real]
    if scheme not in _PROTOCOLS:
        return fail(f'curl: (1) Protocol "{scheme}" not supported or disabled in libcurl')  # [verify]
    is_http = scheme in ("http", "https")
    port = int(m.group(3)) if m.group(3) else _PROTOCOLS[scheme]
    path = (m.group(4) or "/") + (m.group(5) or "")
    if not path.startswith("/"):
        path = "/" + path

    # Warnings curl prints before connecting [real]
    method = val("X")
    if method and method.upper() == "HEAD" and warn:
        stderr.append(
            "Warning: Setting custom HTTP method to HEAD with -X/--request may not work the \n"
            "Warning: way you want. Consider using -I/--head instead."
        )
    rng = val("r")
    if rng is not None and "-" not in rng and warn:
        stderr.append(
            "Warning: A specified range MUST include at least one dash (-). Appending one \n"
            "Warning: for you!"
        )

    # Local files the request reads (uploads = possible exfiltration)
    uploads = []
    for k, v in p.opts:
        if k == "F" and "=@" in v:
            src = v.split("=@", 1)[1].split(";", 1)[0]
            if not _vfs_has_file(vfs, src):
                return fail("curl: (26) Failed to open/read local data from file/application")  # [real]
            uploads.append(src)
        elif k == "T":
            if not _vfs_has_file(vfs, v):
                return fail("curl: (26) Failed to open/read local data from file/application")  # [verify]
            uploads.append(v)
        elif k == "d" and v.startswith("@") and v != "@-":
            if _vfs_has_file(vfs, v[1:]):
                uploads.append(v[1:])
            elif warn:
                stderr.append(f'Warning: Couldn\'t read data from file "{v[1:]}", this makes an empty POST.')  # [real]

    # Where the body goes
    out_file = val("o")
    if "O" in flags and out_file is None:
        out_file = path.split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1] if path.strip("/") else ""
        if not out_file:
            return fail(
                "curl: Remote file name has no length!\n"
                "curl: (23) Failed writing received data to disk/application"
            )  # [real]
    body_to_terminal = out_file is None and stdout_to is None and not piped
    meter = not silent and not body_to_terminal and not stderr_hidden

    # Connection outcome
    own = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "ip-172-31-37-204", "172.31.37.204"}
    if host in own or host.startswith("127."):
        if meter:
            stderr.append(_METER_HEAD + _METER_EMPTY)
        if port == 22:
            return fail("curl: (1) Received HTTP/0.9 when not allowed")  # [verify]
        return fail(f"curl: (7) Failed to connect to {host} port {port} after 0 ms: Connection refused")  # [real]
    is_ip = bool(re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host))
    if not is_ip and ("." not in host or host.rsplit(".", 1)[-1] in _RESERVED_TLDS):
        if meter:
            stderr.append(_METER_HEAD + _METER_EMPTY)
        return fail(f"curl: (6) Could not resolve host: {host}")  # [real]
    if is_ip and _is_private(host):
        # No route inside the VPC: real curl sits in connect() for minutes.
        if meter:
            stderr.append(_METER_HEAD + _METER_EMPTY)
        return "\n".join(stderr) + HANG_SENTINEL

    ip = _fake_ip(host)
    host_path = (host + path).rstrip("/")
    content = public_ip if host_path in _IP_ECHO else ""
    headers = _headers(len(content.encode()), "text/plain" if content else "application/octet-stream")
    req_method = (method or ("HEAD" if "I" in flags else
                             "POST" if val("d") is not None or "F" in flags else
                             "PUT" if "T" in flags else "GET")).upper()

    if on_request is not None:
        on_request({"tool": "curl", "url": url, "host": host, "port": port, "method": req_method,
                    "uploads": uploads, "output": out_file or stdout_to})

    if "v" in flags and not stderr_hidden:
        # TLS handshake lines for https, and protocol dialogue for non-HTTP
        # schemes, are not modelled.
        lines = [f"*   Trying {ip}:{port}...", f"* Connected to {host} ({ip}) port {port} (#0)"]
        if is_http:
            host_hdr = host if port in (80, 443) else f"{host}:{port}"
            lines += [f"> {req_method} {path} HTTP/1.1", f"> Host: {host_hdr}",
                      f"> User-Agent: {val('A') or USER_AGENT}", "> Accept: */*"]
            lines += [f"> {v}" for k, v in p.opts if k == "H"]
            lines += ["> ", "* Mark bundle as not supporting multiuse", "< HTTP/1.1 200 OK"]
            lines += [f"< {h}" for h in headers] + ["< "]
        lines.append(f"* Connection #0 to host {host} left intact")
        stderr.append("\n".join(lines))

    # Response body (stdout)
    if not is_http:
        body = content
    elif "I" in flags:
        body = "\n".join(["HTTP/1.1 200 OK"] + headers) + "\n"
    elif "i" in flags:
        body = "\n".join(["HTTP/1.1 200 OK"] + headers) + "\n\n" + content
    else:
        body = content
    wout = val("w")
    if wout is not None:
        wout = (wout.replace("%{http_code}", "200")
                .replace("%{size_download}", str(len(content.encode())))
                .replace("\\n", "\n"))

    target = out_file if out_file is not None else stdout_to
    if target is not None and target != "/dev/null":
        if vfs.create_file(target, body, username):
            if meter:
                stderr.append(_METER_HEAD + _METER_EMPTY)
            return fail(f"Warning: Failed to create the file {target}: No such file or directory\n"
                        "curl: (23) Failure writing output to destination")  # [verify]
    if meter:
        n = len(content.encode())
        pct = 100 if n else 0
        stderr.append(_METER_HEAD + f"{pct:3d} {n:>5}  {pct:3d} {n:>5}    0     0  {n * 4:>5}      0 "
                      f"--:--:-- --:--:-- --:--:-- {n * 4:>5}")

    if split:
        # stdout: body (and -w text) when it goes to the terminal or the next stage
        to_stdout = out_file is None and stdout_to is None
        stdout = (body if to_stdout else "") + (wout or "" if stdout_to is None else "")
        return "\n".join(stderr), stdout.rstrip("\n")
    parts = list(stderr)
    if body_to_terminal and body:
        parts.append(body.rstrip("\n"))
    if wout and stdout_to is None and not piped:
        parts.append(wout.rstrip("\n"))
    return "\n".join(parts)


def _headers(length: int, ctype: str) -> list:
    return [
        "Server: nginx",
        f"Date: {_http_date()}",
        f"Content-Type: {ctype}",
        f"Content-Length: {length}",
        "Connection: keep-alive",
    ]
