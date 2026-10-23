import os
import re
import shlex


def first_command_segment(s: str) -> str:
    """Return text before the first unquoted shell command separator."""
    in_single = False
    in_double = False
    current = []
    i = 0
    while i < len(s):
        c = s[i]
        if c == "'" and not in_double:
            in_single = not in_single
            current.append(c)
        elif c == '"' and not in_single:
            in_double = not in_double
            current.append(c)
        elif c == "\\" and not in_single and i + 1 < len(s):
            current.append(c)
            current.append(s[i + 1])
            i += 1
        elif not in_single and not in_double and (
            c == ";" or (c == "&" and i + 1 < len(s) and s[i + 1] == "&")
        ):
            break
        else:
            current.append(c)
        i += 1
    return "".join(current).strip()


def extract_base_cmd(s: str) -> str:
    """Extract the base executable name from a shell command string.

    Handles env-prefix tokens (KEY=VALUE), absolute/relative paths, and
    unmatched-quote inputs gracefully. Returns '' for empty input.
    """
    if not s or not s.strip():
        return ""

    s = first_command_segment(s)
    if not s:
        return ""

    try:
        tokens = shlex.split(s, posix=True)
    except ValueError:
        tokens = s.split()

    _env_prefix = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*=')
    for token in tokens:
        if _env_prefix.match(token):
            continue
        return os.path.basename(token)

    return ""
