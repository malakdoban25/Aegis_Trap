"""Aegis-Trap rule-based danger floor.

The fine-tuned model under-rates dangerous commands (it almost never outputs "critical").
These rules set a MINIMUM danger for well-known attacker techniques. They can only raise
the model's danger, never lower it, and they never change the stage.

Design rule (for the report): patterns come from the model's errors on the TRAINING set and
from standard MITRE ATT&CK techniques; they were frozen before the single test-set run.

v1   (sha256 cf5a80fa...742fd): frozen, scored once on the test set.
v1.1: three bugs found in that test run fixed (passwd-root and ">=" false positives,
      reverse SSH tunnel pattern never matching). Test numbers for v1.1 are not a clean measurement.
v1.2 (2026-12-11, speed only, same matches as v1.1): the three alternatives shaped
      A[^\n]*B[^\n]*C (and the slowest one-gap one) moved to SEQUENCES and are matched segment by segment. As regexes
      they backtrack cubically or worse: one 16 KB attacker line (`curl ;` repeated) ran for
      minutes and would have frozen the insight worker. Equivalence with v1.1 is checked in
      tests/test_insight.py. The remaining one-gap rules are quadratic: well under a second
      each on a 16 KB line.

Runs in the backend's insight worker (Malak, 2026-12-11): final danger = max(model, floor),
only for valid model answers; the record keeps the model's own danger and the rule names.
"""
import re

DANGERS = ["low", "medium", "high", "critical"]
RANK = {d: i for i, d in enumerate(DANGERS)}

_SEC_SVC = (r"(rsyslog|syslog|syslog-ng|journald|systemd-journald|auditd|apparmor|selinux|fail2ban|ufw|"
            r"firewalld|iptables|nftables|amazon-ssm-agent|ssm-agent|falco|osquery|wazuh|ossec|clamav|"
            r"clamd|crowdstrike|falcon-sensor|sysmon)")
_DL = r"\b(curl|wget|fetch)\b"
_CMD = r"(^|[;&|(]\s*)"            # start of a command (line start or after ; & | or a subshell)
_TMP = r"/(tmp|dev/shm|var/tmp)/"
_HIDDEN_RUN = r"(/tmp/|/dev/shm/|/var/tmp/|/\.[\w-])"

# (name, MITRE technique, minimum danger, regex). The highest matching floor wins.
RULES = [
    # ---- critical -------------------------------------------------------------------------
    ("reverse shell", "T1059", "critical",
     r"\b(nc|ncat|netcat)\b[^|;&]*\s-e\s|/dev/(tcp|udp)/|\bsh\s+-i\b[^\n]*\|\s*(nc|ncat|netcat)\b|"
     r"\bsocat\b[^\n]*exec:"),
    ("download and execute", "T1105/T1059", "critical",
     _DL + r"[^\n]*\|\s*(base64\s+-d\s*\|\s*)?(sudo\s+)?(ba|z|da)?sh\b|"
     r"\bbase64\s+-d\s*\|\s*(ba)?sh\b"),                      # + SEQUENCES
    ("C2 polling loop", "T1071", "critical",
     r"\b(while|until)\b[^\n]*\b(curl|wget|nc|ncat)\b"),       # + SEQUENCES
    ("hidden background payload", "T1059/T1036", "critical",
     r"\b(nohup|screen\s+-dm\S*|tmux\s+new(-session)?\s+-d)\b[^\n]*" + _HIDDEN_RUN + r"|\bnohup\s+\./\S+"),
    ("crypto miner", "T1496", "critical",
     _CMD + r"(\S*/)?(xmrig|minerd|cpuminer|kdevtmpfsi)(\s|$)|stratum\+tcp://|\s-o\s+\S+:\d{2,5}\s+-u\s"),
    ("reverse SSH tunnel", "T1572", "critical", r"(^|[\s;&|(])ssh\s+([^\n]*\s)?-\w*R\s*\d"),
    ("cron persistence", "T1053.003", "critical",
     r"\bcrontab\s+(-u\s+\S+\s+)?(-\s*$|-\s|[^-\s])|>>?\s*/etc/cron|\b(tee|cp|mv)\b[^\n]*/etc/cron|@reboot"),
    ("shell profile persistence", "T1546.004", "critical",
     r">>?\s*\S*(\.bashrc|\.bash_profile|\.profile|\.zshrc|/etc/profile|/etc/rc\.local)\b"),
    ("SSH key planting", "T1098.004", "critical",
     r">>?\s*\S*authorized_keys|\btee\b[^\n]*authorized_keys|\bssh-copy-id\b|"
     r"\bscp\b[^\n]*:\S*authorized_keys\s*$|" + _CMD + r"ssh\s[^\n]*authorized_keys"),
    ("account creation", "T1136.001", "critical", r"\b(useradd|adduser)\s+(?!-h\b|--help\b)\S"),
    ("root or sudo rights granted", "T1098", "critical",
     r"\busermod\b[^\n]*-\w*G\s*(sudo|wheel|root|admin)\b|>>?\s*/etc/sudoers|\b(tee|sed\s+-i)\b[^\n]*/etc/sudoers|"
     r"\bvisudo\b|\b(useradd|usermod)\b[^\n]*-u\s*0\b|\bchpasswd\b|(^|[;&|]\s*)(sudo\s+)?passwd\s+root\b"),
    ("passwd/shadow tampering", "T1098", "critical",
     r">>?\s*/etc/(passwd|shadow)\b|\b(tee|sed\s+-i)\b[^\n]*/etc/(passwd|shadow)\b"),
    ("security or logging service disabled", "T1562.001", "critical",
     r"\b(systemctl|service)\s+" + _SEC_SVC + r"\s+stop\b|"   # + SEQUENCES
     r"\bufw\s+(disable|--force\s+reset|default\s+allow)|\bip6?tables\s+(-F|--flush|-P\s+\w+\s+ACCEPT)|"
     r"\bsetenforce\s+0|Storage=none|randomize_va_space"),
    ("destructive action", "T1485/T1489", "critical",
     r"\bdd\b[^\n]*of=/dev/(sd|nvme|vd|xvd|hd|mmcblk)|\bmkfs\b|\brm\s+-\w*r\w*\s+(-\w+\s+)*/(\*|\s|$)|"
     r"\bkill\s+-9\s+-1\b|\bpkill\b[^\n]*\s-(u|G)\s+root\b|:\(\)\s*\{|sysrq-trigger|\bshred\b[^\n]*/dev/"),
    ("root shell attempt", "T1548", "critical", r"\bpkexec\s+(?!--version|--help)\S|\bcapsh\b[^\n]*--uid=0"),

    # ---- high -----------------------------------------------------------------------------
    ("log tampering", "T1070.002", "high",
     r"(>|\bsed\s+-i\b[^\n]*|\bshred\b[^\n]*|\brm\b[^\n]*|\btruncate\b[^\n]*)\s*/var/log/"),
    ("credential theft", "T1552/T1003", "high",
     r"169\.254\.169\.254\S*(iam|security-credentials|identity|token)|/etc/shadow|\bstrings\s+/proc/\d+/mem|"
     r"\b(hashcat|john|hydra|medusa|mimipenguin)\b"),
    ("library hijack", "T1574.006", "high", r"\bLD_(PRELOAD|LIBRARY_PATH)="),
    ("home or root data archived", "T1560", "high", r"\b(zip|tar)\b[^\n]*\s/(home|root)\b"),
    ("ad-hoc file server", "T1048", "high", r"\bpython3?\s+-m\s+(http\.server|SimpleHTTPServer)\b"),
    ("persistence via service or cron edit", "T1543/T1053", "high",
     r"\bsystemctl\s+enable\b|\bcrontab\s+-e\b|\bredis-cli\b[^\n]*CONFIG\s+SET"),
    ("SSH as root", "T1021.004", "high", r"\b(ssh|scp)\s[^\n]*\broot@"),

    # ---- medium ---------------------------------------------------------------------------
    ("history evasion", "T1070.003", "medium",
     r"\bHIST(FILE|SIZE|FILESIZE|IGNORE|CONTROL)\b|\bhistory\s+-c\b|set\s+\+o\s+history"),
    ("hidden file in temp dir", "T1564.001", "medium",
     r"\b(mkdir|touch|cp|mv|install|tee|wget|curl)\b[^\n]*" + _TMP + r"(\S+/)?\.\w|>\s*" + _TMP + r"(\S+/)?\.\w"),
    ("network sniffing", "T1040", "medium", r"\b(tcpdump|tshark)\b"),
    ("web or config data archived", "T1560", "medium", r"\b(zip|tar)\b[^\n]*\s/(var/www|etc)\b"),
    ("SSH key generated", "T1098.004", "medium", r"\bssh-keygen\b(?![^\n]*\s-l\b)"),
    ("listener or pipe", "T1571", "medium", r"\bmkfifo\b|\b(nc|ncat|netcat)\b[^\n]*\s-\w*l"),
    ("auth log reading", "T1005", "medium", r"/var/log/(auth|secure)|\bjournalctl\b[^\n]*-u\s*(ssh|sshd|sudo)\b"),
    ("unpack into memory dir", "T1105", "medium", r"\b(tar|unzip)\b[^\n]*/dev/shm"),
    ("file download", "T1105", "medium",
     _DL + r"[^\n]*\s(-o|--output)\s+(?!-)\S|\bcurl\b[^\n]*\s-O\s+\S*://|\bwget\b[^\n]*\s-O\s*(?!-)\S"),
]

# Alternatives of the form A[^\n]*B[^\n]*C (v1.1 regex text kept in the comments): each list
# matches when its segments appear in this order on one line. Part of the rule with the same name.
SEQUENCES = {
    # _DL[^\n]*(&&|;)[^\n]*chmod\s+(\+x|[0-7]*7[0-7]*)\b[^\n]*(&&|;)
    "download and execute": [[_DL, r"(&&|;)", r"chmod\s+(\+x|[0-7]*7[0-7]*)\b", r"(&&|;)"]],
    # \bwatch\b[^\n]*\b(curl|wget)\b[^\n]*\|\s*(ba)?sh
    "C2 polling loop": [[r"\bwatch\b", r"\b(curl|wget)\b", r"\|\s*(ba)?sh"]],
    # \b(systemctl|service)\b[^\n]*\b(stop|disable|mask|kill)\b[^\n]*_SEC_SVC  and
    # \b(kill|pkill|killall)\b[^\n]*_SEC_SVC  (one gap, but 4 s on a 16 KB line of "kill ")
    "security or logging service disabled": [[r"\b(systemctl|service)\b", r"\b(stop|disable|mask|kill)\b", _SEC_SVC],
                                             [r"\b(kill|pkill|killall)\b", _SEC_SVC]],
}
_SEQ = {n: [[re.compile(p, re.I) for p in segs] for segs in alts] for n, alts in SEQUENCES.items()}
_COMPILED = [(n, t, d, re.compile(p, re.I)) for n, t, d, p in RULES]


def _in_order(segs, text):
    """True if segs[0], segs[1], ... match one after another with only non-newline text
    between them, like the regex segs[0][^\\n]*segs[1][^\\n]*... Linear time: per line it
    follows the earliest match of each segment, which leaves the most room for the next
    one, so if that chain fails no later start on the same line can succeed."""
    start = 0
    while True:
        first = segs[0].search(text, start)
        if not first:
            return False
        pos = first.end()
        for seg in segs[1:]:
            m = seg.search(text, pos)
            if not m or "\n" in text[pos:m.start()]:
                break
            pos = m.end()
        else:
            return True
        nl = text.find("\n", first.end())
        if nl < 0:
            return False
        start = nl + 1


def _matches(name, rx, cmd):
    return bool(rx.search(cmd)) or any(_in_order(segs, cmd) for segs in _SEQ.get(name, ()))


def danger_floor(cmd):
    """Return (minimum danger, [matching rule names]) for a command; ("low", []) if no rule matches."""
    hits = [(d, n, t) for n, t, d, rx in _COMPILED if _matches(n, rx, cmd)]
    if not hits:
        return "low", []
    top = max(RANK[d] for d, _, _ in hits)
    return DANGERS[top], [f"{n} ({t})" for d, n, t in hits if RANK[d] == top]


def apply_floor(cmd, model_danger):
    """Final danger = max(model, floor). Returns (danger, rules that raised it or [])."""
    floor, rules = danger_floor(cmd)
    m = RANK.get(model_danger, 0)
    if RANK[floor] > m:
        return floor, rules
    return (model_danger if model_danger in RANK else "low"), []
