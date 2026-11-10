from dataclasses import dataclass, field
from datetime import datetime
from fnmatch import fnmatch
from typing import Dict, Set

import random
import ssh_keys
import persona_clock


@dataclass
class Directory:
    subdirs: Dict[str, "Directory"] = field(default_factory=dict)
    files: Set[str] = field(default_factory=set)
    contents: Dict[str, str] = field(default_factory=dict)  # filename -> content
    file_owners: Dict[str, tuple] = field(default_factory=dict)  # filename -> (owner, group)
    file_mtimes: Dict[str, str] = field(default_factory=dict)  # filename -> mtime string
    subdir_owners: Dict[str, tuple] = field(default_factory=dict)  # subdir name -> (owner, group)
    subdir_mtimes: Dict[str, str] = field(default_factory=dict)  # subdir name -> mtime string
    subdir_modes: Dict[str, str] = field(default_factory=dict)   # subdir name -> permission string
    file_modes: Dict[str, str] = field(default_factory=dict)     # filename -> permission string
    link_targets: Dict[str, str] = field(default_factory=dict)   # symlink name -> target as typed


# Files and dirs that are private (0600 / 0700) on a stock Ubuntu home.
_RESTRICTED_FILES = {
    ".bash_history", "authorized_keys", ".lesshst",
    ".mysql_history", ".viminfo", "id_rsa", "id_ed25519",
    ".python_history", ".pwd.lock",
}
_RESTRICTED_DIRS = {".ssh", ".gnupg"}
BIN_DIRS = ("/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/",
            "/usr/local/bin/", "/usr/local/sbin/")
UMASK = 0o022


def mode_to_str(mode: int, is_dir: bool) -> str:
    """0o4755 -> '-rwsr-xr-x' (ls -l style, including s/S/t/T)."""
    out = "d" if is_dir else "-"
    for shift, special, ch in ((6, 0o4000, "s"), (3, 0o2000, "s"), (0, 0o1000, "t")):
        bits = (mode >> shift) & 7
        out += "r" if bits & 4 else "-"
        out += "w" if bits & 2 else "-"
        if mode & special:
            out += ch if bits & 1 else ch.upper()
        else:
            out += "x" if bits & 1 else "-"
    return out


def str_to_mode(s: str) -> int:
    """'-rwsr-xr-x' -> 0o4755 (inverse of mode_to_str)."""
    mode = 0
    for i, (shift, special) in enumerate(((6, 0o4000), (3, 0o2000), (0, 0o1000))):
        r, w, x = s[1 + 3 * i: 4 + 3 * i]
        mode |= (4 if r == "r" else 0) << shift
        mode |= (2 if w == "w" else 0) << shift
        if x in "xst":
            mode |= 1 << shift
        if x in "sStT":
            mode |= special
    return mode


def apply_chmod_spec(spec: str, mode: int, is_dir: bool) -> int | None:
    """Apply a chmod MODE argument (octal or symbolic) to `mode`.
    Returns the new mode, or None if `spec` is not a valid mode."""
    if spec and all(c in "01234567" for c in spec):
        return int(spec, 8) if len(spec) <= 4 else None
    orig = mode
    for clause in spec.split(","):
        i = 0
        who = 0
        while i < len(clause) and clause[i] in "ugoa":
            who |= {"u": 0o4700, "g": 0o2070, "o": 0o1007, "a": 0o7777}[clause[i]]
            i += 1
        if i == len(clause):
            return None                     # no operator ("u", "", "a,")
        # No "who": acts like "a" but bits set in the umask are left alone.
        mask = who if who else 0o7777 & ~UMASK
        while i < len(clause):
            op = clause[i]
            if op not in "+-=":
                return None
            i += 1
            perm = 0
            if i < len(clause) and clause[i] in "ugo":
                # copy another class's bits, e.g. g=u
                shift = {"u": 6, "g": 3, "o": 0}[clause[i]]
                bits = (mode >> shift) & 7
                perm = bits << 6 | bits << 3 | bits
                i += 1
            else:
                while i < len(clause) and clause[i] in "rwxXst":
                    c = clause[i]
                    perm |= {"r": 0o444, "w": 0o222, "x": 0o111, "s": 0o6000,
                             "t": 0o1000, "X": 0}[c]
                    if c == "X" and (is_dir or orig & 0o111):
                        perm |= 0o111
                    i += 1
            perm &= mask
            if op == "+":
                mode |= perm
            elif op == "-":
                mode &= ~perm
            else:
                # "=" clears the class bits (special bits of a directory stay)
                clear = (who or 0o7777) & ~(0o6000 if is_dir else 0)
                mode = (mode & ~clear) | perm
    return mode


class VirtualFileSystem:
    """
    Very simple in-memory filesystem with root "/".
    Only tracks structure; it does NOT format terminal text.
    """

    def __init__(self) -> None:
        self.root = Directory()
        self._populate()
        self.cwd = "/home/ubuntu"
        self.oldpwd = ""
        self.history_clear_index = 0
        self.session_history = []
        self.last_status = 0        # $? of the last command
        self.shell_vars = {}        # NAME=value assignments made in this session
        # Client terminal width (columns) negotiated via the SSH PTY request;
        # used to lay out bare `ls` output into an aligned grid like real ls.
        # Defaults to 80 when no PTY width is available.
        self.term_width = 80

    def _populate(self) -> None:
        """Pre-populate VFS to look like a lived-in AWS Ubuntu 22.04 server."""
        r = self.root

        # ── Top-level directories ──
        for name in ["bin", "boot", "dev", "etc", "home", "lib", "lib64",
                      "lost+found", "media", "mnt", "opt", "root", "run",
                      "sbin", "snap", "srv", "sys", "tmp", "usr", "var"]:
            r.subdirs[name] = Directory()

        # /tmp is world-writable with sticky bit (like a real Linux system)
        r.subdir_modes["tmp"] = "drwxrwxrwt"
        r.subdir_owners["tmp"] = ("root", "root")

        # /root is root-owned and not accessible to the ubuntu user (drwx------).
        # Access is additionally blocked by the privilege tier in state_manager,
        # but the entry must exist so it appears in `ls /` like a real system.
        r.subdir_modes["root"] = "drwx------"
        r.subdir_owners["root"] = ("root", "root")
        # /lost+found is root-only too.
        r.subdir_modes["lost+found"] = "drwx------"
        r.subdir_owners["lost+found"] = ("root", "root")

        # ── /etc/ ──
        etc = r.subdirs["etc"]
        etc.subdirs["ssh"] = Directory()
        etc.subdirs["apt"] = Directory()
        etc.subdirs["systemd"] = Directory()
        etc.subdirs["sudoers.d"] = Directory()
        for f in ["hostname", "hosts", "resolv.conf", "os-release",
                   "lsb-release", "issue", "issue.net", "passwd", "group",
                   "shells", "shadow", "sudoers", "crontab", "environment",
                   "profile", "bash.bashrc", "logrotate.conf", "timezone",
                   "motd", "fstab", "mtab"]:
            etc.files.add(f)
        etc.contents["fstab"] = "LABEL=cloudimg-rootfs\t/\t ext4\tdiscard,errors=remount-ro\t0 1\nLABEL=UEFI\t/boot/efi\tvfat\tumask=0077\t0 1"
        etc.contents["crontab"] = (
            "# /etc/crontab: system-wide crontab\n"
            "SHELL=/bin/sh\n"
            "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
            "\n"
            "17 *    * * *   root    cd / && run-parts --report /etc/cron.hourly\n"
            "25 6    * * *   root    test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }\n"
            "47 6    * * 7   root    test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.weekly; }\n"
            "52 6    1 * *   root    test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.monthly; }\n"
        )
        etc.contents["hostname"] = "ip-172-31-37-204"
        etc.contents["timezone"] = persona_clock.NAME  # Debian/Ubuntu keep the zone name here
        etc.contents["hosts"] = "127.0.0.1 localhost\n127.0.1.1 ip-172-31-37-204\n172.31.37.204 ip-172-31-37-204.eu-central-1.compute.internal ip-172-31-37-204\n\n# The following lines are desirable for IPv6 capable hosts\n::1 ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\nff02::3 ip6-allhosts"
        etc.contents["os-release"] = (
            'PRETTY_NAME="Ubuntu 22.04.5 LTS"\n'
            'NAME="Ubuntu"\n'
            'VERSION_ID="22.04"\n'
            'VERSION="22.04.5 LTS (Jammy Jellyfish)"\n'
            "VERSION_CODENAME=jammy\n"
            "ID=ubuntu\n"
            "ID_LIKE=debian\n"
            'HOME_URL="https://www.ubuntu.com/"\n'
            'SUPPORT_URL="https://help.ubuntu.com/"\n'
            'BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"\n'
            'PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"\n'
            "UBUNTU_CODENAME=jammy"
        )
        etc.contents["lsb-release"] = (
            "DISTRIB_ID=Ubuntu\n"
            "DISTRIB_RELEASE=22.04\n"
            "DISTRIB_CODENAME=jammy\n"
            'DISTRIB_DESCRIPTION="Ubuntu 22.04.5 LTS"'
        )
        etc.contents["shells"] = (
            "# /etc/shells: valid login shells\n"
            "/bin/sh\n"
            "/bin/bash\n"
            "/usr/bin/bash\n"
            "/bin/rbash\n"
            "/usr/bin/rbash\n"
            "/usr/bin/sh\n"
            "/bin/dash\n"
            "/usr/bin/dash\n"
            "/usr/bin/tmux\n"
            "/usr/bin/screen"
        )
        etc.contents["resolv.conf"] = "# This is /run/systemd/resolve/stub-resolv.conf managed by man:systemd-resolved(8).\n# Do not edit.\n#\n# This file might be symlinked as /etc/resolv.conf. If you're looking at\n# /etc/resolv.conf and seeing this text, you have followed the symlink.\n#\n# This is a dynamic resolv.conf file for connecting local clients to the\n# internal DNS stub resolver of systemd-resolved. This file lists all\n# configured search domains.\n#\n# Run \"resolvectl status\" to see details about the uplink DNS servers\n# currently in use.\n#\n# Third party programs should typically not access this file directly, but only\n# through the symlink at /etc/resolv.conf. To manage man:resolv.conf(5) in a\n# different way, replace this symlink by a static file or a different symlink.\n#\n# See man:systemd-resolved.service(8) for details about the supported modes of\n# operation for /etc/resolv.conf.\n\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch eu-central-1.compute.internal"
        etc.contents["passwd"] = (
            "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
            "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
            "sync:x:4:65534:sync:/bin:/bin/sync\n"
            "games:x:5:60:games:/usr/games:/usr/sbin/nologin\n"
            "man:x:6:12:man:/var/cache/man:/usr/sbin/nologin\n"
            "lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\n"
            "mail:x:8:8:mail:/var/mail:/usr/sbin/nologin\n"
            "news:x:9:9:news:/var/spool/news:/usr/sbin/nologin\n"
            "uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin\n"
            "proxy:x:13:13:proxy:/bin:/usr/sbin/nologin\n"
            "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
            "backup:x:34:34:backup:/var/backups:/usr/sbin/nologin\n"
            "list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin\n"
            "irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin\n"
            "gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin\n"
            "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
            "systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin\n"
            "systemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin\n"
            "messagebus:x:102:105::/nonexistent:/usr/sbin/nologin\n"
            "systemd-timesync:x:103:106:systemd Time Synchronization,,,:/run/systemd:/usr/sbin/nologin\n"
            "syslog:x:104:111::/home/syslog:/usr/sbin/nologin\n"
            "_apt:x:105:65534::/nonexistent:/usr/sbin/nologin\n"
            "uuidd:x:106:112::/run/uuidd:/usr/sbin/nologin\n"
            "tcpdump:x:107:113::/nonexistent:/usr/sbin/nologin\n"
            "landscape:x:108:115::/var/lib/landscape:/usr/sbin/nologin\n_chrony:x:109:118:Chrony daemon,,,:/var/lib/chrony:/usr/sbin/nologin\n"
            "ubuntu:x:1000:1000:,,,:/home/ubuntu:/bin/bash"
        )
        etc.contents["group"] = (
            "root:x:0:\n"
            "daemon:x:1:\n"
            "bin:x:2:\n"
            "sys:x:3:\n"
            "adm:x:4:syslog,ubuntu\n"
            "tty:x:5:\n"
            "disk:x:6:\n"
            "lp:x:7:\n"
            "mail:x:8:\n"
            "news:x:9:\n"
            "uucp:x:10:\n"
            "man:x:12:\n"
            "proxy:x:13:\n"
            "kmem:x:15:\n"
            "dialout:x:20:ubuntu\n"
            "fax:x:21:\n"
            "voice:x:22:\n"
            "cdrom:x:24:ubuntu\n"
            "floppy:x:25:ubuntu\n"
            "tape:x:26:\n"
            "sudo:x:27:ubuntu\n"
            "audio:x:29:ubuntu\n"
            "dip:x:30:ubuntu\n"
            "www-data:x:33:\n"
            "backup:x:34:\n"
            "operator:x:37:\n"
            "list:x:38:\n"
            "irc:x:39:\n"
            "src:x:40:\n"
            "gnats:x:41:\n"
            "shadow:x:42:\n"
            "utmp:x:43:\n"
            "video:x:44:ubuntu\n"
            "sasl:x:45:\n"
            "plugdev:x:46:ubuntu\n"
            "staff:x:50:\n"
            "games:x:60:\n"
            "users:x:100:\n"
            "nogroup:x:65534:\n"
            "systemd-journal:x:101:\n"
            "systemd-network:x:102:\n"
            "systemd-resolve:x:103:\n"
            "crontab:x:104:\n"
            "messagebus:x:105:\n"
            "systemd-timesync:x:106:\n"
            "input:x:107:\n"
            "sgx:x:108:\n"
            "kvm:x:109:\n"
            "render:x:110:\n"
            "syslog:x:111:\n"
            "uuidd:x:112:\n"
            "tcpdump:x:113:\n"
            "_ssh:x:114:\n"
            "landscape:x:115:\n"
            "admin:x:116:\n"
            "netdev:x:117:ubuntu\n"
            "_chrony:x:118:\n"
            "ubuntu:x:1000:"
        )
        etc.contents["issue"] = "Ubuntu 22.04.5 LTS \\n \\l\n"
        etc.contents["issue.net"] = "Ubuntu 22.04.5 LTS"
        etc.files.add("login.defs")
        etc.contents["login.defs"] = (
            "#\n# /etc/login.defs - Configuration control definitions for the login package.\n"
            "#\n# Three items must be defined:  MAIL_DIR, ENV_SUPATH, and ENV_PATH.\n"
            "# If unspecified, some arbitrary (and possibly incorrect) value will\n"
            "# be assumed.  All other items are optional - if not specified then\n"
            "# the described action or option will be inhibited.\n#\n"
            "# Comment lines (lines beginning with \"#\") and blank lines are ignored.\n#\n"
            "# Modified for Linux.  --marekm\n\n"
            "# REQUIRED for useradd/userdel/usermod\nMAIL_DIR        /var/mail\n\n"
            "FAILLOG_ENAB\t\tyes\nLOG_UNKFAIL_ENAB\tno\nLOG_OK_LOGINS\t\tno\n"
            "SYSLOG_SU_ENAB\t\tyes\nSYSLOG_SG_ENAB\t\tyes\n\n"
            "FTMP_FILE\t/var/log/btmp\nSU_NAME\t\tsu\nHUSHLOGIN_FILE\t.hushlogin\n\n"
            "ENV_SUPATH\tPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
            "ENV_PATH\tPATH=/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games\n\n"
            "TTYGROUP\ttty\nTTYPERM\t\t0600\n\n"
            "ERASECHAR\t0177\nKILLCHAR\t025\nUMASK\t\t022\nHOME_MODE\t0750\n\n"
            "PASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nPASS_WARN_AGE\t7\n\n"
            "UID_MIN\t\t\t 1000\nUID_MAX\t\t\t60000\n"
            "GID_MIN\t\t\t 1000\nGID_MAX\t\t\t60000\n\n"
            "LOGIN_RETRIES\t\t5\nLOGIN_TIMEOUT\t\t60\n"
            "CHFN_RESTRICT\t\trwh\nDEFAULT_HOME\tyes\n"
            "USERGROUPS_ENAB yes\nENCRYPT_METHOD SHA512"
        )
        etc.files.add("debian_version")
        etc.contents["debian_version"] = "bookworm/sid"

        # /etc/ssh/ contents
        etc_ssh = etc.subdirs["ssh"]
        etc_ssh.files.add("sshd_config")
        etc_ssh.files.add("ssh_config")
        etc_ssh.contents["sshd_config"] = (
            "# This is the sshd server system-wide configuration file.\n"
            "# See sshd_config(5) for more information.\n"
            "\n"
            "Include /etc/ssh/sshd_config.d/*.conf\n"
            "\n"
            "Port 22\n"
            "AddressFamily any\n"
            "ListenAddress 0.0.0.0\n"
            "ListenAddress ::\n"
            "\n"
            "HostKey /etc/ssh/ssh_host_rsa_key\n"
            "HostKey /etc/ssh/ssh_host_ecdsa_key\n"
            "HostKey /etc/ssh/ssh_host_ed25519_key\n"
            "\n"
            "# Ciphers and keying\n"
            "#RekeyLimit default none\n"
            "\n"
            "# Logging\n"
            "LogLevel INFO\n"
            "\n"
            "# Authentication:\n"
            "LoginGraceTime 2m\n"
            "PermitRootLogin prohibit-password\n"
            "StrictModes yes\n"
            "MaxAuthTries 6\n"
            "MaxSessions 10\n"
            "\n"
            "PubkeyAuthentication yes\n"
            "AuthorizedKeysFile .ssh/authorized_keys\n"
            "\n"
            "PasswordAuthentication yes\n"
            "PermitEmptyPasswords no\n"
            "\n"
            "# Change to no to disable s/key passwords\n"
            "KbdInteractiveAuthentication no\n"
            "\n"
            "UsePAM yes\n"
            "\n"
            "X11Forwarding yes\n"
            "PrintMotd no\n"
            "\n"
            "# Allow client to pass locale environment variables\n"
            "AcceptEnv LANG LC_*\n"
            "\n"
            "# override default of no subsystems\n"
            "Subsystem sftp /usr/lib/openssh/sftp-server\n"
        )
        etc_ssh.contents["ssh_config"] = (
            "# This is the ssh client system-wide configuration file.  See\n"
            "# ssh_config(5) for more information.  This file provides defaults for\n"
            "# users, and the values can be changed in per-user configuration files\n"
            "# or on the command line.\n"
            "\n"
            "# Configuration data is parsed as follows:\n"
            "#  1. command line options\n"
            "#  2. user-specific file\n"
            "#  3. system-wide file\n"
            "# Any configuration value is only changed the first time it is set.\n"
            "# Thus, host-specific definitions should be at the beginning of the\n"
            "# configuration file, and defaults at the end.\n"
            "\n"
            "# Site-wide defaults for some commonly used options.  For a comprehensive\n"
            "# list of available options, their meanings and defaults, please see the\n"
            "# ssh_config(5) man page.\n"
            "\n"
            "Include /etc/ssh/ssh_config.d/*.conf\n"
            "\n"
            "Host *\n"
            "#   ForwardAgent no\n"
            "#   ForwardX11 no\n"
            "#   ForwardX11Trusted yes\n"
            "#   PasswordAuthentication yes\n"
            "#   HostbasedAuthentication no\n"
            "#   GSSAPIAuthentication no\n"
            "#   GSSAPIDelegateCredentials no\n"
            "#   GSSAPIKeyExchange no\n"
            "#   GSSAPITrustDNS no\n"
            "#   BatchMode no\n"
            "#   CheckHostIP yes\n"
            "#   AddressFamily any\n"
            "#   ConnectTimeout 0\n"
            "#   StrictHostKeyChecking ask\n"
            "#   IdentityFile ~/.ssh/id_rsa\n"
            "#   IdentityFile ~/.ssh/id_dsa\n"
            "#   IdentityFile ~/.ssh/id_ecdsa\n"
            "#   IdentityFile ~/.ssh/id_ed25519\n"
            "#   Port 22\n"
            "#   Ciphers aes128-ctr,aes192-ctr,aes256-ctr,aes128-cbc,3des-cbc\n"
            "#   MACs hmac-md5,hmac-sha1,umac-64@openssh.com\n"
            "#   EscapeChar ~\n"
            "#   Tunnel no\n"
            "#   TunnelDevice any:any\n"
            "#   PermitLocalCommand no\n"
            "#   VisualHostKey no\n"
            "#   ProxyCommand ssh -q -W %h:%p gateway.example.com\n"
            "#   RekeyLimit 1G 1h\n"
            "#   UserKnownHostsFile ~/.ssh/known_hosts.d/%k\n"
            "    SendEnv LANG LC_*\n"
            "    HashKnownHosts yes\n"
            "    GSSAPIAuthentication yes\n"
        )

        # ── /home/ubuntu/ ──
        home = r.subdirs["home"]
        ubuntu_home = Directory()
        home.subdirs["ubuntu"] = ubuntu_home

        ubuntu_home.files.add(".bashrc")
        ubuntu_home.contents[".bashrc"] = (
            "# ~/.bashrc: executed by bash(1) for non-login shells.\n"
            "# see /usr/share/doc/bash/examples/startup-files (in the package bash-doc)\n"
            "# for examples\n"
            "\n"
            "# If not running interactively, don't do anything\n"
            "case $- in\n"
            "    *i*) ;;\n"
            "      *) return;;\n"
            "esac\n"
            "\n"
            "# don't put duplicate lines or lines starting with space in the history.\n"
            "# See bash(1) for more options\n"
            "HISTCONTROL=ignoreboth\n"
            "\n"
            "# append to the history file, don't overwrite it\n"
            "shopt -s histappend\n"
            "\n"
            "# for setting history length see HISTSIZE and HISTFILESIZE in bash(1)\n"
            "HISTSIZE=1000\n"
            "HISTFILESIZE=2000\n"
            "\n"
            "# check the window size after each command and, if necessary,\n"
            "# update the values of LINES and COLUMNS.\n"
            "shopt -s checkwinsize\n"
            "\n"
            "# make less more friendly for non-text input files, see lesspipe(1)\n"
            "[ -x /usr/bin/lesspipe ] && eval \"$(SHELL=/bin/sh lesspipe)\"\n"
            "\n"
            "# set variable identifying the chroot you work in (used in the prompt below)\n"
            "if [ -z \"${debian_chroot:-}\" ] && [ -r /etc/debian_chroot ]; then\n"
            "    debian_chroot=$(cat /etc/debian_chroot)\n"
            "fi\n"
            "\n"
            "# set a fancy prompt (non-color, unless we know we \"want\" color)\n"
            "case \"$TERM\" in\n"
            "    xterm-color|*-256color) color_prompt=yes;;\n"
            "esac\n"
            "\n"
            "if [ \"$color_prompt\" = yes ]; then\n"
            "    PS1='${debian_chroot:+($debian_chroot)}\\[\\033[01;32m\\]\\u@\\h\\[\\033[00m\\]:\\[\\033[01;34m\\]\\w\\[\\033[00m\\]\\$ '\n"
            "else\n"
            "    PS1='${debian_chroot:+($debian_chroot)}\\u@\\h:\\w\\$ '\n"
            "fi\n"
            "unset color_prompt\n"
            "\n"
            "# enable color support of ls and also add handy aliases\n"
            "if [ -x /usr/bin/dircolors ]; then\n"
            "    test -r ~/.dircolors && eval \"$(dircolors -b ~/.dircolors)\" || eval \"$(dircolors -b)\"\n"
            "    alias ls='ls --color=auto'\n"
            "    alias grep='grep --color=auto'\n"
            "fi\n"
            "\n"
            "# some more ls aliases\n"
            "alias ll='ls -alF'\n"
            "alias la='ls -A'\n"
            "alias l='ls -CF'\n"
            "\n"
            "# enable programmable completion features\n"
            "if ! shopt -oq posix; then\n"
            "  if [ -f /usr/share/bash-completion/bash_completion ]; then\n"
            "    . /usr/share/bash-completion/bash_completion\n"
            "  elif [ -f /etc/bash_completion ]; then\n"
            "    . /etc/bash_completion\n"
            "  fi\n"
            "fi"
        )

        ubuntu_home.files.add(".profile")
        ubuntu_home.contents[".profile"] = (
            "# ~/.profile: executed by the command interpreter for login shells.\n"
            "# This file is not read by bash(1), if ~/.bash_profile or ~/.bash_login\n"
            "# exists.\n"
            "# see /usr/share/doc/bash/examples/startup-files for examples.\n"
            "# the files are located in the bash-doc package.\n"
            "\n"
            "# the default umask is set in /etc/profile; for setting the umask\n"
            "# for ssh logins, install and configure the libpam-umask package.\n"
            "#umask 022\n"
            "\n"
            "# if running bash\n"
            "if [ -n \"$BASH_VERSION\" ]; then\n"
            "    # include .bashrc if it exists\n"
            "    if [ -f \"$HOME/.bashrc\" ]; then\n"
            "\t. \"$HOME/.bashrc\"\n"
            "    fi\n"
            "fi\n"
            "\n"
            "# set PATH so it includes user's private bin if it exists\n"
            "if [ -d \"$HOME/bin\" ] ; then\n"
            "    PATH=\"$HOME/bin:$PATH\"\n"
            "fi\n"
            "\n"
            "# set PATH so it includes user's private bin if it exists\n"
            "if [ -d \"$HOME/.local/bin\" ] ; then\n"
            "    PATH=\"$HOME/.local/bin:$PATH\"\n"
            "fi"
        )

        ubuntu_home.files.add(".bash_logout")
        ubuntu_home.contents[".bash_logout"] = (
            "# ~/.bash_logout: executed by bash(1) when login shell exits.\n"
            "\n"
            "# when leaving the console clear the screen to increase privacy\n"
            "\n"
            "if [ \"$SHLVL\" = 1 ]; then\n"
            "    [ -x /usr/bin/clear_console ] && /usr/bin/clear_console -q\n"
            "fi"
        )

        ubuntu_home.files.add(".bash_history")
        ubuntu_home.contents[".bash_history"] = (
            "sudo apt update\n"
            "sudo apt upgrade -y\n"
            "sudo systemctl status sshd\n"
            "sudo systemctl enable ufw\n"
            "sudo ufw allow 22/tcp\n"
            "sudo ufw enable\n"
            "df -h\n"
            "free -m\n"
            "top -bn1 | head -20\n"
            "sudo tail -f /var/log/auth.log\n"
            "cat /etc/os-release\n"
            "ip addr\n"
            "sudo nano /etc/ssh/sshd_config\n"
            "sudo systemctl restart sshd\n"
            "history\n"
            "sudo apt install fail2ban -y\n"
            "sudo systemctl status fail2ban\n"
            "last -n 10\n"
            "uptime\n"
            "sudo journalctl -u sshd --no-pager -n 50"
        )

        # .ssh/ directory with authorized_keys
        ssh_dir = Directory()
        ubuntu_home.subdirs[".ssh"] = ssh_dir
        ssh_dir.files.add("authorized_keys")
        # Seeded keys: valid OpenSSH wire format from a fixed seed, so every session
        # shows the same keys and `ssh-keygen -l` reports normal sizes.
        _ak_blob, _ak_name, _ = ssh_keys.public_blob("rsa", 2048, random.Random(20260304).randbytes)
        ssh_dir.contents["authorized_keys"] = ssh_keys.public_line(_ak_blob, _ak_name, "ubuntu@ip-172-31-37-204")

        # ── /var/log/ ──
        var = r.subdirs["var"]
        var_log = Directory()
        var.subdirs["log"] = var_log
        var_log.subdirs["apt"] = Directory()
        for f in ["auth.log", "syslog", "kern.log", "dpkg.log",
                   "ubuntu-advantage.log"]:
            var_log.files.add(f)
        var_log.contents["dpkg.log"] = (
            "2026-02-10 04:12:03 upgrade base-files:amd64 12ubuntu4.4 12ubuntu4.5\n"
            "2026-02-10 04:12:03 status half-configured base-files:amd64 12ubuntu4.5\n"
            "2026-02-10 04:12:04 status installed base-files:amd64 12ubuntu4.5\n"
            "2026-02-10 04:12:08 install linux-headers-5.15.0-92-generic:amd64 <none> 5.15.0-92.102\n"
            "2026-02-10 04:12:12 status installed linux-headers-5.15.0-92-generic:amd64 5.15.0-92.102\n"
            "2026-02-10 04:12:15 upgrade openssl:amd64 3.0.2-0ubuntu1.12 3.0.2-0ubuntu1.13\n"
            "2026-02-10 04:12:16 status installed openssl:amd64 3.0.2-0ubuntu1.13\n"
            "2026-02-14 09:30:01 install fail2ban:all <none> 0.11.2-6\n"
            "2026-02-14 09:30:03 status installed fail2ban:all 0.11.2-6\n"
            "2026-02-14 09:30:05 install whois:amd64 <none> 5.5.13"
        )
        var_log.contents["auth.log"] = "Apr 14 19:55:57 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:55:58 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:55:58 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/lshw -short\nApr 14 19:55:58 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:55:59 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:55:59 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/lshw -class disk\nApr 14 19:55:59 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:01 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:01 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/lshw -class network\nApr 14 19:56:01 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:02 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/dmesg\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:02 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/dmesg\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:02 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/dmesg\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:02 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/dmesg\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:02 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/dmesg\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:02 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/dmidecode\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:02 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/dmidecode -t 0\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:02 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/dmidecode -t 1\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:02 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/dmidecode -t 4\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:02 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/dmidecode -t 16,17\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:02 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/dmidecode -s system-product-name\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:02 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/dmidecode -s baseboard-product-name\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:02 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/dmidecode\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:02 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/dmidecode\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:02 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/virt-what\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:02 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:03 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/blkid\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:03 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/blkid -o list\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:03 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/blkid -o full\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:03 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/blkid -o value\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:03 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/blkid -o device\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:03 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/blkid -o export\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:03 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/blkid -s UUID\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:03 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/blkid -s TYPE\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:03 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/blkid -s LABEL\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:03 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/blkid -s PARTUUID\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:03 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/blkid -t TYPE=ext4\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:03 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/blkid -t TYPE=xfs\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:03 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/fdisk -l\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:03 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/fdisk -l\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session closed for user root\nApr 14 19:56:03 ip-172-31-37-204 sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/tail -100 /var/log/auth.log\nApr 14 19:56:03 ip-172-31-37-204 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by ubuntu(uid=1000)"
        var_log.contents["syslog"] = "Apr 14 19:18:57 ip-172-31-37-204 dbus-daemon[453]: [system] Successfully activated service 'org.freedesktop.PackageKit'\nApr 14 19:18:57 ip-172-31-37-204 systemd[1]: Started PackageKit Daemon.\nApr 14 19:19:16 ip-172-31-37-204 systemd[1]: Reloading.\nApr 14 19:19:16 ip-172-31-37-204 systemd[1]: Configuration file /run/systemd/system/netplan-ovs-cleanup.service is marked world-inaccessible. This has no effect as configuration data is accessible via APIs without restrictions. Proceeding anyway.\nApr 14 19:19:16 ip-172-31-37-204 systemd[1]: /lib/systemd/system/snapd.service:23: Unknown key name 'RestartMode' in section 'Service', ignoring.\nApr 14 19:19:16 ip-172-31-37-204 systemd[1]: Reloading.\nApr 14 19:19:16 ip-172-31-37-204 systemd[1]: Configuration file /run/systemd/system/netplan-ovs-cleanup.service is marked world-inaccessible. This has no effect as configuration data is accessible via APIs without restrictions. Proceeding anyway.\nApr 14 19:19:16 ip-172-31-37-204 systemd[1]: /lib/systemd/system/snapd.service:23: Unknown key name 'RestartMode' in section 'Service', ignoring.\nApr 14 19:19:16 ip-172-31-37-204 systemd[1]: Reloading.\nApr 14 19:19:16 ip-172-31-37-204 systemd[1]: Configuration file /run/systemd/system/netplan-ovs-cleanup.service is marked world-inaccessible. This has no effect as configuration data is accessible via APIs without restrictions. Proceeding anyway.\nApr 14 19:19:16 ip-172-31-37-204 systemd[1]: /lib/systemd/system/snapd.service:23: Unknown key name 'RestartMode' in section 'Service', ignoring.\nApr 14 19:19:17 ip-172-31-37-204 systemd[1]: Reloading.\nApr 14 19:19:17 ip-172-31-37-204 systemd[1]: Configuration file /run/systemd/system/netplan-ovs-cleanup.service is marked world-inaccessible. This has no effect as configuration data is accessible via APIs without restrictions. Proceeding anyway.\nApr 14 19:19:17 ip-172-31-37-204 systemd[1]: /lib/systemd/system/snapd.service:23: Unknown key name 'RestartMode' in section 'Service', ignoring.\nApr 14 19:19:17 ip-172-31-37-204 systemd[1]: Reloading.\nApr 14 19:19:17 ip-172-31-37-204 systemd[1]: Configuration file /run/systemd/system/netplan-ovs-cleanup.service is marked world-inaccessible. This has no effect as configuration data is accessible via APIs without restrictions. Proceeding anyway.\nApr 14 19:19:17 ip-172-31-37-204 systemd[1]: /lib/systemd/system/snapd.service:23: Unknown key name 'RestartMode' in section 'Service', ignoring.\nApr 14 19:19:17 ip-172-31-37-204 systemd[1]: Reloading.\nApr 14 19:19:17 ip-172-31-37-204 systemd[1]: Configuration file /run/systemd/system/netplan-ovs-cleanup.service is marked world-inaccessible. This has no effect as configuration data is accessible via APIs without restrictions. Proceeding anyway.\nApr 14 19:19:17 ip-172-31-37-204 systemd[1]: /lib/systemd/system/snapd.service:23: Unknown key name 'RestartMode' in section 'Service', ignoring.\nApr 14 19:19:17 ip-172-31-37-204 systemd[1]: Reloading.\nApr 14 19:19:17 ip-172-31-37-204 systemd[1]: Configuration file /run/systemd/system/netplan-ovs-cleanup.service is marked world-inaccessible. This has no effect as configuration data is accessible via APIs without restrictions. Proceeding anyway.\nApr 14 19:19:17 ip-172-31-37-204 systemd[1]: /lib/systemd/system/snapd.service:23: Unknown key name 'RestartMode' in section 'Service', ignoring.\nApr 14 19:19:17 ip-172-31-37-204 systemd[1]: Reloading.\nApr 14 19:19:18 ip-172-31-37-204 systemd[1]: Configuration file /run/systemd/system/netplan-ovs-cleanup.service is marked world-inaccessible. This has no effect as configuration data is accessible via APIs without restrictions. Proceeding anyway.\nApr 14 19:19:18 ip-172-31-37-204 systemd[1]: /lib/systemd/system/snapd.service:23: Unknown key name 'RestartMode' in section 'Service', ignoring.\nApr 14 19:19:18 ip-172-31-37-204 systemd[1]: Reloading.\nApr 14 19:19:18 ip-172-31-37-204 systemd[1]: Configuration file /run/systemd/system/netplan-ovs-cleanup.service is marked world-inaccessible. This has no effect as configuration data is accessible via APIs without restrictions. Proceeding anyway.\nApr 14 19:19:18 ip-172-31-37-204 systemd[1]: /lib/systemd/system/snapd.service:23: Unknown key name 'RestartMode' in section 'Service', ignoring.\nApr 14 19:25:01 ip-172-31-37-204 CRON[2365]: (root) CMD (command -v debian-sa1 > /dev/null && debian-sa1 1 1)\nApr 14 19:30:40 ip-172-31-37-204 systemd[1]: Started Session 5 of User ubuntu.\nApr 14 19:30:41 ip-172-31-37-204 systemd[1]: session-5.scope: Deactivated successfully.\nApr 14 19:31:42 ip-172-31-37-204 amazon-ssm-agent.amazon-ssm-agent[1151]: 2026-04-14 19:31:42.1137 WARN EC2RoleProvider Failed to connect to Systems Manager with instance profile role credentials. Err: retrieved credentials failed to report to ssm. Error: EC2RoleRequestError: no EC2 instance role found\nApr 14 19:31:42 ip-172-31-37-204 amazon-ssm-agent.amazon-ssm-agent[1151]: 2026-04-14 19:31:42.1621 ERROR EC2RoleProvider Failed to connect to Systems Manager with SSM role credentials. error calling RequestManagedInstanceRoleToken: AccessDeniedException: Systems Manager's instance management role is not configured for account: 123456789012\nApr 14 19:31:42 ip-172-31-37-204 amazon-ssm-agent.amazon-ssm-agent[1151]: #011status code: 400, request id: efc845b0-46f0-433f-b71e-37101ff5bee8\nApr 14 19:31:42 ip-172-31-37-204 amazon-ssm-agent.amazon-ssm-agent[1151]: 2026-04-14 19:31:42.1621 ERROR [CredentialRefresher] Retrieve credentials produced error: no valid credentials could be retrieved for ec2 identity. Default Host Management Err: error calling RequestManagedInstanceRoleToken: AccessDeniedException: Systems Manager's instance management role is not configured for account: 123456789012\nApr 14 19:31:42 ip-172-31-37-204 amazon-ssm-agent.amazon-ssm-agent[1151]: #011status code: 400, request id: efc845b0-46f0-433f-b71e-37101ff5bee8\nApr 14 19:31:42 ip-172-31-37-204 amazon-ssm-agent.amazon-ssm-agent[1151]: 2026-04-14 19:31:42.1621 INFO [CredentialRefresher] Sleeping for 28m21s before retrying retrieve credentials\nApr 14 19:35:01 ip-172-31-37-204 CRON[2884]: (root) CMD (command -v debian-sa1 > /dev/null && debian-sa1 1 1)\nApr 14 19:36:33 ip-172-31-37-204 systemd[1]: Started Session 7 of User ubuntu.\nApr 14 19:36:34 ip-172-31-37-204 systemd[1]: session-7.scope: Deactivated successfully.\nApr 14 19:45:01 ip-172-31-37-204 CRON[2949]: (root) CMD (command -v debian-sa1 > /dev/null && debian-sa1 1 1)\nApr 14 19:54:31 ip-172-31-37-204 systemd[1]: Started Session 9 of User ubuntu.\nApr 14 19:54:32 ip-172-31-37-204 systemd[1]: session-9.scope: Deactivated successfully.\nApr 14 19:54:58 ip-172-31-37-204 kernel: [ 3193.719726] ena 0000:00:05.0 ens5: entered promiscuous mode\nApr 14 19:55:02 ip-172-31-37-204 CRON[3584]: (root) CMD (command -v debian-sa1 > /dev/null && debian-sa1 1 1)\nApr 14 19:55:15 ip-172-31-37-204 kernel: [ 3210.974521] ena 0000:00:05.0 ens5: left promiscuous mode\nApr 14 19:55:15 ip-172-31-37-204 kernel: [ 3211.021184] ena 0000:00:05.0 ens5: entered promiscuous mode\nApr 14 19:55:17 ip-172-31-37-204 kernel: [ 3212.913888] ena 0000:00:05.0 ens5: left promiscuous mode\nApr 14 19:55:17 ip-172-31-37-204 kernel: [ 3212.942046] ena 0000:00:05.0 ens5: entered promiscuous mode"
        var_log.contents["kern.log"] = "Apr 14 19:01:53 ip-172-31-37-204 kernel: [    2.860809] AVX2 version of gcm_enc/dec engaged.\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    2.861077] AES CTR mode by8 optimization enabled\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    2.943410] ppdev: user-space parallel port driver\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    2.943572] ena 0000:00:05.0 ens5: renamed from eth0\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    3.134253] loop0: detected capacity change from 0 to 56864\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    3.134469] loop1: detected capacity change from 0 to 151464\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    3.135786] loop2: detected capacity change from 0 to 130608\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    3.135957] loop3: detected capacity change from 0 to 187192\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    3.149678] loop4: detected capacity change from 0 to 98480\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    3.309236] audit: type=1400 audit(1776193307.345:2): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"nvidia_modprobe\" pid=277 comm=\"apparmor_parser\"\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    3.309682] audit: type=1400 audit(1776193307.345:3): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"nvidia_modprobe//kmod\" pid=277 comm=\"apparmor_parser\"\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    3.310447] audit: type=1400 audit(1776193307.346:4): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"lsb_release\" pid=276 comm=\"apparmor_parser\"\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    3.323886] audit: type=1400 audit(1776193307.360:5): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"ubuntu_pro_apt_news\" pid=279 comm=\"apparmor_parser\"\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    3.327660] audit: type=1400 audit(1776193307.364:6): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"/usr/lib/NetworkManager/nm-dhcp-client.action\" pid=278 comm=\"apparmor_parser\"\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    3.327669] audit: type=1400 audit(1776193307.364:7): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"/usr/lib/NetworkManager/nm-dhcp-helper\" pid=278 comm=\"apparmor_parser\"\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    3.327673] audit: type=1400 audit(1776193307.364:8): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"/usr/lib/connman/scripts/dhclient-script\" pid=278 comm=\"apparmor_parser\"\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    3.327677] audit: type=1400 audit(1776193307.364:9): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"/{,usr/}sbin/dhclient\" pid=278 comm=\"apparmor_parser\"\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    3.332362] audit: type=1400 audit(1776193307.368:10): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"/usr/bin/man\" pid=281 comm=\"apparmor_parser\"\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    3.625163] input: ImPS/2 Generic Wheel Mouse as /devices/platform/i8042/serio1/input/input4\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    7.873136] EXT4-fs (nvme0n1p1): resizing filesystem from 2068731 to 5214459 blocks\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    7.944591] EXT4-fs (nvme0n1p1): resized filesystem to 5214459\nApr 14 19:01:53 ip-172-31-37-204 kernel: [    9.742711] loop5: detected capacity change from 0 to 8\nApr 14 19:01:54 ip-172-31-37-204 kernel: [   10.056857] kauditd_printk_skb: 37 callbacks suppressed\nApr 14 19:01:54 ip-172-31-37-204 kernel: [   10.056862] audit: type=1400 audit(1776193314.093:48): apparmor=\"STATUS\" operation=\"profile_replace\" profile=\"unconfined\" name=\"/usr/lib/snapd/snap-confine\" pid=702 comm=\"apparmor_parser\"\nApr 14 19:01:54 ip-172-31-37-204 kernel: [   10.061246] audit: type=1400 audit(1776193314.097:49): apparmor=\"STATUS\" operation=\"profile_replace\" profile=\"unconfined\" name=\"/usr/lib/snapd/snap-confine//mount-namespace-capture-helper\" pid=702 comm=\"apparmor_parser\"\nApr 14 19:54:58 ip-172-31-37-204 kernel: [ 3193.719726] ena 0000:00:05.0 ens5: entered promiscuous mode\nApr 14 19:55:15 ip-172-31-37-204 kernel: [ 3210.974521] ena 0000:00:05.0 ens5: left promiscuous mode\nApr 14 19:55:15 ip-172-31-37-204 kernel: [ 3211.021184] ena 0000:00:05.0 ens5: entered promiscuous mode\nApr 14 19:55:17 ip-172-31-37-204 kernel: [ 3212.913888] ena 0000:00:05.0 ens5: left promiscuous mode\nApr 14 19:55:17 ip-172-31-37-204 kernel: [ 3212.942046] ena 0000:00:05.0 ens5: entered promiscuous mode"
        var_log.contents["ubuntu-advantage.log"] = ""

        # ── /proc/ ──
        proc = Directory()
        r.subdirs["proc"] = proc
        proc.files.add("version")
        proc.contents["version"] = "Linux version 6.8.0-1046-aws (buildd@lcy02-amd64-034) (x86_64-linux-gnu-gcc-12 (Ubuntu 12.3.0-1ubuntu1~22.04.2) 12.3.0, GNU ld (GNU Binutils for Ubuntu) 2.38) #49~22.04.1-Ubuntu SMP Mon Feb  2 16:17:58 UTC 2026"

        # /etc/ssh Include targets (referenced by sshd_config/ssh_config) + host keys
        etc_ssh.subdirs["sshd_config.d"] = Directory()
        etc_ssh.subdirs["ssh_config.d"] = Directory()
        etc_ssh.subdirs["sshd_config.d"].files.add("50-cloud-init.conf")
        etc_ssh.subdirs["sshd_config.d"].contents["50-cloud-init.conf"] = (
            "PasswordAuthentication yes\n"
        )
        for _k in ["ssh_host_rsa_key", "ssh_host_rsa_key.pub",
                    "ssh_host_ecdsa_key", "ssh_host_ecdsa_key.pub",
                    "ssh_host_ed25519_key", "ssh_host_ed25519_key.pub", "moduli"]:
            etc_ssh.files.add(_k)

        # Common /etc subdirectories found on a real Ubuntu 22.04 cloud image
        for name in ["cron.d", "cron.daily", "cron.hourly", "cron.weekly",
                      "cron.monthly", "default", "init.d", "netplan", "pam.d",
                      "security", "ufw", "update-motd.d", "logrotate.d",
                      "cloud", "profile.d", "skel", "dpkg", "sysctl.d",
                      "modprobe.d", "apparmor.d", "alternatives", "NetworkManager",
                      "rcS.d", "ca-certificates", "ssl"]:
            etc.subdirs[name] = Directory()

        # /etc/skel holds the skeleton dotfiles copied into every new user's
        # home. They are world-readable (644 root:root) and identical to the
        # copies already in /home/ubuntu, so reuse those exact contents.
        _skel = etc.subdirs["skel"]
        for _sf in [".bashrc", ".profile", ".bash_logout"]:
            _skel.files.add(_sf)
            _skel.contents[_sf] = ubuntu_home.contents[_sf]

        # /etc/.pwd.lock: 0-byte serialization lock used by the shadow-password
        # tools. Present on every Linux system, hidden, and root-only (0600), so
        # it shows under `ls -a /etc` but `cat` is denied for the ubuntu user.
        etc.files.add(".pwd.lock")

        etc.subdirs["apt"].subdirs["sources.list.d"] = Directory()
        etc.subdirs["apt"].files.add("sources.list")
        etc.subdirs["apt"].contents["sources.list"] = (
            "# See http://help.ubuntu.com/community/UpgradeNotes for how to upgrade to\n"
            "# newer versions of the distribution.\n"
            "deb http://eu-central-1.ec2.archive.ubuntu.com/ubuntu/ jammy main restricted\n"
            "deb http://eu-central-1.ec2.archive.ubuntu.com/ubuntu/ jammy-updates main restricted\n"
            "deb http://eu-central-1.ec2.archive.ubuntu.com/ubuntu/ jammy universe\n"
            "deb http://eu-central-1.ec2.archive.ubuntu.com/ubuntu/ jammy-updates universe\n"
            "deb http://eu-central-1.ec2.archive.ubuntu.com/ubuntu/ jammy multiverse\n"
            "deb http://eu-central-1.ec2.archive.ubuntu.com/ubuntu/ jammy-updates multiverse\n"
            "deb http://eu-central-1.ec2.archive.ubuntu.com/ubuntu/ jammy-backports main restricted universe multiverse\n"
            "deb http://security.ubuntu.com/ubuntu jammy-security main restricted\n"
            "deb http://security.ubuntu.com/ubuntu jammy-security universe\n"
            "deb http://security.ubuntu.com/ubuntu jammy-security multiverse"
        )
        etc.subdirs["netplan"].files.add("50-cloud-init.yaml")
        etc.subdirs["netplan"].contents["50-cloud-init.yaml"] = (
            "# This file is generated from information provided by the datasource.  Changes\n"
            "# to it will not persist across an instance reboot.  To disable cloud-init's\n"
            "# network configuration capabilities, write a file\n"
            "# /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg with the following:\n"
            "# network: {config: disabled}\n"
            "network:\n"
            "    version: 2\n"
            "    ethernets:\n"
            "        ens5:\n"
            "            dhcp4: true\n"
            "            match:\n"
            "                macaddress: 06:5e:23:8d:81:f1\n"
            "            set-name: ens5"
        )
        # /etc/mtab currently empty -> give it a realistic mount table (matches /etc/fstab)
        etc.contents["mtab"] = (
            "/dev/nvme0n1p1 / ext4 rw,relatime,discard,errors=remount-ro 0 0\n"
            "/dev/nvme0n1p15 /boot/efi vfat rw,relatime,fmask=0077,dmask=0077 0 0\n"
            "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
            "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n"
            "tmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,size=193668k,mode=755 0 0\n"
            "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"
            "devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000 0 0"
        )

        # ── /boot/ ──
        boot = r.subdirs["boot"]
        for f in ["config-6.8.0-1046-aws", "initrd.img-6.8.0-1046-aws",
                   "vmlinuz-6.8.0-1046-aws", "System.map-6.8.0-1046-aws"]:
            boot.files.add(f)
        boot.subdirs["grub"] = Directory()
        boot.subdirs["grub"].files.add("grub.cfg")
        boot.subdirs["efi"] = Directory()

        # ── /dev/ ──
        dev = r.subdirs["dev"]
        for f in ["null", "zero", "full", "random", "urandom", "tty", "tty0",
                   "tty1", "console", "ptmx", "kmsg", "mem", "fd", "stdin",
                   "stdout", "stderr", "nvme0n1", "nvme0n1p1", "nvme0n1p15",
                   "loop0", "loop1", "loop2", "loop3", "loop4", "loop5",
                   "loop6", "loop7", "rtc0", "fuse", "autofs"]:
            dev.files.add(f)
        for name in ["pts", "shm", "mqueue", "hugepages", "net", "block",
                      "disk", "mapper", "char", "input", "vfio"]:
            dev.subdirs[name] = Directory()
        dev.subdir_modes["shm"] = "drwxrwxrwt"

        # ── /sys/ (synthetic kernel tree — top-level entries only) ──
        sysd = r.subdirs["sys"]
        for name in ["block", "bus", "class", "dev", "devices", "firmware",
                      "fs", "hypervisor", "kernel", "module", "power"]:
            sysd.subdirs[name] = Directory()

        # ── /run/ ──
        run = r.subdirs["run"]
        for name in ["lock", "systemd", "user", "mount", "udev", "sshd",
                      "cloud-init", "snapd", "network"]:
            run.subdirs[name] = Directory()
        run.subdir_modes["lock"] = "drwxrwxrwt"
        for f in ["sshd.pid", "crond.pid", "utmp"]:
            run.files.add(f)

        # ── /tmp/ system temp dirs ──
        tmp = r.subdirs["tmp"]
        for name in [".X11-unix", ".ICE-unix", ".font-unix", ".Test-unix",
                      ".XIM-unix",
                      "systemd-private-8f2a1c4d9b7e4a6f8c1d2e3f4a5b6c7d-systemd-resolved.service-aB3xYz",
                      "systemd-private-8f2a1c4d9b7e4a6f8c1d2e3f4a5b6c7d-systemd-logind.service-Qw9rTp",
                      "snap-private-tmp"]:
            tmp.subdirs[name] = Directory()
        for name in (".X11-unix", ".ICE-unix", ".font-unix", ".Test-unix", ".XIM-unix"):
            tmp.subdir_modes[name] = "drwxrwxrwt"    # systemd-tmpfiles x11.conf (1777)
        for name in tmp.subdirs:
            if name.startswith(("systemd-private-", "snap-private-tmp")):
                tmp.subdir_modes[name] = "drwx------"

        # ── /snap/ ──
        snap = r.subdirs["snap"]
        for name in ["bin", "amazon-ssm-agent", "core20", "core22", "snapd"]:
            snap.subdirs[name] = Directory()

        # ── binaries: /bin, /usr/bin, /sbin, /usr/sbin (22.04 merges /bin->/usr/bin) ──
        usr = r.subdirs["usr"]
        for name in ["bin", "lib", "local", "sbin", "share", "games",
                      "include", "src"]:
            usr.subdirs[name] = Directory()

        user_bins = [
            # GNU coreutils
            "arch", "b2sum", "base32", "base64", "basename", "basenc", "cat",
            "chcon", "chgrp", "chmod", "chown", "cksum", "comm", "cp", "csplit",
            "cut", "date", "dd", "df", "dir", "dircolors", "dirname", "du",
            "echo", "env", "expand", "expr", "factor", "false", "fmt", "fold",
            "groups", "head", "hostid", "id", "install", "join", "link", "ln",
            "logname", "ls", "md5sum", "mkdir", "mkfifo", "mknod", "mktemp",
            "mv", "nice", "nl", "nohup", "nproc", "numfmt", "od", "paste",
            "pathchk", "pinky", "pr", "printenv", "printf", "ptx", "pwd",
            "readlink", "realpath", "rm", "rmdir", "runcon", "seq", "sha1sum",
            "sha224sum", "sha256sum", "sha384sum", "sha512sum", "shred", "shuf",
            "sleep", "sort", "split", "stat", "stdbuf", "stty", "sum", "sync",
            "tac", "tail", "tee", "test", "timeout", "touch", "tr", "true",
            "truncate", "tsort", "tty", "uname", "unexpand", "uniq", "unlink",
            "vdir", "wc", "who", "whoami", "yes", "[",
            # shells / login / users
            "bash", "sh", "dash", "rbash", "login", "su", "sudo", "sg",
            "newgrp", "passwd", "chsh", "chfn", "gpasswd", "wall", "write",
            "mesg", "users", "w", "last", "lastb", "lastlog", "faillog",
            # text / editors / dev
            "awk", "gawk", "sed", "grep", "egrep", "fgrep", "zgrep", "diff",
            "diff3", "cmp", "patch", "less", "lesspipe", "more", "nano", "vi",
            "vim", "vim.basic", "vim.tiny", "ed", "perl", "python3",
            "python3.10", "pydoc3", "xxd", "od",
            # networking
            "curl", "wget", "ssh", "scp", "sftp", "ssh-keygen", "ssh-add",
            "ssh-agent", "ssh-copy-id", "nc", "ncat", "netcat", "nc.openbsd",
            "socat", "telnet", "ftp", "rsync", "dig", "nslookup", "host",
            "getent", "hostname", "ping", "ping6", "tracepath", "ip", "ss",
            "netstat", "arp",
            # archives
            "tar", "gzip", "gunzip", "zcat", "bzip2", "bunzip2", "xz", "unxz",
            "zip", "unzip",
            # packaging
            "apt", "apt-get", "apt-cache", "apt-key", "apt-mark", "dpkg",
            "dpkg-query", "dpkg-deb", "snap", "add-apt-repository",
            # processes / system
            "ps", "top", "kill", "pkill", "pgrep", "killall", "pidof", "free",
            "vmstat", "uptime", "watch", "lsof", "fuser", "strace", "ltrace",
            "lscpu", "lsblk", "lsusb", "lspci", "lsmod", "lshw", "file",
            "find", "locate", "updatedb", "which", "whereis", "clear", "reset",
            "tput", "script", "xargs",
            # git / build / crypto
            "git", "make", "gcc", "g++", "cc", "ld", "as", "ar", "nm", "strip",
            "ldd", "pkg-config", "openssl", "gpg", "gpgv",
            # systemd
            "systemctl", "journalctl", "systemd-analyze", "loginctl",
            "timedatectl", "localectl", "busctl", "hostnamectl",
            # misc
            "crontab", "at", "screen", "tmux", "mail", "select-editor",
            "sensible-editor",
            # libc-bin, procps, bsdutils/util-linux, bsdextrautils [verify], binutils
            "getconf", "locale", "pwdx", "renice", "rev", "column", "hexdump", "hd",
            "strings",
            # Batch D: chrony, cloud-init, cloud-guest-utils, systemd-resolved, dpkg, sysstat
            "chronyc", "cloud-init", "ec2metadata", "resolvectl", "systemd-resolve",
            "update-alternatives", "iostat", "mpstat",
        ]
        system_bins = [
            "agetty", "badblocks", "blkid", "blockdev", "capsh", "cfdisk",
            "chcpu", "chgpasswd", "chpasswd", "cryptsetup", "depmod",
            "dhclient", "dmsetup", "dmidecode", "e2fsck", "e2image", "e2label",
            "fdisk", "filefrag", "fsck", "fsck.ext4", "fsck.vfat",
            "fstab-decode", "getcap", "getpcaps", "getty", "groupadd",
            "groupdel", "groupmod", "grpck", "grpconv", "halt", "hwclock",
            "ifconfig", "ifup", "ifdown", "init", "insmod", "installkernel",
            "iptables", "iptables-save", "iptables-restore", "ip6tables",
            "killall5", "ldconfig", "logsave", "losetup", "mke2fs", "mkfs",
            "mkfs.ext4", "mkfs.vfat", "mkswap", "modinfo", "modprobe", "mount",
            "mount.nfs", "nologin", "pivot_root", "poweroff", "pwck", "pwconv",
            "reboot", "resize2fs", "rmmod", "route", "runlevel", "service",
            "setcap", "shutdown", "sshd", "start-stop-daemon", "sulogin",
            "swaplabel", "swapoff", "swapon", "sysctl", "telinit", "tune2fs",
            "ufw", "umount", "unix_chkpwd", "update-grub", "useradd", "userdel",
            "usermod", "visudo", "wipefs", "zramctl", "rsyslogd", "cron", "chronyd",
            "atd",
        ]
        r.subdirs["bin"].files.update(user_bins)
        usr.subdirs["bin"].files.update(user_bins)
        r.subdirs["sbin"].files.update(system_bins)
        usr.subdirs["sbin"].files.update(system_bins)

        # /usr/local skeleton (empty on a fresh server)
        for name in ["bin", "sbin", "etc", "games", "include", "lib", "man",
                      "share", "src"]:
            usr.subdirs["local"].subdirs[name] = Directory()
        # /usr/lib + /usr/share skeleton (representative subdirs)
        for name in ["python3", "python3.10", "systemd", "x86_64-linux-gnu",
                      "apt", "openssh", "sudo", "snapd", "cloud-init", "ssh",
                      "os-release", "tmpfiles.d", "sysctl.d", "modules-load.d"]:
            usr.subdirs["lib"].subdirs[name] = Directory()
        # /usr/lib/os-release is the real target of the /etc/os-release symlink
        usr.subdirs["lib"].subdirs.pop("os-release", None)
        usr.subdirs["lib"].files.add("os-release")
        usr.subdirs["lib"].contents["os-release"] = etc.contents["os-release"]
        for name in ["doc", "man", "bash-completion", "base-files",
                      "common-licenses", "dpkg", "info", "locale", "vim",
                      "nano", "zoneinfo", "ca-certificates", "keyrings",
                      "applications", "python3"]:
            usr.subdirs["share"].subdirs[name] = Directory()

        # ── /lib, /lib64 ──
        lib = r.subdirs["lib"]
        for name in ["modules", "systemd", "x86_64-linux-gnu", "udev",
                      "firmware", "terminfo"]:
            lib.subdirs[name] = Directory()
        lib.subdirs["modules"].subdirs["6.8.0-1046-aws"] = Directory()
        r.subdirs["lib64"].files.add("ld-linux-x86-64.so.2")

        # ── /var/ expansion ──
        for name in ["backups", "cache", "crash", "lib", "local", "lock",
                      "mail", "opt", "snap", "spool", "tmp"]:
            var.subdirs[name] = Directory()
        var.subdir_modes["tmp"] = "drwxrwxrwt"
        var.subdir_modes["lock"] = "drwxrwxrwt"
        for name in ["apt", "dpkg", "systemd", "cloud", "snapd", "fail2ban",
                      "ubuntu-advantage", "sudo", "polkit-1", "private", "misc",
                      "amazon", "apparmor", "dbus", "ubuntu-release-upgrader",
                      "update-notifier", "command-not-found", "PackageKit"]:
            var.subdirs["lib"].subdirs[name] = Directory()
        for name in ["apt", "debconf", "man", "snapd", "ldconfig", "fontconfig",
                      "pollinate", "private"]:
            var.subdirs["cache"].subdirs[name] = Directory()
        for name in ["cron", "mail", "rsyslog", "anacron"]:
            var.subdirs["spool"].subdirs[name] = Directory()
        var.subdirs["spool"].subdirs["cron"].subdirs["crontabs"] = Directory()
        for f in ["apt.extended_states", "dpkg.status.0", "group.bak",
                   "gshadow.bak", "passwd.bak", "shadow.bak"]:
            var.subdirs["backups"].files.add(f)

        # ── /var/log additions ──
        for name in ["journal", "unattended-upgrades", "private", "amazon"]:
            var_log.subdirs[name] = Directory()
        for f in ["alternatives.log", "bootstrap.log", "btmp", "faillog",
                   "lastlog", "wtmp", "cloud-init.log", "cloud-init-output.log",
                   "fail2ban.log", "ufw.log", "dmesg", "boot.log"]:
            var_log.files.add(f)
        var_log.subdirs["apt"].files.add("term.log")
        var_log.subdirs["apt"].files.add("history.log")
        var_log.subdirs["apt"].contents["history.log"] = (
            "Start-Date: 2026-02-10  04:12:01\n"
            "Commandline: apt upgrade -y\n"
            "Upgrade: base-files:amd64 (12ubuntu4.4, 12ubuntu4.5), openssl:amd64 (3.0.2-0ubuntu1.12, 3.0.2-0ubuntu1.13)\n"
            "End-Date: 2026-02-10  04:12:18\n"
            "\n"
            "Start-Date: 2026-02-14  09:30:01\n"
            "Commandline: apt install fail2ban -y\n"
            "Requested-By: ubuntu (1000)\n"
            "Install: fail2ban:all (0.11.2-6)\n"
            "End-Date: 2026-02-14  09:30:04\n"
            "\n"
            "Start-Date: 2026-02-14  09:31:10\n"
            "Commandline: apt install whois -y\n"
            "Requested-By: ubuntu (1000)\n"
            "Install: whois:amd64 (5.5.13)\n"
            "End-Date: 2026-02-14  09:31:12"
        )

        # ── /home/ubuntu/ extras ──
        ubuntu_home.files.add(".selected_editor")
        ubuntu_home.contents[".selected_editor"] = (
            "# Generated by /usr/bin/select-editor\n"
            'SELECTED_EDITOR="/bin/nano"'
        )
        ubuntu_home.files.add(".sudo_as_admin_successful")   # 0-byte marker file
        for f in [".viminfo", ".lesshst", ".wget-hsts", ".python_history"]:
            ubuntu_home.files.add(f)
        ubuntu_home.subdirs[".cache"] = Directory()
        ubuntu_home.subdirs[".cache"].files.add("motd.legal-displayed")  # 0-byte
        ubuntu_home.subdirs[".local"] = Directory()
        for name in ["share", "bin", "state"]:
            ubuntu_home.subdirs[".local"].subdirs[name] = Directory()
        ubuntu_home.subdirs[".gnupg"] = Directory()   # drwx------ via _RESTRICTED_DIRS

        # .ssh additions: known_hosts + a juicy private-key bait
        ssh_dir.files.add("known_hosts")
        ssh_dir.contents["known_hosts"] = (
            "|1|qT7v9mK2pX8wL4hN0sR3yB6cF1d=|aZ5xC8vB2nM4kL7jH9gF6dS3wQ1e= ssh-ed25519 "
            "AAAAC3NzaC1lZDI1NTE5AAAAIGx4dQ2k8pT1vN7mR3yB6cF1dHbz9YcK5M2tFxQaE0nP\n"
            "|1|R8c2vB5nM1kL4jH7gF0dS6wQ3eY=|bY4xZ7vC1nM3kL6jH8gF5dS2wQ0e= ecdsa-sha2-nistp256 "
            "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBNk0g4dT3Svl9pYwVmB6J1cLZq7a9W0"
        )
        ssh_dir.files.add("id_rsa")
        _id_rng = random.Random(20260305)
        _id_blob, _id_name, _ = ssh_keys.public_blob("rsa", 3072, _id_rng.randbytes)
        ssh_dir.contents["id_rsa"] = ssh_keys.private_pem(_id_blob, "ubuntu@ip-172-31-37-204", "rsa", 3072,
                                                         _id_rng.randbytes)
        ssh_dir.files.add("id_rsa.pub")
        ssh_dir.contents["id_rsa.pub"] = ssh_keys.public_line(_id_blob, _id_name, "ubuntu@ip-172-31-37-204")

        # ── machine-id (systemd): one stable value; dbus reads it through a link ──
        import system_tools
        etc.files.add("machine-id")
        etc.contents["machine-id"] = system_tools.MACHINE_ID
        etc.file_modes["machine-id"] = "-r--r--r--"
        dbus_dir = r.subdirs["var"].subdirs["lib"].subdirs.setdefault("dbus", Directory())
        dbus_dir.files.add("machine-id")
        dbus_dir.link_targets["machine-id"] = "/etc/machine-id"
        dbus_dir.file_modes["machine-id"] = "lrwxrwxrwx"

        # ── /proc/ (left intentionally minimal — persona tier answers /proc reads) ──

    # ---------- internal helpers ----------

    def _split_path(self, path: str):
        return [p for p in path.split("/") if p]

    def _get_dir(self, path: str) -> Directory | None:
        """Return Directory object for an absolute path, or None."""
        if not path.startswith("/"):
            raise ValueError("absolute path required")
        cur = self.root
        for part in self._split_path(path):
            if part not in cur.subdirs:
                return None
            cur = cur.subdirs[part]
        return cur

    def _resolve_path(self, path: str) -> str:
        """Resolve relative path against cwd to an absolute path."""
        if path == "~":
            path = "/home/ubuntu"
        elif path.startswith("~/"):
            path = "/home/ubuntu/" + path[2:]
        if path.startswith("/"):
            parts = self._split_path(path)
        else:
            # Use forward slash join for Linux-style paths, not os.path.join
            cwd_parts = self._split_path(self.cwd)
            path_parts = self._split_path(path)
            parts = cwd_parts + path_parts
        # Resolve . and ..
        resolved = []
        for p in parts:
            if p == ".":
                continue
            elif p == "..":
                if resolved:
                    resolved.pop()
            else:
                resolved.append(p)
        return "/" + "/".join(resolved) if resolved else "/"

    # ---------- commands: only update state / return error text ----------

    def do_cd(self, flags: list, args: list) -> tuple[str | None, str | None]:
        """Returns (print_output, error). print_output is the new cwd for 'cd -'."""
        path = args[0] if args else ""
        if path == "-":
            if not self.oldpwd:
                return None, "bash: cd: OLDPWD not set"
            prev = self.cwd
            self.cwd = self.oldpwd
            self.oldpwd = prev
            return self.cwd, None
        if not path or path == "~":
            self.oldpwd = self.cwd
            self.cwd = "/home/ubuntu"
            return None, None
        if path.startswith("~/"):
            path = "/home/ubuntu/" + path[2:]
        abs_path = self._resolve_path(path)
        target = self._get_dir(abs_path)
        if target is None:
            return None, f"bash: cd: {path}: No such file or directory"
        self.oldpwd = self.cwd
        self.cwd = abs_path
        return None, None

    def do_mkdir(self, flags: list, args: list, username: str = "ubuntu") -> str | None:
        if not args:
            return "mkdir: missing operand"
        name = args[0]
        full = self._resolve_path(name)
        # Split path manually to avoid os.path issues on Windows
        parts = self._split_path(full)
        if not parts:
            return "mkdir: cannot create directory"

        _now = persona_clock.naive_now().strftime("%b %e %H:%M")

        if "-p" in flags:
            cur = self.root
            for i, part in enumerate(parts):
                if part not in cur.subdirs:
                    if part in cur.files:
                        return f"mkdir: cannot create directory '{name}': Not a directory"
                    here = "/" + "/".join(parts[:i]) if i else "/"
                    if not self.can_write_dir(here, username):
                        return f"mkdir: cannot create directory '{'/' + '/'.join(parts[:i + 1])}': Permission denied"
                    cur.subdirs[part] = Directory()
                    cur.subdir_owners[part] = (username, username)
                    cur.subdir_mtimes[part] = _now
                cur = cur.subdirs[part]
            return None

        dir_name = parts[-1]
        parent_path = "/" + "/".join(parts[:-1]) if len(parts) > 1 else "/"

        parent = self._get_dir(parent_path)
        if parent is None:
            return f"mkdir: cannot create directory '{name}': No such file or directory"
        if dir_name in parent.subdirs or dir_name in parent.files:
            return f"mkdir: cannot create directory '{name}': File exists"
        if not self.can_write_dir(parent_path, username):
            return f"mkdir: cannot create directory '{name}': Permission denied"
        parent.subdirs[dir_name] = Directory()
        parent.subdir_owners[dir_name] = (username, username)
        parent.subdir_mtimes[dir_name] = _now
        return None

    def do_touch(self, flags: list, args: list, username: str = "ubuntu",
                 stamp: str | None = None, no_create: bool = False) -> str | None:
        """stamp: the `ls -l` date to set (from -r/-d/-t), else now. no_create: -c."""
        if not args:
            return "touch: missing file operand\nTry 'touch --help' for more information."
        when = stamp or persona_clock.naive_now().strftime("%b %e %H:%M")
        errors = []
        for name in args:
            d, file_name, _ = self._resolve_file(name)
            if not file_name:
                errors.append(f"touch: cannot touch '{name}': No such file or directory")
                continue
            if d is None:
                errors.append(f"touch: cannot touch '{name}': No such file or directory")
                continue
            full = self._resolve_path(name)
            if file_name in d.files or file_name in d.subdirs:
                # existing entry: only its timestamp changes, and only with write access
                if not self._has_bit(full, username, "w"):
                    errors.append(f"touch: cannot touch '{name}': Permission denied")
                    continue
                if file_name in d.files:
                    d.file_mtimes[file_name] = when
                else:
                    d.subdir_mtimes[file_name] = when
                continue
            if no_create:
                continue
            if not self.can_write_dir(full.rsplit("/", 1)[0] or "/", username):
                errors.append(f"touch: cannot touch '{name}': Permission denied")
                continue
            d.files.add(file_name)
            d.file_owners[file_name] = (username, username)
            d.file_mtimes[file_name] = when
        return "\n".join(errors) if errors else None

    def do_rm(self, flags: list, args: list, username: str = "ubuntu") -> str | None:
        if not args:
            return "rm: missing operand"
        errors = []
        for name in args:
            err = self._rm_one(flags, name, username)
            if err:
                errors.append(err)
        return "\n".join(errors) if errors else None

    def _rm_tree(self, d: Directory, abs_path: str, shown: str, username: str, errors: list) -> bool:
        """Remove what username may inside directory d; True when d ends up empty."""
        if not (self._has_bit(abs_path, username, "r") and self._has_bit(abs_path, username, "x")):
            errors.append(f"rm: cannot remove '{shown}': Permission denied")
            return False
        writable = self.can_write_dir(abs_path, username)
        for sub in sorted(d.subdirs):
            child = d.subdirs[sub]
            emptied = self._rm_tree(child, abs_path.rstrip("/") + "/" + sub, f"{shown.rstrip('/')}/{sub}",
                                    username, errors)
            if not emptied:
                continue
            if writable:
                del d.subdirs[sub]
                d.subdir_modes.pop(sub, None)
            else:
                errors.append(f"rm: cannot remove '{shown.rstrip('/')}/{sub}': Permission denied")
        for f in sorted(d.files):
            if writable:
                d.files.discard(f)
                for table in (d.contents, d.file_modes, d.file_owners, d.file_mtimes, d.link_targets):
                    table.pop(f, None)
            else:
                errors.append(f"rm: cannot remove '{shown.rstrip('/')}/{f}': Permission denied")
        return not d.subdirs and not d.files

    def _rm_one(self, flags: list, name: str, username: str = "ubuntu") -> str | None:
        d, file_name, full = self._resolve_file(name)
        if not file_name:
            # "/" itself: GNU rm's failsafe  [real coreutils 8.32 text]
            if not any(f in flags for f in ("-r", "-R", "--recursive")):
                return f"rm: cannot remove '{name}': Is a directory"
            if "--no-preserve-root" not in flags:
                return ("rm: it is dangerous to operate recursively on '/'\n"
                        "rm: use --no-preserve-root to override this failsafe")
            return f"rm: cannot remove '{name}': Permission denied"   # [verify] real rm walks the tree
        if d is None:
            return f"rm: cannot remove '{name}': No such file or directory"
        # Target is a directory
        if file_name in d.subdirs:
            has_r = any(f in flags for f in ["-r", "-R"])
            if not has_r:
                return f"rm: cannot remove '{name}': Is a directory"
            errors = []
            if self._rm_tree(d.subdirs[file_name], full, name, username, errors):
                why = self.can_unlink(full, username)
                if why:
                    errors.append(f"rm: cannot remove '{name}': {why}")
                else:
                    del d.subdirs[file_name]
                    d.subdir_modes.pop(file_name, None)
            return "\n".join(errors) or None
        # Target is a file
        if file_name not in d.files:
            return f"rm: cannot remove '{name}': No such file or directory"
        why = self.can_unlink(full, username)
        if why:
            return f"rm: cannot remove '{name}': {why}"
        d.files.remove(file_name)
        d.file_modes.pop(file_name, None)
        d.contents.pop(file_name, None)
        d.file_owners.pop(file_name, None)
        d.file_mtimes.pop(file_name, None)
        d.link_targets.pop(file_name, None)
        return None

    def do_cat(self, flags: list, args: list) -> tuple[str | None, str | None]:
        """
        Return (content, error). If successful, content is the file text.
        """
        if not args:
            return None, "cat: missing operand"
        results = []
        last_error = None
        for name in args:
            d, file_name, _ = self._resolve_file(name)
            if not file_name:
                last_error = "cat: cannot read file"
                results.append(last_error)
                continue
            if d and file_name in d.subdirs:
                last_error = f"cat: {name}: Is a directory"
                results.append(last_error)
                continue
            if d is None or file_name not in d.files:
                last_error = f"cat: {name}: No such file or directory"
                results.append(last_error)
                continue
            if file_name in d.link_targets:
                text = self.read_link_target(d, file_name, name)
                if text is None:
                    last_error = f"cat: {name}: No such file or directory"
                    results.append(last_error)
                else:
                    results.append(text)
                continue
            results.append(d.contents.get(file_name, ""))
        if len(args) == 1:
            if last_error:
                return None, last_error
            return results[0], None
        return "\n".join(results), None

    def do_echo(self, flags: list, args: list, username: str = "ubuntu") -> str | None:
        """Text echo prints. Redirections (`> f`, `>> f`) are applied by
        state_manager before echo runs, so any '>' left in args was quoted."""
        if not args:
            return "\n"  # echo with no args prints a blank line
        content = " ".join(args)
        if content.startswith('"') and content.endswith('"'):
            content = content[1:-1]
        elif content.startswith("'") and content.endswith("'"):
            content = content[1:-1]
        return content

    def _resolve_file(self, path: str) -> tuple[Directory | None, str, str]:
        """Resolve path to (parent_dir, file_name, abs_path). parent_dir is None if not found."""
        full = self._resolve_path(path)
        parts = self._split_path(full)
        if not parts:
            return None, "", full
        file_name = parts[-1]
        dir_path = "/" + "/".join(parts[:-1]) if len(parts) > 1 else "/"
        return self._get_dir(dir_path), file_name, full

    # ---------- permissions ----------

    def mode_of(self, parent: Directory | None, name: str, abs_path: str, is_dir: bool) -> str:
        """Permission string of an entry: the stored mode, else the stock default."""
        if is_dir:
            if parent is None:
                return "drwxr-xr-x"         # "/"
            default = "drwx------" if name in _RESTRICTED_DIRS else "drwxr-xr-x"
            return parent.subdir_modes.get(name, default)
        if name in parent.file_modes:
            return parent.file_modes[name]
        if name in _RESTRICTED_FILES:
            return "-rw-------"
        if abs_path.startswith(BIN_DIRS):
            return "-rwxr-xr-x"
        return "-rw-r--r--"

    def owner_of(self, parent: Directory, name: str, abs_path: str, is_dir: bool) -> str:
        table = parent.subdir_owners if is_dir else parent.file_owners
        custom = table.get(name)
        if custom:
            return custom[0]
        return "ubuntu" if abs_path.startswith("/home/") else "root"

    def lookup(self, abs_path: str):
        """(parent, name, is_dir) for an existing absolute path, else None.
        "/" has parent None."""
        if abs_path == "/":
            return None, "", True
        parent, name, _ = self._resolve_file(abs_path)
        if parent is None:
            return None
        if name in parent.subdirs:
            return parent, name, True
        if name in parent.files:
            return parent, name, False
        return None

    def set_mode(self, parent: Directory, name: str, is_dir: bool, mode: int) -> None:
        if is_dir:
            parent.subdir_modes[name] = mode_to_str(mode, True)
        else:
            parent.file_modes[name] = mode_to_str(mode, False)

    def can_execute(self, abs_path: str, username: str) -> bool:
        """True if `username` may execute the regular file at abs_path."""
        found = self.lookup(abs_path)
        if not found or found[2]:
            return False
        parent, name, _ = found
        mode = str_to_mode(self.mode_of(parent, name, abs_path, False))
        if username == "root":
            return bool(mode & 0o111)
        if self.owner_of(parent, name, abs_path, False) == username:
            return bool(mode & 0o100)
        return bool(mode & 0o001)

    # ---------- write permissions ----------
    # Every non-root login is uid 1000 (home stays /home/ubuntu), so entries
    # owned by "ubuntu" belong to the session user whatever name it logged in as.

    @staticmethod
    def _is_me(owner: str, username: str) -> bool:
        return owner == username or (username != "root" and owner == "ubuntu")

    def _entry_meta(self, abs_path: str):
        """(mode string, owner) of an existing entry, or None."""
        found = self.lookup(abs_path)
        if found is None:
            return None
        parent, name, is_dir = found
        if parent is None:
            return "drwxr-xr-x", "root"
        return (self.mode_of(parent, name, abs_path, is_dir),
                self.owner_of(parent, name, abs_path, is_dir))

    def _has_bit(self, abs_path: str, username: str, bit: str) -> bool:
        """r/w/x permission of username on an existing entry (root has all)."""
        if username == "root":
            return True
        meta = self._entry_meta(abs_path)
        if meta is None:
            return False
        mode, owner = meta
        perms = mode[1:4] if self._is_me(owner, username) else mode[7:10]
        if bit == "r":
            return perms[0] == "r"
        if bit == "w":
            return perms[1] == "w"
        return perms[2] in "xst"

    def can_write_dir(self, abs_dir: str, username: str) -> bool:
        """May username create or delete entries in directory abs_dir?"""
        return self._has_bit(abs_dir, username, "w") and self._has_bit(abs_dir, username, "x")

    def can_write_file(self, abs_path: str, username: str) -> bool:
        """May username open the existing file abs_path for writing?"""
        return self._has_bit(abs_path, username, "w")

    def can_unlink(self, abs_path: str, username: str):
        """None if username may remove/rename abs_path, else the errno text."""
        parent = abs_path.rsplit("/", 1)[0] or "/"
        if not self.can_write_dir(parent, username):
            return "Permission denied"
        meta = self._entry_meta(parent)
        if username != "root" and meta and meta[0][9] in "tT":
            own = self._entry_meta(abs_path)
            if own and not self._is_me(own[1], username) and not self._is_me(meta[1], username):
                return "Operation not permitted"  # sticky directory (/tmp)
        return None

    def do_chmod(self, tokens: list, username: str = "ubuntu") -> str:
        """chmod [-Rcfv] MODE[,MODE]... FILE... / chmod --reference=RFILE FILE...
        `tokens` are the raw arguments: `-x` and `-rwx` are modes, not options."""
        _try = "Try 'chmod --help' for more information."
        recursive = verbose = changes = silent = False
        reference = None
        operands = []
        end_of_opts = False
        for tok in tokens:
            if end_of_opts or not tok.startswith("-") or tok == "-":
                operands.append(tok)
            elif tok == "--":
                end_of_opts = True
            elif tok.startswith("--"):
                name, _, value = tok.partition("=")
                if name == "--recursive":
                    recursive = True
                elif name == "--verbose":
                    verbose = True
                elif name == "--changes":
                    changes = True
                elif name in ("--silent", "--quiet"):
                    silent = True
                elif name == "--reference" and value:
                    reference = value
                else:
                    return f"chmod: unrecognized option '{tok}'\n{_try}"
            elif all(c in "Rcfv" for c in tok[1:]):
                recursive |= "R" in tok
                verbose |= "v" in tok
                changes |= "c" in tok
                silent |= "f" in tok
            elif all(c in "RcfvrwxXst" for c in tok[1:]):
                operands.append(tok)        # "-x" is the mode "remove x"
            else:
                bad = next(c for c in tok[1:] if c not in "RcfvrwxXst")
                return f"chmod: invalid option -- '{bad}'\n{_try}"

        if reference is not None:
            ref = self.lookup(self._resolve_path(reference))
            if ref is None:
                return (f"chmod: failed to get attributes of '{reference}': "
                        "No such file or directory")
            spec = None
            ref_mode = str_to_mode(self.mode_of(ref[0], ref[1], self._resolve_path(reference), ref[2]))
            files = operands
        else:
            if not operands:
                return f"chmod: missing operand\n{_try}"
            spec, files = operands[0], operands[1:]
            if not files:
                return f"chmod: missing operand after ‘{spec}’\n{_try}"
            if apply_chmod_spec(spec, 0o644, False) is None:
                return f"chmod: invalid mode: ‘{spec}’\n{_try}"
        if not files:
            return f"chmod: missing operand\n{_try}"

        out = []

        def visit(display: str, abs_path: str):
            if username != "root" and abs_path.startswith("/root/"):
                # /root is drwx------: its contents can't even be looked up
                if not silent:
                    out.append(f"chmod: cannot access '{display}': Permission denied")
                return
            found = self.lookup(abs_path)
            if found is None:
                if not silent:
                    out.append(f"chmod: cannot access '{display}': No such file or directory")
                return
            parent, name, is_dir = found
            if parent is None:
                old = new = 0o755           # "/" is root's and never changes
            else:
                old = str_to_mode(self.mode_of(parent, name, abs_path, is_dir))
                new = ref_mode if spec is None else apply_chmod_spec(spec, old, is_dir)
            owner = "root" if parent is None else self.owner_of(parent, name, abs_path, is_dir)
            if username != "root" and owner != username:
                if not silent:
                    out.append(f"chmod: changing permissions of '{display}': Operation not permitted")
            else:
                if parent is not None:
                    self.set_mode(parent, name, is_dir, new)
                if verbose or (changes and new != old):
                    o, n = mode_to_str(old, is_dir)[1:], mode_to_str(new, is_dir)[1:]
                    if new != old:
                        out.append(f"mode of '{display}' changed from {old:04o} ({o}) to {new:04o} ({n})")
                    else:
                        out.append(f"mode of '{display}' retained as {old:04o} ({o})")
            if recursive and is_dir:
                node = self._get_dir(abs_path)
                base = display.rstrip("/") if display != "/" else ""
                for child in sorted(list(node.subdirs) + list(node.files)):
                    visit(f"{base}/{child}", abs_path.rstrip("/") + "/" + child)

        for f in files:
            visit(f, self._resolve_path(f))
        return "\n".join(out)

    def do_cp(self, flags: list, args: list, username: str = "ubuntu") -> tuple[str, int]:
        """Copy a file (supports multiple sources into a destination directory)."""
        if len(args) < 2:
            return ("cp: missing file operand", 1)
        if len(args) > 2:
            dest = args[-1]
            if self._get_dir(self._resolve_path(dest)) is None:
                return (f"cp: target '{dest}' is not a directory", 1)
            errors = []
            for src in args[:-1]:
                out, _ = self._cp_one(flags, src, dest, username)
                if out:
                    errors.append(out)
            return ("\n".join(errors), 1 if errors else 0)
        return self._cp_one(flags, args[0], args[1], username)

    def _cp_one(self, flags: list, src: str, dst: str, username: str = "ubuntu") -> tuple[str, int]:
        src_dir, src_name, _ = self._resolve_file(src)
        if src_dir is None or src_name not in src_dir.files:
            if src_dir and src_name in src_dir.subdirs:
                recursive = any(f in flags for f in ("-r", "-R", "--recursive"))
                if not recursive:
                    return (f"cp: -r not specified; omitting directory '{src}'", 1)
                return ("", 0)
            return (f"cp: cannot stat '{src}': No such file or directory", 1)

        dst_dir, dst_name, dst_full = self._resolve_file(dst)
        # If destination is an existing directory, copy into it keeping source name
        existing_dst_dir = self._get_dir(dst_full)
        if existing_dst_dir is not None:
            dst_dir = existing_dst_dir
            dst_name = src_name

        if dst_dir is None:
            return (f"cp: cannot create regular file '{dst}': No such file or directory", 1)

        src_full = self._resolve_path(src)
        if not self._has_bit(src_full, username, "r"):
            return (f"cp: cannot open '{src}' for reading: Permission denied", 1)
        if existing_dst_dir is not None:
            dst_abs, shown = dst_full.rstrip("/") + "/" + dst_name, dst.rstrip("/") + "/" + dst_name
        else:
            dst_abs, shown = dst_full, dst
        allowed = (self.can_write_file(dst_abs, username) if dst_name in dst_dir.files
                   else self.can_write_dir(dst_abs.rsplit("/", 1)[0] or "/", username))
        if not allowed:
            return (f"cp: cannot create regular file '{shown}': Permission denied", 1)

        if dst_name not in dst_dir.files:
            # a new copy gets the source's mode minus the umask and setuid bits;
            # an existing destination keeps its own mode
            src_mode = str_to_mode(self.mode_of(src_dir, src_name, self._resolve_path(src), False))
            self.set_mode(dst_dir, dst_name, False, src_mode & 0o777 & ~UMASK)
        dst_dir.files.add(dst_name)
        dst_dir.contents[dst_name] = src_dir.contents.get(src_name, "")
        dst_dir.file_owners[dst_name] = (username, username)
        dst_dir.file_mtimes[dst_name] = persona_clock.naive_now().strftime("%b %e %H:%M")
        return ("", 0)

    def do_mv(self, flags: list, args: list, username: str = "ubuntu") -> tuple[str, int]:
        """Move/rename a file (supports multiple sources into a destination directory)."""
        if len(args) < 2:
            return ("mv: missing file operand", 1)
        if len(args) > 2:
            dest = args[-1]
            if self._get_dir(self._resolve_path(dest)) is None:
                return (f"mv: target '{dest}' is not a directory", 1)
            errors = []
            for src in args[:-1]:
                out, _ = self._mv_one(flags, src, dest, username)
                if out:
                    errors.append(out)
            return ("\n".join(errors), 1 if errors else 0)
        return self._mv_one(flags, args[0], args[1], username)

    def _mv_one(self, flags: list, src: str, dst: str, username: str = "ubuntu") -> tuple[str, int]:
        src_dir, src_name, _ = self._resolve_file(src)
        if src_dir is None or src_name not in src_dir.files:
            if src_dir and src_name in src_dir.subdirs:
                return (f"mv: cannot move '{src}': Is a directory", 1)
            return (f"mv: cannot stat '{src}': No such file or directory", 1)

        dst_dir, dst_name, dst_full = self._resolve_file(dst)
        existing_dst_dir = self._get_dir(dst_full)
        if existing_dst_dir is not None:
            dst_dir = existing_dst_dir
            dst_name = src_name

        if dst_dir is None:
            return (f"mv: cannot move '{src}' to '{dst}': No such file or directory", 1)

        if existing_dst_dir is not None:
            dst_abs, shown = dst_full.rstrip("/") + "/" + dst_name, dst.rstrip("/") + "/" + dst_name
        else:
            dst_abs, shown = dst_full, dst
        why = self.can_unlink(self._resolve_path(src), username)
        if why is None and not self.can_write_dir(dst_abs.rsplit("/", 1)[0] or "/", username):
            why = "Permission denied"
        if why is None and dst_name in dst_dir.files:
            why = self.can_unlink(dst_abs, username)
        if why:
            return (f"mv: cannot move '{src}' to '{shown}': {why}", 1)

        # Copy to destination (preserve source ownership and mode through the move)
        _mode = self.mode_of(src_dir, src_name, self._resolve_path(src), False)
        src_dir.file_modes.pop(src_name, None)
        dst_dir.file_modes[dst_name] = _mode
        dst_dir.files.add(dst_name)
        dst_dir.contents[dst_name] = src_dir.contents.get(src_name, "")
        dst_dir.file_owners[dst_name] = src_dir.file_owners.get(src_name, (username, username))
        dst_dir.file_mtimes[dst_name] = persona_clock.naive_now().strftime("%b %e %H:%M")
        # Remove from source
        src_dir.files.discard(src_name)
        src_dir.contents.pop(src_name, None)
        src_dir.file_owners.pop(src_name, None)
        src_dir.file_mtimes.pop(src_name, None)
        return ("", 0)

    def create_file(self, path: str, content: str, owner: str) -> str | None:
        """Create or overwrite a file at path. Returns error string or None on success."""
        d, file_name, full = self._resolve_file(path)
        if not file_name:
            return f"bash: {path}: No such file or directory"
        if d is None:
            return f"{file_name}: No such file or directory"
        if file_name in d.subdirs:
            return f"{path}: Is a directory"
        d.files.add(file_name)
        d.contents[file_name] = content
        d.file_owners[file_name] = (owner, owner)
        d.file_mtimes[file_name] = persona_clock.naive_now().strftime("%b %e %H:%M")
        return None

    def read_link_target(self, d: "Directory", name: str, shown: str, depth: int = 0):
        """Content behind a symlink (None if it dangles). Relative targets are
        taken from the link's own directory, like the kernel does."""
        target = d.link_targets[name]
        if target in ("/dev/null", "/dev/zero"):
            return ""
        if depth > 8:
            return None
        base = self._dir_path(d)
        full = self._resolve_path(target if target.startswith("/") else base.rstrip("/") + "/" + target)
        td, tname, _ = self._resolve_file(full)
        if td is None or tname not in td.files:
            return None
        if tname in td.link_targets:
            return self.read_link_target(td, tname, shown, depth + 1)
        return td.contents.get(tname, "")

    def _dir_path(self, target: "Directory", node: "Directory" = None, path: str = "") -> str:
        node = node or self.root
        if node is target:
            return path or "/"
        for name, sub in node.subdirs.items():
            found = self._dir_path(target, sub, f"{path}/{name}")
            if found:
                return found
        return ""

    def link_of(self, path: str):
        """Target of the symlink at path, or None."""
        d, name, _ = self._resolve_file(path)
        if d is None or name not in d.link_targets:
            return None
        return d.link_targets[name]

    def do_ln(self, flags: list, args: list, username: str = "ubuntu") -> tuple[str, int]:
        """ln [-s] [-f] [-v] TARGET [LINK]: symbolic links are stored with their
        target; a hard link is a copy of the file (same content and mode)."""
        symbolic = "-s" in flags or "--symbolic" in flags
        force = "-f" in flags or "--force" in flags
        verbose = "-v" in flags or "--verbose" in flags
        kind = "symbolic link" if symbolic else "hard link"
        if not args:
            return ("ln: missing file operand\nTry 'ln --help' for more information.", 1)
        target = args[0]
        dest = args[1] if len(args) > 1 else "."
        if len(args) > 2:
            return ("ln: target '" + args[-1] + "' is not a directory", 1)   # [verify] multi-operand form
        dest_full = self._resolve_path(dest)
        if self._get_dir(dest_full) is not None:
            dest_full = dest_full.rstrip("/") + "/" + target.rstrip("/").rsplit("/", 1)[-1]
            dest = dest.rstrip("/") + "/" + target.rstrip("/").rsplit("/", 1)[-1] if dest != "." else \
                target.rstrip("/").rsplit("/", 1)[-1]
        tgt_full = self._resolve_path(target)
        if not symbolic:
            if self._get_dir(tgt_full) is not None:
                return (f"ln: {target}: hard link not allowed for directory", 1)
            td, tname, _ = self._resolve_file(tgt_full)
            if td is None or tname not in td.files:
                return (f"ln: failed to access '{target}': No such file or directory", 1)
        parent = dest_full.rsplit("/", 1)[0] or "/"
        pd = self._get_dir(parent)
        if pd is None:
            return (f"ln: failed to create {kind} '{dest}': No such file or directory", 1)
        name = dest_full.rsplit("/", 1)[-1]
        if name in pd.files or name in pd.subdirs:
            if not force or name in pd.subdirs:
                return (f"ln: failed to create {kind} '{dest}': File exists", 1)
        if not self.can_write_dir(parent, username):
            return (f"ln: failed to create {kind} '{dest}': Permission denied", 1)
        if symbolic:
            for table in (pd.contents, pd.file_modes, pd.file_owners, pd.file_mtimes):
                table.pop(name, None)
            self.create_file(dest_full, "", username)
            pd.link_targets[name] = target
            pd.file_modes[name] = "lrwxrwxrwx"
            return (f"'{dest}' -> '{target}'" if verbose else "", 0)
        owner = td.file_owners.get(tname, ("root", "root"))
        if username != "root" and owner[0] != username:
            # fs.protected_hardlinks = 1 on Ubuntu
            return (f"ln: failed to create hard link '{dest}' => '{target}': Operation not permitted", 1)
        self.create_file(dest_full, td.contents.get(tname, ""), owner[0])
        pd.file_owners[name] = owner
        if tname in td.file_modes:
            pd.file_modes[name] = td.file_modes[tname]
        pd.link_targets.pop(name, None)
        return (f"'{dest}' => '{target}'" if verbose else "", 0)

    def glob(self, pattern: str) -> list:
        """Expand a shell glob pattern against the VFS, relative to cwd.

        Returns a sorted list of matching paths (preserving the pattern's
        directory prefix), or [] if nothing matches. Only the final path
        component may contain wildcards. Dotfiles match only when the final
        component begins with a dot (bash default, no dotglob).
        """
        if "/" in pattern:
            idx = pattern.rfind("/")
            dir_part = pattern[:idx]
            name_pat = pattern[idx + 1:]
            prefix = pattern[:idx + 1]            # keep the original dir prefix + slash
            abs_dir = self._resolve_path(dir_part if dir_part else "/")
        else:
            name_pat = pattern
            prefix = ""
            abs_dir = self._resolve_path(".")
        if not any(ch in name_pat for ch in "*?["):
            return []
        d = self._get_dir(abs_dir)
        if d is None:
            return []
        include_hidden = name_pat.startswith(".")
        matched = []
        for n in sorted(list(d.subdirs.keys()) + list(d.files)):
            if n.startswith(".") and not include_hidden:
                continue
            if fnmatch(n, name_pat):
                matched.append(prefix + n)
        return matched

    def _format_columns(self, names: list) -> str:
        """Lay out names into an aligned, column-major grid like GNU `ls`.

        Reproduces coreutils' `calculate_columns`/`print_many_per_line`: pick the
        largest number of columns whose total width fits `self.term_width`, fill
        column-major (down then across), pad each non-final column to its widest
        entry + 2 spaces. Byte-exact with `ls -C -w <width> -T 0`.
        """
        n = len(names)
        if n == 0:
            return ""
        MIN_COL_WIDTH = 3  # 1 char + 2-space gap; matches coreutils MIN_COLUMN_WIDTH
        line_length = self.term_width
        max_cols = max(1, min(n, line_length // MIN_COL_WIDTH))
        valid = [True] * max_cols
        line_len = [(i + 1) * MIN_COL_WIDTH for i in range(max_cols)]
        col_arr = [[MIN_COL_WIDTH] * (i + 1) for i in range(max_cols)]
        for filesno, name in enumerate(names):
            name_length = len(name)
            for i in range(max_cols):
                if valid[i]:
                    cols_count = i + 1
                    rows = (n + i) // cols_count  # ceil(n / cols_count)
                    idx = filesno // rows
                    # Final column of an arrangement carries no trailing gap.
                    real_length = name_length + (0 if idx == i else 2)
                    if col_arr[i][idx] < real_length:
                        line_len[i] += real_length - col_arr[i][idx]
                        col_arr[i][idx] = real_length
                        valid[i] = line_len[i] < line_length
        cols = 1
        for c in range(max_cols, 0, -1):
            if valid[c - 1]:
                cols = c
                break
        line_fmt = col_arr[cols - 1]
        rows = (n + cols - 1) // cols
        lines = []
        for row in range(rows):
            line = ""
            filesno = row
            col = 0
            while True:
                name = names[filesno]
                nxt = filesno + rows
                if nxt >= n:
                    line += name  # last entry on the row: no trailing padding
                    break
                line += name.ljust(line_fmt[col])
                col += 1
                filesno = nxt
            lines.append(line)
        return "\n".join(lines)

    def do_ls(self, flags: list, args: list) -> tuple[str, int]:
        """List directory contents. Returns (output, exit_code)."""
        # Multiple operands (e.g. expanded `ls *.py` or `ls dir1 dir2`):
        # loose files are listed together, each directory gets a "name:" header.
        if len(args) > 1:
            long_fmt = "-l" in flags
            file_lines = []
            dir_blocks = []
            errors = []
            for a in sorted(args):
                abs_p = self._resolve_path(a)
                if self._get_dir(abs_p) is not None:
                    out, _ = self.do_ls(flags, [a])
                    dir_blocks.append(f"{a}:\n{out}")
                else:
                    parent, fname, _ = self._resolve_file(a)
                    if parent is not None and fname in parent.files:
                        out, _ = self.do_ls(flags, [a])
                        file_lines.append(out)
                    else:
                        errors.append(f"ls: cannot access '{a}': No such file or directory")
            blocks = list(errors)
            if file_lines:
                blocks.append("\n".join(file_lines) if long_fmt else "  ".join(file_lines))
            blocks.extend(dir_blocks)
            return ("\n".join(blocks), 2 if errors else 0)

        target = args[0] if args else self.cwd
        abs_path = self._resolve_path(target)
        d = self._get_dir(abs_path)
        if d is None:
            # Check if the path resolves to a file (not a directory)
            parent_dir, file_name, _ = self._resolve_file(target)
            if parent_dir is not None and file_name in parent_dir.files:
                long_fmt = "-l" in flags
                if long_fmt:
                    is_user_path = abs_path.startswith("/home")
                    owner = "ubuntu" if is_user_path else "root"
                    group = "ubuntu" if is_user_path else "root"
                    custom = parent_dir.file_owners.get(file_name)
                    if custom:
                        owner, group = custom
                    _seed = persona_clock.SEED_HOME if is_user_path else persona_clock.SEED_SYSTEM
                    date_str = parent_dir.file_mtimes.get(file_name, _seed)
                    content = parent_dir.contents.get(file_name, "")
                    size = len(content) if content else 0
                    perms = self.mode_of(parent_dir, file_name, abs_path, False)
                    shown = target
                    if file_name in parent_dir.link_targets:
                        link_to = parent_dir.link_targets[file_name]
                        size, shown = len(link_to), f"{target} -> {link_to}"
                    return (f"{perms} 1 {owner} {group} {size} {persona_clock.ls_date(date_str)} {shown}", 0)
                return (target, 0)
            return (f"ls: cannot access '{target}': No such file or directory", 2)

        show_all = "-a" in flags
        long_fmt = "-l" in flags

        # Build entry list: (name, is_dir)
        entries = []
        if show_all:
            entries.append((".", True))
            entries.append(("..", True))
        for name in sorted(list(d.subdirs.keys()) + list(d.files)):
            if not show_all and name.startswith("."):
                continue
            entries.append((name, name in d.subdirs))

        if not long_fmt:
            return (self._format_columns([name for name, _ in entries]), 0)

        # ── Long format ──
        is_user_path = abs_path.startswith("/home")
        owner = "ubuntu" if is_user_path else "root"
        group = "ubuntu" if is_user_path else "root"
        _seed_date_user = persona_clock.SEED_HOME
        _seed_date_root = persona_clock.SEED_SYSTEM
        _seed_date = _seed_date_user if is_user_path else _seed_date_root

        # For "." entry: look up this directory's own metadata via its parent
        if abs_path == "/":
            _parent_dir = None
            _listed_name = ""
        else:
            _parent_path = abs_path.rstrip("/").rsplit("/", 1)[0] or "/"
            _parent_dir = self._get_dir(_parent_path)
            _listed_name = abs_path.rstrip("/").rsplit("/", 1)[-1]

        rows = []
        total_blocks = 0
        for name, is_dir in entries:
            if is_dir:
                if name == ".":
                    if _parent_dir and _listed_name:
                        perms = self.mode_of(_parent_dir, _listed_name, abs_path, True)
                        _pdot = _parent_dir.subdir_owners.get(_listed_name)
                        entry_owner = _pdot[0] if _pdot else owner
                        entry_group = _pdot[1] if _pdot else group
                        date = _parent_dir.subdir_mtimes.get(_listed_name, _seed_date)
                    else:
                        perms = "drwxr-xr-x"
                        entry_owner, entry_group = owner, group
                        date = _seed_date
                else:
                    perms = self.mode_of(d, name, abs_path + "/" + name, True)
                    custom_dir = d.subdir_owners.get(name)
                    if custom_dir:
                        entry_owner, entry_group = custom_dir
                    else:
                        entry_owner, entry_group = owner, group
                    date = d.subdir_mtimes.get(name, _seed_date)
                links = 2
                size = 4096
            else:
                perms = self.mode_of(d, name, abs_path.rstrip("/") + "/" + name, False)
                links = 1
                content = d.contents.get(name, "")
                size = len(content) if content else 0
                if name in d.link_targets:
                    size = len(d.link_targets[name])
                custom = d.file_owners.get(name)
                if custom:
                    entry_owner, entry_group = custom
                else:
                    entry_owner, entry_group = owner, group
                date = d.file_mtimes.get(name, _seed_date)

            if not is_dir and name in d.link_targets:
                rows.append((perms, links, entry_owner, entry_group, size, date,
                             f"{name} -> {d.link_targets[name]}"))
                continue
            total_blocks += ((size + 4095) // 4096) * 4 if size > 0 else 0
            rows.append((perms, links, entry_owner, entry_group, size, date, name))

        # Compute size column width for alignment
        size_width = max((len(str(r[4])) for r in rows), default=1)

        formatted = []
        for perms, links, own, grp, size, date, name in rows:
            formatted.append(
                f"{perms} {links} {own} {grp} {size:>{size_width}} {persona_clock.ls_date(date)} {name}"
            )

        return (f"total {total_blocks}\n" + "\n".join(formatted), 0)

    def do_pwd(self) -> tuple[str, int]:
        """Print working directory. Returns (output, exit_code)."""
        return (self.cwd, 0)

    # ---------- find helpers ----------

    def _find_vfs_node(self, abs_path: str):
        """Return the Directory node for an absolute path, or None."""
        if abs_path == "/":
            return self.root
        cur = self.root
        for part in self._split_path(abs_path):
            if part not in cur.subdirs:
                return None
            cur = cur.subdirs[part]
        return cur

    def _find_walk(self, node, abs_path, name_pat, type_filter, maxdepth,
                   current_depth, use_relative, rel_base):
        """Recursively walk node collecting matching entries."""
        results = []
        prefix = rel_base if use_relative else abs_path

        # Emit the directory entry itself
        dir_name = abs_path.rstrip("/").rsplit("/", 1)[-1] if abs_path != "/" else "/"
        if type_filter != "f":
            if name_pat is None or fnmatch(dir_name, name_pat):
                results.append(prefix)

        # Stop recursing if maxdepth reached
        if maxdepth is not None and current_depth >= maxdepth:
            return results

        # Subdirs alphabetically
        for sname in sorted(node.subdirs.keys()):
            child_abs = abs_path.rstrip("/") + "/" + sname
            child_rel = prefix.rstrip("/") + "/" + sname if prefix != "/" else "/" + sname
            results.extend(self._find_walk(
                node.subdirs[sname], child_abs, name_pat, type_filter,
                maxdepth, current_depth + 1,
                use_relative, child_rel,
            ))

        # Files alphabetically
        if type_filter != "d":
            for fname in sorted(node.files):
                if name_pat is None or fnmatch(fname, name_pat):
                    file_path = prefix.rstrip("/") + "/" + fname if prefix != "/" else "/" + fname
                    results.append(file_path)

        return results

    def cmd_find(self, path_arg, name_pat, type_filter, maxdepth):
        """Execute a find command and return the output string."""
        resolved = self._resolve_path(path_arg) if path_arg else self._resolve_path(".")
        use_relative = path_arg in (".", "") or not path_arg.startswith("/")

        # Check if resolved path is a file rather than a directory
        parts = self._split_path(resolved)
        if parts:
            parent_path = "/" + "/".join(parts[:-1]) if len(parts) > 1 else "/"
            parent_node = self._find_vfs_node(parent_path)
            if parent_node and parts[-1] in parent_node.files and parts[-1] not in parent_node.subdirs:
                display = path_arg if use_relative else resolved
                return display

        node = self._find_vfs_node(resolved)
        if node is None:
            return f"find: '{resolved}': No such file or directory"

        rel_base = path_arg if use_relative and path_arg else "."
        results = self._find_walk(node, resolved, name_pat, type_filter,
                                  maxdepth, 0, use_relative, rel_base)
        return "\n".join(results)

    def snapshot(self) -> dict:
        """
        Return a simple dictionary describing the *current* directory:
        { "cwd": str, "dirs": [..], "files": [..] }
        """
        d = self._get_dir(self.cwd)
        if d is None:
            return {"cwd": self.cwd, "dirs": [], "files": []}
        return {
            "cwd": self.cwd,
            "dirs": sorted(d.subdirs.keys()),
            "files": sorted(d.files),
        }
