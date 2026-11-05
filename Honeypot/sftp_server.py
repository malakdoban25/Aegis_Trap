"""
SFTP subsystem: `sftp`, and `scp` from OpenSSH 9.0+ clients (which use SFTP).

Everything the client sees comes from the session VFS. The only real-disk
write is the upload quarantine: each uploaded file is stored once as
logs/uploads/<sha256> (capped at MAX_UPLOAD bytes) and is never opened,
parsed or executed by the honeypot. The upload also appears in the VFS, so
`ls`/`cat` in the shell see it, and it is recorded in the session as an IOC.
"""

import hashlib
import os
import stat as st
import time

import paramiko
from paramiko import SFTPAttributes, SFTPHandle, SFTPServerInterface
from paramiko.sftp import SFTP_FAILURE, SFTP_NO_SUCH_FILE, SFTP_OK, SFTP_OP_UNSUPPORTED, SFTP_PERMISSION_DENIED

import persona_clock
from vfs import str_to_mode

UPLOAD_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs", "uploads")
MAX_UPLOAD = 10 * 1024 * 1024  # bytes kept per file; the rest is accepted and dropped

# Where a normal (non-root) user may write.
_WRITABLE_ROOTS = ("/tmp", "/var/tmp", "/dev/shm")
_UIDS = {"root": 0, "ubuntu": 1000}


def _seed(path: str) -> str:
    return persona_clock.SEED_HOME if path.startswith("/home") else persona_clock.SEED_SYSTEM


def _mtime(text: str | None) -> int:
    """VFS date string -> epoch seconds (now when unknown)."""
    dt = persona_clock.parse_vfs_date(text) if text else None
    return int(dt.replace(tzinfo=persona_clock.TZ).timestamp()) if dt else int(time.time())


class _ReadHandle(SFTPHandle):
    def __init__(self, data: bytes, attr: SFTPAttributes):
        super().__init__()
        self._data, self._attr = data, attr

    def read(self, offset, length):
        return self._data[offset:offset + length]

    def stat(self):
        return self._attr


class _UploadHandle(SFTPHandle):
    def __init__(self, sftp: "HoneypotSFTP", path: str):
        super().__init__()
        self._sftp, self._path = sftp, path
        self._buf = bytearray()
        self._received = 0

    def write(self, offset, data):
        self._received = max(self._received, offset + len(data))
        if offset < MAX_UPLOAD:
            end = min(offset + len(data), MAX_UPLOAD)
            if len(self._buf) < end:
                self._buf.extend(b"\0" * (end - len(self._buf)))
            self._buf[offset:end] = data[:end - offset]
        return SFTP_OK

    def read(self, offset, length):
        return bytes(self._buf[offset:offset + length])

    def stat(self):
        return self._sftp._file_attr(self._path, len(self._buf))

    def chattr(self, attr):
        return SFTP_OK

    def close(self):
        self._sftp._store_upload(self._path, bytes(self._buf), self._received)
        super().close()


class HoneypotSFTP(SFTPServerInterface):
    """`server` is the connection's SSHServerHandler (session VFS, user, transcript)."""

    def __init__(self, server, *args, **kwargs):
        super().__init__(server, *args, **kwargs)
        self.h = server
        self.vfs = server.session_vfs

    def session_ended(self):
        self.h.subsystem_done.set()

    # ── paths and attributes ──
    def _abs(self, path) -> str:
        path = path.decode("utf-8", "replace") if isinstance(path, bytes) else path
        if not path.startswith("/"):
            path = self.vfs._resolve_path("~") + "/" + path  # SFTP starts in $HOME
        return self.vfs._resolve_path(path)

    def _uid(self, owner: str) -> int:
        return _UIDS.get(owner, 0 if owner == "root" else 1000)

    def _file_attr(self, path: str, size: int | None = None) -> SFTPAttributes:
        d, name, _ = self.vfs._resolve_file(path)
        a = SFTPAttributes()
        a.filename = name
        a.st_mode = st.S_IFREG | (str_to_mode(self.vfs.mode_of(d, name, path, False))
                                  if d is not None and name in d.files else 0o644)
        a.st_size = size if size is not None else len((d.contents.get(name, "") if d else "").encode("latin-1", "replace"))
        owner = d.file_owners.get(name, ("root", "root"))[0] if d else self.h.username
        a.st_uid = a.st_gid = self._uid(owner)
        stamp = d.file_mtimes.get(name) if d else None
        if stamp is None and d is not None and name in d.files:
            stamp = _seed(path)  # file from the image: same date `ls -l` shows
        a.st_atime = a.st_mtime = _mtime(stamp)
        return a

    def _dir_attr(self, path: str) -> SFTPAttributes:
        parent, name, _ = self.vfs._resolve_file(path)
        a = SFTPAttributes()
        a.filename = name or "/"
        a.st_mode = st.S_IFDIR | (str_to_mode(self.vfs.mode_of(parent, name, path, True))
                                  if parent is not None else 0o755)
        a.st_size = 4096
        owner = parent.subdir_owners.get(name, ("root", "root"))[0] if parent else "root"
        a.st_uid = a.st_gid = self._uid(owner)
        stamp = parent.subdir_mtimes.get(name) if parent else None
        a.st_atime = a.st_mtime = _mtime(stamp or _seed(path))
        return a

    def _lookup(self, path: str):
        """'dir', 'file' or None for an absolute VFS path."""
        if self.vfs._get_dir(path) is not None:
            return "dir"
        d, name, _ = self.vfs._resolve_file(path)
        return "file" if d is not None and name in d.files else None

    def _writable(self, path: str) -> bool:
        if self.h.username == "root":
            return True
        home = self.vfs._resolve_path("~")
        return any(path == r or path.startswith(r + "/") for r in (home,) + _WRITABLE_ROOTS)

    # ── SFTP operations ──
    def canonicalize(self, path):
        return self._abs(path)

    def stat(self, path):
        path = self._abs(path)
        kind = self._lookup(path)
        if kind == "dir":
            return self._dir_attr(path)
        if kind == "file":
            return self._file_attr(path)
        return SFTP_NO_SUCH_FILE

    lstat = stat

    def list_folder(self, path):
        path = self._abs(path)
        d = self.vfs._get_dir(path)
        if d is None:
            return SFTP_NO_SUCH_FILE
        base = path.rstrip("/")
        return ([self._dir_attr(f"{base}/{n}") for n in sorted(d.subdirs)]
                + [self._file_attr(f"{base}/{n}") for n in sorted(d.files)])

    def open(self, path, flags, attr):
        path = self._abs(path)
        kind = self._lookup(path)
        if kind == "dir":
            return SFTP_FAILURE
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            d, _, _ = self.vfs._resolve_file(path)
            if d is None:
                return SFTP_NO_SUCH_FILE
            if not self._writable(path):
                return SFTP_PERMISSION_DENIED
            return _UploadHandle(self, path)
        if kind is None:
            return SFTP_NO_SUCH_FILE
        d, name, _ = self.vfs._resolve_file(path)
        data = d.contents.get(name, "").encode("latin-1", "replace")
        return _ReadHandle(data, self._file_attr(path, len(data)))

    def remove(self, path):
        path = self._abs(path)
        if self._lookup(path) != "file":
            return SFTP_NO_SUCH_FILE
        if not self._writable(path):
            return SFTP_PERMISSION_DENIED
        d, name, _ = self.vfs._resolve_file(path)
        d.files.discard(name)
        for table in (d.contents, d.file_owners, d.file_mtimes, d.file_modes):
            table.pop(name, None)
        self.h.record_sftp("remove", path)
        return SFTP_OK

    def rename(self, oldpath, newpath):
        old, new = self._abs(oldpath), self._abs(newpath)
        if self._lookup(old) != "file":
            return SFTP_NO_SUCH_FILE
        if not (self._writable(old) and self._writable(new)):
            return SFTP_PERMISSION_DENIED
        src, sname, _ = self.vfs._resolve_file(old)
        dst, dname, _ = self.vfs._resolve_file(new)
        if dst is None:
            return SFTP_NO_SUCH_FILE
        dst.files.add(dname)
        for s_table, d_table in ((src.contents, dst.contents), (src.file_owners, dst.file_owners),
                                 (src.file_mtimes, dst.file_mtimes), (src.file_modes, dst.file_modes)):
            if sname in s_table:
                d_table[dname] = s_table.pop(sname)
        src.files.discard(sname)
        self.h.record_sftp("rename", old, to=new)
        return SFTP_OK

    posix_rename = rename

    def mkdir(self, path, attr):
        path = self._abs(path)
        if self._lookup(path):
            return SFTP_FAILURE
        if not self._writable(path):
            return SFTP_PERMISSION_DENIED
        err = self.vfs.do_mkdir([], [path], username=self.h.username)
        if err:
            return SFTP_NO_SUCH_FILE
        self.h.record_sftp("mkdir", path)
        return SFTP_OK

    def rmdir(self, path):
        path = self._abs(path)
        d = self.vfs._get_dir(path)
        if d is None:
            return SFTP_NO_SUCH_FILE
        if not self._writable(path) or d.subdirs or d.files:
            return SFTP_FAILURE if self._writable(path) else SFTP_PERMISSION_DENIED
        parent, name, _ = self.vfs._resolve_file(path)
        parent.subdirs.pop(name, None)
        self.h.record_sftp("rmdir", path)
        return SFTP_OK

    def chattr(self, path, attr):
        path = self._abs(path)
        if not self._lookup(path):
            return SFTP_NO_SUCH_FILE
        if not self._writable(path):
            return SFTP_PERMISSION_DENIED
        if attr.st_mode is not None:
            parent, name, is_dir = self.vfs.lookup(path)
            if parent is not None:
                self.vfs.set_mode(parent, name, is_dir, attr.st_mode & 0o7777)
            self.h.record_sftp("chmod", path, mode=oct(attr.st_mode & 0o7777))
        return SFTP_OK

    def readlink(self, path):
        return SFTP_OP_UNSUPPORTED

    def symlink(self, target_path, path):
        return SFTP_OP_UNSUPPORTED

    # ── upload quarantine ──
    def _store_upload(self, path: str, data: bytes, received: int) -> None:
        sha256 = hashlib.sha256(data).hexdigest()
        try:
            os.makedirs(UPLOAD_DIR, exist_ok=True)
            stored = os.path.join(UPLOAD_DIR, sha256)
            if not os.path.exists(stored):
                with open(stored, "wb") as f:
                    f.write(data)
        except OSError as e:
            print(f"[SFTP] could not store upload: {e}")
        # latin-1 keeps one character per byte, so `ls -l` sizes match.
        self.vfs.create_file(path, data.decode("latin-1"), self.h.username)
        self.h.record_sftp("upload", path, size=received, sha256=sha256,
                           truncated=received > len(data))


def install(transport: paramiko.Transport) -> None:
    transport.set_subsystem_handler("sftp", paramiko.SFTPServer, HoneypotSFTP)
