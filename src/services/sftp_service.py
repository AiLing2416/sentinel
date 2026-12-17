# SPDX-License-Identifier: GPL-3.0-or-later

"""SFTP Backend Service — Pure asyncssh file operations with clean concurrency."""

from __future__ import annotations

import asyncio
import logging
import os
import shlex
import stat
from typing import Any, Callable, Sequence

import asyncssh

from models.connection import Connection
from services.ssh_service import SSHService

logger = logging.getLogger(__name__)

# Type for file entries returned by list_dir
FileEntry = dict[str, Any]  # name, size, mtime, is_dir, permissions, uid, gid, is_symlink, symlink_target, is_broken_symlink

# Progress callback: (bytes_done, total_bytes, filename)
ProgressCallback = Callable[[int, int, str], None]


def _progress_adapter(cb: ProgressCallback) -> Callable:
    """Adapt ProgressCallback to asyncssh's (src, dst, cur, total) signature."""
    def _handler(src: str, _dst: str, cur: int, total: int) -> None:
        cb(cur, total, os.path.basename(src))
    return _handler


class SftpService:
    """SFTP file operations over an established asyncssh SSH connection.

    Concurrency model
    -----------------
    _ctrl_lock : asyncio.Lock
        Serialises metadata operations (readdir, mkdir, rename, delete).
        Prevents navigation races when the user clicks around quickly.
    _xfer_sem  : asyncio.Semaphore(MAX_TRANSFERS)
        Allows up to MAX_TRANSFERS simultaneous file get/put operations.
        Metadata ops do NOT hold this semaphore.
    """

    MAX_TRANSFERS = 4

    def __init__(self, conn: Connection, ssh_service: SSHService) -> None:
        self._conn = conn
        self._ssh_service = ssh_service
        self._sftp: asyncssh.SFTPClient | None = None
        self._ssh_conn: asyncssh.SSHClientConnection | None = None
        self._auth_info: dict[str, Any] = {}

        self._ctrl_lock = asyncio.Lock()
        self._xfer_sem = asyncio.Semaphore(self.MAX_TRANSFERS)

    # ── Connection lifecycle ──────────────────────────────────────

    async def connect(
        self,
        ui_callbacks: dict[str, Callable],
        status_cb: Callable[[str], None] | None = None,
    ) -> bool:
        """Open the SFTP session. Returns True on success."""
        result = await self._ssh_service.start_sftp_session(
            self._conn, ui_callbacks, status_cb
        )
        if result is None:
            return False
        self._sftp, self._ssh_conn, self._auth_info = result
        logger.info("SftpService[%s]: Connected", self._conn.hostname)
        return True

    async def disconnect(self) -> None:
        """Close the SFTP client and the underlying SSH connection."""
        if self._sftp:
            try:
                self._sftp.exit()
            except Exception:
                pass
            self._sftp = None
        if self._ssh_conn:
            try:
                self._ssh_conn.close()
                await self._ssh_conn.wait_closed()
            except Exception:
                pass
            self._ssh_conn = None
        logger.info("SftpService[%s]: Disconnected", self._conn.hostname)

    @property
    def auth_info(self) -> dict[str, Any]:
        """Authentication details forwarded to RcloneService for FUSE mounts."""
        return self._auth_info

    # ── Directory listing ─────────────────────────────────────────

    async def list_dir(self, path: str) -> tuple[list[FileEntry], str]:
        """List *path* on the remote.

        Returns (entries, resolved_absolute_path).  Resolves the real path and
        reads the directory in a single lock acquisition to avoid race
        conditions with concurrent navigation.
        """
        async with self._ctrl_lock:
            resolved = await self._sftp.realpath(path)
            raw = await self._sftp.readdir(resolved)

            entries: list[FileEntry] = []
            for item in raw:
                if item.filename in (".", ".."):
                    continue
                perms = item.attrs.permissions or 0
                is_symlink = stat.S_ISLNK(perms)
                symlink_target = ""
                is_broken_symlink = False
                is_dir = stat.S_ISDIR(perms)

                if is_symlink:
                    full_path = resolved.rstrip("/") + "/" + item.filename
                    try:
                        raw_target = await self._sftp.readlink(full_path)
                        if isinstance(raw_target, bytes):
                            symlink_target = raw_target.decode("utf-8", errors="replace")
                        else:
                            symlink_target = str(raw_target)
                    except Exception:
                        symlink_target = ""

                    try:
                        target_attrs = await self._sftp.stat(full_path)
                        is_dir = stat.S_ISDIR(target_attrs.permissions or 0)
                        is_broken_symlink = False
                    except Exception:
                        is_dir = False
                        is_broken_symlink = True

                entries.append({
                    "name":              item.filename,
                    "size":              item.attrs.size or 0,
                    "mtime":             int(item.attrs.mtime or 0),
                    "is_dir":            is_dir,
                    "permissions":       perms,
                    "uid":               item.attrs.uid or 0,
                    "gid":               item.attrs.gid or 0,
                    "is_symlink":        is_symlink,
                    "symlink_target":    symlink_target,
                    "is_broken_symlink": is_broken_symlink,
                })

        entries.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
        return entries, resolved

    async def get_cwd(self) -> str:
        """Return the connection's initial working directory."""
        return await self._sftp.getcwd()

    # ── Metadata mutations ──────────────────────────────────────────

    async def mkdir(self, path: str) -> None:
        """Create a remote directory."""
        async with self._ctrl_lock:
            await self._sftp.mkdir(path)

    async def create_file(self, path: str) -> None:
        """Create an empty remote file."""
        async with self._ctrl_lock:
            async with self._sftp.open(path, "w"):
                pass

    async def rename(self, old_path: str, new_path: str) -> None:
        """Rename / move a remote path."""
        async with self._ctrl_lock:
            await self._sftp.rename(old_path, new_path)

    async def exists(self, path: str) -> bool:
        """Return True if *path* exists on the remote (including broken symlinks)."""
        async with self._ctrl_lock:
            try:
                await self._sftp.lstat(path)
                return True
            except (asyncssh.SFTPNoSuchFile, FileNotFoundError):
                return False
            except Exception:
                try:
                    return await self._sftp.exists(path)
                except Exception:
                    return False

    async def copy_remote(self, src_path: str, dst_path: str, is_dir: bool) -> None:
        """Copy *src_path* to *dst_path* server-side via SSH exec, with SFTP fallback for files."""
        async with self._xfer_sem:
            if self._ssh_conn is not None:
                cmd = f"cp -a -- {shlex.quote(src_path)} {shlex.quote(dst_path)}"
                try:
                    result = await self._ssh_conn.run(cmd, check=False)
                except Exception as exc:
                    if not is_dir:
                        logger.warning("Remote cp exec failed (%s); falling back to SFTP copy", exc)
                        await self._copy_file_sftp(src_path, dst_path)
                        return
                    raise RuntimeError(f"Remote copy failed: {exc}") from exc

                if result.exit_status == 0:
                    return

                err = (result.stderr or result.stdout or "").strip()
                if not is_dir and result.exit_status in (126, 127):
                    logger.warning("Remote cp unavailable (%s); falling back to SFTP copy", err)
                    await self._copy_file_sftp(src_path, dst_path)
                    return

                raise RuntimeError(err or f"Remote copy failed (exit {result.exit_status})")

            if not is_dir:
                await self._copy_file_sftp(src_path, dst_path)
                return

            raise RuntimeError("Server-side folder copy requires an active SSH exec channel")

    async def _copy_file_sftp(self, src_path: str, dst_path: str) -> None:
        """Stream-copy a single file over SFTP when SSH exec is unavailable."""
        chunk_size = 64 * 1024
        src_mode: int | None = None
        try:
            attrs = await self._sftp.stat(src_path)
            if attrs.permissions is not None:
                src_mode = attrs.permissions & 0o7777
        except Exception:
            pass

        async with self._sftp.open(src_path, "rb") as rf:
            async with self._sftp.open(dst_path, "wb") as wf:
                while True:
                    chunk = await rf.read(chunk_size)
                    if not chunk:
                        break
                    await wf.write(chunk)

        if src_mode is not None:
            try:
                await self._sftp.chmod(dst_path, src_mode)
            except Exception:
                pass

    async def chmod(self, path: str, mode: int, recursive: bool = False) -> None:
        """Change permissions of *path* to *mode* (0..0o7777), optionally recursively."""
        if not isinstance(mode, int) or isinstance(mode, bool) or not (0 <= mode <= 0o7777):
            raise ValueError(f"Invalid permission mode: {mode!r}")

        if not recursive:
            async with self._ctrl_lock:
                await self._sftp.chmod(path, mode)
            return

        oct_mode = oct(mode)[2:].zfill(3)
        if self._ssh_conn is not None:
            cmd = f"chmod -R {oct_mode} -- {shlex.quote(path)}"
            try:
                result = await self._ssh_conn.run(cmd, check=False)
            except Exception as exc:
                logger.warning("Remote chmod -R exec failed (%s); falling back to SFTP walk", exc)
                async with self._ctrl_lock:
                    await self._chmod_recursive_fallback(path, mode)
                return

            if result.exit_status == 0:
                return

            err = (result.stderr or result.stdout or "").strip()
            if result.exit_status in (126, 127):
                logger.warning("Remote chmod -R unavailable (%s); falling back to SFTP walk", err)
                async with self._ctrl_lock:
                    await self._chmod_recursive_fallback(path, mode)
                return

            raise RuntimeError(err or f"chmod failed (exit {result.exit_status})")

        async with self._ctrl_lock:
            await self._chmod_recursive_fallback(path, mode)

    async def _chmod_recursive_fallback(self, path: str, mode: int) -> None:
        """Recursively apply chmod over SFTP without following symlinks."""
        attrs = await self._sftp.lstat(path)
        perms = attrs.permissions or 0
        if stat.S_ISLNK(perms):
            return
        await self._sftp.chmod(path, mode)
        if stat.S_ISDIR(perms):
            entries = await self._sftp.readdir(path)
            for item in entries:
                if item.filename in (".", ".."):
                    continue
                child = path.rstrip("/") + "/" + item.filename
                c_perms = item.attrs.permissions or 0
                if stat.S_ISLNK(c_perms):
                    continue
                if stat.S_ISDIR(c_perms):
                    await self._chmod_recursive_fallback(child, mode)
                else:
                    await self._sftp.chmod(child, mode)

    async def remove(self, path: str, is_dir: bool, is_symlink: bool = False) -> None:
        """Remove a remote file, symlink, or directory (recursively for directories).

        Symlinks are always unlinked directly via sftp.remove() and never
        recursively traversed, even if they point to a directory.
        """
        async with self._ctrl_lock:
            if is_symlink:
                await self._sftp.remove(path)
            elif is_dir:
                if hasattr(self._sftp, "rmtree"):
                    await self._sftp.rmtree(path)
                else:
                    await self._rmtree_fallback(path)
            else:
                await self._sftp.remove(path)

    async def _rmtree_fallback(self, path: str) -> None:
        """Recursively remove a remote directory when SFTPClient.rmtree is unavailable."""
        entries = await self._sftp.readdir(path)
        for item in entries:
            if item.filename in (".", ".."):
                continue
            child = path.rstrip("/") + "/" + item.filename
            perms = item.attrs.permissions or 0
            if stat.S_ISDIR(perms) and not stat.S_ISLNK(perms):
                await self._rmtree_fallback(child)
            else:
                await self._sftp.remove(child)
        await self._sftp.rmdir(path)

    # ── Bulk transfers ───────────────────────────────────────────────

    async def download(
        self,
        remote_path: str,
        local_path: str,
        progress_cb: ProgressCallback | None = None,
    ) -> None:
        """Download *remote_path* (file or directory) to *local_path*.

        Directories are transferred recursively via asyncssh.scp.
        Single files use sftp.get with optional per-chunk progress reporting.
        """
        async with self._xfer_sem:
            is_dir = await self._stat_is_dir(remote_path)
            if is_dir:
                await asyncssh.scp(
                    (self._ssh_conn, remote_path),
                    local_path,
                    preserve=True,
                    recurse=True,
                )
            else:
                await self._sftp.get(
                    remote_path,
                    local_path,
                    progress_handler=_progress_adapter(progress_cb) if progress_cb else None,
                )

    async def upload(
        self,
        local_paths: Sequence[str],
        remote_dir: str,
        progress_cb: ProgressCallback | None = None,
    ) -> None:
        """Upload one or more local files / directories into *remote_dir*."""
        async with self._xfer_sem:
            for lp in local_paths:
                if os.path.isdir(lp):
                    await asyncssh.scp(
                        lp,
                        (self._ssh_conn, remote_dir),
                        preserve=True,
                        recurse=True,
                    )
                else:
                    dest = remote_dir.rstrip("/") + "/" + os.path.basename(lp)
                    await self._sftp.put(
                        lp,
                        dest,
                        progress_handler=_progress_adapter(progress_cb) if progress_cb else None,
                    )

    # ── Single-file transfers (edit workflow) ────────────────────────

    async def get_file(
        self,
        remote_path: str,
        local_path: str,
        progress_cb: ProgressCallback | None = None,
    ) -> None:
        """Download a single file with optional progress reporting. Used by the edit workflow."""
        async with self._xfer_sem:
            await self._sftp.get(
                remote_path,
                local_path,
                progress_handler=_progress_adapter(progress_cb) if progress_cb else None,
            )

    async def put_file(
        self,
        local_path: str,
        remote_path: str,
        progress_cb: ProgressCallback | None = None,
    ) -> None:
        """Upload a single file with optional progress reporting. Used to sync edits back to remote."""
        async with self._xfer_sem:
            await self._sftp.put(
                local_path,
                remote_path,
                progress_handler=_progress_adapter(progress_cb) if progress_cb else None,
            )

    async def stat_file(self, remote_path: str) -> tuple[float, int] | None:
        """Return (mtime, size) for *remote_path*, or None if unavailable."""
        try:
            async with self._ctrl_lock:
                attrs = await self._sftp.stat(remote_path)
            mtime = float(attrs.mtime) if attrs.mtime is not None else 0.0
            size = int(attrs.size) if attrs.size is not None else -1
            return mtime, size
        except Exception:
            return None

    # ── Internal helpers ─────────────────────────────────────────────

    async def _stat_is_dir(self, path: str) -> bool:
        """Stat *path* without holding _ctrl_lock (used during transfers)."""
        try:
            attrs = await self._sftp.stat(path)
            return stat.S_ISDIR(attrs.permissions or 0)
        except Exception:
            return False
