"""Single-process ownership of a local VerityGate data directory."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import errno
import os
from pathlib import Path
import stat

LOCK_NAME = ".veritygate.lock"
_BUSY = {errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK}


class DataDirectoryLockError(RuntimeError):
    """The configured data directory cannot be locked safely."""


class DataDirectoryBusyError(DataDirectoryLockError):
    """Another running VerityGate instance owns this directory."""


def _lock(fd: int, *, acquire: bool) -> None:
    if os.name == "nt":
        import msvcrt

        # The Windows CRT can lock beyond end-of-file, so no marker byte is needed.
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK if acquire else msvcrt.LK_UNLCK, 1)
    elif os.name == "posix":
        import fcntl

        fcntl.flock(fd, (fcntl.LOCK_EX | fcntl.LOCK_NB) if acquire else fcntl.LOCK_UN)
    else:
        raise DataDirectoryLockError("This platform does not support VerityGate data directory locking.")


@contextmanager
def hold_data_directory(directory: Path) -> Iterator[None]:
    """Lock the stable file exclusively; never unlink or truncate it."""
    path = directory / LOCK_NAME
    try:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.is_symlink():
            raise DataDirectoryLockError("The VerityGate data directory lock must not be a symbolic link.")
        # open() descriptors are non-inheritable. Keep one descriptor open for
        # the lifespan, with no PID file and no cleanup that could replace the inode.
        fd = os.open(
            path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600,
        )
    except OSError as exc:
        raise DataDirectoryLockError(
            "Could not open the VerityGate data directory lock. Check VERITYGATE_DATA_DIR is a writable local directory."
        ) from exc

    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise DataDirectoryLockError("The VerityGate data directory lock must be a regular file.")
        try:
            _lock(fd, acquire=True)
        except OSError as exc:
            if exc.errno in _BUSY:
                raise DataDirectoryBusyError(
                    "VerityGate data directory is already in use. Stop the other VerityGate instance "
                    "or choose a different VERITYGATE_DATA_DIR. Do not delete .veritygate.lock."
                ) from None
            raise DataDirectoryLockError(
                "Could not lock the VerityGate data directory. Use a writable local VERITYGATE_DATA_DIR."
            ) from exc
        try:
            yield
        finally:
            _lock(fd, acquire=False)
    finally:
        os.close(fd)
