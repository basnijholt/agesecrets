"""Private file creation and staged atomic replacement."""

import errno
import os
import stat
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import TYPE_CHECKING

from .errors import AgesecretsError, ExitCode

if TYPE_CHECKING:
    from collections.abc import Generator, Iterable, Mapping
    from typing import BinaryIO

_UNSUPPORTED_DIR_SYNC = {
    errno.EINVAL,
    errno.EBADF,
    errno.EPERM,
    errno.EACCES,
    errno.EROFS,
    errno.ENOTSUP,
    errno.EOPNOTSUPP,
}


@contextmanager
def private_file(path: Path) -> "Generator[BinaryIO, None, None]":
    """Create a new owner-only file without opening existing paths or symlinks."""
    with os.fdopen(
        os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb"
    ) as stream:
        yield stream


def require_unchanged(actual: os.stat_result | None, expected: os.stat_result | None) -> None:
    """Fail closed on replacement, edits or permission changes since preflight."""
    if actual is expected or (
        actual is not None
        and expected is not None
        and os.path.samestat(actual, expected)
        and actual.st_ctime_ns == expected.st_ctime_ns
        and actual.st_mtime_ns == expected.st_mtime_ns
        and actual.st_size == expected.st_size
        and actual.st_mode == expected.st_mode
        and actual.st_nlink == expected.st_nlink
        and actual.st_uid == expected.st_uid
    ):
        return
    raise AgesecretsError("unsafe_target", "A file changed during capture.", ExitCode.USAGE)


def read_regular(path: Path, *, expected: os.stat_result | None = None) -> bytes:
    """Read a regular file without following a final symlink or blocking on a FIFO."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError
        if expected is not None:
            require_unchanged(info, expected)
        data = stream.read()
        if expected is not None:
            require_unchanged(os.fstat(stream.fileno()), expected)
        return data


def require_regular_target(path: Path) -> None:
    """Reject non-regular targets (including dangling symlinks)."""
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return
    if not stat.S_ISREG(mode):
        raise AgesecretsError("unsafe_target", "Target must be a regular file.", ExitCode.USAGE)


def require_private_identity(path: Path) -> None:
    """Reject plaintext identities that are not owner-only regular files."""
    try:
        info = path.lstat()
    except OSError:
        raise AgesecretsError(
            "missing_identity", "Identity file does not exist.", ExitCode.AUTH
        ) from None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise AgesecretsError(
            "identity_permissions",
            "Plaintext identity must be an owner-only regular file.",
            ExitCode.AUTH,
        )


def check_target_conflicts(paths: "Iterable[Path]") -> None:
    """Reject batches that would need a target to be both a file and a directory."""
    targets = {path.resolve() for path in paths}
    if any(parent in targets for path in targets for parent in path.parents):
        raise AgesecretsError(
            "unsafe_target",
            "Target paths must not overlap as files and directories.",
            ExitCode.USAGE,
        )


def write_new_file(path: Path, data: bytes) -> None:
    """Publish a complete private file atomically, without replacing an existing entry."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".agesecrets-") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
        os.link(stream.name, path)
    sync_directory(path.parent)


def sync_directory(directory: Path) -> None:
    """Sync published directory entries where supported."""
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        if exc.errno not in _UNSUPPORTED_DIR_SYNC:
            raise


@contextmanager
def staged_file(path: Path, data: bytes, mode: int) -> "Generator[Path, None, None]":
    """Yield a synced sibling for atomic publication, removing it on failure."""
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".agesecrets-")
    temp = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(fd, mode)
            os.fsync(fd)
        yield temp
    finally:
        temp.unlink(missing_ok=True)


def replace_files(files: "Mapping[Path, bytes]") -> None:
    """Stage all outputs in their destination directories, then replace per file."""
    check_target_conflicts(files)
    staged: dict[Path, Path] = {}
    for path in files:
        require_regular_target(path)
    mask = os.umask(0o777)
    os.umask(mask)
    mode = 0o666 & ~mask
    with ExitStack() as stack:
        for path, data in files.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            staged[path] = stack.enter_context(staged_file(path, data, mode))
        for path, temp in staged.items():
            temp.replace(path)
        for directory in {path.parent for path in staged}:
            sync_directory(directory)
