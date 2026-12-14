"""Plan host-selected TOML files and install without a personal unlock."""

import os
import signal
import stat
import subprocess
import unicodedata
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from . import age, files
from .checks import header_issue
from .config import is_toml_rules, safe_path
from .errors import AgesecretsError, ExitCode
from .output import Result
from .recipients import parse_recipient
from .rules import evaluate_rules

if TYPE_CHECKING:
    from argparse import Namespace

    from .config import RepoConfig
    from .rules import Rule

_HOST_PUBLIC = Path("/etc/age/host-pq.pub")
_HOST_KEY = Path("/etc/age/host-pq.key")
_SYSTEM_AGE = "/run/current-system/sw/bin/age"
_SEED_MODE = 0o600


@dataclass(frozen=True, slots=True)
class _Output:
    path: Path
    source: Path
    mode: int
    preserve: bool = False
    public: bool = False


@dataclass(frozen=True, slots=True)
class HostPlan:
    """Host-selected home paths, including seeds and companions for alias checks."""

    home: Path
    rules: "dict[str, Rule]"
    outputs: list[_Output]
    existing: dict[Path, os.stat_result]
    protected: list[Path]


def _public_recipient(path: Path, option: str) -> str:
    try:
        return parse_recipient(files.read_regular(path).decode()).text
    except (OSError, ValueError):
        raise AgesecretsError(
            "invalid_host", f"Cannot read the host recipient. Use {option}.", ExitCode.AUTH
        ) from None


def _host_recipient(identity: Path | None) -> str:
    if identity is None:
        return _public_recipient(_HOST_PUBLIC, "--identity")
    if any(parent.is_symlink() for parent in identity.parents):
        raise _unsafe()
    files.require_private_identity(identity)
    # Reject encrypted identities (regardless of suffix) before invoking any key tool.
    lines = [
        line
        for line in files.read_regular(identity).splitlines()
        if line and not line.startswith(b"#")
    ]
    if (
        identity.lstat().st_nlink != 1
        or len(lines) != 1
        or not lines[0].startswith(b"AGE-SECRET-KEY-")
    ):
        raise AgesecretsError(
            "invalid_identity", "Expected one plaintext host identity.", ExitCode.AUTH
        )
    return age.public_key(identity)


def _unsafe() -> AgesecretsError:
    return AgesecretsError("unsafe_target", "Unsafe install destination or source.", ExitCode.USAGE)


def target_info(home: Path, path: Path, *, create: bool = False) -> os.stat_result | None:
    """Validate a home path and return metadata for an existing owned file."""
    directory = home
    for part in (".", *path.parent.relative_to(home).parts):
        directory /= part
        if create:
            directory.mkdir(mode=0o700, exist_ok=True)
        try:
            info = directory.lstat()
        except FileNotFoundError:
            return None
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o022
            or (directory / ".git").exists()
        ):
            raise _unsafe()
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    require_owned_file(info)
    return info


def require_owned_file(info: os.stat_result) -> None:
    """Require one link to a regular file owned by the current user."""
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
        raise _unsafe()


def _secure_seed(home: Path, path: Path) -> None:
    target_info(home, path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require_owned_file(info)
        if stat.S_IMODE(info.st_mode) != _SEED_MODE:
            os.fchmod(fd, _SEED_MODE)
    finally:
        os.close(fd)


def _portable(path: Path) -> Path:
    # Fold even names that do not exist yet, without creating filesystem probes.
    return Path(unicodedata.normalize("NFD", str(path.resolve())).casefold())


def check_paths(paths: list[Path], protected: list[Path]) -> None:
    """Reject portable aliases and overlaps with any protected path."""
    targets = {_portable(path) for path in paths}
    blocked = {_portable(path) for path in protected}
    if (
        len(targets) != len(paths)
        or any(path.is_relative_to(root) for path in targets for root in blocked)
        or any(parent in targets for path in targets | blocked for parent in path.parents)
    ):
        raise _unsafe()


def check_inodes(existing: dict[Path, os.stat_result], protected: list[Path]) -> None:
    """Compare existing files by device/inode, independently of spelling."""
    seen = set()
    for path in protected:
        if path.exists():
            info = path.lstat()
            seen.add((info.st_dev, info.st_ino))
    for info in existing.values():
        inode = (info.st_dev, info.st_ino)
        if inode in seen:
            raise _unsafe()
        seen.add(inode)


def _host_home(config: "RepoConfig", command: str) -> Path:
    if os.geteuid() == 0:
        raise AgesecretsError("root", f"Run {command} as a regular user.", ExitCode.USAGE)
    try:
        home = Path.home()
    except RuntimeError:
        raise _unsafe() from None
    rules = config.selected_rules
    if rules is None or not is_toml_rules(rules):
        raise AgesecretsError(
            f"{command}_rules", f"{command.title()} requires a TOML rules file.", ExitCode.USAGE
        )
    if (
        not home.is_absolute()
        or not home.is_dir()
        or any(part.is_symlink() for path in (home, rules) for part in (path, *path.parents))
    ):
        raise _unsafe()
    return home


def host_plan(config: "RepoConfig", args: "Namespace") -> HostPlan:
    """Select the same opt-in rules for both directions, independent of personal access."""
    home = _host_home(config, args.command)
    capture = args.command == "capture"
    protected = [config.identity] if config.identity is not None else []
    if capture:
        public_key = config.start / args.host_recipient if args.host_recipient else _HOST_PUBLIC
        # Like install, trust system parents of the default (e.g. /etc on macOS).
        if args.host_recipient is not None and any(p.is_symlink() for p in public_key.parents):
            raise _unsafe()
        recipient = _public_recipient(public_key, "--host-recipient")
        protected.extend(p for p in (public_key, config.locked_key, config.recipient) if p)
    else:
        recipient = _host_recipient(config.identity)
    rules = evaluate_rules(config, for_install=True)
    outputs = []
    for rule in rules.values():
        target = rule.install
        if target is None or not any(r.text == recipient for r in rule.recipients):
            continue
        # Capture validates only the selected, non-preserved files that exist at home.
        if not capture:
            rule.validate_write(skip_empty=False)
            if issue := header_issue(rule, require_pq=config.require_pq, check_shape=True):
                raise AgesecretsError(
                    issue, "Missing or invalid install ciphertext.", ExitCode.CHECK
                )
        path = safe_path(home, str(target.path))
        outputs.append(_Output(path, rule.path, target.mode, target.preserve))
        if target.public_key is not None:
            if not capture and (
                not target.public_key.is_file() or target.public_key.lstat().st_nlink != 1
            ):
                raise _unsafe()
            public = safe_path(home, f"{target.path}.pub")
            outputs.append(_Output(public, target.public_key, 0o644, public=True))
    if not outputs:
        raise AgesecretsError(
            "no_targets", f"No {args.command} rules match this host.", ExitCode.CHECK
        )
    assert config.rules is not None  # noqa: S101
    check_paths([o.path for o in outputs], [config.root, config.rules.parent, *protected])
    existing = {o.path: info for o in outputs if (info := target_info(home, o.path)) is not None}
    check_inodes(existing, protected)
    return HostPlan(home, rules, outputs, existing, protected)


def _decrypt_command(config: "RepoConfig", *, sudo: bool) -> list[str]:
    if not sudo:
        return ["age", "-d", "-i", str(config.identity or _HOST_KEY)]
    if not config.no_input:
        validation = subprocess.run(
            ["sudo", "-v"],  # noqa: S607
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
        )
        if validation.returncode:
            raise AgesecretsError("sudo_failed", "Host authorization failed.", ExitCode.AUTH)
    # The repository supplies only ciphertext on stdin, never elevated argv.
    return ["sudo", "-n", "--", _SYSTEM_AGE, "-d", "-i", str(_HOST_KEY)]


def _contents(output: _Output, command: list[str], *, detached: bool) -> bytes:
    data = files.read_regular(output.source)
    if output.public:
        return data
    result = subprocess.run(  # noqa: S603
        command, input=data, capture_output=True, start_new_session=detached, check=False
    )
    if result.returncode:
        raise AgesecretsError("decrypt_failed", "Host decryption failed.", ExitCode.CHECK)
    return result.stdout


def _interrupt(signum: int, _frame: object) -> None:
    raise SystemExit(128 + signum)


def _publish(home: Path, contents: dict[_Output, bytes], existing: set[Path]) -> int:
    preserved = len(existing)
    with ExitStack() as stack:
        # Unwind private siblings on termination, without starting a personal session.
        for sig in (signal.SIGTERM, signal.SIGHUP):
            stack.callback(signal.signal, sig, signal.signal(sig, _interrupt))
        staged = {}
        for output, data in contents.items():
            if output.path in existing:
                continue
            target_info(home, output.path, create=True)
            staged[output] = stack.enter_context(files.staged_file(output.path, data, output.mode))
        for path in existing:
            _secure_seed(home, path)
        for output, temp in staged.items():
            target_info(home, output.path)
            if output.preserve:
                try:
                    os.link(temp, output.path)
                except FileExistsError:
                    _secure_seed(home, output.path)
                    preserved += 1
            else:
                temp.replace(output.path)
        for directory in {output.path.parent for output in staged}:
            files.sync_directory(directory)
    return preserved


def install(config: "RepoConfig", args: "Namespace") -> Result:
    """Preflight the host plan, authenticate all inputs, then publish per file."""
    plan = host_plan(config, args)
    home, outputs = plan.home, plan.outputs
    existing = {o.path for o in outputs if o.preserve and o.path in plan.existing}
    preserved = len(existing)
    if not args.dry_run:
        command = _decrypt_command(config, sudo=args.sudo)
        # Interactive sudo must share the validating terminal's timestamp. All
        # noninteractive children run detached so age cannot prompt on /dev/tty.
        detached = config.no_input or not args.sudo
        contents = {o: _contents(o, command, detached=detached) for o in outputs}
        preserved = _publish(home, contents, existing)
    count = len(outputs) - preserved
    action = "Would install" if args.dry_run else "Installed"
    return Result(
        {"dry_run": args.dry_run, "files": count, "preserved": preserved},
        lines=(f"{action} {count} files; preserved {preserved}.",),
    )
