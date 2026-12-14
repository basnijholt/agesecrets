"""Compare installed home files with existing secrets and encrypt only local changes."""

from pathlib import Path
from typing import TYPE_CHECKING

from . import age, files, install
from .checks import inspect_file
from .config import safe_path
from .errors import AgesecretsError, ExitCode
from .manifest import LOCKFILE, load_manifest
from .operations import write_batch
from .output import Result
from .session import KeySession

if TYPE_CHECKING:
    import os
    from argparse import Namespace

    from .config import RepoConfig
    from .manifest import Manifest
    from .rules import Rule


def _select(
    plan: install.HostPlan, paths: list[Path], report: dict[str, list[str]]
) -> "dict[Path, Rule]":
    # Match exact names, never a resolved alias, basename or ciphertext suffix.
    requested = {
        plan.home.joinpath(*p.parts[1:]) if p.parts[:1] == ("~",) else p.absolute() for p in paths
    }
    managed = {o.path: o for o in plan.outputs if not o.public}
    if len(requested) != len(paths) or not requested <= managed.keys():
        raise AgesecretsError(
            "invalid_target", "Unknown or duplicate managed home path.", ExitCode.USAGE
        )
    rules = {rule.path: rule for rule in plan.rules.values()}
    selected = {}
    for path, output in managed.items():
        if requested and path not in requested:
            continue
        rule = rules[output.source]
        if output.preserve or path not in plan.existing:
            status = "preserved" if output.preserve else "missing"
            if requested:
                raise AgesecretsError(
                    status, f"Cannot capture a {status} home file.", ExitCode.USAGE
                )
            report[status].append(rule.name)
            continue
        if plan.existing[path].st_mode & 0o022:
            raise AgesecretsError(
                "unsafe_target",
                "Unsafe home file permissions.",
                ExitCode.USAGE,
                "Remove group and other write permissions with chmod go-w PATH before capturing.",
            )
        selected[path] = rule
    return selected


def _snapshot(path: Path) -> "os.stat_result | None":
    if any(p.is_symlink() for p in path.parents):
        raise AgesecretsError("unsafe_target", "Unsafe capture directory.", ExitCode.USAGE)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    install.require_owned_file(info)
    # Repository writes respect umask, so 002 produces group-writable ciphertexts and locks.
    if info.st_mode & 0o002:
        raise AgesecretsError("unsafe_target", "Unsafe capture target.", ExitCode.USAGE)
    return info


def _preflight(
    config: "RepoConfig", plan: install.HostPlan, selected: "dict[Path, Rule]"
) -> "tuple[Manifest, dict[Path, os.stat_result | None]]":
    targets = {rule.path for rule in selected.values()}
    other = [rule.path for rule in plan.rules.values() if rule.path not in targets]
    targets.add(safe_path(config.root, LOCKFILE))
    protected = [*plan.protected, *other]
    install.check_paths(list(targets), protected)
    snapshot = {path: _snapshot(path) for path in targets}
    install.check_inodes({p: s for p, s in snapshot.items() if s is not None}, protected)
    lock = load_manifest(config)
    for rule in selected.values():
        rule.validate_write(skip_empty=False)
        status = inspect_file(rule, lock, require_pq=config.require_pq)
        if status.status in {"missing", "stale"} or status.reason == "ciphertext_changed":
            raise AgesecretsError(
                status.reason or status.status,
                "Missing or stale capture ciphertext.",
                ExitCode.CHECK,
                "Check the rules and ciphertexts before capturing changes.",
            )
    return lock, snapshot


def _compare(
    config: "RepoConfig",
    plan: install.HostPlan,
    selected: "dict[Path, Rule]",
    report: dict[str, list[str]],
    *,
    dry_run: bool,
) -> None:
    lock, snapshot = _preflight(config, plan, selected)
    updates = []
    with KeySession(config, plan.rules) as session:
        key = session.identity
        for path, rule in selected.items():
            files.require_unchanged(_snapshot(rule.path), snapshot[rule.path])
            before = age.decrypt_bytes(rule.path, key)
            expected = plan.existing[path]
            files.require_unchanged(install.target_info(plan.home, path), expected)
            after = files.read_regular(path, expected=expected)
            if before == after:
                report["unchanged"].append(rule.name)
            else:
                report["changed"].append(rule.name)
                updates.append((rule, after))
        # Recheck the entire batch: an interactive unlock or late decryption may
        # have taken long enough for a file to be edited, moved or replaced.
        for path in selected:
            files.require_unchanged(install.target_info(plan.home, path), plan.existing[path])
        for path, old in snapshot.items():
            files.require_unchanged(_snapshot(path), old)
        if updates and not dry_run:
            write_batch(updates, lock)


def capture(config: "RepoConfig", args: "Namespace") -> Result:
    """Authenticate and compare all requested files before writing any ciphertext."""
    plan = install.host_plan(config, args)
    report: dict[str, list[str]] = {"changed": [], "unchanged": [], "missing": [], "preserved": []}
    selected = _select(plan, args.paths, report)
    if selected:
        _compare(config, plan, selected, report, dry_run=args.dry_run)
    counts = {status: len(names) for status, names in report.items()}
    lines = [f"{status:10} {name}" for status, names in report.items() for name in names]
    action = "Dry run" if args.dry_run else "Capture"
    summary = ", ".join(f"{n} {status}" for status, n in counts.items())
    return Result(
        {"dry_run": args.dry_run, **report, "counts": counts},
        lines=(*lines, f"{action}: {summary}."),
    )
