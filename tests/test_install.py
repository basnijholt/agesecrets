import json
import os
import stat
from pathlib import Path
from unittest.mock import call, patch

import pytest

from agesecrets import files
from agesecrets.cli import main
from tests.support import Repo, envelope

_SECRET = b"fixture only\0\xff\n"


def _rules(repo: Repo, *entries: str) -> None:
    (repo.root / "host.txt").write_text(repo.public + "\n")
    rules = '[groups]\nhost = [{ file = "host.txt" }]\nteam = ["host"]\n'
    for index, fields in enumerate(entries):
        name = f"secrets/{index}.age"
        rules += f'[files."{name}"]\nrecipients = ["team"]\n{fields}\n'
        repo.encrypt(name, _SECRET)
    (repo.root / "secrets.toml").write_text(rules)


def _install(repo: Repo, *args: str, code: int = 0) -> dict[str, object]:
    result = repo.cli("install", "--identity", str(repo.key), "--json", "--no-input", *args)
    assert b"fixture only" not in result.stdout + result.stderr
    return envelope(result, "install", code)


def _assert_file(path: Path, data: bytes, mode: int) -> None:
    assert path.read_bytes() == data
    assert stat.S_IMODE(path.stat().st_mode) == mode


def test_install_selects_host_and_opt_in_only(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    home = Path(repo.paths["HOME"])
    other, recipient = repo.generate("other")
    _rules(
        repo,
        'path = ".app/key"\npublic_key = "public/ssh/key.pub"',
        'path = ".app/run"\nmode = "0500"',
        'path = ".app/seed"\npreserve = true',
        "",
    )
    (repo.root / "public/ssh").mkdir(parents=True)
    (repo.root / "public/ssh/key.pub").write_bytes(b"public fixture\n")
    with (repo.root / "secrets.toml").open("a") as rules:
        rules.write(
            f'[files."other.age"]\nrecipients = [{{ key = "{recipient}" }}]\n'
            'path = "other"\nmode = "0600"\narmor = true\n'
        )
    repo.encrypt("other.age", b"other", recipient, armor=True)
    repo.paths["AGESECRETS_IDENTITY"] = str(other)
    repo.user_config(f'identity = "{other}"\n')
    op = repo.fake_op()
    assert _install(repo, "--dry-run") == {"dry_run": True, "files": 4, "preserved": 0}
    assert not (home / ".app").exists()
    assert _install(repo) == {"dry_run": False, "files": 4, "preserved": 0}
    assert not (home / "other").exists()
    _assert_file(home / ".app/key", _SECRET, 0o400)
    _assert_file(home / ".app/key.pub", b"public fixture\n", 0o644)
    _assert_file(home / ".app/run", _SECRET, 0o500)
    seed = home / ".app/seed"
    _assert_file(seed, _SECRET, 0o600)
    seed.write_bytes(b"local edits")
    repo.encrypt("secrets/0.age", b"changed")
    assert _install(repo) == {"dry_run": False, "files": 3, "preserved": 1}
    _assert_file(seed, b"local edits", 0o600)
    _assert_file(home / ".app/key", b"changed", 0o400)
    result = repo.cli("--identity", str(other), "install")
    assert result.returncode == 0
    assert b"other" not in result.stdout + result.stderr
    _assert_file(home / "other", b"other", 0o600)
    assert not op.exists()
    assert not list(home.rglob(".agesecrets-*"))


def test_install_overlap_depends_on_selected_host(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    other, recipient = repo.generate("other")
    both, common = repo.generate("both")
    for index, host in enumerate([repo.public, recipient]):
        name = f"secrets/{index}.age"
        with (repo.root / "secrets.toml").open("a") as rules:
            rules.write(
                f'[files."{name}"]\nrecipients = [{{key="{host}"}}, {{key="{common}"}}]\n'
                'path = "shared"\n'
            )
        repo.encrypt(name, bytes([index]), host, common)
    target = Path(repo.paths["HOME"]) / "shared"
    for index, key in enumerate([repo.key, other]):
        envelope(repo.cli("install", "--identity", str(key), "--json"), "install", 0)
        _assert_file(target, bytes([index]), 0o400)
    envelope(repo.cli("install", "--identity", str(both), "--json"), "install", 2)
    _assert_file(target, b"\x01", 0o400)


def test_install_repairs_seed_mode_only_after_authentication(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _rules(repo, 'path = "seed"\npreserve = true')
    target = Path(repo.paths["HOME"]) / "seed"
    target.write_bytes(b"local edits")
    target.chmod(0o644)
    inode = target.stat().st_ino
    assert _install(repo, "--dry-run")["preserved"] == 1
    _assert_file(target, b"local edits", 0o644)
    _, other = repo.generate("other")
    repo.encrypt("secrets/0.age", _SECRET, other)
    _install(repo, code=3)
    _assert_file(target, b"local edits", 0o644)
    repo.encrypt("secrets/0.age", _SECRET)
    result = repo.cli("--no-op", "install", "--identity", str(repo.key), "--json", "--no-input")
    assert envelope(result, "install", 0) == {"dry_run": False, "files": 0, "preserved": 1}
    _assert_file(target, b"local edits", 0o600)
    assert target.stat().st_ino == inode


@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_install_rechecks_seed_descriptor_before_chmod(nix_free_repo: Repo, kind: str) -> None:
    repo = nix_free_repo
    _rules(repo, 'path = "seed"\npreserve = true')
    target = Path(repo.paths["HOME"]) / "seed"
    other = repo.sandbox / "untouched"
    for path in (target, other):
        path.write_bytes(b"local edits")
        path.chmod(0o644)
    original_open = os.open

    def race(path: Path, flags: int) -> int:
        if path == target:
            target.unlink()
            if kind == "symlink":
                target.symlink_to(other)
            else:
                target.hardlink_to(other)
        return original_open(path, flags)

    with patch.dict(os.environ, repo.paths, clear=True), patch("os.open", side_effect=race):
        assert main(["--repo", str(repo.root), "install", "--identity", str(repo.key)]) != 0
    assert target.samefile(other)
    _assert_file(other, b"local edits", 0o644)


def test_install_concurrent_seed_creation(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _rules(repo, 'path = "seed"\npreserve = true\nmode = "0600"')
    target = Path(repo.paths["HOME"]) / "seed"
    link = os.link

    def race(src: Path, dst: Path) -> None:
        target.write_bytes(b"concurrent edit")
        target.chmod(0o644)
        link(src, dst)

    with patch.dict(os.environ, repo.paths, clear=True), patch("os.link", side_effect=race):
        assert main(["--repo", str(repo.root), "install", "--identity", str(repo.key)]) == 0
    _assert_file(target, b"concurrent edit", 0o600)
    assert not list(target.parent.glob(".agesecrets-*"))


@pytest.mark.parametrize(
    "fields",
    [
        "path = 1",
        'path = ""',
        'path = "../escape"',
        'path = "/absolute"',
        'path = "~/bad"',
        'path = "./bad"',
        'path = "a//b"',
        'path = "x/../y"',
        'path = "x"\nmode = 400',
        'path = "x"\nmode = "0644"',
        'mode = "0400"',
        "preserve = false",
        'path = "x"\npreserve = 1',
        'path = "x"\npreserve = true\nmode = "0400"',
        'public_key = "public/key.pub"',
        'path = "x"\npreserve = true\npublic_key = "public/key.pub"',
        'path = "x"\npublic_key = true',
        'path = "x"\npublic_key = "public/../key.pub"',
        'path = "x"\npublic_key = "key.pub"',
        'path = "x"\npublic_key = "public/key.key"',
    ],
)
def test_invalid_install_schema(nix_free_repo: Repo, fields: str) -> None:
    repo = nix_free_repo
    _rules(repo, fields)
    envelope(repo.cli("status", "--json"), "status", 2)


@pytest.mark.parametrize(
    "path", ["key", "key/child", "key.pub", "key.pub/child", "KEY.PUB", "Key.Pub/child"]
)
def test_install_refuses_overlap(nix_free_repo: Repo, path: str) -> None:
    repo = nix_free_repo
    _rules(repo, 'path = "key"\npublic_key = "public/key.pub"', f'path = "{path}"')
    (repo.root / "public").mkdir()
    (repo.root / "public/key.pub").write_bytes(b"public")
    _install(repo, "--dry-run", code=2)


@pytest.mark.parametrize(
    "kind",
    [
        "link",
        "parent",
        "fifo",
        "hardlink",
        "directory",
        "repo",
        "public",
        "ciphertext",
        "public_target",
        "unsafe_directory",
    ],
)
def test_install_refuses_unsafe_files(nix_free_repo: Repo, kind: str) -> None:
    repo = nix_free_repo
    home = Path(repo.paths["HOME"])
    target = home / "dir/key"
    _rules(repo, 'path = "first"', 'path = "dir/key"\npublic_key = "public/key.pub"')
    (repo.root / "public").mkdir()
    public = repo.root / "public/key.pub"
    public.write_bytes(b"public")
    target.parent.mkdir()
    match kind:
        case "link" | "public_target":
            name = "key" if kind == "link" else "key.pub"
            target.with_name(name).symlink_to("missing")
        case "parent":
            target.parent.rmdir()
            target.parent.symlink_to(repo.sandbox)
        case "unsafe_directory":
            target.parent.chmod(0o777)
        case "fifo":
            os.mkfifo(target)
        case "hardlink":
            target.hardlink_to(public)
        case "directory":
            target.mkdir()
        case "repo":
            repo.paths["HOME"] = str(repo.root)
        case "public":
            public.unlink()
            public.symlink_to(repo.key)
        case "ciphertext":
            source = repo.root / "secrets/1.age"
            source.unlink()
            source.symlink_to("0.age")
    _install(repo, code=2)
    assert not (home / "first").exists()
    assert not (repo.root / "first").exists()


def test_install_fails_before_writing_on_late_auth_failure(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _rules(repo, 'path = "first"', 'path = "seed"\npreserve = true', 'path = "last"')
    target = Path(repo.paths["HOME"]) / "first"
    seed = target.parent / "seed"
    seed.write_bytes(b"local edits")
    seed.chmod(0o644)
    target.write_bytes(b"unchanged")
    bad = repo.root / "secrets/2.age"
    ciphertext = bad.read_bytes()
    bad.write_bytes(ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]))
    _install(repo, code=3)
    assert target.read_bytes() == b"unchanged"
    _assert_file(seed, b"local edits", 0o644)
    assert not (target.parent / "last").exists()
    assert not list(target.parent.glob(".agesecrets-*"))


def test_install_staging_cleanup(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _rules(repo, 'path = "a"', 'path = "b"')
    home = Path(repo.paths["HOME"])
    with (
        patch.dict(os.environ, repo.paths, clear=True),
        patch("os.fsync", side_effect=[None, OSError("unreported")]),
    ):
        assert main(["--repo", str(repo.root), "install", "--identity", str(repo.key)]) == 1
    assert not (home / "a").exists()
    assert not (home / "b").exists()
    assert not list(home.glob(".agesecrets-*"))


def test_install_requires_matching_safe_rule(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _rules(repo, 'path = "file"')
    other, _ = repo.generate("other")
    envelope(repo.cli("install", "--identity", str(other), "--json"), "install", 3)
    rules = repo.root / "secrets.toml"
    rules.write_text(rules.read_text().replace('["team"]', '["team", "team"]'))
    _install(repo, code=3)
    _rules(repo, "")
    envelope(repo.cli("status", "--json"), "status", 0)
    _install(repo, code=3)
    repo.rules({"secrets/0.age": [repo.public]})
    _install(repo, code=2)


def test_install_never_unlocks_encrypted_or_insecure_keys(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _rules(repo, 'path = "file"')
    repo.key.chmod(0o644)
    _install(repo, code=4)
    repo.key.chmod(0o600)
    repo.key.write_bytes((repo.root / "secrets/0.age").read_bytes())
    (repo.sandbox / "bin/age-keygen").unlink()
    repo.script("age-keygen", 'open("attempted", "w").close()')
    _install(repo, "--dry-run", code=4)
    assert not (repo.root / "attempted").exists()


def test_install_incompatible_flags_and_root(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _rules(repo, 'path = "file"')
    for flag in (
        "--sudo",
        "--write-lock",
        "--skip-empty-recipients",
        "--op-over-ssh",
        "--locked-key=key",
        "--recipient=key",
    ):
        _install(repo, flag, code=2)
    envelope(repo.cli("--identity", str(repo.key), "install", "--sudo", "--json"), "install", 2)
    _install(repo, "--identity", str(repo.key), code=2)
    with patch.dict(os.environ, repo.paths, clear=True), patch("os.geteuid", return_value=0):
        assert main(["--repo", str(repo.root), "install", "--identity", str(repo.key)]) == 2


def test_install_host_sudo_is_explicit_fixed_and_noninteractive(
    nix_free_repo: Repo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = nix_free_repo
    _rules(repo, 'path = "first"', 'path = "last"')
    repo.paths["AGESECRETS_IDENTITY"] = str(repo.key)
    repo.user_config(f'identity = "{repo.key}"\n')
    op = repo.fake_op()
    log = repo.sandbox / "sudo.log"
    repo.script(
        "sudo",
        f"""import sys, json
with open({str(log)!r}, 'a') as stream:
    print(json.dumps(sys.argv[1:]), file=stream)
print('hidden diagnostic', file=sys.stderr)
if '-v' not in sys.argv:
    assert sys.stdin.buffer.read().startswith(b'age-encryption.org/')
    sys.stdout.buffer.write(b'fixture only')
""",
    )
    argv = ["--repo", str(repo.root), "install", "--json", "--sudo"]
    decrypt = ["-n", "--", "/run/current-system/sw/bin/age", "-d", "-i", "/etc/age/host-pq.key"]
    with (
        patch.dict(os.environ, repo.paths, clear=True),
        patch("agesecrets.install._HOST_PUBLIC", repo.root / "host.txt"),
    ):
        assert main([*argv, "--dry-run"]) == 0
        assert not log.exists()
        assert main([*argv, "--no-input"]) == 0
        assert main(argv) == 0
    assert [json.loads(line) for line in log.read_text().splitlines()] == [
        decrypt,
        decrypt,
        ["-v"],
        decrypt,
        decrypt,
    ]
    repo.script("sudo", 'import sys;print("hidden diagnostic", file=sys.stderr);sys.exit(1)')
    with (
        patch.dict(os.environ, repo.paths, clear=True),
        patch("agesecrets.install._HOST_PUBLIC", repo.root / "host.txt"),
    ):
        assert main(argv) == 4
        assert main([*argv, "--no-input"]) == 3
    assert not op.exists()
    output = capsys.readouterr()
    assert output.err == ""
    assert "fixture only" not in output.out
    assert "hidden diagnostic" not in output.out


def test_install_default_does_not_use_ambient_keys_or_implicit_sudo(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _rules(repo, 'path = "file"')
    other, _ = repo.generate("ambient")
    repo.paths["AGESECRETS_IDENTITY"] = str(other)
    repo.user_config(f'identity = "{other}"\n')
    op = repo.fake_op()
    fired = repo.sandbox / "sudo-called"
    repo.script("sudo", f'open({str(fired)!r}, "w").close()')
    argv = ["--repo", str(repo.root), "install"]
    with (
        patch.dict(os.environ, repo.paths, clear=True),
        patch("agesecrets.install._HOST_PUBLIC", repo.root / "host.txt"),
        patch("agesecrets.install._HOST_KEY", repo.key),
    ):
        assert main(argv) == 0
        (repo.root / "host.txt").write_bytes(b"invalid")
        assert main(argv) == 4
    _assert_file(Path(repo.paths["HOME"]) / "file", _SECRET, 0o400)
    assert not fired.exists()
    assert not op.exists()


@pytest.mark.parametrize("name", ["host.key", "Host.key", "HOST.key/sub"])
def test_install_cannot_overwrite_host_identity_or_follow_links(
    nix_free_repo: Repo, name: str
) -> None:
    repo = nix_free_repo
    _rules(repo, f'path = "{name}"')
    repo.key = repo.key.rename(Path(repo.paths["HOME"]) / "host.key")
    _install(repo, code=2)
    link = repo.sandbox / "linked"
    link.symlink_to(repo.key)
    envelope(repo.cli("install", "--identity", str(link), "--json"), "install", 4)
    assert repo.run("age-keygen", "-y", str(repo.key)).stdout.decode().strip() == repo.public


def test_install_refuses_foreign_target(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _rules(repo, 'path = "file"')
    target = Path(repo.paths["HOME"]) / "file"
    target.write_bytes(b"unchanged")
    lstat = Path.lstat

    def foreign(path: Path) -> os.stat_result:
        info = lstat(path)
        if path != target:
            return info
        fields = list(info)
        fields[stat.ST_UID] = info.st_uid + 1
        return os.stat_result(fields)

    with patch.dict(os.environ, repo.paths, clear=True), patch.object(Path, "lstat", foreign):
        assert main(["--repo", str(repo.root), "install", "--identity", str(repo.key)]) == 2
    assert target.read_bytes() == b"unchanged"


@pytest.mark.parametrize("alias", [".app/Token", ".APP/token/sub", ".App/ToKen"])
def test_install_preserved_seed_rejects_portable_alias(nix_free_repo: Repo, alias: str) -> None:
    repo = nix_free_repo
    _rules(repo, 'path = ".app/token"\npreserve = true', f'path = "{alias}"')
    target = Path(repo.paths["HOME"]) / ".app/token"
    target.parent.mkdir()
    target.write_bytes(b"local changes")
    target.chmod(0o644)
    _install(repo, "--dry-run", code=2)
    _install(repo, code=2)
    _assert_file(target, b"local changes", 0o644)


def test_install_rejects_unicode_alias_before_creation(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _rules(repo, 'path = "dir/caf\u00e9"', 'path = "dir/cafe\u0301"')
    _install(repo, "--dry-run", code=2)
    assert not (Path(repo.paths["HOME"]) / "dir").exists()


@pytest.mark.parametrize("external", [False, True])
def test_install_rejects_repo_and_rules_tree_aliases(
    nix_free_repo: Repo, *, external: bool
) -> None:
    repo = nix_free_repo
    repo.paths["HOME"] = str(repo.sandbox)
    base = repo.sandbox / "rules" if external else repo.root
    _rules(repo, f'path = "{base.name.upper()}/item"')
    if external:
        base.mkdir()
        for name in ("secrets.toml", "secrets", "host.txt"):
            (repo.root / name).rename(base / name)
    _install(repo, "--rules", str(base / "secrets.toml"), "--dry-run", code=2)


@pytest.mark.parametrize("identity", [False, True])
def test_install_checks_existing_file_identity(nix_free_repo: Repo, *, identity: bool) -> None:
    # Model an alias that resolves to the same inode but has a different spelling.
    repo = nix_free_repo
    _rules(repo, 'path = "first"', 'path = "second"')
    home = Path(repo.paths["HOME"])
    first = home / "first"
    first.write_bytes(b"existing")
    lstat = Path.lstat

    def alias(path: Path) -> os.stat_result:
        if path == home / "second":
            return lstat(repo.key if identity else first)
        return lstat(path)

    with patch.dict(os.environ, repo.paths, clear=True), patch.object(Path, "lstat", alias):
        args = ["--repo", str(repo.root), "install", "--identity", str(repo.key), "--dry-run"]
        assert main(args) == 2


@pytest.mark.parametrize("item", ['{key = "invalid"}', '{file = "bad.txt"}'])
def test_install_only_rejects_malformed_unused_group_text(nix_free_repo: Repo, item: str) -> None:
    repo = nix_free_repo
    _rules(repo, 'path = "target"')
    (repo.root / "bad.txt").write_text("malformed recipient")
    rules = repo.root / "secrets.toml"
    rules.write_text(rules.read_text().replace("[groups]", f"[groups]\nunused = [{item}]"))
    envelope(repo.cli("status", "--json"), "status", 0)
    _install(repo, code=3)
    assert not (Path(repo.paths["HOME"]) / "target").exists()


def test_install_reuses_group_files_without_expanding_unused_groups(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _rules(repo, 'path = "target"')
    groups = ['g0 = [{file = "host.txt"}]']
    groups.extend(f'g{i + 1} = ["g{i}", "g{i}"]' for i in range(40))
    rules = repo.root / "secrets.toml"
    rules.write_text(rules.read_text().replace("[groups]", "[groups]\n" + "\n".join(groups)))
    with (
        patch.dict(os.environ, repo.paths, clear=True),
        patch.object(files, "read_regular", wraps=files.read_regular) as read,
    ):
        args = ["--repo", str(repo.root), "install", "--identity", str(repo.key), "--dry-run"]
        assert main(args) == 0
    assert read.call_args_list.count(call(repo.root / "host.txt")) == 1
