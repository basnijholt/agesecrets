import hashlib
import json
import os
import stat
from pathlib import Path
from unittest.mock import patch

import pytest

from agesecrets import age
from agesecrets.cli import main
from tests.support import Repo, envelope

_OLD = b"previous synthetic value\x00\xff\n"
_NEW = b"updated synthetic value\x00\xff"


def _setup(repo: Repo, *entries: str) -> Path:
    host, recipient = repo.generate("host")
    (repo.root / "host.pub").write_text(recipient + "\n")
    text = f'[groups]\nteam = [{{file="host.pub"}}, {{key="{repo.public}"}}]\n'
    for index, fields in enumerate(entries):
        name = f"secrets/{index}.age"
        text += f'[files."{name}"]\nrecipients = ["team"]\n{fields}\n'
        repo.encrypt(name, _OLD, recipient, repo.public, armor="armor = true" in fields)
    (repo.root / "secrets.toml").write_text(text)
    return host


def _args(repo: Repo) -> list[str]:
    return ["--repo", str(repo.root), "capture", "--identity", str(repo.key), "--no-input"]


def _capture(repo: Repo, *args: str, code: int = 0) -> dict[str, object]:
    result = repo.cli(*_args(repo), "--host-recipient", "host.pub", "--json", *args)
    for marker in (b"synthetic value", hashlib.sha256(_NEW).hexdigest().encode()):
        assert marker not in result.stdout + result.stderr
    return envelope(result, "capture", code)


def test_capture_compares_exact_bytes_without_churn(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    host = _setup(repo, 'path = ".ssh/config"\narmor = true', 'path = "same"')
    home = Path(repo.paths["HOME"])
    source = home / ".ssh/config"
    source.parent.mkdir()
    source.write_bytes(_NEW)
    (home / "same").write_bytes(_OLD)
    target = repo.root / "secrets/0.age"
    same = repo.root / "secrets/1.age"
    before = target.read_bytes(), same.read_bytes()
    lock = repo.root / "agesecrets.lock.json"
    preview = _capture(repo, "--dry-run", "--write-lock")
    assert preview == {
        "dry_run": True,
        "changed": ["secrets/0.age"],
        "unchanged": ["secrets/1.age"],
        "missing": [],
        "preserved": [],
        "counts": {"changed": 1, "unchanged": 1, "missing": 0, "preserved": 0},
    }
    assert not lock.exists()
    assert (target.read_bytes(), same.read_bytes()) == before
    assert _capture(repo, "--write-lock") == preview | {"dry_run": False}
    assert same.read_bytes() == before[1]
    assert target.read_bytes().startswith(b"-----BEGIN AGE ENCRYPTED FILE-----")
    assert repo.run("age", "-d", "-i", str(host), str(target)).stdout == _NEW
    assert json.loads(lock.read_bytes())["files"].keys() == {"secrets/0.age"}
    after = target.stat().st_ino, lock.stat().st_ino
    assert _capture(repo, str(source))["unchanged"] == ["secrets/0.age"]
    assert (target.stat().st_ino, lock.stat().st_ino) == after
    assert source.read_bytes() == _NEW


def test_capture_round_trip_with_group_writable_repository(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _setup(repo, 'path = "file"')
    source = Path(repo.paths["HOME"]) / "file"
    source.write_bytes(_NEW)
    source.chmod(0o600)
    lock = repo.root / "agesecrets.lock.json"
    target = repo.root / "secrets/0.age"
    previous = os.umask(0o002)
    try:
        assert _capture(repo, "--write-lock")["changed"] == ["secrets/0.age"]
        assert all(stat.S_IMODE(p.stat().st_mode) == 0o664 for p in (target, lock))
        assert _capture(repo)["unchanged"] == ["secrets/0.age"]
    finally:
        os.umask(previous)
    lock.chmod(0o666)
    _capture(repo, code=2)


def test_capture_authenticates_whole_batch_before_writing(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _setup(repo, 'path = "first"', 'path = "last"')
    home = Path(repo.paths["HOME"])
    for name in ("first", "last"):
        (home / name).write_bytes(_NEW)
    first = repo.root / "secrets/0.age"
    last = repo.root / "secrets/1.age"
    data = last.read_bytes()
    last.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    before = first.read_bytes()
    _capture(repo, "--write-lock", code=3)
    assert first.read_bytes() == before
    assert not (repo.root / "agesecrets.lock.json").exists()


def test_capture_selects_only_this_host_and_skips_preserved_and_public(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _setup(
        repo,
        'path = "key"\npublic_key = "public/key.pub"',
        'path = "seed"\npreserve = true',
        'path = "missing"',
        "",
    )
    home = Path(repo.paths["HOME"])
    for name in ("key", "key.pub", "seed", "other"):
        (home / name).write_bytes(_NEW)
    # The personal recipient can decrypt both variants of key, but only one is for this host.
    with (repo.root / "secrets.toml").open("a") as rules:
        for name in ("key", "other"):
            rules.write(
                f'[files."{name}.age"]\nrecipients = [{{key="{repo.public}"}}]\npath = "{name}"\n'
            )
            repo.encrypt(f"{name}.age", _OLD)
    untouched = {p: p.read_bytes() for p in repo.root.rglob("*.age") if p.name != "0.age"}
    home_before = {p: p.stat().st_ino for p in home.iterdir()}
    (home / "key.pub").chmod(0)
    (home / "seed").chmod(0)
    data = _capture(repo)
    assert data["changed"] == ["secrets/0.age"]
    assert data["missing"] == ["secrets/2.age"]
    assert data["preserved"] == ["secrets/1.age"]
    assert all(p.read_bytes() == content for p, content in untouched.items())
    assert home_before == {p: p.stat().st_ino for p in home.iterdir()}
    for invalid in ("key.pub", "seed", "missing", "other", "unmanaged"):
        _capture(repo, "~/key", str(home / invalid), code=2)
    assert not (repo.root / "public").exists()


def test_capture_explicit_subset_and_exact_paths(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _setup(repo, 'path = "one"', 'path = "two"', 'path = "three"')
    home = Path(repo.paths["HOME"])
    for name in ("one", "two", "three"):
        (home / name).write_bytes(_NEW)
    (repo.root / "secrets/2.age").unlink()
    _capture(repo, code=3)
    assert not (repo.root / "secrets/2.age").exists()
    for invalid in (str(home / "one"), str(repo.root / "one"), "one", "~/sub/../one"):
        _capture(repo, "~/one", invalid, code=2)
    assert _capture(repo, "~/one", str(home / "two"))["changed"] == [
        "secrets/0.age",
        "secrets/1.age",
    ]


def test_capture_uses_default_public_key_and_one_private_unlock(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _setup(repo, 'path = "one"', 'path = "two"')
    for name in ("one", "two"):
        (Path(repo.paths["HOME"]) / name).write_bytes(_NEW)
    # macOS provides /etc as a symlink. Only the built-in selector trusts its parents.
    etc = repo.sandbox / "etc"
    etc.symlink_to(repo.root)
    with (
        patch.dict(os.environ, repo.paths, clear=True),
        patch("agesecrets.install._HOST_PUBLIC", etc / "host.pub"),
    ):
        args = [*_args(repo), "--dry-run"]
        assert main(args) == 0
        assert main([*args, "--host-recipient", str(etc / "host.pub")]) == 2
        with patch("os.geteuid", return_value=0):
            assert main(args) == 2
    repo.backup()
    for flags in (("--dry-run",), ()):
        result = repo.tty("capture", "--host-recipient", "host.pub", "--no-op", *flags)
        assert (result.code, result.prompts) == (0, 1)
        assert b"2 changed, 0 unchanged, 0 missing, 0 preserved." in result.output
        assert b"synthetic value" not in result.output
        assert not list(repo.runtime.iterdir())


def test_capture_rejects_wrong_host_nix_and_incompatible_options(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _setup(repo, 'path = "file"')
    (Path(repo.paths["HOME"]) / "file").write_bytes(_NEW)
    for args in (("--sudo",), ("--skip-empty-recipients",), ("--host-recipient", "host.pub")):
        _capture(repo, *args, code=2)
    repo.rules({"secrets/0.age": [repo.public]})
    _capture(repo, code=2)
    _, other = repo.generate("other")
    # Separate the public host selector from the rules' recipient file.
    rules = repo.root / "secrets.toml"
    rules.write_text(rules.read_text().replace('file="host.pub"', 'file="original.pub"'))
    public = repo.root / "host.pub"
    public.rename(repo.root / "original.pub")
    public.write_text(other)
    _capture(repo, "--rules", "secrets.toml", code=3)
    public.write_text("invalid")
    _capture(repo, "--rules", "secrets.toml", code=4)


@pytest.mark.parametrize(
    "kind",
    ["link", "parent", "hardlink", "fifo", "writable", "unsafe_parent", "checkout", "identity"],
)
def test_capture_rejects_unsafe_home_files(nix_free_repo: Repo, kind: str) -> None:
    repo = nix_free_repo
    _setup(repo, 'path = "dir/key"')
    source = Path(repo.paths["HOME"]) / "dir/key"
    source.parent.mkdir()
    match kind:
        case "link":
            source.symlink_to(repo.key)
        case "parent":
            source.parent.rmdir()
            source.parent.symlink_to(repo.sandbox)
        case "hardlink":
            source.hardlink_to(repo.key)
        case "fifo":
            os.mkfifo(source)
        case "writable":
            source.write_bytes(_NEW)
            source.chmod(0o620)
        case "unsafe_parent":
            source.parent.chmod(0o777)
        case "checkout":
            (source.parent / ".git").mkdir()
        case "identity":
            repo.key = repo.key.rename(source)
    before = (repo.root / "secrets/0.age").read_bytes()
    _capture(repo, code=2)
    assert (repo.root / "secrets/0.age").read_bytes() == before


@pytest.mark.parametrize("alias", ["key", "Key", "key.pub", "KEY.PUB/sub"])
def test_capture_checks_other_managed_paths_even_for_subset(
    nix_free_repo: Repo, alias: str
) -> None:
    repo = nix_free_repo
    _setup(
        repo, 'path = "key"\npublic_key = "public/key.pub"', f'path = "{alias}"\npreserve = true'
    )
    (Path(repo.paths["HOME"]) / "key").write_bytes(_NEW)
    _capture(repo, "~/key", code=2)


def test_capture_rejects_ciphertext_aliases_and_key_overwrites(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _setup(repo, 'path = "file"')
    (Path(repo.paths["HOME"]) / "file").write_bytes(_NEW)
    target = repo.root / "secrets/0.age"
    before = target.read_bytes()
    _capture(repo, "--locked-key", "SECRETS/0.age", code=2)
    _capture(repo, "--write-lock", "--locked-key", "agesecrets.lock.json", code=2)
    with (repo.root / "secrets.toml").open("a") as rules:
        rules.write('[files."Secrets/0.age"]\nrecipients = ["team"]\n')
    _capture(repo, code=2)
    assert target.read_bytes() == before


@pytest.mark.parametrize("kind", ["source", "ciphertext", "parent"])
def test_capture_rechecks_after_unlock(nix_free_repo: Repo, kind: str) -> None:
    repo = nix_free_repo
    _setup(repo, 'path = "dir/file"')
    source = Path(repo.paths["HOME"]) / "dir/file"
    source.parent.mkdir()
    source.write_bytes(_NEW)
    target = repo.root / "secrets/0.age"
    before = target.read_bytes()
    public_key = age.public_key

    def swap(key: Path) -> str:
        public = public_key(key)
        if kind == "source":
            source.unlink()
            source.symlink_to(key)
        elif kind == "parent":
            real = source.parent.rename(repo.sandbox / "swapped")
            source.parent.symlink_to(real)
        else:
            target.write_bytes(before)
            target.chmod(0o666)
        return public

    with (
        patch.dict(os.environ, repo.paths, clear=True),
        patch.object(age, "public_key", side_effect=swap),
        patch.object(age, "encrypt_bytes") as encrypt,
    ):
        assert main([*_args(repo), "--host-recipient", "host.pub"]) == 2
    encrypt.assert_not_called()
    assert target.read_bytes() == before


def test_capture_rejects_known_recipient_and_ciphertext_drift(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _setup(repo, 'path = "file"')
    source = Path(repo.paths["HOME"]) / "file"
    source.write_bytes(_NEW)
    _capture(repo, "--write-lock")
    source.write_bytes(_OLD)
    lock = repo.root / "agesecrets.lock.json"
    before = lock.read_bytes()
    host = repo.root / "host.pub"
    original = host.read_text()
    _, other = repo.generate("other")
    host.write_text(other)
    _capture(repo, code=3)
    host.write_text(original)
    target = repo.encrypt("secrets/0.age", _NEW, original.strip(), repo.public)
    _capture(repo, code=3)
    assert lock.read_bytes() == before
    assert repo.run("age", "-d", "-i", str(repo.key), str(target)).stdout == _NEW


def test_capture_rechecks_earlier_files_after_late_decrypt(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    _setup(repo, 'path = "first"', 'path = "last"')
    home = Path(repo.paths["HOME"])
    for name in ("first", "last"):
        (home / name).write_bytes(_NEW)
    decrypt = age.decrypt_bytes

    def edit(path: Path, identity: Path) -> bytes:
        if path.name == "1.age":
            (home / "first").write_bytes(_OLD)
        return decrypt(path, identity)

    with (
        patch.dict(os.environ, repo.paths, clear=True),
        patch.object(age, "decrypt_bytes", side_effect=edit),
    ):
        assert main([*_args(repo), "--host-recipient", "host.pub"]) == 2
