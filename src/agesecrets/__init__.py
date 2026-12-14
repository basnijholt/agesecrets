"""Unlock-once tools for working with post-quantum age secrets."""

from importlib.metadata import PackageNotFoundError, version

from .config import RepoConfig
from .errors import AgesecretsError, ExitCode
from .header import AgeHeader, read_header
from .rules import Rule
from .session import KeySession

try:
    __version__ = version("agesecrets")
except PackageNotFoundError:  # scripts/agesecrets can run from an uninstalled checkout.
    __version__ = "unknown"

__all__ = [
    "AgeHeader",
    "AgesecretsError",
    "ExitCode",
    "KeySession",
    "RepoConfig",
    "Rule",
    "__version__",
    "read_header",
]
