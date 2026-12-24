from __future__ import annotations

import shutil
from pathlib import Path

from horus.errors import SecurityError
from horus.operations.temporary import is_tmpfs

REQUIRED_TOOLS = ("sops", "age", "age-keygen", "ansible-vault")
OPTIONAL_TOOLS = ("vault", "bao")


def inspect_environment() -> list[tuple[str, bool, str]]:
    results: list[tuple[str, bool, str]] = []
    for tool in REQUIRED_TOOLS:
        location = shutil.which(tool)
        results.append((tool, location is not None, location or "not found"))
    for tool in OPTIONAL_TOOLS:
        location = shutil.which(tool)
        results.append((tool, True, location or "optional; not found"))
    temporary_path = Path("/dev/shm")
    try:
        safe = temporary_path.is_dir() and is_tmpfs(temporary_path)
    except SecurityError:
        safe = False
    results.append(("/dev/shm tmpfs", safe, "available" if safe else "not a verified tmpfs"))
    return results
