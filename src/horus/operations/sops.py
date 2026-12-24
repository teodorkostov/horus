from __future__ import annotations

import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path

from horus.errors import HorusError, SecurityError
from horus.operations.temporary import TemporaryWorkspace
from horus.utils.processes import run_checked_command


_AGE_RECIPIENT = re.compile(r"^age1[0-9a-z]+$")


def sops_format_for_path(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix in {".yaml", ".yml"}:
        return "yaml"
    if suffix == ".json":
        return "json"
    if suffix in {".env", ".dotenv"}:
        return "dotenv"
    raise HorusError(f"Unsupported structured SOPS format: {path.suffix or '(no extension)'}")


def age_validate_recipients(recipients: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    values = tuple(dict.fromkeys(item.strip() for item in recipients if item.strip()))
    if not values or any(not _AGE_RECIPIENT.fullmatch(item) for item in values):
        raise HorusError("At least one valid age recipient is required")
    return values


def sops_decrypt(path: Path, *, env: Mapping[str, str | None] | None = None) -> bytes:
    return run_checked_command(["sops", "--decrypt", str(path)], env=env)


def sops_encrypt(
    plaintext: bytes,
    destination: Path,
    recipients: tuple[str, ...] | list[str],
    *,
    env: Mapping[str, str | None] | None = None,
) -> bytes:
    selected = age_validate_recipients(recipients)
    file_format = sops_format_for_path(destination)
    arguments = ["sops", "--encrypt", "--input-type", file_format, "--output-type", file_format]
    arguments.extend(["--age", ",".join(selected)])
    return run_checked_command(arguments, env=env, input_data=plaintext)


def age_create_identity(destination: Path, project_root: Path) -> str:
    candidate = destination.expanduser()
    root = project_root.resolve()
    if candidate.absolute() == root or root in candidate.absolute().parents:
        raise SecurityError("Private age identities must be stored outside the project directory")
    target = candidate.resolve()
    if target == root or root in target.parents:
        raise SecurityError("Private age identities must be stored outside the project directory")
    if target.exists():
        raise HorusError(f"Identity file already exists: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        run_checked_command(["age-keygen", "-o", str(target)])
        os.chmod(target, 0o600)
        recipient = run_checked_command(["age-keygen", "-y", str(target)]).decode().strip()
        return age_validate_recipients([recipient])[0]
    except BaseException:
        target.unlink(missing_ok=True)
        raise


def age_recipient_from_identity(identity: Path, project_root: Path) -> str:
    candidate = identity.expanduser()
    root = project_root.resolve()
    if candidate.absolute() == root or root in candidate.absolute().parents:
        raise SecurityError("Private age identities must be stored outside the project directory")
    target = candidate.resolve(strict=True)
    if not target.is_file() or target == root or root in target.parents:
        raise SecurityError(
            "Private age identities must be regular files outside the project directory"
        )
    if stat.S_IMODE(target.stat().st_mode) & 0o077:
        raise SecurityError("Age identity file permissions must not allow group or other access")
    recipient = run_checked_command(["age-keygen", "-y", str(target)]).decode().strip()
    return age_validate_recipients([recipient])[0]


def age_rotate_sops_file(
    path: Path,
    recipients: tuple[str, ...] | list[str],
    workspace: TemporaryWorkspace,
    *,
    env: Mapping[str, str | None] | None = None,
    verification_env: Mapping[str, str | None] | None = None,
) -> bytes:
    selected = age_validate_recipients(recipients)
    plaintext = sops_decrypt(path, env=env)
    workspace.create_file("sops-rotation-plaintext", plaintext)
    ciphertext = sops_encrypt(plaintext, path, selected, env=env)
    staged = workspace.create_file(f"sops-rotated-ciphertext{path.suffix or '.yaml'}", ciphertext)
    verified = sops_decrypt(staged, env=verification_env if verification_env is not None else env)
    if verified != plaintext:
        raise HorusError("SOPS identity rotation verification failed")
    return ciphertext
