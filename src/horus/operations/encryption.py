from __future__ import annotations

import os
import re
import stat
import uuid
from collections.abc import Mapping
from pathlib import Path

from horus.errors import HorusError, ProcessError, SecurityError
from horus.operations.temporary import TemporaryWorkspace
from horus.utils.processes import run_command

AGE_RECIPIENT = re.compile(r"^age1[0-9a-z]+$")


def _checked(
    arguments: list[str],
    *,
    env: Mapping[str, str | None] | None = None,
    input_data: bytes | None = None,
) -> bytes:
    result = run_command(arguments, env=env, input_data=input_data)
    if result.returncode:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        raise ProcessError(
            f"{arguments[0]} failed (exit {result.returncode}): {detail or 'no details'}"
        )
    return result.stdout


def format_for_path(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix in {".yaml", ".yml"}:
        return "yaml"
    if suffix == ".json":
        return "json"
    if suffix in {".env", ".dotenv"}:
        return "dotenv"
    raise HorusError(f"Unsupported structured SOPS format: {path.suffix or '(no extension)'}")


def validate_recipients(recipients: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    values = tuple(dict.fromkeys(item.strip() for item in recipients if item.strip()))
    if not values or any(not AGE_RECIPIENT.fullmatch(item) for item in values):
        raise HorusError("At least one valid age recipient is required")
    return values


def decrypt_sops(path: Path, *, env: Mapping[str, str | None] | None = None) -> bytes:
    return _checked(["sops", "--decrypt", str(path)], env=env)


def encrypt_sops(
    plaintext: bytes,
    destination: Path,
    recipients: tuple[str, ...] | list[str],
    *,
    env: Mapping[str, str | None] | None = None,
) -> bytes:
    selected = validate_recipients(recipients)
    file_format = format_for_path(destination)
    arguments = ["sops", "--encrypt", "--input-type", file_format, "--output-type", file_format]
    arguments.extend(["--age", ",".join(selected)])
    return _checked(arguments, env=env, input_data=plaintext)


def decrypt_ansible_vault(path: Path, password: str, workspace: TemporaryWorkspace) -> bytes:
    suffix = uuid.uuid4().hex
    password_file = workspace.create_file(f"vault-password-{suffix}", password.encode())
    output = workspace.path / f"vault-plaintext-{suffix}" if workspace.path else None
    if output is None:
        raise SecurityError("Temporary workspace is not active")
    _checked([
        "ansible-vault", "decrypt", "--vault-password-file", str(password_file),
        "--output", str(output), str(path),
    ])
    return output.read_bytes()


def encrypt_ansible_vault(plaintext: bytes, password: str, workspace: TemporaryWorkspace) -> bytes:
    suffix = uuid.uuid4().hex
    password_file = workspace.create_file(f"vault-new-password-{suffix}", password.encode())
    source = workspace.create_file(f"vault-input-{suffix}", plaintext)
    output = workspace.path / f"vault-ciphertext-{suffix}" if workspace.path else None
    if output is None:
        raise SecurityError("Temporary workspace is not active")
    _checked([
        "ansible-vault", "encrypt", "--vault-password-file", str(password_file),
        "--output", str(output), str(source),
    ])
    return output.read_bytes()


def rekey_ansible_vault(
    path: Path, old_password: str, new_password: str, workspace: TemporaryWorkspace
) -> bytes:
    suffix = uuid.uuid4().hex
    old_file = workspace.create_file(f"vault-old-password-{suffix}", old_password.encode())
    new_file = workspace.create_file(f"vault-new-password-{suffix}", new_password.encode())
    staged = workspace.create_file(f"rekeyed-vault-{suffix}", path.read_bytes())
    _checked([
        "ansible-vault", "rekey", "--vault-password-file", str(old_file),
        "--new-vault-password-file", str(new_file), str(staged),
    ])
    return staged.read_bytes()


def create_age_identity(destination: Path, project_root: Path) -> str:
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
        _checked(["age-keygen", "-o", str(target)])
        os.chmod(target, 0o600)
        recipient = _checked(["age-keygen", "-y", str(target)]).decode().strip()
        return validate_recipients([recipient])[0]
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
    recipient = _checked(["age-keygen", "-y", str(target)]).decode().strip()
    return validate_recipients([recipient])[0]


def update_sops_age_recipient(
    path: Path,
    action: str,
    recipient: str,
    workspace: TemporaryWorkspace,
    *,
    env: Mapping[str, str | None] | None = None,
) -> bytes:
    if action not in {"add", "remove"}:
        raise HorusError(f"Unsupported age identity action: {action}")
    selected = validate_recipients([recipient])[0]
    suffix = uuid.uuid4().hex
    staged = workspace.create_file(
        f"sops-{action}-age-{suffix}{path.suffix}", path.read_bytes()
    )
    option = "--add-age" if action == "add" else "--rm-age"
    # Preserve the original project path for SOPS config and format discovery.
    _checked(
        [
            "sops", "rotate", "--in-place", option, selected,
            "--filename-override", str(path), str(staged),
        ],
        env=env,
    )
    return staged.read_bytes()
