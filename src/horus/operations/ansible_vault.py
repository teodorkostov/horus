from __future__ import annotations

import uuid
from pathlib import Path

from horus.errors import SecurityError
from horus.operations.temporary import TemporaryWorkspace
from horus.utils.processes import run_checked_command


def ansible_vault_decrypt(path: Path, password: str, workspace: TemporaryWorkspace) -> bytes:
    suffix = uuid.uuid4().hex
    password_file = workspace.create_file(f"vault-password-{suffix}", password.encode())
    output = workspace.path / f"vault-plaintext-{suffix}" if workspace.path else None
    if output is None:
        raise SecurityError("Temporary workspace is not active")
    run_checked_command([
        "ansible-vault", "decrypt", "--vault-password-file", str(password_file),
        "--output", str(output), str(path),
    ])
    return output.read_bytes()


def ansible_vault_encrypt(
    plaintext: bytes, password: str, workspace: TemporaryWorkspace
) -> bytes:
    suffix = uuid.uuid4().hex
    password_file = workspace.create_file(f"vault-new-password-{suffix}", password.encode())
    source = workspace.create_file(f"vault-input-{suffix}", plaintext)
    output = workspace.path / f"vault-ciphertext-{suffix}" if workspace.path else None
    if output is None:
        raise SecurityError("Temporary workspace is not active")
    run_checked_command([
        "ansible-vault", "encrypt", "--vault-password-file", str(password_file),
        "--output", str(output), str(source),
    ])
    return output.read_bytes()


def ansible_vault_rekey(
    path: Path, old_password: str, new_password: str, workspace: TemporaryWorkspace
) -> bytes:
    suffix = uuid.uuid4().hex
    old_file = workspace.create_file(f"vault-old-password-{suffix}", old_password.encode())
    new_file = workspace.create_file(f"vault-new-password-{suffix}", new_password.encode())
    staged = workspace.create_file(f"rekeyed-vault-{suffix}", path.read_bytes())
    run_checked_command([
        "ansible-vault", "rekey", "--vault-password-file", str(old_file),
        "--new-vault-password-file", str(new_file), str(staged),
    ])
    return staged.read_bytes()
