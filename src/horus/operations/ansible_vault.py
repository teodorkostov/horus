from __future__ import annotations

import uuid
from pathlib import Path

from horus.errors import SecurityError
from horus.operations.temporary import TemporaryWorkspace
from horus.utils.processes import run_checked_command


# Horus resolves this setting and passes its selected credential explicitly.
# Leaving it set makes Ansible load the same default vault ID a second time.
_ANSIBLE_VAULT_ENV = {"ANSIBLE_VAULT_PASSWORD_FILE": None}


def ansible_vault_decrypt(
    path: Path,
    password: str | None,
    workspace: TemporaryWorkspace,
    *,
    vault_id: str | None = None,
) -> bytes:
    if (password is None) == (vault_id is None):
        raise SecurityError("Provide either an Ansible Vault password or a vault ID")
    suffix = uuid.uuid4().hex
    command = ["ansible-vault", "decrypt"]
    if vault_id is not None:
        command.extend(["--vault-id", vault_id])
    else:
        if password is None:
            raise SecurityError("Ansible Vault password is missing")
        password_file = workspace.create_file(
            f"vault-password-{suffix}", password.encode()
        )
        command.extend(["--vault-password-file", str(password_file)])
    output = workspace.path / f"vault-plaintext-{suffix}" if workspace.path else None
    if output is None:
        raise SecurityError("Temporary workspace is not active")
    command.extend(["--output", str(output), str(path)])
    run_checked_command(command, env=_ANSIBLE_VAULT_ENV)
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
    run_checked_command(
        [
            "ansible-vault", "encrypt", "--vault-password-file", str(password_file),
            "--output", str(output), str(source),
        ],
        env=_ANSIBLE_VAULT_ENV,
    )
    return output.read_bytes()


def ansible_vault_rekey(
    path: Path,
    old_password: str,
    workspace: TemporaryWorkspace,
    *,
    new_password: str | None = None,
    new_vault_id: str | None = None,
) -> bytes:
    if (new_password is None) == (new_vault_id is None):
        raise SecurityError("Provide either a new Ansible Vault password or a target vault ID")
    suffix = uuid.uuid4().hex
    old_file = workspace.create_file(f"vault-old-password-{suffix}", old_password.encode())
    staged = workspace.create_file(f"rekeyed-vault-{suffix}", path.read_bytes())
    command = [
        "ansible-vault", "rekey", "--vault-password-file", str(old_file)
    ]
    if new_vault_id is not None:
        command.extend(["--new-vault-id", new_vault_id])
    else:
        if new_password is None:
            raise SecurityError("New Ansible Vault password is missing")
        new_file = workspace.create_file(
            f"vault-new-password-{suffix}", new_password.encode()
        )
        command.extend(["--new-vault-password-file", str(new_file)])
    command.append(str(staged))
    run_checked_command(command, env=_ANSIBLE_VAULT_ENV)
    return staged.read_bytes()
