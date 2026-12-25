from __future__ import annotations

import uuid
from dataclasses import dataclass
from pathlib import Path

from horus.errors import SecurityError
from horus.operations.temporary import TemporaryWorkspace
from horus.utils.processes import ProcessEnvironment, run_checked_command


@dataclass(frozen=True, slots=True)
class AnsibleVaultRotationArguments:
    decrypt: list[str]
    rekey: list[str]
    verify: list[str]


# Horus resolves this setting and passes its selected credential explicitly.
# Leaving it set makes Ansible load the same default vault ID a second time.
_ANSIBLE_VAULT_ENV = ProcessEnvironment({}, {"ANSIBLE_VAULT_PASSWORD_FILE"})


def ansible_vault_decrypt(
    path: Path,
    password: str,
    workspace: TemporaryWorkspace,
) -> bytes:
    suffix = uuid.uuid4().hex
    password_file = workspace.create_file(
        f"vault-password-{suffix}", password.encode()
    )
    return ansible_vault_decrypt_with_args(
        path, ["--vault-password-file", str(password_file)], workspace
    )


def ansible_vault_decrypt_with_args(
    path: Path,
    arguments: list[str],
    workspace: TemporaryWorkspace,
) -> bytes:
    """Decrypt using already-prepared Ansible Vault CLI arguments."""
    suffix = uuid.uuid4().hex
    command = ["ansible-vault", "decrypt", *arguments]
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
    arguments: list[str],
    workspace: TemporaryWorkspace,
) -> bytes:
    suffix = uuid.uuid4().hex
    staged = workspace.create_file(f"rekeyed-vault-{suffix}", path.read_bytes())
    command = ["ansible-vault", "rekey", *arguments, str(staged)]
    run_checked_command(command, env=_ANSIBLE_VAULT_ENV)
    return staged.read_bytes()
