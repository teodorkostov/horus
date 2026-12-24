from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from horus.errors import HorusError
from horus.manifest.models import FileEntry
from horus.operations.encryption import (
    decrypt_ansible_vault,
    decrypt_sops,
    encrypt_ansible_vault,
    encrypt_sops,
    rekey_ansible_vault,
    validate_recipients,
)
from horus.operations.temporary import TemporaryWorkspace


def rotate_file(
    path: Path,
    entry: FileEntry,
    workspace: TemporaryWorkspace,
    *,
    new_recipients: tuple[str, ...] | None = None,
    old_password: str | None = None,
    new_password: str | None = None,
    age_env: Mapping[str, str | None] | None = None,
) -> tuple[bytes, FileEntry]:
    if entry.encryption.tool == "ansible-vault":
        if old_password is None or new_password is None:
            raise HorusError("Old and new Ansible Vault passwords are required")
        original_plaintext = decrypt_ansible_vault(path, old_password, workspace)
        ciphertext = rekey_ansible_vault(path, old_password, new_password, workspace)
        staged = workspace.create_file("ansible-vault-rekeyed-check", ciphertext)
        verified = decrypt_ansible_vault(staged, new_password, workspace)
        if verified != original_plaintext:
            raise HorusError("Ansible Vault password rotation verification failed")
        return ciphertext, entry

    if entry.encryption.tool != "sops":
        raise HorusError(f"Unsupported encryption tool: {entry.encryption.tool}")
    if entry.encryption.provider != "age":
        raise HorusError("SOPS identity rotation currently supports age recipients only")
    recipients = validate_recipients(new_recipients or entry.encryption.recipients)
    plaintext = decrypt_sops(path, env=age_env)
    workspace.create_file("rotation-plaintext", plaintext)
    ciphertext = encrypt_sops(plaintext, path, recipients, env=age_env)
    staged = workspace.create_file(f"sops-rotated-ciphertext{path.suffix or '.yaml'}", ciphertext)
    verification_env = age_env
    if new_recipients and age_env and age_env.get("HORUS_NEW_SOPS_AGE_KEY_FILE"):
        verification_env = dict(age_env)
        verification_env["SOPS_AGE_KEY"] = None
        verification_env["SOPS_AGE_KEY_FILE"] = verification_env.pop("HORUS_NEW_SOPS_AGE_KEY_FILE")
    verified = decrypt_sops(staged, env=verification_env)
    if verified != plaintext:
        raise HorusError("SOPS identity rotation verification failed")
    updated_entry = FileEntry(
        path=entry.path,
        encryption=type(entry.encryption)(
            tool="sops",
            provider="age",
            format=entry.encryption.format,
            recipients=recipients,
            key_reference=entry.encryption.key_reference,
        ),
        groups=entry.groups,
        tags=entry.tags,
    )
    return ciphertext, updated_entry
