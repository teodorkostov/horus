from __future__ import annotations

import os
from pathlib import Path

from horus.errors import HorusError
from horus.manifest import load_manifest
from horus.manifest.models import FileEntry
from horus.operations.ansible_vault import ansible_vault_decrypt, ansible_vault_encrypt
from horus.operations.secrets import generate_secret, update_structured_secret
from horus.operations.sops import sops_decrypt, sops_encrypt
from horus.operations.temporary import TemporaryWorkspace
from horus.operations.transactions import replace_encrypted_file_and_manifest
from horus.utils.credentials import age_environment


def _entry_for(root: Path, relative_path: str) -> FileEntry:
    manifest = load_manifest(root / "secrets" / "manifest.yaml")
    for entry in manifest.files:
        if entry.path == relative_path:
            return entry
    raise HorusError(f"File is not registered in the Horus manifest: {relative_path}")


def set_secret(root: Path, relative_path: str, secret_path: str, value: str) -> None:
    source_candidate = root / relative_path
    if source_candidate.is_symlink():
        raise HorusError("Encrypted project files must not be symlinks")
    source = source_candidate.resolve(strict=True)
    if root.resolve() not in source.parents:
        raise HorusError("Secret file must remain inside the project directory")
    entry = _entry_for(root, relative_path)
    password = os.environ.get("HORUS_ANSIBLE_VAULT_PASSWORD")
    with TemporaryWorkspace() as workspace:
        if entry.encryption.tool == "sops":
            if entry.encryption.provider != "age":
                raise HorusError(
                    "Secret editing currently supports SOPS files encrypted with age only"
                )
            if entry.encryption.format == "dotenv":
                raise HorusError(
                    "Individual secret editing for SOPS dotenv files is not supported yet"
                )
            environment = age_environment(root)
            plaintext = sops_decrypt(source, env=environment)
            recipients = entry.encryption.recipients
            if not recipients:
                raise HorusError(f"Manifest has no age recipients for {entry.path}")
            file_format = entry.encryption.format or (
                "json" if source.suffix.lower() == ".json" else "yaml"
            )
            updated = update_structured_secret(
                plaintext, file_format, secret_path, value, workspace
            )
            ciphertext = sops_encrypt(updated, source, recipients, env=environment)
            staged = workspace.create_file(
                f"secret-ciphertext-check{source.suffix or '.yaml'}", ciphertext
            )
            if sops_decrypt(staged, env=environment) != updated:
                raise HorusError("SOPS secret update verification failed")
        elif entry.encryption.tool == "ansible-vault":
            if password is None:
                raise HorusError("Ansible Vault password is required")
            plaintext = ansible_vault_decrypt(source, password, workspace)
            file_format = entry.encryption.format
            if file_format is None or file_format == "opaque":
                file_format = "json" if source.suffix.lower() == ".json" else "yaml"
            updated = update_structured_secret(
                plaintext, file_format, secret_path, value, workspace
            )
            ciphertext = ansible_vault_encrypt(updated, password, workspace)
            staged = workspace.create_file("secret-vault-ciphertext-check", ciphertext)
            if ansible_vault_decrypt(staged, password, workspace) != updated:
                raise HorusError("Ansible Vault secret update verification failed")
        else:
            raise HorusError(f"Unsupported encryption tool: {entry.encryption.tool}")
        replace_encrypted_file_and_manifest(root, source, ciphertext, entry)


def roll_secret(root: Path, relative_path: str, secret_path: str, kind: str, length: int) -> str:
    value = generate_secret(kind, length)
    set_secret(root, relative_path, secret_path, value)
    return value
