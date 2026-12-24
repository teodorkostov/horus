from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from horus.errors import HorusError
from horus.manifest import load_manifest
from horus.manifest.models import EncryptionInfo, FileEntry
from horus.operations.ansible_vault import ansible_vault_decrypt, ansible_vault_rekey
from horus.operations.sops import (
    age_recipient_from_identity,
    age_rotate_sops_file,
    age_validate_recipients,
)
from horus.operations.temporary import TemporaryWorkspace
from horus.operations.transactions import replace_encrypted_file_and_manifest
from horus.utils.credentials import age_environment, ansible_vault_password


def _registered_file(root: Path, relative_path: str) -> tuple[Path, FileEntry]:
    manifest = load_manifest(root / "secrets" / "manifest.yaml")
    entry = next((item for item in manifest.files if item.path == relative_path), None)
    if entry is None:
        raise HorusError(f"File is not registered in the Horus manifest: {relative_path}")
    source_candidate = root / relative_path
    if source_candidate.is_symlink():
        raise HorusError("Encrypted project files must not be symlinks")
    source = source_candidate.resolve(strict=True)
    if root.resolve() not in source.parents:
        raise HorusError("Encrypted file must remain inside the project directory")
    return source, entry


def _rotate_sops_file(
    root: Path,
    source: Path,
    entry: FileEntry,
    recipients: tuple[str, ...] | None,
    new_identity: Path | None,
    workspace: TemporaryWorkspace,
) -> tuple[bytes, FileEntry]:
    if entry.encryption.provider != "age":
        raise HorusError("SOPS identity rotation currently supports age recipients only")
    selected = age_validate_recipients(recipients or entry.encryption.recipients)
    environment = age_environment(root)
    verification_environment: Mapping[str, str | None] = environment
    if new_identity is not None:
        identity_recipient = age_recipient_from_identity(new_identity, root)
        identity_path = new_identity.expanduser().resolve(strict=True)
        if identity_recipient not in selected:
            raise HorusError("The new age identity must be included in the recipient list")
        verification_environment = {
            "SOPS_AGE_KEY": None,
            "SOPS_AGE_KEY_FILE": str(identity_path),
        }
    ciphertext = age_rotate_sops_file(
        source,
        selected,
        workspace,
        env=environment,
        verification_env=verification_environment,
    )
    updated_entry = FileEntry(
        path=entry.path,
        encryption=EncryptionInfo(
            tool="sops",
            provider="age",
            format=entry.encryption.format,
            recipients=selected,
            key_reference=entry.encryption.key_reference,
        ),
        groups=entry.groups,
        tags=entry.tags,
    )
    return ciphertext, updated_entry


def _rotate_ansible_vault_file(
    source: Path,
    entry: FileEntry,
    old_password: str | None,
    new_password: str | None,
    new_vault_id: str | None,
    workspace: TemporaryWorkspace,
) -> tuple[bytes, FileEntry]:
    if old_password is None:
        raise HorusError("An existing Ansible Vault password is required")
    if (new_password is None) == (new_vault_id is None):
        raise HorusError("Ansible Vault rotation requires either --password or --vault-id")
    original_plaintext = ansible_vault_decrypt(source, old_password, workspace)
    ciphertext = ansible_vault_rekey(
        source, old_password, workspace, new_password=new_password, new_vault_id=new_vault_id
    )
    staged = workspace.create_file("ansible-vault-rekeyed-check", ciphertext)
    verified = ansible_vault_decrypt(
        staged, new_password, workspace, vault_id=new_vault_id
    )
    if verified != original_plaintext:
        raise HorusError("Ansible Vault password rotation verification failed")
    return ciphertext, entry


def rotate_one(
    root: Path,
    relative_path: str,
    *,
    recipients: tuple[str, ...] | None = None,
    old_password: str | None = None,
    new_password: str | None = None,
    new_vault_id: str | None = None,
    new_identity: Path | None = None,
) -> None:
    source, entry = _registered_file(root, relative_path)
    with TemporaryWorkspace() as workspace:
        if entry.encryption.tool == "sops":
            ciphertext, updated_entry = _rotate_sops_file(
                root, source, entry, recipients, new_identity, workspace
            )
        elif entry.encryption.tool == "ansible-vault":
            if new_identity is not None:
                raise HorusError("A new age identity can only be used to rotate a SOPS file")
            if (new_password is None) == (new_vault_id is None):
                raise HorusError("Ansible Vault rotation requires either --password or --vault-id")
            old_password = old_password or ansible_vault_password()
            ciphertext, updated_entry = _rotate_ansible_vault_file(
                source, entry, old_password, new_password, new_vault_id, workspace
            )
        else:
            raise HorusError(f"Unsupported encryption tool: {entry.encryption.tool}")
        replace_encrypted_file_and_manifest(root, source, ciphertext, updated_entry)


def rotate_group(
    root: Path,
    group: str,
    *,
    recipients: tuple[str, ...] | None = None,
    old_password: str | None = None,
    new_password: str | None = None,
    new_vault_id: str | None = None,
    new_identity: Path | None = None,
) -> list[tuple[str, str]]:
    manifest = load_manifest(root / "secrets" / "manifest.yaml")
    entries = [entry for entry in manifest.files if group in entry.groups]
    if not entries:
        raise HorusError(f"No manifest files belong to group: {group}")
    has_vault_files = any(entry.encryption.tool == "ansible-vault" for entry in entries)
    if has_vault_files:
        if (new_password is None) == (new_vault_id is None):
            raise HorusError(
                "Ansible Vault group rotation requires either --password or --vault-id"
            )
        old_password = old_password or ansible_vault_password()

    results: list[tuple[str, str]] = []
    for entry in entries:
        try:
            rotate_one(
                root,
                entry.path,
                recipients=recipients,
                old_password=old_password,
                new_password=new_password,
                new_vault_id=new_vault_id,
                new_identity=new_identity,
            )
        except (HorusError, OSError) as error:
            results.append((entry.path, f"FAILED: {error}"))
        else:
            results.append((entry.path, "OK"))
    return results
