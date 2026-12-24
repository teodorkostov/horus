from __future__ import annotations

import os
from pathlib import Path

from horus.errors import HorusError
from horus.manifest import dump_manifest, load_manifest
from horus.manifest.models import EncryptionInfo, FileEntry, Manifest
from horus.operations.ansible_vault import ansible_vault_decrypt, ansible_vault_encrypt
from horus.operations.atomic import atomic_write
from horus.operations.sops import (
    age_validate_recipients,
    sops_decrypt,
    sops_encrypt,
    sops_format_for_path,
)
from horus.operations.temporary import TemporaryWorkspace
from horus.utils.credentials import age_environment


def encrypt_and_register(
    root: Path,
    source_relative: str,
    destination_relative: str,
    *,
    tool: str,
    recipients: tuple[str, ...] = (),
) -> None:
    source_candidate = root / source_relative
    if source_candidate.is_symlink():
        raise HorusError("Plaintext source files must not be symlinks")
    source = source_candidate.resolve(strict=True)
    destination_candidate = root / destination_relative
    if destination_candidate.is_symlink():
        raise HorusError("Encrypted destination must not be a symlink")
    destination = destination_candidate.resolve()
    resolved_root = root.resolve()
    if resolved_root not in source.parents or resolved_root not in destination.parents:
        raise HorusError("Source and destination must remain inside the project directory")
    if destination.exists():
        raise HorusError(f"Encrypted destination already exists: {destination_relative}")
    plaintext = source.read_bytes()
    if tool == "sops" and sops_format_for_path(source) != sops_format_for_path(destination):
        raise HorusError("SOPS source and destination must use the same structured file format")
    manifest_path = resolved_root / "secrets" / "manifest.yaml"
    manifest = load_manifest(manifest_path)
    if any(entry.path == destination_relative for entry in manifest.files):
        raise HorusError(f"Destination is already registered: {destination_relative}")
    with TemporaryWorkspace() as workspace:
        workspace.create_file("encrypt-input", plaintext)
        if tool == "sops":
            selected = age_validate_recipients(recipients)
            age_env = age_environment(root)
            ciphertext = sops_encrypt(plaintext, destination, selected, env=age_env)
            staged = workspace.create_file(
                f"new-sops-ciphertext{destination.suffix or '.yaml'}", ciphertext
            )
            if sops_decrypt(staged, env=age_env) != plaintext:
                raise HorusError("SOPS encryption verification failed; output was not written")
            info = EncryptionInfo(
                tool="sops",
                provider="age",
                format=sops_format_for_path(destination),
                recipients=selected,
            )
        elif tool == "ansible-vault":
            password = os.environ.get("HORUS_ANSIBLE_VAULT_PASSWORD")
            if password is None:
                raise HorusError(
                    "Set HORUS_ANSIBLE_VAULT_PASSWORD to encrypt an Ansible Vault file"
                )
            ciphertext = ansible_vault_encrypt(plaintext, password, workspace)
            staged = workspace.create_file("new-vault-ciphertext", ciphertext)
            if ansible_vault_decrypt(staged, password, workspace) != plaintext:
                raise HorusError(
                    "Ansible Vault encryption verification failed; output was not written"
                )
            info = EncryptionInfo(tool="ansible-vault", format="opaque")
        else:
            raise HorusError(f"Unsupported encryption tool: {tool}")
        updated = Manifest(
            project_id=manifest.project_id,
            files=manifest.files + (FileEntry(path=destination_relative, encryption=info),),
            schema_version=manifest.schema_version,
        )
        original_manifest = manifest_path.read_bytes()
        try:
            atomic_write(destination, ciphertext)
            atomic_write(manifest_path, dump_manifest(updated).encode())
        except BaseException as operation_error:
            rollback_errors: list[str] = []
            try:
                destination.unlink(missing_ok=True)
            except OSError as rollback_error:
                rollback_errors.append(f"{destination}: {rollback_error}")
            try:
                atomic_write(manifest_path, original_manifest)
            except OSError as rollback_error:
                rollback_errors.append(f"{manifest_path}: {rollback_error}")
            if rollback_errors:
                raise HorusError(
                    "Encryption failed and rollback was incomplete: " + "; ".join(rollback_errors)
                ) from operation_error
            raise
