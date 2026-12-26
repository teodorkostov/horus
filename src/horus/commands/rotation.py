from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from horus.errors import HorusError
from horus.manifest.models import EncryptionInfo, FileEntry
from horus.operations.ansible_vault import (
    AnsibleVaultRotationArguments,
    ansible_vault_decrypt_with_args,
    ansible_vault_rekey,
)
from horus.operations.sops import (
    age_recipient_from_identity,
    age_rotate_sops_file,
    age_update_sops_recipients,
    age_validate_recipients,
)
from horus.operations.temporary import TemporaryWorkspace
from horus.operations.transactions import replace_encrypted_file_and_manifest
from horus.utils.credentials import age_environment
from horus.utils.processes import ProcessEnvironment


@dataclass(frozen=True, slots=True)
class RotationArtifact:
    ciphertext: bytes
    updated_entry: FileEntry


def _project_file(root: Path, entry: FileEntry) -> Path:
    source_candidate = root / entry.path
    if source_candidate.is_symlink():
        raise HorusError("Encrypted project files must not be symlinks")
    source = source_candidate.resolve(strict=True)
    if root.resolve() not in source.parents:
        raise HorusError("Encrypted file must remain inside the project directory")
    return source


def _updated_sops_entry(entry: FileEntry, recipients: list[str]) -> FileEntry:
    return FileEntry(
        path=entry.path,
        encryption=EncryptionInfo(
            tool="sops",
            provider="age",
            format=entry.encryption.format,
            recipients=recipients,
            key_reference=entry.encryption.key_reference,
        ),
        groups=entry.groups,
        tags=entry.tags,
    )


def _commit_rotation_artifact(
    root: Path, source: Path, artifact: RotationArtifact
) -> None:
    replace_encrypted_file_and_manifest(
        root, source, artifact.ciphertext, artifact.updated_entry
    )


def _rotate_sops_file(
    root: Path,
    source: Path,
    entry: FileEntry,
    recipients: list[str] | None,
    new_identity: Path | None,
    workspace: TemporaryWorkspace,
) -> RotationArtifact:
    if entry.encryption.provider != "age":
        raise HorusError("SOPS identity rotation currently supports age recipients only")
    selected = age_validate_recipients(recipients or entry.encryption.recipients)
    environment = age_environment(root)
    verification_environment = environment
    if new_identity is not None:
        identity_recipient = age_recipient_from_identity(new_identity, root)
        identity_path = new_identity.expanduser().resolve(strict=True)
        if identity_recipient not in selected:
            raise HorusError("The new age identity must be included in the recipient list")
        verification_environment = ProcessEnvironment(
            {"SOPS_AGE_KEY_FILE": str(identity_path)}, {"SOPS_AGE_KEY"}
        )
    ciphertext = age_rotate_sops_file(
        source,
        selected,
        workspace,
        env=environment,
        verification_env=verification_environment,
    )
    return RotationArtifact(ciphertext, _updated_sops_entry(entry, selected))


def _rotate_ansible_vault_file(
    source: Path,
    entry: FileEntry,
    rotation_arguments: AnsibleVaultRotationArguments,
    workspace: TemporaryWorkspace,
) -> RotationArtifact:
    original_plaintext = ansible_vault_decrypt_with_args(source, rotation_arguments.decrypt, workspace)
    ciphertext = ansible_vault_rekey(source, rotation_arguments.rekey, workspace)
    staged = workspace.create_file("ansible-vault-rekeyed-check", ciphertext)
    verified = ansible_vault_decrypt_with_args(staged, rotation_arguments.verify, workspace)
    if verified != original_plaintext:
        raise HorusError("Ansible Vault password rotation verification failed")
    return RotationArtifact(ciphertext, entry)


def rotate_one(
    root: Path,
    entry: FileEntry,
    *,
    recipients: list[str] | None = None,
    new_identity: Path | None = None,
    ansible_vault_arguments: AnsibleVaultRotationArguments | None = None,
) -> None:
    source = _project_file(root, entry)
    arguments = ansible_vault_arguments or AnsibleVaultRotationArguments([], [], [])
    with TemporaryWorkspace() as workspace:
        if entry.encryption.tool == "sops":
            artifact = _rotate_sops_file(
                root, source, entry, recipients, new_identity, workspace
            )
        elif entry.encryption.tool == "ansible-vault":
            artifact = _rotate_ansible_vault_file(
                source,
                entry,
                arguments,
                workspace,
            )
        else:
            raise HorusError(f"Unsupported encryption tool: {entry.encryption.tool}")
        _commit_rotation_artifact(root, source, artifact)


def change_sops_identity(
    root: Path,
    entry: FileEntry,
    recipients: list[str],
    *,
    decryption_identity: Path | None = None,
) -> None:
    if entry.encryption.tool != "sops" or entry.encryption.provider != "age":
        raise HorusError("Age identities can only be changed on SOPS age files")
    selected = age_validate_recipients(recipients)
    source = _project_file(root, entry)
    if decryption_identity is None:
        environment = age_environment(root)
    else:
        identity_file = decryption_identity.expanduser().resolve(strict=True)
        environment = ProcessEnvironment(
            {"SOPS_AGE_KEY_FILE": str(identity_file)}, {"SOPS_AGE_KEY"}
        )
    with TemporaryWorkspace() as workspace:
        ciphertext = age_update_sops_recipients(
            source, selected, workspace, env=environment
        )
        artifact = RotationArtifact(ciphertext, _updated_sops_entry(entry, selected))
        _commit_rotation_artifact(root, source, artifact)


def rotate_group(
    root: Path,
    entries: list[FileEntry],
    *,
    recipients: list[str] | None = None,
    new_identity: Path | None = None,
    ansible_vault_arguments: AnsibleVaultRotationArguments | None = None,
) -> None:
    arguments = ansible_vault_arguments or AnsibleVaultRotationArguments([], [], [])
    for entry in entries:
        is_sops = entry.encryption.tool == "sops"
        rotate_one(
            root,
            entry,
            recipients=recipients if is_sops else None,
            new_identity=new_identity if is_sops else None,
            ansible_vault_arguments=arguments,
        )
