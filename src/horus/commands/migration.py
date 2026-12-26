from __future__ import annotations

import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from horus.errors import HorusError
from horus.manifest import dump_manifest, load_manifest
from horus.manifest.models import EncryptionInfo, FileEntry, Manifest, validate_relative_path
from horus.operations.ansible_vault import ansible_vault_decrypt
from horus.operations.atomic import atomic_write
from horus.operations.sops import (
    age_recipient_from_environment,
    age_recipient_from_identity,
    age_validate_recipients,
    sops_decrypt,
    sops_encrypt,
    sops_format_for_path,
    sops_plaintext_matches,
)
from horus.operations.temporary import TemporaryWorkspace
from horus.utils.credentials import age_environment
from horus.utils.processes import ProcessEnvironment


@dataclass(frozen=True, slots=True)
class VaultMigrationPlan:
    project_root: Path
    source_path: Path
    source_relative: str
    destination_path: Path
    destination_relative: str
    manifest_path: Path
    manifest: Manifest
    manifest_bytes: bytes
    source_ciphertext: bytes
    source_mode: int
    file_format: str
    destination_ciphertext: bytes | None
    destination_entry: FileEntry | None


@dataclass(frozen=True, slots=True)
class SopsRecipientConfiguration:
    recipients: list[str]
    encryption_environment: ProcessEnvironment
    verification_environment: ProcessEnvironment


def _project_path(root: Path, relative_path: str, *, must_exist: bool) -> Path:
    candidate = root.joinpath(*PurePosixPath(relative_path).parts)
    current = root
    for part in PurePosixPath(relative_path).parts[:-1]:
        current = current / part
        if current.is_symlink():
            raise HorusError("Encrypted project paths must not contain symlinked directories")
    if candidate.is_symlink():
        raise HorusError("Encrypted project files must not be symlinks")
    resolved = candidate.resolve(strict=must_exist)
    if resolved == root or root not in resolved.parents:
        raise HorusError("Encrypted file must remain inside the project directory")
    return resolved


def _default_destination(source_relative: str) -> str:
    source = PurePosixPath(source_relative)
    if source.suffix.lower() not in {".yaml", ".yml", ".json", ".env", ".dotenv"}:
        raise HorusError(
            "Cannot infer the SOPS output format; specify --output with a supported extension"
        )
    return (source.parent / f"{source.stem}.sops{source.suffix}").as_posix()


def prepare_vault_migration(
    root: Path,
    source_relative: str,
    destination_relative: str | None = None,
    *,
    allow_existing_destination: bool = False,
) -> VaultMigrationPlan:
    project_root = root.resolve(strict=True)
    if not project_root.is_dir():
        raise HorusError(f"Project root does not exist: {project_root}")

    source_relative = validate_relative_path(source_relative)
    selected_destination = validate_relative_path(
        _default_destination(source_relative)
        if destination_relative is None
        else destination_relative
    )
    if selected_destination == source_relative:
        raise HorusError("SOPS output must be different from the Ansible Vault source")

    manifest_path = project_root / "secrets" / "manifest.yaml"
    manifest = load_manifest(manifest_path)
    entry = next((item for item in manifest.files if item.path == source_relative), None)
    if entry is None:
        raise HorusError(f"File is not registered in the Horus manifest: {source_relative}")
    if entry.encryption.tool != "ansible-vault":
        raise HorusError("Only whole-file Ansible Vault entries can be migrated to SOPS")

    source = _project_path(project_root, source_relative, must_exist=True)
    if not source.is_file():
        raise HorusError("Ansible Vault source must be a regular file")
    destination = _project_path(project_root, selected_destination, must_exist=False)
    destination_entry = next(
        (item for item in manifest.files if item.path == selected_destination), None
    )
    destination_ciphertext = None
    if destination.exists():
        if not allow_existing_destination:
            raise HorusError(f"SOPS destination already exists: {selected_destination}")
        if (
            destination_entry is None
            or destination_entry.encryption.tool != "sops"
            or destination_entry.encryption.provider != "age"
        ):
            raise HorusError(
                "An existing SOPS destination must be registered as a SOPS age file"
            )
        if not destination.is_file():
            raise HorusError("SOPS destination must be a regular file")
        destination_ciphertext = destination.read_bytes()
    elif destination_entry is not None:
        raise HorusError("SOPS destination is registered in the manifest but is missing")

    file_format = sops_format_for_path(destination)
    if (
        destination_entry is not None
        and destination_entry.encryption.format not in {None, file_format}
    ):
        raise HorusError("Existing SOPS destination format does not match its file extension")
    return VaultMigrationPlan(
        project_root=project_root,
        source_path=source,
        source_relative=source_relative,
        destination_path=destination,
        destination_relative=selected_destination,
        manifest_path=manifest_path,
        manifest=manifest,
        manifest_bytes=manifest_path.read_bytes(),
        source_ciphertext=source.read_bytes(),
        source_mode=stat.S_IMODE(source.stat().st_mode),
        file_format=file_format,
        destination_ciphertext=destination_ciphertext,
        destination_entry=destination_entry,
    )


def prepare_sops_recipient_configuration(
    root: Path,
    recipient_files: list[Path],
) -> SopsRecipientConfiguration:
    if recipient_files:
        recipients = age_validate_recipients(
            [age_recipient_from_identity(identity, root) for identity in recipient_files]
        )
        verification_identity = recipient_files[0].expanduser().resolve(strict=True)
        return SopsRecipientConfiguration(
            recipients,
            ProcessEnvironment({}, {"SOPS_AGE_KEY", "SOPS_AGE_KEY_FILE"}),
            ProcessEnvironment(
                {"SOPS_AGE_KEY_FILE": str(verification_identity)}, {"SOPS_AGE_KEY"}
            ),
        )

    environment = age_environment(root)
    recipient = age_recipient_from_environment(root)
    recipients = age_validate_recipients([recipient] if recipient else [])
    return SopsRecipientConfiguration(recipients, environment, environment)


def _commit_vault_migration(
    plan: VaultMigrationPlan,
    ciphertext: bytes,
    recipients: list[str],
    *,
    remove_source: bool,
) -> None:
    current_source = _project_path(
        plan.project_root, plan.source_relative, must_exist=True
    )
    if (
        current_source != plan.source_path
        or current_source.read_bytes() != plan.source_ciphertext
    ):
        raise HorusError("Ansible Vault source changed during migration; no files were updated")
    if plan.manifest_path.is_symlink() or plan.manifest_path.parent.is_symlink():
        raise HorusError("The Horus manifest and its containing directory must not be symlinks")
    if plan.manifest_path.read_bytes() != plan.manifest_bytes:
        raise HorusError("Horus manifest changed during migration; no files were updated")
    if plan.destination_ciphertext is None:
        current_destination = _project_path(
            plan.project_root, plan.destination_relative, must_exist=False
        )
        if current_destination.exists():
            raise HorusError(f"SOPS destination already exists: {plan.destination_relative}")
    else:
        current_destination = _project_path(
            plan.project_root, plan.destination_relative, must_exist=True
        )
        if (
            current_destination != plan.destination_path
            or not current_destination.is_file()
            or current_destination.read_bytes() != plan.destination_ciphertext
        ):
            raise HorusError(
                "Existing SOPS destination changed during migration; no files were updated"
            )

    source_entry = next(
        item for item in plan.manifest.files if item.path == plan.source_relative
    )
    sops_entry = FileEntry(
        path=plan.destination_relative,
        encryption=(
            plan.destination_entry.encryption
            if plan.destination_entry is not None
            else EncryptionInfo(
                tool="sops",
                provider="age",
                format=plan.file_format,
                recipients=recipients,
            )
        ),
        groups=source_entry.groups,
        tags=source_entry.tags,
    )
    files = [
        sops_entry if item.path == plan.destination_relative else item
        for item in plan.manifest.files
        if not (remove_source and item.path == plan.source_relative)
    ]
    if plan.destination_entry is None:
        files.append(sops_entry)
    updated_manifest = Manifest(
        project_id=plan.manifest.project_id,
        files=files,
        schema_version=plan.manifest.schema_version,
    )

    destination_written = False
    source_removed = False
    try:
        if plan.destination_ciphertext is None:
            destination_written = True
            atomic_write(plan.destination_path, ciphertext)
        if remove_source:
            plan.source_path.unlink()
            source_removed = True
        atomic_write(plan.manifest_path, dump_manifest(updated_manifest).encode())
    except BaseException as operation_error:
        rollback_errors: list[str] = []
        if source_removed:
            try:
                atomic_write(
                    plan.source_path,
                    plan.source_ciphertext,
                    mode=plan.source_mode,
                )
            except OSError as rollback_error:
                rollback_errors.append(f"{plan.source_path}: {rollback_error}")
        if destination_written:
            try:
                plan.destination_path.unlink(missing_ok=True)
            except OSError as rollback_error:
                rollback_errors.append(f"{plan.destination_path}: {rollback_error}")
        try:
            atomic_write(plan.manifest_path, plan.manifest_bytes)
        except OSError as rollback_error:
            rollback_errors.append(f"{plan.manifest_path}: {rollback_error}")
        if rollback_errors:
            raise HorusError(
                "Vault migration failed and rollback was incomplete: " + "; ".join(rollback_errors)
            ) from operation_error
        raise


def migrate_vault_to_sops(
    plan: VaultMigrationPlan,
    vault_password: str,
    *,
    recipient_configuration: SopsRecipientConfiguration,
    remove_source: bool = False,
    confirm_source_removal: Callable[[], bool] | None = None,
) -> bool:
    configuration = recipient_configuration
    with TemporaryWorkspace() as workspace:
        plaintext = ansible_vault_decrypt(plan.source_path, vault_password, workspace)
        if plan.destination_ciphertext is None:
            ciphertext = sops_encrypt(
                plaintext,
                plan.destination_path,
                configuration.recipients,
                env=configuration.encryption_environment,
            )
        else:
            ciphertext = plan.destination_ciphertext
        staged = workspace.create_file(
            f"vault-migration{plan.destination_path.suffix or '.yaml'}", ciphertext
        )
        verified = sops_decrypt(staged, env=configuration.verification_environment)
        if not sops_plaintext_matches(plaintext, verified, plan.file_format):
            raise HorusError("Vault-to-SOPS content verification failed; output was not written")

    remove_verified_source = False
    if remove_source:
        if confirm_source_removal is None:
            raise HorusError("Source removal requires explicit confirmation")
        remove_verified_source = confirm_source_removal()

    _commit_vault_migration(
        plan,
        ciphertext,
        configuration.recipients,
        remove_source=remove_verified_source,
    )
    return remove_verified_source
