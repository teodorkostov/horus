from __future__ import annotations

from pathlib import Path

from horus.commands.rotation import change_sops_identity
from horus.errors import HorusError
from horus.manifest import load_manifest
from horus.operations.sops import age_recipient_from_identity


def _change_identity(root: Path, relative_path: str, identity_path: Path, action: str) -> str:
    manifest = load_manifest(root / "secrets" / "manifest.yaml")
    entry = next((item for item in manifest.files if item.path == relative_path), None)
    if entry is None:
        raise HorusError(f"File is not registered in the Horus manifest: {relative_path}")
    if entry.encryption.tool != "sops" or entry.encryption.provider != "age":
        raise HorusError("Age identities can only be added to or removed from SOPS age files")

    recipient = age_recipient_from_identity(identity_path, root)
    recipients = entry.encryption.recipients
    if action == "add":
        if recipient in recipients:
            raise HorusError(
                f"Age recipient is already registered for {relative_path}: {recipient}"
            )
        updated_recipients = [*recipients, recipient]
    elif action == "remove":
        if recipient not in recipients:
            raise HorusError(f"Age recipient is not registered for {relative_path}: {recipient}")
        updated_recipients = [item for item in recipients if item != recipient]
        if not updated_recipients:
            raise HorusError("Cannot remove the last age recipient from a SOPS file")
    else:
        raise HorusError(f"Unsupported age identity action: {action}")

    if action == "remove":
        change_sops_identity(
            root, entry, updated_recipients, decryption_identity=identity_path
        )
    else:
        change_sops_identity(root, entry, updated_recipients)
    return recipient


def add_identity(root: Path, relative_path: str, identity_path: Path) -> str:
    return _change_identity(root, relative_path, identity_path, "add")


def remove_identity(root: Path, relative_path: str, identity_path: Path) -> str:
    return _change_identity(root, relative_path, identity_path, "remove")
