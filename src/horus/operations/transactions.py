from __future__ import annotations

from pathlib import Path

from horus.errors import HorusError
from horus.manifest import dump_manifest, load_manifest
from horus.manifest.models import FileEntry
from horus.operations.atomic import atomic_write


def replace_encrypted_file_and_manifest(
    project_root: Path,
    source: Path,
    ciphertext: bytes,
    updated_entry: FileEntry,
) -> None:
    manifest_path = project_root / "secrets" / "manifest.yaml"
    manifest = load_manifest(manifest_path)
    original_ciphertext = source.read_bytes()
    original_manifest = manifest_path.read_bytes()
    old_entries = {entry.path: entry for entry in manifest.files}
    if updated_entry.path not in old_entries:
        raise HorusError(f"File is not registered in the manifest: {updated_entry.path}")
    old_entries[updated_entry.path] = updated_entry
    updated_manifest = type(manifest)(
        project_id=manifest.project_id,
        files=tuple(old_entries.values()),
        schema_version=manifest.schema_version,
    )
    try:
        atomic_write(source, ciphertext)
        atomic_write(manifest_path, dump_manifest(updated_manifest).encode())
    except BaseException as operation_error:
        rollback_errors: list[str] = []
        for path, content in ((source, original_ciphertext), (manifest_path, original_manifest)):
            try:
                atomic_write(path, content)
            except BaseException as rollback_error:
                rollback_errors.append(f"{path}: {rollback_error}")
        if rollback_errors:
            raise HorusError(
                "Operation failed and rollback was incomplete: " + "; ".join(rollback_errors)
            ) from operation_error
        raise
