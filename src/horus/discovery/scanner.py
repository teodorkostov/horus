from __future__ import annotations

import os
from pathlib import Path
from uuid import uuid4

from horus.discovery.detectors import detect_encryption
from horus.manifest.models import FileEntry, Manifest

DEFAULT_EXCLUSIONS = {".git", ".venv", "venv", "__pycache__", "node_modules"}


def scan_files(root: Path, exclusions: set[str] | None = None) -> tuple[FileEntry, ...]:
    excluded = DEFAULT_EXCLUSIONS | (exclusions or set())
    found: list[FileEntry] = []

    for current, directories, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        directories[:] = sorted(
            name for name in directories
            if name not in excluded and not (current_path / name).is_symlink()
        )
        for filename in sorted(filenames):
            path = current_path / filename
            if path.is_symlink() or not path.is_file():
                continue
            relative = path.relative_to(root).as_posix()
            if relative in {"secrets/manifest.yaml", "secrets/metadata.yaml"}:
                continue
            encryption = detect_encryption(path)
            if encryption is not None:
                found.append(FileEntry(path=relative, encryption=encryption))

    return tuple(sorted(found, key=lambda entry: entry.path))


def build_manifest(root: Path, existing: Manifest | None = None) -> Manifest:
    entries = scan_files(root)
    old_entries = {entry.path: entry for entry in existing.files} if existing else {}
    preserved = tuple(
        FileEntry(
            path=entry.path,
            encryption=entry.encryption,
            groups=old_entries[entry.path].groups if entry.path in old_entries else (),
            tags=old_entries[entry.path].tags if entry.path in old_entries else (),
        )
        for entry in entries
    )
    return Manifest(project_id=existing.project_id if existing else str(uuid4()), files=preserved)
