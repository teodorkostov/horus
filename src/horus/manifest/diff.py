from dataclasses import dataclass

from horus.manifest.models import FileEntry, Manifest


@dataclass(frozen=True, slots=True)
class ChangedFile:
    previous: FileEntry
    current: FileEntry


@dataclass(frozen=True, slots=True)
class ManifestDiff:
    added: list[FileEntry]
    removed: list[FileEntry]
    changed: list[ChangedFile]

    @property
    def is_empty(self) -> bool:
        return not (self.added or self.removed or self.changed)

    def render(self) -> str:
        lines: list[str] = []
        for entry in self.added:
            lines.append(f"+ {entry.path} ({_description(entry)})")
        for entry in self.removed:
            lines.append(f"- {entry.path} ({_description(entry)})")
        for change in self.changed:
            lines.append(
                f"~ {change.previous.path}: {_description(change.previous)} -> "
                f"{_description(change.current)}"
            )
        return "\n".join(lines) if lines else "No manifest changes."


def compare_manifests(old: Manifest, new: Manifest) -> ManifestDiff:
    old_files = {entry.path: entry for entry in old.files}
    new_files = {entry.path: entry for entry in new.files}
    added = [new_files[path] for path in sorted(new_files.keys() - old_files.keys())]
    removed = [old_files[path] for path in sorted(old_files.keys() - new_files.keys())]
    changed = [
        ChangedFile(old_files[path], new_files[path])
        for path in sorted(old_files.keys() & new_files.keys())
        if old_files[path] != new_files[path]
    ]
    return ManifestDiff(added, removed, changed)


def _description(entry: FileEntry) -> str:
    provider = f"/{entry.encryption.provider}" if entry.encryption.provider else ""
    return f"{entry.encryption.tool}{provider}"
