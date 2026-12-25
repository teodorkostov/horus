from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

from horus.errors import ManifestError

SCHEMA_VERSION = 1
SUPPORTED_TOOLS = {"sops", "ansible-vault"}


def validate_relative_path(value: str) -> str:
    if not value or "\\" in value or "\x00" in value:
        raise ManifestError(f"Invalid project-relative path: {value!r}")
    path = PurePosixPath(value)
    if value in {".", ".."} or path.is_absolute() or any(part == ".." for part in path.parts):
        raise ManifestError(f"Path must remain inside the project: {value!r}")
    return path.as_posix()


@dataclass(frozen=True, slots=True)
class EncryptionInfo:
    tool: str
    provider: str | None = None
    format: str | None = None
    recipients: list[str] = field(default_factory=list)
    key_reference: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "recipients", list(self.recipients))

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"tool": self.tool}
        if self.provider:
            result["provider"] = self.provider
        if self.format:
            result["format"] = self.format
        if self.recipients:
            result["recipients"] = list(self.recipients)
        if self.key_reference:
            result["key_reference"] = self.key_reference
        return result

    @classmethod
    def from_dict(cls, value: Any) -> EncryptionInfo:
        if not isinstance(value, dict):
            raise ManifestError("File encryption metadata must be a mapping")
        tool = value.get("tool")
        if not isinstance(tool, str) or tool not in SUPPORTED_TOOLS:
            raise ManifestError(f"Unsupported encryption tool: {tool!r}")
        recipients = value.get("recipients", [])
        if not isinstance(recipients, list) or not all(
            isinstance(item, str) for item in recipients
        ):
            raise ManifestError("Encryption recipients must be a list of strings")
        return cls(
            tool=tool,
            provider=_optional_string(value, "provider"),
            format=_optional_string(value, "format"),
            recipients=list(recipients),
            key_reference=_optional_string(value, "key_reference"),
        )


@dataclass(frozen=True, slots=True)
class FileEntry:
    path: str
    encryption: EncryptionInfo
    groups: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        validate_relative_path(self.path)
        object.__setattr__(self, "groups", list(self.groups))
        object.__setattr__(self, "tags", list(self.tags))

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"path": self.path, "encryption": self.encryption.to_dict()}
        if self.groups:
            result["groups"] = list(self.groups)
        if self.tags:
            result["tags"] = list(self.tags)
        return result

    @classmethod
    def from_dict(cls, value: Any) -> FileEntry:
        if not isinstance(value, dict):
            raise ManifestError("Each manifest file entry must be a mapping")
        path = value.get("path")
        if not isinstance(path, str):
            raise ManifestError("Each manifest file entry requires a string path")
        return cls(
            path=validate_relative_path(path),
            encryption=EncryptionInfo.from_dict(value.get("encryption")),
            groups=_string_list(value.get("groups", []), "groups"),
            tags=_string_list(value.get("tags", []), "tags"),
        )


@dataclass(frozen=True, slots=True)
class Manifest:
    project_id: str
    files: list[FileEntry] = field(default_factory=list)
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "files", list(self.files))
        if self.schema_version != SCHEMA_VERSION:
            raise ManifestError(f"Unsupported manifest schema version: {self.schema_version}")
        paths = [entry.path for entry in self.files]
        if len(paths) != len(set(paths)):
            raise ManifestError("Manifest contains duplicate file paths")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "project": {"id": self.project_id},
            "files": [entry.to_dict() for entry in sorted(self.files, key=lambda item: item.path)],
        }

    @classmethod
    def from_dict(cls, value: Any) -> Manifest:
        if not isinstance(value, dict):
            raise ManifestError("Manifest root must be a mapping")
        version = value.get("schema_version")
        if type(version) is not int or version != SCHEMA_VERSION:
            raise ManifestError(f"Unsupported manifest schema version: {version!r}")
        project = value.get("project")
        if (
            not isinstance(project, dict)
            or not isinstance(project.get("id"), str)
            or not project["id"]
        ):
            raise ManifestError("Manifest requires project.id")
        files = value.get("files", [])
        if not isinstance(files, list):
            raise ManifestError("Manifest files must be a list")
        return cls(
            project_id=project["id"],
            files=[FileEntry.from_dict(item) for item in files],
            schema_version=version,
        )


def _optional_string(value: dict[str, Any], key: str) -> str | None:
    item = value.get(key)
    if item is not None and not isinstance(item, str):
        raise ManifestError(f"{key} must be a string")
    return item


def _string_list(value: Any, name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ManifestError(f"{name} must be a list of strings")
    return list(value)
