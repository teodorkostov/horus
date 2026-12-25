from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from horus.discovery.scanner import build_manifest
from horus.errors import SecurityError
from horus.manifest import compare_manifests, dump_manifest, load_manifest
from horus.operations.atomic import atomic_write
from horus.operations.temporary import TemporaryWorkspace

Approval = bool | Callable[[str], bool]


@dataclass(frozen=True, slots=True)
class ScanResult:
    diff: str
    written: bool


def scan_project(
    root: Path,
    *,
    approval: Approval = False,
    workspace: TemporaryWorkspace | None = None,
) -> ScanResult:
    root = root.resolve(strict=True)
    secrets_dir = root / "secrets"
    manifest_path = secrets_dir / "manifest.yaml"
    if secrets_dir.is_symlink() or manifest_path.is_symlink():
        raise SecurityError("The project's secrets directory and manifest must not be symlinks")

    existing = load_manifest(manifest_path) if manifest_path.exists() else None
    candidate = build_manifest(root, existing)
    diff = compare_manifests(existing, candidate) if existing else None
    rendered_diff = diff.render() if diff else _render_initial_manifest(candidate)
    if diff is not None and diff.is_empty:
        return ScanResult(rendered_diff, False)

    temporary_workspace = workspace or TemporaryWorkspace()
    with temporary_workspace as temporary:
        temporary.create_file("candidate-manifest.yaml", dump_manifest(candidate).encode("utf-8"))
        temporary.create_file("manifest.diff", rendered_diff.encode("utf-8"))
        approved = approval(rendered_diff) if callable(approval) else approval
        if not approved:
            return ScanResult(rendered_diff, False)
        atomic_write(manifest_path, dump_manifest(candidate).encode("utf-8"))
    return ScanResult(rendered_diff, True)


def _render_initial_manifest(candidate) -> str:
    if not candidate.files:
        return "No existing manifest. No encrypted files discovered."
    lines = ["No existing manifest. Discovered encrypted files:"]
    for entry in candidate.files:
        provider = f"/{entry.encryption.provider}" if entry.encryption.provider else ""
        lines.append(f"+ {entry.path} ({entry.encryption.tool}{provider})")
    return "\n".join(lines)
