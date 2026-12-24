from datetime import UTC, datetime
from io import StringIO
from pathlib import Path
from uuid import uuid4

from ruamel.yaml import YAML

from horus import __version__
from horus.errors import SecurityError
from horus.manifest import Manifest, dump_manifest
from horus.operations.atomic import atomic_write


def initialize_project(root: Path) -> None:
    secrets_dir = root / "secrets"
    manifest_path = secrets_dir / "manifest.yaml"
    if secrets_dir.is_symlink() or manifest_path.is_symlink():
        raise SecurityError("The project's secrets directory and manifest must not be symlinks")
    if manifest_path.exists():
        raise FileExistsError(f"Horus project already initialized: {manifest_path}")

    manifest = Manifest(project_id=str(uuid4()))
    metadata_path = secrets_dir / "metadata.yaml"
    if metadata_path.is_symlink():
        raise SecurityError("The project metadata file must not be a symlink")
    if metadata_path.exists():
        raise FileExistsError(f"Horus metadata already exists: {metadata_path}")

    metadata = {
        "horus_version": __version__,
        "created_at": datetime.now(UTC).isoformat(),
        "manifest_schema_version": 1,
    }
    yaml = YAML()
    output = StringIO()
    yaml.dump(metadata, output)
    atomic_write(metadata_path, output.getvalue().encode("utf-8"))
    atomic_write(manifest_path, dump_manifest(manifest).encode("utf-8"))
