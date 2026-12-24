from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from horus.errors import ManifestError, SecurityError
from horus.manifest.models import Manifest


def load_manifest(path: Path) -> Manifest:
    if path.is_symlink() or path.parent.is_symlink():
        raise SecurityError("The manifest and its containing directory must not be symlinks")
    yaml = YAML(typ="safe")
    try:
        with path.open("r", encoding="utf-8") as stream:
            data: Any = yaml.load(stream)
        return Manifest.from_dict(data)
    except (OSError, UnicodeError, ValueError, YAMLError) as error:
        raise ManifestError(f"Cannot read manifest {path}: {error}") from error


def dump_manifest(manifest: Manifest) -> str:
    yaml = YAML()
    yaml.default_flow_style = False
    from io import StringIO

    stream = StringIO()
    yaml.dump(manifest.to_dict(), stream)
    return stream.getvalue()
