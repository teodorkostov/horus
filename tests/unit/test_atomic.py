from pathlib import Path
import stat

from horus.operations.atomic import atomic_write


def test_atomic_write_creates_verified_file(tmp_path: Path) -> None:
    destination = tmp_path / "secrets" / "manifest.yaml"
    atomic_write(destination, b"schema_version: 1\n")
    assert destination.read_bytes() == b"schema_version: 1\n"
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    assert list(destination.parent.glob("*.tmp")) == []
