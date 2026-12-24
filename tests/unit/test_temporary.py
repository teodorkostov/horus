from pathlib import Path
import stat

import pytest

from horus.errors import SecurityError
from horus.operations.temporary import TemporaryWorkspace


def test_workspace_creates_restricted_files_and_cleans_up(tmp_path: Path) -> None:
    workspace_path: Path
    with TemporaryWorkspace(tmp_path, require_tmpfs=False) as workspace:
        workspace_path = workspace.path  # type: ignore[assignment]
        secret = workspace.create_file("candidate", b"not-a-secret")
        assert stat.S_IMODE(workspace_path.stat().st_mode) == 0o700
        assert stat.S_IMODE(secret.stat().st_mode) == 0o600
        assert secret.read_bytes() == b"not-a-secret"
    assert not workspace_path.exists()


def test_workspace_rejects_nested_filename(tmp_path: Path) -> None:
    with TemporaryWorkspace(tmp_path, require_tmpfs=False) as workspace:
        with pytest.raises(SecurityError):
            workspace.create_file("../escape", b"x")


def test_production_workspace_requires_tmpfs(tmp_path: Path) -> None:
    with pytest.raises(SecurityError, match="not backed by tmpfs"):
        with TemporaryWorkspace(tmp_path, require_tmpfs=True):
            pass


def test_workspace_restores_signal_handlers(tmp_path: Path) -> None:
    import signal

    before_int = signal.getsignal(signal.SIGINT)
    before_term = signal.getsignal(signal.SIGTERM)
    with TemporaryWorkspace(tmp_path, require_tmpfs=False):
        assert signal.getsignal(signal.SIGTERM) != before_term
    assert signal.getsignal(signal.SIGINT) == before_int
    assert signal.getsignal(signal.SIGTERM) == before_term


def test_workspace_rejects_reentering_same_instance(tmp_path: Path) -> None:
    workspace = TemporaryWorkspace(tmp_path, require_tmpfs=False)
    with workspace:
        with pytest.raises(SecurityError, match="already active"):
            workspace.__enter__()
