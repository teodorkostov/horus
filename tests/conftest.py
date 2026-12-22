from pathlib import Path

import pytest


@pytest.fixture
def project_root(tmp_path: Path) -> Path:
    (tmp_path / "ansible" / "group_vars").mkdir(parents=True)
    return tmp_path
