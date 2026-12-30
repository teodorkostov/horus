from __future__ import annotations

import pytest

from scripts.check_release_version import (
    ReleaseValidationError,
    decide_release,
    validate_current_metadata,
)


def test_validate_current_metadata_accepts_matching_versions() -> None:
    pyproject = '[project]\nname = "horus-secrets"\nversion = "0.7.2"\n'
    module = '__version__ = "0.7.2"\n'

    assert validate_current_metadata(pyproject, module) == "0.7.2"


def test_validate_current_metadata_rejects_version_mismatch() -> None:
    pyproject = '[project]\nname = "horus-secrets"\nversion = "0.7.3"\n'
    module = '__version__ = "0.7.2"\n'

    with pytest.raises(ReleaseValidationError, match="Version mismatch"):
        validate_current_metadata(pyproject, module)


def test_decide_release_skips_unchanged_version() -> None:
    decision = decide_release("0.7.2", "0.7.2", changelog_text="# Changelog\n")

    assert decision.release is False
    assert decision.reason == "version unchanged"


def test_decide_release_accepts_increased_version_with_changelog() -> None:
    decision = decide_release(
        "0.7.2",
        "0.8.0",
        changelog_text="# Changelog\n\n## 0.8.0\n\n- Release.\n",
    )

    assert decision.release is True
    assert decision.tag == "v0.8.0"


def test_decide_release_rejects_decreased_version() -> None:
    with pytest.raises(ReleaseValidationError, match="must increase"):
        decide_release("0.7.2", "0.7.1", changelog_text="# Changelog\n")


def test_decide_release_rejects_missing_changelog_heading() -> None:
    with pytest.raises(ReleaseValidationError, match="CHANGELOG.md"):
        decide_release("0.7.2", "0.7.3", changelog_text="# Changelog\n")


@pytest.mark.parametrize("version", ["0.7.3rc1", "0.7.3.dev1", "0.7.3+local"])
def test_decide_release_rejects_non_stable_version(version: str) -> None:
    with pytest.raises(ReleaseValidationError, match="stable public release"):
        decide_release("0.7.2", version, changelog_text="# Changelog\n")


def test_decide_release_rejects_empty_changelog_section() -> None:
    changelog = "# Changelog\n\n## 0.7.3\n\n## 0.7.2\n\n- Previous release.\n"

    with pytest.raises(ReleaseValidationError, match="must not be empty"):
        decide_release("0.7.2", "0.7.3", changelog_text=changelog)
