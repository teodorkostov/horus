from __future__ import annotations

import argparse
import ast
import os
import re
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

from packaging.version import InvalidVersion, Version


class ReleaseValidationError(ValueError):
    """Raised when release metadata is inconsistent or unsafe to publish."""


@dataclass(frozen=True)
class ReleaseDecision:
    release: bool
    version: str
    tag: str
    reason: str


def _project_version(pyproject_text: str) -> str:
    try:
        project = tomllib.loads(pyproject_text)["project"]
        value = project["version"]
    except (KeyError, TypeError, tomllib.TOMLDecodeError) as error:
        raise ReleaseValidationError("pyproject.toml must define project.version") from error
    if not isinstance(value, str):
        raise ReleaseValidationError("project.version must be a string")
    return value


def _module_version(module_text: str) -> str:
    try:
        tree = ast.parse(module_text)
    except SyntaxError as error:
        raise ReleaseValidationError("src/horus/__init__.py is not valid Python") from error

    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets = node.targets
            value = node.value
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
            value = node.value
        else:
            continue
        if any(isinstance(target, ast.Name) and target.id == "__version__" for target in targets):
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                return value.value
            break
    raise ReleaseValidationError("src/horus/__init__.py must define a string __version__")


def _stable_version(value: str, *, field: str) -> Version:
    try:
        version = Version(value)
    except InvalidVersion as error:
        message = f"{field} is not a valid PEP 440 version: {value!r}"
        raise ReleaseValidationError(message) from error
    if str(version) != value:
        raise ReleaseValidationError(f"{field} must use its canonical PEP 440 form: {version}")
    if version.is_prerelease or version.is_devrelease or version.is_postrelease or version.local:
        raise ReleaseValidationError(
            f"{field} must be a stable public release version, not {value!r}"
        )
    return version


def validate_current_metadata(pyproject_text: str, module_text: str) -> str:
    project_version = _project_version(pyproject_text)
    module_version = _module_version(module_text)
    if module_version != project_version:
        raise ReleaseValidationError(
            "Version mismatch: pyproject.toml declares "
            f"{project_version}, but src/horus/__init__.py declares {module_version}"
        )
    _stable_version(project_version, field="project.version")
    return project_version


def _changelog_section(changelog_text: str, version: str) -> str | None:
    lines = changelog_text.splitlines()
    heading = f"## {version}"
    try:
        start = lines.index(heading) + 1
    except ValueError:
        return None
    end = next(
        (index for index in range(start, len(lines)) if lines[index].startswith("## ")),
        len(lines),
    )
    return "\n".join(lines[start:end]).strip()


def decide_release(
    previous_version: str,
    current_version: str,
    *,
    changelog_text: str,
) -> ReleaseDecision:
    try:
        previous = Version(previous_version)
    except InvalidVersion as error:
        raise ReleaseValidationError(
            f"Previous project version is not a valid PEP 440 version: {previous_version!r}"
        ) from error
    current = _stable_version(current_version, field="project.version")

    if current == previous:
        return ReleaseDecision(False, current_version, f"v{current_version}", "version unchanged")
    if current < previous:
        raise ReleaseValidationError(
            f"Version must increase: previous version is {previous_version}, "
            f"current version is {current_version}"
        )
    changelog_section = _changelog_section(changelog_text, current_version)
    if changelog_section is None:
        raise ReleaseValidationError(
            f"CHANGELOG.md must contain a '## {current_version}' section before release"
        )
    if not changelog_section:
        raise ReleaseValidationError(
            f"CHANGELOG.md section '## {current_version}' must not be empty"
        )
    return ReleaseDecision(True, current_version, f"v{current_version}", "version increased")


def _git_text(revision: str, path: str) -> str:
    result = subprocess.run(
        ["git", "show", f"{revision}:{path}"],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if result.returncode != 0:
        raise ReleaseValidationError(f"Cannot read {path} from Git revision {revision}")
    return result.stdout


def _existing_tag_commit(tag: str) -> str | None:
    result = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}"],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if result.returncode != 0:
        return None
    return result.stdout.strip()


def _write_github_output(path: str | None, decision: ReleaseDecision) -> None:
    if path is None:
        return
    with Path(path).open("a", encoding="utf-8") as output:
        output.write(f"release={'true' if decision.release else 'false'}\n")
        output.write(f"version={decision.version}\n")
        output.write(f"tag={decision.tag}\n")


def check_release(base_ref: str, head_ref: str) -> ReleaseDecision:
    if not base_ref or set(base_ref) == {"0"}:
        return ReleaseDecision(False, "", "", "initial commit has no previous version")

    previous_version = _project_version(_git_text(base_ref, "pyproject.toml"))
    pyproject_text = _git_text(head_ref, "pyproject.toml")
    module_text = _git_text(head_ref, "src/horus/__init__.py")
    changelog_text = _git_text(head_ref, "CHANGELOG.md")
    current_version = validate_current_metadata(pyproject_text, module_text)
    decision = decide_release(
        previous_version,
        current_version,
        changelog_text=changelog_text,
    )

    if decision.release:
        existing_commit = _existing_tag_commit(decision.tag)
        if existing_commit is not None and existing_commit != head_ref:
            raise ReleaseValidationError(
                f"Tag {decision.tag} already exists at {existing_commit}, not {head_ref}"
            )

    return decision


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Horus package release versions")
    parser.add_argument("--check-current", action="store_true")
    parser.add_argument("--base-ref")
    parser.add_argument("--head-ref", default="HEAD")
    parser.add_argument("--github-output")
    args = parser.parse_args()

    try:
        if args.check_current:
            version = validate_current_metadata(
                Path("pyproject.toml").read_text(encoding="utf-8"),
                Path("src/horus/__init__.py").read_text(encoding="utf-8"),
            )
            print(f"Version metadata is consistent: {version}")
            return 0

        if args.base_ref is None:
            parser.error("--base-ref is required unless --check-current is used")
        decision = check_release(args.base_ref, args.head_ref)
        _write_github_output(args.github_output or os.environ.get("GITHUB_OUTPUT"), decision)
        if decision.release:
            print(f"Release candidate detected: {decision.version} ({decision.tag})")
        else:
            print(f"No release required: {decision.reason}")
        return 0
    except (OSError, ReleaseValidationError) as error:
        print(f"Release validation failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
