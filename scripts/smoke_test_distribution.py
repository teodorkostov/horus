from __future__ import annotations

import sys
from importlib.metadata import version

from click.testing import CliRunner

from horus import __version__
from horus.cli import cli


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit("Usage: smoke_test_distribution.py EXPECTED_VERSION")

    expected = sys.argv[1]
    installed_version = version("horus-secrets")
    if installed_version != expected or __version__ != expected:
        raise SystemExit(
            "Installed version mismatch: "
            f"metadata={installed_version}, package={__version__}, expected={expected}"
        )

    result = CliRunner().invoke(cli, ["--version"])
    if result.exit_code != 0 or expected not in result.output:
        raise SystemExit(f"CLI version smoke test failed: {result.output}\n{result.exception}")

    help_result = CliRunner().invoke(cli, ["--help"])
    if help_result.exit_code != 0 or "Usage:" not in help_result.output:
        message = f"CLI help smoke test failed: {help_result.output}\n{help_result.exception}"
        raise SystemExit(message)

    print(f"Smoke test passed for horus-secrets {expected}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
