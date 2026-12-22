import sys

import pytest

from horus.errors import ProcessError
from horus.utils.processes import run_command


def test_process_wrapper_passes_arguments_and_stdin() -> None:
    result = run_command(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"],
        input_data=b"payload",
    )
    assert result.returncode == 0
    assert result.stdout == b"payload"


def test_process_wrapper_does_not_use_shell() -> None:
    result = run_command([sys.executable, "-c", "print('safe')"])
    assert result.returncode == 0
    assert result.stdout.strip() == b"safe"


def test_process_wrapper_reports_missing_command() -> None:
    with pytest.raises(ProcessError, match="Could not execute"):
        run_command(["horus-command-that-does-not-exist"])
