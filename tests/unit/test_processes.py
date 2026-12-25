import sys

import pytest

from horus.errors import ProcessError
from horus.utils.processes import ProcessEnvironment, run_command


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


def test_run_command_can_remove_inherited_environment(monkeypatch):
    from horus.utils import processes

    captured = {}

    def fake_run(arguments, **kwargs):
        captured.update(kwargs["env"])
        return processes.subprocess.CompletedProcess(arguments, 0, b"", b"")

    monkeypatch.setenv("HORUS_TEST_SECRET", "inherited")
    monkeypatch.setattr(processes.subprocess, "run", fake_run)
    processes.run_command(["true"], env=ProcessEnvironment({}, {"HORUS_TEST_SECRET"}))
    assert "HORUS_TEST_SECRET" not in captured


def test_run_checked_command_reports_nonzero_exit(monkeypatch) -> None:
    from horus.utils import processes

    monkeypatch.setattr(
        processes,
        "run_command",
        lambda *args, **kwargs: processes.ProcessResult(1, b"", b"bad password"),
    )
    with pytest.raises(ProcessError, match="bad password"):
        processes.run_checked_command(["sops", "--decrypt", "file"])


def test_process_environment_sets_and_unsets_variables(monkeypatch):
    import os

    monkeypatch.setenv("HORUS_PROCESS_KEEP", "before")
    monkeypatch.setenv("HORUS_PROCESS_REMOVE", "before")
    result = run_command(
        [
            sys.executable,
            "-c",
            "import os; print(os.getenv('HORUS_PROCESS_KEEP')); "
            "print(os.getenv('HORUS_PROCESS_REMOVE'))",
        ],
        env=ProcessEnvironment({"HORUS_PROCESS_KEEP": "after"}, {"HORUS_PROCESS_REMOVE"}),
    )
    assert result.stdout.decode().splitlines() == ["after", "None"]
