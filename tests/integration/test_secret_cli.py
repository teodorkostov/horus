from __future__ import annotations

from click.testing import CliRunner

from horus.cli import cli


def test_secret_roll_cli_reports_path_without_revealing_value(monkeypatch, tmp_path) -> None:
    from horus import cli as cli_module

    monkeypatch.setattr(cli_module, "roll_secret", lambda *args: "generated-secret-value")
    result = CliRunner().invoke(
        cli,
        ["--root", str(tmp_path), "secret", "roll", "config.sops.yaml", "--path", ".database.password"],
    )
    assert result.exit_code == 0
    assert "Rolled config.sops.yaml:.database.password" in result.output
    assert "generated-secret-value" not in result.output


def test_secret_roll_cli_can_explicitly_reveal_value(monkeypatch, tmp_path) -> None:
    from horus import cli as cli_module

    monkeypatch.setattr(cli_module, "roll_secret", lambda *args: "generated-secret-value")
    result = CliRunner().invoke(
        cli,
        ["--root", str(tmp_path), "secret", "roll", "config.sops.yaml", "--path", ".database.password", "--show"],
    )
    assert result.exit_code == 0
    assert "generated-secret-value" in result.output
