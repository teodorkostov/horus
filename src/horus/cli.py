from __future__ import annotations

from pathlib import Path

import click

from horus import __version__
from horus.commands.doctor import inspect_environment
from horus.commands.init import initialize_project
from horus.commands.scan import scan_project
from horus.errors import HorusError
from horus.manifest import load_manifest


@click.group()
@click.version_option(version=__version__)
@click.option("--root", "project_root", type=click.Path(path_type=Path, file_okay=False), default=Path.cwd, show_default="current directory")
@click.pass_context
def cli(context: click.Context, project_root: Path) -> None:
    """Manage encrypted project files and secrets."""
    context.ensure_object(dict)
    context.obj["root"] = project_root.resolve()


@cli.command("init")
@click.pass_context
def init_command(context: click.Context) -> None:
    """Initialize Horus metadata and an empty manifest."""
    root: Path = context.obj["root"]
    try:
        initialize_project(root)
    except (OSError, HorusError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(f"Initialized Horus project in {root / 'secrets'}")


@cli.command("scan")
@click.option("--accept", is_flag=True, help="Approve and atomically replace the project manifest.")
@click.pass_context
def scan_command(context: click.Context, accept: bool) -> None:
    """Discover encrypted files without decrypting them."""
    root: Path = context.obj["root"]
    if not root.is_dir():
        raise click.ClickException(f"Project root does not exist: {root}")

    def approve(diff: str) -> bool:
        click.echo(diff)
        if accept:
            return True
        if not click.get_text_stream("stdin").isatty():
            raise click.ClickException("Use --accept to approve manifest replacement non-interactively.")
        return click.confirm("Replace the project manifest with the candidate manifest?", default=False)

    try:
        diff, written = scan_project(root, approval=approve)
    except (OSError, HorusError) as error:
        raise click.ClickException(str(error)) from error
    if not written:
        if diff == "No manifest changes.":
            click.echo(diff)
        else:
            click.echo("Manifest unchanged.")
        return
    click.echo(f"Manifest updated: {root / 'secrets' / 'manifest.yaml'}")


@cli.command("files")
@click.pass_context
def files_command(context: click.Context) -> None:
    """List files recorded in the current project manifest."""
    manifest_path = context.obj["root"] / "secrets" / "manifest.yaml"
    try:
        manifest = load_manifest(manifest_path)
    except (OSError, HorusError) as error:
        raise click.ClickException(str(error)) from error
    for entry in manifest.files:
        provider = f" ({entry.encryption.provider})" if entry.encryption.provider else ""
        click.echo(f"{entry.path}\t{entry.encryption.tool}{provider}")


@cli.command("doctor")
def doctor_command() -> None:
    """Check external tools and secure temporary storage."""
    failures = 0
    for name, available, detail in inspect_environment():
        status = "OK" if available else "MISSING"
        click.echo(f"{status:7} {name}: {detail}")
        if not available:
            failures += 1
    if failures:
        raise click.ClickException(f"{failures} required checks failed")


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
