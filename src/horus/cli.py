from __future__ import annotations

import os
from pathlib import Path

import click

from horus import __version__
from horus.commands.doctor import inspect_environment
from horus.commands.files import encrypt_and_register
from horus.commands.identity import add_identity, remove_identity
from horus.commands.init import initialize_project
from horus.commands.rotation import rotate_group, rotate_one
from horus.commands.scan import scan_project
from horus.commands.secrets import roll_secret, set_secret
from horus.errors import HorusError
from horus.manifest import load_manifest
from horus.operations.sops import age_create_identity, age_validate_recipients


@click.group()
@click.version_option(version=__version__)
@click.option(
    "--root",
    "project_root",
    type=click.Path(path_type=Path, file_okay=False),
    default=Path.cwd,
    show_default="current directory",
)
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
            raise click.ClickException(
                "Use --accept to approve manifest replacement non-interactively."
            )
        return click.confirm(
            "Replace the project manifest with the candidate manifest?", default=False
        )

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


@cli.command("encrypt")
@click.argument("source_path")
@click.option(
    "--output", "destination_path", required=True, help="Project-relative encrypted output path."
)
@click.option(
    "--tool", type=click.Choice(["sops", "ansible-vault"]), default="sops", show_default=True
)
@click.option(
    "--recipient",
    "recipients",
    multiple=True,
    help="Age recipient; repeat for multiple recipients.",
)
@click.pass_context
def encrypt_command(
    context: click.Context,
    source_path: str,
    destination_path: str,
    tool: str,
    recipients: tuple[str, ...],
) -> None:
    try:
        selected = age_validate_recipients(recipients) if recipients else ()
        encrypt_and_register(
            context.obj["root"], source_path, destination_path, tool=tool, recipients=selected
        )
    except (OSError, HorusError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(f"Encrypted and registered: {destination_path}")


@cli.group("secret")
def secret_group() -> None:
    """Edit and roll individual structured secrets."""


@secret_group.command("set")
@click.argument("file_path")
@click.option("--path", "secret_path", required=True, help="jq-style path, e.g. .database.password")
@click.pass_context
def secret_set_command(context: click.Context, file_path: str, secret_path: str) -> None:
    value = click.prompt("New secret value", hide_input=True, confirmation_prompt=True)
    try:
        set_secret(context.obj["root"], file_path, secret_path, value)
    except (OSError, HorusError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(f"Updated {file_path}:{secret_path}")


@secret_group.command("roll")
@click.argument("file_path")
@click.option("--path", "secret_path", required=True)
@click.option(
    "--type", "kind", type=click.Choice(["password", "hex", "base64", "uuid"]), default="password"
)
@click.option("--length", type=click.IntRange(1, 4096), default=32, show_default=True)
@click.option(
    "--show", is_flag=True, help="Print the generated secret after successful encryption."
)
@click.pass_context
def secret_roll_command(
    context: click.Context, file_path: str, secret_path: str, kind: str, length: int, show: bool
) -> None:
    try:
        value = roll_secret(context.obj["root"], file_path, secret_path, kind, length)
    except (OSError, HorusError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(f"Rolled {file_path}:{secret_path}")
    if show:
        click.echo(value)


@cli.group("identity")
def identity_group() -> None:
    """Create age identities and manage SOPS file recipients."""


@identity_group.command("create")
@click.argument("identity_path", type=click.Path(path_type=Path, dir_okay=False))
@click.pass_context
def identity_create_command(context: click.Context, identity_path: Path) -> None:
    try:
        recipient = age_create_identity(identity_path, context.obj["root"])
    except (OSError, HorusError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(f"Created private identity outside project. Public recipient: {recipient}")


@identity_group.command("add")
@click.argument("file_path")
@click.argument("identity_path", type=click.Path(path_type=Path, dir_okay=False))
@click.pass_context
def identity_add_command(context: click.Context, file_path: str, identity_path: Path) -> None:
    try:
        recipient = add_identity(context.obj["root"], file_path, identity_path)
    except (OSError, HorusError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(f"Added age identity {recipient} to {file_path}")


@identity_group.command("remove")
@click.argument("file_path")
@click.argument("identity_path", type=click.Path(path_type=Path, dir_okay=False))
@click.pass_context
def identity_remove_command(context: click.Context, file_path: str, identity_path: Path) -> None:
    try:
        recipient = remove_identity(context.obj["root"], file_path, identity_path)
    except (OSError, HorusError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(f"Removed age identity {recipient} from {file_path}")


@cli.group("rotate")
def rotate_group_command() -> None:
    """Rotate encryption identities or passwords."""


@rotate_group_command.command("file")
@click.argument("file_path")
@click.option(
    "--recipient",
    "recipients",
    multiple=True,
    help="New age recipient; repeat for multiple recipients.",
)
@click.option(
    "--new-identity",
    type=click.Path(path_type=Path, dir_okay=False),
    help="New age identity used to verify decryption.",
)
@click.pass_context
def rotate_file_command(
    context: click.Context, file_path: str, recipients: tuple[str, ...], new_identity: Path | None
) -> None:
    try:
        selected = age_validate_recipients(recipients) if recipients else None
        manifest = load_manifest(context.obj["root"] / "secrets" / "manifest.yaml")
        entry = next((item for item in manifest.files if item.path == file_path), None)
        if entry is None:
            raise HorusError(f"File is not registered in the Horus manifest: {file_path}")
        old_password = new_password = None
        if entry.encryption.tool == "ansible-vault":
            old_password = os.environ.get("HORUS_ANSIBLE_VAULT_PASSWORD") or click.prompt(
                "Old Ansible Vault password", hide_input=True
            )
            new_password = os.environ.get("HORUS_ANSIBLE_VAULT_NEW_PASSWORD") or click.prompt(
                "New Ansible Vault password", hide_input=True, confirmation_prompt=True
            )
        rotate_one(
            context.obj["root"],
            file_path,
            recipients=selected,
            old_password=old_password,
            new_password=new_password,
            new_identity=new_identity,
        )
    except (OSError, HorusError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(f"Encryption rotated: {file_path}")


@rotate_group_command.command("group")
@click.argument("group_name")
@click.option("--recipient", "recipients", multiple=True)
@click.option("--new-identity", type=click.Path(path_type=Path, dir_okay=False))
@click.pass_context
def rotate_group_cli(
    context: click.Context, group_name: str, recipients: tuple[str, ...], new_identity: Path | None
) -> None:
    try:
        selected = age_validate_recipients(recipients) if recipients else None
        manifest = load_manifest(context.obj["root"] / "secrets" / "manifest.yaml")
        entries = [item for item in manifest.files if group_name in item.groups]
        if any(item.encryption.tool == "ansible-vault" for item in entries):
            if not os.environ.get("HORUS_ANSIBLE_VAULT_PASSWORD") or not os.environ.get(
                "HORUS_ANSIBLE_VAULT_NEW_PASSWORD"
            ):
                raise HorusError(
                    "Group rotation containing Ansible Vault files requires "
                    "HORUS_ANSIBLE_VAULT_PASSWORD and HORUS_ANSIBLE_VAULT_NEW_PASSWORD"
                )
        if not entries:
            raise HorusError(f"No manifest files belong to group: {group_name}")
        click.echo("Files selected for rotation:")
        for entry in entries:
            click.echo(f"  {entry.path} ({entry.encryption.tool})")
        if not click.confirm("Rotate encryption for these files?", default=False):
            click.echo("Rotation cancelled.")
            return
        results = rotate_group(
            context.obj["root"], group_name, recipients=selected, new_identity=new_identity
        )
    except (OSError, HorusError) as error:
        raise click.ClickException(str(error)) from error
    for path, status in results:
        click.echo(f"{status:8} {path}")
    if any(status != "OK" for _, status in results):
        raise click.ClickException("One or more group rotations failed")


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
