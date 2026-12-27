from __future__ import annotations

from pathlib import Path

import click

from horus import __version__
from horus.completions import bash_completion_source, nushell_completion_source
from horus.commands.doctor import inspect_environment
from horus.commands.files import encrypt_and_register
from horus.commands.identity import add_identity, remove_identity
from horus.commands.init import initialize_project
from horus.commands.migration import (
    migrate_vault_to_sops,
    prepare_sops_recipient_configuration,
    prepare_vault_migration,
)
from horus.commands.rotation import rotate_group, rotate_one
from horus.commands.scan import scan_project
from horus.commands.secrets import roll_secret, set_secret
from horus.errors import HorusError
from horus.manifest import load_manifest
from horus.manifest.models import FileEntry
from horus.operations.ansible_vault import AnsibleVaultRotationArguments
from horus.operations.secrets import parse_secret_path
from horus.operations.sops import age_create_identity, age_validate_recipients
from horus.operations.temporary import TemporaryWorkspace
from horus.utils.credentials import (
    ansible_vault_password,
    prompt_new_ansible_vault_password,
)


def _validate_secret_path(value: str) -> None:
    try:
        parse_secret_path(value)
    except HorusError as error:
        raise click.ClickException(f"Invalid value for '--path': {error}") from error


def _validate_rotation_options(
    entries: list[FileEntry],
    use_password: bool,
    new_vault_id: str | None,
) -> bool:
    has_vault_files = any(entry.encryption.tool == "ansible-vault" for entry in entries)
    if use_password and new_vault_id is not None:
        raise HorusError("Ansible Vault rotation accepts only one of --password or --vault-id")
    if has_vault_files:
        if not use_password and new_vault_id is None:
            raise HorusError(
                "Ansible Vault rotation requires exactly one of --password or --vault-id"
            )
        if new_vault_id is not None and (
            "@" not in new_vault_id or not all(new_vault_id.split("@", 1))
        ):
            raise HorusError("--vault-id must use Ansible's LABEL@SOURCE format")
    elif use_password or new_vault_id is not None:
        raise HorusError(
            "--password and --vault-id are only valid when rotating Ansible Vault files"
        )
    return has_vault_files


def _validate_sops_rotation_options(
    entries: list[FileEntry],
    recipients: list[str],
    new_identity: Path | None,
) -> None:
    has_sops_files = any(entry.encryption.tool == "sops" for entry in entries)
    if not has_sops_files and (recipients or new_identity is not None):
        raise HorusError("--recipient and --new-identity are only valid when rotating SOPS files")


def _ansible_vault_rotation_args(
    has_vault_files: bool,
    use_password: bool,
    new_vault_id: str | None,
    workspace: TemporaryWorkspace,
) -> AnsibleVaultRotationArguments:
    if not has_vault_files:
        return AnsibleVaultRotationArguments([], [], [])

    old_password = ansible_vault_password()
    old_password_file = workspace.create_file(
        "vault-rotation-old-password", old_password.encode()
    )
    old_decrypt_args = ["--vault-password-file", str(old_password_file)]

    if use_password:
        new_password = prompt_new_ansible_vault_password()
        new_password_file = workspace.create_file(
            "vault-rotation-new-password", new_password.encode()
        )
        rekey_args = [
            *old_decrypt_args, "--new-vault-password-file", str(new_password_file)
        ]
        verify_args = ["--vault-password-file", str(new_password_file)]
    elif new_vault_id is not None:
        rekey_args = [*old_decrypt_args, "--new-vault-id", new_vault_id]
        verify_args = ["--vault-id", new_vault_id]
    else:
        rekey_args = [
            *old_decrypt_args, "--new-vault-password-file", str(old_password_file)
        ]
        verify_args = old_decrypt_args

    return AnsibleVaultRotationArguments(old_decrypt_args, rekey_args, verify_args)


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


@cli.group("complete")
def complete_group() -> None:
    """Print shell completion definitions to stdout."""


@complete_group.command("bash")
def complete_bash_command() -> None:
    """Print Bash completion code."""
    click.echo(bash_completion_source(cli), nl=False)


@complete_group.command("nu")
def complete_nu_command() -> None:
    """Print Nushell completion code."""
    click.echo(nushell_completion_source(cli), nl=False)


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
        result = scan_project(root, approval=approve)
    except (OSError, HorusError) as error:
        raise click.ClickException(str(error)) from error
    if not result.written:
        if result.diff == "No manifest changes.":
            click.echo(result.diff)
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
    for check in inspect_environment():
        name, available, detail = check.name, check.available, check.detail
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
    "recipient_files",
    multiple=True,
    type=click.Path(path_type=Path, dir_okay=False),
    help=(
        "Private age identity file; repeat for multiple recipients. "
        "Defaults to SOPS_AGE_KEY_FILE when set."
    ),
)
@click.pass_context
def encrypt_command(
    context: click.Context,
    source_path: str,
    destination_path: str,
    tool: str,
    recipient_files: tuple[Path, ...],
) -> None:
    try:
        if recipient_files and tool != "sops":
            raise HorusError("--recipient is only valid when --tool sops")
        encrypt_and_register(
            context.obj["root"],
            source_path,
            destination_path,
            tool=tool,
            recipient_files=list(recipient_files),
        )
    except (OSError, HorusError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(f"Encrypted and registered: {destination_path}")


@cli.group("migrate")
def migrate_group() -> None:
    """Migrate files between encryption formats."""


@migrate_group.command("vault")
@click.argument("file_path")
@click.option("--output", "destination_path", help="Project-relative SOPS output path.")
@click.option(
    "--recipient",
    "recipient_files",
    multiple=True,
    type=click.Path(path_type=Path, dir_okay=False),
    help=(
        "Private age identity file; repeat for multiple recipients. "
        "Defaults to SOPS_AGE_KEY_FILE when set."
    ),
)
@click.option(
    "--replace",
    "remove_source",
    is_flag=True,
    help="Ask before removing the original Ansible Vault file after verification.",
)
@click.pass_context
def migrate_vault_command(
    context: click.Context,
    file_path: str,
    destination_path: str | None,
    recipient_files: tuple[Path, ...],
    remove_source: bool,
) -> None:
    try:
        plan = prepare_vault_migration(
            context.obj["root"],
            file_path,
            destination_path,
            allow_existing_destination=remove_source,
        )
        recipient_configuration = prepare_sops_recipient_configuration(
            plan.project_root, list(recipient_files)
        )
        password = ansible_vault_password()

        def confirm_source_removal() -> bool:
            return click.confirm(
                f"Remove the original Ansible Vault file {plan.source_relative}?",
                default=False,
            )

        removed_source = migrate_vault_to_sops(
            plan,
            password,
            recipient_configuration=recipient_configuration,
            remove_source=remove_source,
            confirm_source_removal=confirm_source_removal if remove_source else None,
        )
    except (OSError, HorusError) as error:
        raise click.ClickException(str(error)) from error
    if remove_source and not removed_source:
        click.echo(
            f"Verified SOPS output created; original Vault source retained: {file_path}"
        )
        return
    click.echo(f"Migrated {file_path} to {plan.destination_relative}")


@cli.group("secret")
def secret_group() -> None:
    """Edit and roll individual structured secrets."""


@secret_group.command("set")
@click.argument("file_path")
@click.option(
    "--path",
    "secret_path",
    required=True,
    help="jq-style path, e.g. .database.password",
)
@click.pass_context
def secret_set_command(context: click.Context, file_path: str, secret_path: str) -> None:
    _validate_secret_path(secret_path)
    value = click.prompt("New secret value", hide_input=True, confirmation_prompt=True)
    try:
        set_secret(context.obj["root"], file_path, secret_path, value)
    except (OSError, HorusError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(f"Set {file_path}:{secret_path}")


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
    _validate_secret_path(secret_path)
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
@click.option(
    "--password", "use_password", is_flag=True, help="Prompt for a new Ansible Vault password."
)
@click.option(
    "--vault-id",
    "new_vault_id",
    help="Use an existing Ansible Vault identity in LABEL@SOURCE form.",
)
@click.pass_context
def rotate_file_command(
    context: click.Context,
    file_path: str,
    recipients: list[str],
    new_identity: Path | None,
    use_password: bool,
    new_vault_id: str | None,
) -> None:
    try:
        selected = age_validate_recipients(list(recipients)) if recipients else None
        manifest = load_manifest(context.obj["root"] / "secrets" / "manifest.yaml")
        entry = next((item for item in manifest.files if item.path == file_path), None)
        if entry is None:
            raise HorusError(f"File is not registered in the Horus manifest: {file_path}")
        _validate_sops_rotation_options([entry], list(recipients), new_identity)
        has_vault_files = _validate_rotation_options(
            [entry], use_password, new_vault_id
        )
        with TemporaryWorkspace() as workspace:
            arguments = _ansible_vault_rotation_args(
                has_vault_files, use_password, new_vault_id, workspace
            )
            rotate_one(
                context.obj["root"],
                entry,
                recipients=list(selected) if selected else None,
                new_identity=new_identity,
                ansible_vault_arguments=arguments,
            )
    except (OSError, HorusError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(f"Encryption rotated: {file_path}")


@rotate_group_command.command("group")
@click.argument("group_name")
@click.option("--recipient", "recipients", multiple=True)
@click.option("--new-identity", type=click.Path(path_type=Path, dir_okay=False))
@click.option(
    "--password", "use_password", is_flag=True, help="Prompt for a new Ansible Vault password."
)
@click.option(
    "--vault-id",
    "new_vault_id",
    help="Use an existing Ansible Vault identity in LABEL@SOURCE form.",
)
@click.pass_context
def rotate_group_cli(
    context: click.Context,
    group_name: str,
    recipients: tuple[str, ...],
    new_identity: Path | None,
    use_password: bool,
    new_vault_id: str | None,
) -> None:
    """Rotate a manifest group, or every registered file with the reserved group 'all'."""
    try:
        selected = age_validate_recipients(list(recipients)) if recipients else None
        manifest = load_manifest(context.obj["root"] / "secrets" / "manifest.yaml")
        is_all = group_name == "all"
        entries = [item for item in manifest.files if is_all or group_name in item.groups]
        if not entries:
            if is_all:
                raise HorusError("No files are registered in the Horus manifest")
            raise HorusError(f"No manifest files belong to group: {group_name}")
        _validate_sops_rotation_options(entries, list(recipients), new_identity)
        has_vault_files = _validate_rotation_options(
            entries, use_password, new_vault_id
        )
        click.echo("Files selected for rotation:")
        for entry in entries:
            click.echo(f"  {entry.path} ({entry.encryption.tool})")
        if not click.confirm("Rotate encryption for these files?", default=False):
            click.echo("Rotation cancelled.")
            return
        with TemporaryWorkspace() as workspace:
            arguments = _ansible_vault_rotation_args(
                has_vault_files, use_password, new_vault_id, workspace
            )
            rotate_group(
                context.obj["root"],
                entries,
                recipients=list(selected) if selected else None,
                new_identity=new_identity,
                ansible_vault_arguments=arguments,
            )
    except (OSError, HorusError) as error:
        raise click.ClickException(str(error)) from error
    click.echo(f"Rotated {len(entries)} file(s).")


def main() -> None:
    cli(prog_name="horus")


if __name__ == "__main__":
    main()
