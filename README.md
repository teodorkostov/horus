# Horus

Horus is a Python package and CLI for discovering and managing encrypted files in existing project trees. It orchestrates SOPS, age and Ansible Vault; it does not implement cryptography. HashiCorp Vault and OpenBao Transit integration is intentionally deferred to a later milestone.

## Current implementation

- Pip-installable `horus-secrets` distribution with the `horus` command and import package.
- Versioned `secrets/manifest.yaml` and non-secret `secrets/metadata.yaml`.
- Recursive discovery of SOPS YAML, JSON and dotenv files and fully encrypted Ansible Vault files.
- Metadata-only scanning: Horus never decrypts or requests credentials during scan.
- Candidate manifest and diff staging under `/dev/shm`, with explicit approval before manifest replacement.
- SOPS + age encryption of new structured files.
- Ansible Vault encryption, decryption for internal operations, password rekey, and verified conversion to SOPS.
- Individual YAML/JSON secret updates and generated secret rolling.
- SOPS age-recipient/data-key rotation by decrypting and re-encrypting with the selected recipients.
- Manifest group rotation with per-file success/failure reporting.
- Private age identity creation and per-file recipient management (add/remove).
- Verified ciphertext before replacement and rollback of encrypted-file/manifest updates on failure.

Not yet implemented: Vault/OpenBao Transit and the complete distribution-specific installation guide.

## Requirements

- Python 3.12 or newer.
- Linux with `/dev/shm` mounted as `tmpfs` for plaintext operations.
- SOPS and age for SOPS + age operations.
- Ansible Core for Ansible Vault operations.
- Vault/OpenBao is not used by this release.

Horus does not bundle external encryption binaries. Check availability with:

```bash
horus doctor
```

## Install

Install from PyPI:

```bash
python -m pip install --upgrade horus-secrets
```

For development:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
```

## Quick start

Initialize a Horus project and scan existing encrypted files:

```bash
horus init
horus scan
```

Review and approve a scan non-interactively:

```bash
horus scan --accept
```

List manifest entries:

```bash
horus files
```

Use `--root /path/to/project` before a command to select a project directory.

## Shell autocomplete

Horus can print completion definitions for Bash and Nushell. For Bash, run `horus complete bash > ~/.horus-completions.bash` and add `source ~/.horus-completions.bash` to `~/.bashrc`. Nushell completion requires Nushell 0.116.0 or newer. Generate the wrapper with the same environment in which Horus is installed, for example:

```nu
let autoload = $nu.user-autoload-dirs | first
mkdir $autoload
uv run horus complete nu | save --force ($autoload | path join horus-completions.nu)
```

The generated Nushell command invokes the Python interpreter that ran `horus complete nu`, so it works when Horus is installed in a project-managed `uv` environment without an alias. Remove any existing `horus` alias before loading the generated file; it defines `horus` as a wrapped Nushell command. Nushell loads `.nu` files in its user autoload directories automatically at startup. Regenerate the file after upgrading Horus or changing its Python environment.

## Create an age identity

Private identities must be stored outside the project directory:

```bash
mkdir -p "$HOME/.config/horus"
horus identity create "$HOME/.config/horus/production.age"
```

The command prints the public age recipient. Keep the private identity secure and outside the project. Provide it to SOPS through the documented environment variable:

```bash
export SOPS_AGE_KEY_FILE="$HOME/.config/horus/production.age"
```

Horus never copies or deletes user-owned identity files.

## Encrypt and register a new file

Prepare a plaintext YAML or JSON file in the project. Encrypt it to a new project-relative destination:

```bash
horus encrypt config/production.yaml \
  --output config/production.sops.yaml

# Or choose one or more identities explicitly:
horus encrypt config/production.yaml \
  --output config/production.sops.yaml \
  --recipient "$HOME/.config/horus/production.age"
```

When `SOPS_AGE_KEY_FILE` is set, Horus derives its public recipient from that identity automatically. Alternatively, pass one or more private age identity file paths with `--recipient`; repeat the option for multiple identities. Identity files must be outside the project and have restrictive permissions. Horus derives their public recipients with `age-keygen`, encrypts to those recipients, and verifies the staged output using the first supplied identity. Only public recipients are recorded in the manifest. Horus sends plaintext to SOPS through stdin and supplies the encrypted destination as `--filename-override`, allowing SOPS to select the matching `.sops.yaml` creation rule without writing plaintext to disk. The source plaintext file is left untouched; remove it yourself when appropriate.

First ensure the Vault file is registered in `secrets/manifest.yaml` (run `horus scan --accept` if needed). To convert a manifest-registered, whole-file Ansible Vault file to SOPS + age, run:

```bash
horus migrate vault ansible/group_vars/production/vault.yml
```

By default, Horus creates the sibling `vault.sops.yml` file and retains the original Vault ciphertext. The existing Vault password is resolved using the environment-variable/password-file precedence above, or requested interactively. The SOPS recipients come from `SOPS_AGE_KEY_FILE`; alternatively, repeat `--recipient` with private age identity files. Horus decrypts the Vault source in its secure `/dev/shm` workspace, encrypts the plaintext through SOPS stdin, and verifies that the SOPS output decrypts to the same structured content before writing the new file and manifest entry. The new manifest entry inherits the source file's groups and tags.

After updating and testing all consumers, use `--replace` to request removal of the old Vault file:

```bash
horus migrate vault ansible/group_vars/production/vault.yml --replace
```

Horus asks for confirmation only after the SOPS output has passed verification. If a SOPS output was created by an earlier run, `--replace` verifies that existing registered file against the Vault source instead of overwriting it. The source and manifest are updated in the same rollback-protected operation. Use `--output` to choose another project-relative `.yaml`, `.yml`, `.json`, `.env`, or `.dotenv` destination. Inline `!vault` values are not whole-file Vault files and are not converted by this command.

To create a fully encrypted Ansible Vault file, use the Ansible Vault backend. Horus prompts for the new password twice; new passwords are never read from environment variables:

```bash
horus encrypt config/legacy-credentials.yaml \
  --output config/legacy-credentials.vault \
  --tool ansible-vault
```

Horus does not store the password in the project. The command verifies the resulting vault ciphertext before registering it.

For commands that need to decrypt an existing Ansible Vault file, Horus checks these credentials in order:

1. `HORUS_ANSIBLE_VAULT_PASSWORD`
2. `HORUS_ANSIBLE_VAULT_PASSWORD_FILE`
3. `ANSIBLE_VAULT_PASSWORD`
4. `ANSIBLE_VAULT_PASSWORD_FILE`

When both prefixed and standard Ansible credentials are configured, the `HORUS_` values take precedence and Horus prints a notice. When no credential is configured, Horus prompts for the existing password. Password-file variables refer to regular UTF-8 files; trailing line endings are removed.

## Set an individual secret

Use jq-style paths. The supported grammar includes object keys, quoted object keys, numeric array indexes and an empty array selector (`[]`) for appending a new item; arbitrary jq filters are not executed.

```bash
horus secret set config/production.sops.yaml \
  --path '.database.password'
```

Missing intermediate objects and arrays are created from the next path segment. Numeric array indexes create or extend the list as needed (intermediate gaps are filled with `null`), and an empty array selector appends a new item. For example, `.array.[].user` creates the array if needed and appends an object containing `user`. Existing values are replaced. Horus validates the path before prompting for the replacement value, which is entered without echoing. For Ansible Vault files, Horus obtains the existing password using the environment-variable/password-file precedence described above, or prompts when none is configured.

## Roll an individual secret

Generate a new random password and replace the selected value:

```bash
horus secret roll config/production.sops.yaml \
  --path '.database.password' \
  --type password \
  --length 32
```

Supported types are `password`, `hex`, `base64` and `uuid`. The generated value is not printed by default. Use `--show` only when explicitly necessary.

## Add or remove a SOPS age identity

Both commands take the private identity file; Horus derives its public recipient with `age-keygen`. The private identity must be outside the project and have restrictive permissions.

Add an identity after setting an existing identity in `SOPS_AGE_KEY_FILE` (or `SOPS_AGE_KEY`):

```bash
horus identity add config/production.sops.yaml \
  "$HOME/.config/horus/production-new.age"
```

Remove an identity by passing its private identity file:

```bash
horus identity remove config/production.sops.yaml \
  "$HOME/.config/horus/production-old.age"
```

The configured SOPS identity (`SOPS_AGE_KEY_FILE` or `SOPS_AGE_KEY`) must be able to decrypt the existing file. Horus uses `sops updatekeys` with a temporary configuration built from the updated recipient list. This rewraps the existing data key without rotating it or rewriting the encrypted values. The staged ciphertext and manifest are then updated together. This also allows removal when the configured identity is the one being removed; SOPS uses it to access the existing data key before removing its recipient entry. Horus never deletes or copies user-owned identity files, and it prevents removing the last recipient.

These commands change only the selected file. If `.sops.yaml` is your source of truth, update its matching creation rule too; a future `sops updatekeys` can otherwise restore the configured recipient set. Removing a recipient does not revoke access to older ciphertext revisions already obtained by that identity.

To replace the complete recipient set or rotate a SOPS data key while retaining the selected recipients, use:

```bash
horus rotate file config/production.sops.yaml \
  --recipient age1currentpublicrecipient
```

The current identity must be available through `SOPS_AGE_KEY_FILE` or `SOPS_AGE_KEY`.

## Rotate an Ansible Vault password

Ansible Vault rotation requires an explicit choice for the new encryption credential. Use `--password` to prompt for a new password:

```bash
horus rotate file ansible/group_vars/production/vault.yml --password
```

Alternatively, use an existing Ansible vault identity as the target. Ansible vault identities use `LABEL@SOURCE`, where the source can be a password file, executable password client, or prompt:

```bash
horus rotate file ansible/group_vars/production/vault.yml \
  --vault-id production@"$HOME/.config/ansible/production-password-client"
```

The old password is resolved from the environment variables/password files above, or prompted for when none is configured. Horus never reads a new password from an environment variable. Named-group rotation requires either `--password` or `--vault-id`; the reserved `all` meta-group instead reuses the configured password by default.

## Rotate a manifest group

Manifest groups are assigned in `secrets/manifest.yaml`. Preview the affected files and confirm before the batch starts:

```bash
horus rotate group production \
  --recipient age1newpublicrecipient \
  --new-identity "$HOME/.config/horus/production-new.age"
```

The reserved meta-group `all` rotates every file registered in the manifest, including files without an assigned group:

```bash
horus rotate group all
```

For SOPS files, Horus rotates the data key while retaining the recipients recorded in the manifest. For Ansible Vault files, it rekeys with the currently configured Ansible Vault password as both the existing and new password. The appropriate Ansible Vault password and SOPS age identity must be available through the configured environment variables/password files. Use `--password` to set a new Ansible Vault password or `--vault-id LABEL@SOURCE` to use an existing target vault identity instead.

Each file is processed independently and the command reports `OK` or `FAILED` for every file. A failed file retains its original ciphertext; successful files remain successfully rotated.

## Security model

- Scanning is metadata-only. It does not invoke SOPS, age or Ansible Vault and does not decrypt files.
- Plaintext created by Horus is stored only under `/dev/shm`, after verifying that the directory is backed by `tmpfs`.
- Horus-created temporary directories use mode `0700`; temporary files use mode `0600`.
- User-provided passwords and identities are never deleted or copied into the project.
- Existing Ansible Vault passwords resolved from environment variables or password files are copied only into short-lived files under `/dev/shm` when the external CLI requires a password-file path. New passwords are prompted for and are never read from environment variables.
- External commands use argument arrays and `shell=False`.
- Encrypted output is verified before it replaces an existing encrypted file.
- File and manifest updates attempt rollback if either write fails.
- Horus never writes decrypted plaintext to the project directory.
- Secret values are not stored in the manifest or metadata.

## Manifest

Horus creates:

```text
project/
└── secrets/
    ├── manifest.yaml
    └── metadata.yaml
```

The manifest records project-relative file paths, encryption tool, provider, format and public age recipients. It never stores passwords, private identities, tokens or decrypted values.

## Development checks

```bash
PYTHONPATH=src pytest
PYTHONPATH=src pytest --cov=horus --cov-report=term-missing
ruff check .
ruff format --check .
mypy src/horus
```

## Ansible SOPS collection

For Ansible playbooks that use the SOPS collection, install it separately:

```bash
ansible-galaxy collection install community.sops
```

This collection is not a Horus runtime dependency.

## License

GPLv3
