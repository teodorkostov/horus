# Horus

Horus is a Python package and CLI for discovering and managing encrypted files in existing project trees. It is designed to work alongside SOPS, age, HashiCorp Vault/OpenBao and Ansible Vault rather than implementing cryptography itself.

## Current implementation status

This initial milestone implements:

- A pip-installable `horus-secrets` distribution with the `horus` command and import package.
- A versioned `secrets/manifest.yaml` and non-secret `secrets/metadata.yaml`.
- Recursive discovery of SOPS YAML, JSON and dotenv files and fully encrypted Ansible Vault files.
- Metadata-only scanning: Horus never decrypts or requests credentials during scan.
- Candidate manifest and diff staging under `/dev/shm`, with explicit approval before manifest replacement.
- A restricted temporary workspace, atomic manifest writes and a centralized subprocess wrapper for later encryption commands.
- Initial tests for manifest validation, detection, scanning and temporary-file permissions.

Secret editing, identity rotation, Ansible Vault conversion and shell completion are subsequent milestones and are not yet implemented.

## Requirements

- Python 3.12 or newer (Python 3.15 is the current development target).
- Linux with `/dev/shm` mounted as `tmpfs` for scanning and future plaintext operations.
- SOPS, age and Ansible Core for the complete application. They are not required for metadata-only scanning because the scanner detects file markers directly.
- HashiCorp Vault or OpenBao is optional and is needed only for the corresponding SOPS backend.

## Install for development

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
```

Install the application from a built wheel or source distribution with:

```bash
python -m pip install horus-secrets
```

The current distribution name is `horus-secrets`; the import package and executable are both named `horus`.

## Quick start

Initialize a Horus project in an existing project directory:

```bash
horus init
```

Discover encrypted files without decrypting them:

```bash
horus scan
```

Review the proposed manifest and explicitly approve it:

```bash
horus scan --accept
```

List files recorded in the manifest:

```bash
horus files
```

Check external dependencies and secure temporary storage:

```bash
horus doctor
```

Use `--root /path/to/project` before a command to select a project directory:

```bash
horus --root /path/to/project scan --accept
```

## Manifest

Horus creates:

```text
project/
└── secrets/
    ├── manifest.yaml
    └── metadata.yaml
```

The manifest records project-relative file paths, encryption tool, provider, format and public age recipients when detectable. It never stores passwords, private identities, tokens or decrypted values. Existing groups and tags are preserved for files that remain in the scan results.

## Security model

- Scanning is metadata-only. It does not invoke SOPS, age or Ansible Vault and does not decrypt files.
- Scanning refuses to use a temporary directory unless `/dev/shm` is verified as `tmpfs`.
- Horus-created temporary directories use mode `0700`; temporary files use mode `0600`.
- Candidate manifest and diff files are staged in `/dev/shm` and removed when the scan finishes.
- Manifest replacement is atomic and occurs only after explicit approval.
- The process wrapper uses argument arrays and `shell=False`; it is intended for future encryption operations.
- Horus does not delete user-provided identity or password files.

## Development checks

```bash
pytest
pytest --cov=horus --cov-report=term-missing
ruff check .
ruff format --check .
mypy src/horus
```

## Platform installation guidance

The complete README will include tested package-manager commands for Arch Linux, Ubuntu and Red Hat once the encryption and conversion workflows are implemented. External tools should be installed from their official distribution channels; Horus will not bundle SOPS, age, Ansible, Vault or OpenBao.

For Ansible projects that use the SOPS collection, install it separately:

```bash
ansible-galaxy collection install community.sops
```

## License

GPLv3
