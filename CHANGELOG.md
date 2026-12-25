# Changelog

## 0.6.1

- Require an explicit `--password` or `--vault-id` when rotating Ansible Vault files in any group, including the reserved `all` group.
- When `--password` is selected, always prompt for a new password independently of the configured current password or password file.

## 0.6.0

- Replaced ambiguous multi-value returns with `RotationArtifact`, `ScanResult`, `EnvironmentCheck`, `ChangedFile`, and `StructuredDocument` dataclasses.
- Added `SecretPath` and `PathSegment` for parsed jq-style secret paths.
- Added `AnsibleVaultRotationArguments` and `ProcessEnvironment` to make subprocess inputs explicit.
- Changed manifest collections, scan results, recipients, and prepared process arguments to lists.
- Changed group rotation to stop and raise on the first failure instead of returning per-file status strings. Files completed before a later failure remain rotated.
- Kept manifest serialization and dynamic YAML/JSON document content as dictionaries and lists.

## 0.5.0

- Added the reserved `all` group to rotate every file registered in the manifest.
- Centralized group entry selection in the CLI and pass selected manifest entries to rotation operations.
- Moved Ansible Vault rotation option validation, prompts, and subprocess argument construction into the CLI; rotation operations now consume prepared argument lists.


## 0.4.3

- Create missing dictionaries and arrays when setting a nested secret path.
- Support empty array selectors (`[]`) to append a new scalar or nested object.
- Create or extend arrays when a numeric index is used in a missing path.

## 0.4.2

- Prevent duplicate Ansible Vault `default` identities by removing `ANSIBLE_VAULT_PASSWORD_FILE` from subprocess environments after Horus resolves credentials.

## 0.4.1

- Allow `secret set` to create a missing final key in an existing mapping.
- Validate jq-style `--path` values during Click option processing, before prompts or command operations.

## 0.4.0

- Centralized Ansible Vault password and password-file resolution with `HORUS_` environment precedence and interactive fallback.
- Added support for `ANSIBLE_VAULT_PASSWORD` and `ANSIBLE_VAULT_PASSWORD_FILE` alongside Horus-prefixed variables.
- Changed new Ansible Vault passwords to always be entered through a confirmation prompt.
- Required Ansible Vault rotation to select either `--password` or an existing `--vault-id LABEL@SOURCE`.

## 0.3.0

- Replaced `identity rotate` with `identity add` and `identity remove` for SOPS age recipients.
- Verified staged SOPS recipient changes before replacing ciphertext and manifest metadata.

## 0.2.0

- Added SOPS + age encryption of new structured files.
- Added Ansible Vault encryption and password rekey operations.
- Added individual secret set and roll operations for structured YAML/JSON files.
- Added age identity creation and per-file/group encryption rotation.
- Added ciphertext verification and rollback for encrypted-file/manifest updates.
- Deferred HashiCorp Vault/OpenBao Transit integration to a later milestone.

## 0.1.0

- Added the pip-installable package and `horus` CLI.
- Added versioned project manifest and metadata.
- Added recursive metadata-only SOPS and Ansible Vault scanning.
- Added manifest diff and approval workflow.
- Added secure `/dev/shm` temporary workspace and atomic manifest writes.
