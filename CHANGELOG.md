# Changelog

## Unreleased

- Add GitHub Actions CI and version-triggered release automation with PyPI Trusted Publishing.
- Validate built distributions and package version metadata before publication.


## 0.7.2

- Replace Nushell extern declarations with a single wrapped `horus` command and a command-wide Click completer.
- Invoke Horus through the Python interpreter used to generate the completion script, supporting project-managed `uv` environments.

## 0.7.1

- Implement Nushell completions as a Click `ShellComplete` subclass registered with Click, using the live Click command tree for completions.

## 0.7.0

- Add `horus complete bash` and `horus complete nu` to generate shell completion definitions from the current Click command tree.

## 0.6.9

- Rename the Ansible Vault conversion command from `migrate-vault` to `migrate vault`.

## 0.6.8

- Add verified conversion of manifest-registered whole-file Ansible Vault files to SOPS + age.
- Retain the Vault source by default; `--replace` removes it only after confirmation and successful verification.

## 0.6.7

- Fix `identity remove` so the identity being removed is used to decrypt the existing SOPS data key during `updatekeys`. This allows removal without requiring `SOPS_AGE_KEY_FILE` or `SOPS_AGE_KEY` to be configured separately.

# Changelog

## 0.6.6

- Use a dedicated SOPS `updatekeys` operation for identity add/remove instead of data-key rotation.
- Share SOPS manifest-entry construction and atomic artifact replacement between identity changes and file rotation.


## 0.6.5

- Change `horus encrypt --recipient` to accept private age identity file paths and derive public recipients with `age-keygen`.
- Verify new SOPS ciphertext using the first explicitly supplied identity file.

## 0.6.4

- Verify SOPS YAML and JSON by comparing parsed data instead of serialized bytes, allowing SOPS formatting normalization without accepting changed values.
- Apply the same structured verification to new-file encryption, secret updates, and age identity rotation.

## 0.6.3

- Use SOPS stdin encryption with `sops encrypt --filename-override` so SOPS receives the destination filename and can select the matching creation rule.

## 0.6.2

- Derive the default SOPS encryption recipient from `SOPS_AGE_KEY_FILE` when `--recipient` is not supplied.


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
