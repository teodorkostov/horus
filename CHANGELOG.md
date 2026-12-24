# Changelog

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
