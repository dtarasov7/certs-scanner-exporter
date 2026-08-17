# Changelog

## [1.2.0] - 2026-07-22

### Changed

- `/metrics`, `/csv`, `/health`, and `/config` now share one HTTP listener on
  port `9104` by default.

### Added

- The `group` Prometheus label and CSV column.

## [1.1.0] - 2026-06-29

### Added

- Default `.der`, `.p7`, `.p7b`, `.p7c`, and `.p7s` file and Kubernetes key
  extension scanning.
- PKCS#7/CMS parsing through `openssl pkcs7 -print_certs`.
- Exporter scan health and counter metrics with the `certs_scanner_*` prefix.
- `scan_time` Prometheus label on certificate and exporter metrics.

## [1.0.0] - 2026-06-25

### Added

- Python 3.8 asynchronous certificate exporter.
- Background scanning of `.cer`, `.crt`, and `.pem` files.
- PEM bundle support for every configured certificate extension.
- TLS application scanning through `openssl s_client -showcerts`.
- Prometheus endpoint on `/metrics`.
- CSV endpoint on `/csv`.
- Effective configuration endpoint on `/config`.
- YAML configuration with legacy Ansible variable compatibility.
- Default daily scan interval of `86400` seconds.
- External filesystem pruning for NFS, CIFS, SSHFS, Ceph, GlusterFS, and similar mount types.
- Prometheus labels compatible with the legacy role, extended with signature and key metadata.
- English and Russian documentation.
- PlantUML architecture diagrams.
- Helper-backed non-root exporter variant with a sudo root helper.
- Hardened systemd unit example for running the root exporter.
- Self-contained `with-helper` code that does not import the top-level exporter module.
- Optional Kubernetes API certificate source for Secrets and ConfigMaps.
