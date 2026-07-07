# Changelog

## 1.1.0 - 2026-06-29

- Updated the installed exporter to version 1.1.0.
- Added default DER and PKCS#7/CMS extensions to role-rendered exporter config.
- Documented new exporter scan metrics and the `scan_time` Prometheus label.

## 1.0.0 - 2026-06-29

- Added the initial role release for installing `certs_scanner_exporter` as a
  systemd service.
- Added `standalone` and `helper` deployment modes.
- Added configuration rendering, package installation, service management,
  sudoers support for helper mode, logrotate configuration, and clean tasks.
- Kept exporter source files in one place by installing them from the project
  source directories instead of duplicating them under the role.
