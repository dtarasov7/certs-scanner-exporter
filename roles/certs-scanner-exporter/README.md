# certs-scanner-exporter role

Version: 1.2.0

The role installs `certs_scanner_exporter` on a target host as a systemd
service. Two modes are supported:

- `standalone` - the exporter runs as `root` and performs scans itself;
- `helper` - the HTTP exporter runs as the `sys_certs_scanner` system user,
  while privileged scans are performed by `certs_scanner_helper.py` through
  `sudo -n`.

Executable files are installed into `/srv/certs-scanner`; configuration is
installed into `/etc/certs-scanner`.

## Main Variables

All variables use the `certs_scanner_exporter_` prefix.

| Variable | Default | Description |
| --- | --- | --- |
| `certs_scanner_exporter_role_version` | `1.2.0` | Role version. |
| `certs_scanner_exporter_mode` | `standalone` | Runtime mode: `standalone` or `helper`. |
| `certs_scanner_exporter_source_dir` | `{{ role_path }}/../..` | Directory with the single standalone exporter source copy on the control node. |
| `certs_scanner_exporter_helper_source_dir` | `{{ certs_scanner_exporter_source_dir }}/with-helper` | Directory with the single helper-mode source copy on the control node. |
| `certs_scanner_exporter_service_name` | `certs-scanner-exporter` | systemd unit name. |
| `certs_scanner_exporter_exec_dir` | `/srv/certs-scanner` | Executable files directory. |
| `certs_scanner_exporter_config_dir` | `/etc/certs-scanner` | Configuration directory. |
| `certs_scanner_exporter_config_file` | `/etc/certs-scanner/certs_scanner_exporter.yml` | Rendered exporter YAML config. |
| `certs_scanner_exporter_user` | `sys_certs_scanner` | User for helper mode. |
| `certs_scanner_exporter_group` | `sys_certs_scanner` | Group for helper mode. |
| `certs_scanner_exporter_roots` | `["/"]` | File scan roots. |
| `certs_scanner_exporter_env` | `nd` | `env` label and CSV Env value. |
| `certs_scanner_exporter_is` | `nd` | `is` label and CSV InfomSys value. |
| `certs_scanner_exporter_metrics_group` | `nd` | `group` label and CSV Group value. |
| `certs_scanner_exporter_http_host` | `0.0.0.0` | Shared HTTP listener address. |
| `certs_scanner_exporter_http_port` | `9104` | Shared `/metrics`, `/csv`, `/health`, and `/config` listener port. |
| `certs_scanner_exporter_http_tls_enabled` | `false` | Enable HTTPS for `/metrics` and `/csv`. |
| `certs_scanner_exporter_http_tls_cert_file` | `""` | TLS certificate chain path. |
| `certs_scanner_exporter_http_tls_key_file` | `""` | TLS private key path. |
| `certs_scanner_exporter_http_max_request_line` | `4096` | Maximum HTTP request line size. |
| `certs_scanner_exporter_http_max_headers_size` | `16384` | Maximum total HTTP headers size. |
| `certs_scanner_exporter_http_max_concurrent_clients` | `100` | Maximum concurrent HTTP clients. |
| `certs_scanner_exporter_scan_interval` | `86400` | Scan interval in seconds. |
| `certs_scanner_exporter_openssl_bin` | `openssl` | OpenSSL command or path. |
| `certs_scanner_exporter_openssl_timeout` | `10` | OpenSSL command timeout. |
| `certs_scanner_exporter_tcp_timeout` | `2` | TCP application check timeout. |
| `certs_scanner_exporter_cert_extensions` | `cer`, `crt`, `pem`, `der`, `p7`, `p7b`, `p7c`, `p7s` | Certificate file extensions. |
| `certs_scanner_exporter_exclude_certs` | see `defaults/main.yml` | Path substrings excluded from scanning. |
| `certs_scanner_exporter_apps` | `[]` | TLS applications to check, as dictionaries with `name`, `port`, optional `host`, `server_name`. |
| `certs_scanner_exporter_kubernetes_enabled` | `false` | Read certificates from the Kubernetes API. |
| `certs_scanner_exporter_kubernetes_api_url` | `https://kubernetes.default.svc` | Kubernetes API URL. |
| `certs_scanner_exporter_kubernetes_token_file` | serviceaccount token path | Bearer token file. |
| `certs_scanner_exporter_kubernetes_ca_file` | serviceaccount CA path | CA file for Kubernetes API TLS verification. |
| `certs_scanner_exporter_kubernetes_namespaces` | `[]` | Kubernetes namespaces for namespace-scoped scans. |
| `certs_scanner_exporter_kubernetes_all_namespaces` | `false` | Read Secrets/ConfigMaps in all Kubernetes namespaces. |
| `certs_scanner_exporter_kubernetes_include_secrets` | `true` | Read Kubernetes Secrets. |
| `certs_scanner_exporter_kubernetes_include_configmaps` | `true` | Read Kubernetes ConfigMaps. |
| `certs_scanner_exporter_log_level` | `INFO` | Python log level. |

The full variable list is in `defaults/main.yml`.

## Exporter Output

The installed exporter supports PEM bundles, DER certificates, and
PKCS#7/CMS files. Prometheus certificate metrics and exporter scan metrics
include the `scan_time` label. Exporter scan health and counters use the
`certs_scanner_*` metric prefix.

## Tags

- `pre-req` - OS checks and package installation;
- `user` - user, group, and directories;
- `install` - exporter Python file installation;
- `ssl` - TLS cert/key validation when HTTPS is enabled;
- `config` - config, systemd unit, sudoers, logrotate, and service startup;
- `clean` - role removal, executed only when explicitly requested together
  with `never`.

## Inventory Example

Standalone mode:

```yaml
all:
  hosts:
    node1:
      ansible_host: 10.0.0.10
      certs_scanner_exporter_mode: "standalone"
      certs_scanner_exporter_env: "prod"
      certs_scanner_exporter_is: "billing"
      certs_scanner_exporter_metrics_group: "platform"
      certs_scanner_exporter_roots:
        - "/etc"
        - "/opt"
```

Helper mode:

```yaml
all:
  hosts:
    node1:
      ansible_host: 10.0.0.10
      certs_scanner_exporter_mode: "helper"
      certs_scanner_exporter_user: "sys_certs_scanner"
      certs_scanner_exporter_group: "sys_certs_scanner"
      certs_scanner_exporter_kubernetes_enabled: true
      certs_scanner_exporter_kubernetes_api_url: "https://127.0.0.1:35865"
      certs_scanner_exporter_kubernetes_token_file: "/etc/certs-scanner/kubernetes-token"
      certs_scanner_exporter_kubernetes_ca_file: "/etc/certs-scanner/kubernetes-ca.crt"
      certs_scanner_exporter_kubernetes_all_namespaces: true
```

## Playbook Example

```yaml
---
- name: Install certificate scanner exporter
  hosts: cert_scanner_nodes
  become: true
  roles:
    - role: certs-scanner-exporter
```

Removal:

```bash
ansible-playbook playbook.yml --tags clean,never
```

## Molecule

The `molecule/default` and `molecule/helper` scenarios use the Docker driver
and a systemd container based on `geerlingguy/docker-rockylinux9-ansible`.
They verify:

- systemd service activity;
- executable file presence;
- config file presence;
- `/health`, `/metrics`, and `/csv` responses.

The `helper` scenario also verifies the user, group, helper file, and sudoers
rule.

Run:

```bash
cd roles/certs-scanner-exporter
molecule test
molecule test -s helper
```
