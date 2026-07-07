# certs_scanner_exporter

[![Version 1.1.0](https://img.shields.io/badge/version-1.1.0-blue.svg)](CHANGELOG.md)

Asynchronous Python 3.8 exporter for local X.509 certificate inventory.

The exporter scans certificate files in the background, fetches certificates
from configured local TLS applications, and serves the last completed scan on
separate HTTP ports for Prometheus and CSV output. Metric names and labels are
compatible with the legacy Ansible/bash implementation in `example/`.

## Requirements

- Python 3.8
- `openssl` in `PATH`, or `--openssl-bin /path/to/openssl`
- No required Python packages
- Optional: PyYAML. If it is not installed, the built-in parser supports the
  simple YAML shape used by `certs_scanner_exporter.yml`.

## Quick Start

```bash
python3 certs_scanner_exporter.py
```

If `certs_scanner_exporter.yml` exists in the current directory, it is loaded
automatically. To use another config file:

```bash
python3 certs_scanner_exporter.py --config /etc/certs_scanner_exporter.yml
```

## Deployment Variants

Root exporter:

- run `certs_scanner_exporter.py` as root when the exporter must scan the whole
  host;
- use the hardened example unit
  `certs-scanner-exporter-root.service` from this repository;
- the unit keeps the service read-only and limits capabilities to
  `CAP_DAC_READ_SEARCH`.

Helper-backed exporter:

- use files in `with-helper/` when the HTTP exporter should run as an ordinary
  user;
- the `with-helper/` directory is self-contained and does not import the
  top-level exporter module;
- `with-helper/certs_scanner_helper.py` runs as root through `sudo -n` and
  prints JSON;
- `with-helper/certs_scanner_exporter_with_helper.py` serves HTTP and renders
  Prometheus/CSV from helper JSON;
- see `with-helper/README.md` for sudoers and launch examples.

## HTTP Endpoints

Default ports:

- Prometheus: `0.0.0.0:9104`
- CSV: `0.0.0.0:9105`

Endpoints:

- `/metrics` returns Prometheus text format on the metrics port
- `/csv` returns semicolon-separated CSV on the CSV port
- `/config` returns the effective runtime config as YAML on both ports
- `/health` returns `ok` on both ports

TLS for both HTTP listeners is enabled with one cert/key pair:

```yaml
http_tls_enabled: true
http_tls_cert_file: "/etc/certs-scanner-exporter/http.crt"
http_tls_key_file: "/etc/certs-scanner-exporter/http.key"
```

After TLS is enabled both ports serve HTTPS. These limits protect the minimal
HTTP server from oversized or slow requests:

```yaml
http_max_request_line: 4096
http_max_headers_size: 16384
http_max_concurrent_clients: 100
```

## Scanning

File scanning:

- default roots: `/`
- default extensions: `.cer`, `.crt`, `.pem`, `.der`, `.p7`, `.p7b`, `.p7c`,
  `.p7s`
- default scan interval: `86400` seconds, once per day
- PEM bundles are split for every configured extension, including `.cer`,
  `.crt`, `.pem`, and PKCS#7-style extensions
- non-bundle DER files are parsed as a single certificate fallback
- PKCS#7/CMS files are parsed through `openssl pkcs7 -print_certs`, then each
  embedded certificate is parsed through the same `openssl x509` logic
- exclusions are substring matches, matching the legacy `grep -v` behavior

Application scanning:

- configured through `certs_scanner_apps`
- checks whether the TCP port is open
- runs `openssl s_client -showcerts`
- parses the first returned certificate
- emits labels as `filename="<app_name>"` and
  `filepath="<app_name>:<port>"`

Kubernetes API scanning:

- when run as a systemd service, the exporter runs on the host and connects to
  the Kubernetes API URL from `kubernetes_api_url`
- uses the Kubernetes API directly, without `kubectl` at runtime
- `kubectl` is only needed to prepare the ServiceAccount, RBAC, token, and CA
  file
- reads certificate-like keys from Secrets and ConfigMaps
- supported key extensions default to `.cer`, `.crt`, `.pem`, `.der`, `.p7`,
  `.p7b`, `.p7c`, and `.p7s`
- Secret values are read from `data` and base64-decoded
- ConfigMap values are read from `data` as text and from `binaryData` as
  base64
- for Kubernetes certificates, `filename` is the Kubernetes API URL and
  `filepath` is `k8s://<namespace>/<secret|cm>/<object-name>/<key>`
- `namespace` here means the Kubernetes namespace containing the Secret or
  ConfigMap, not a systemd/Linux namespace and not where the exporter runs

## Metrics

The exporter emits the same metric names as the legacy template:

- `x509_cert_expired`
- `x509_cert_not_after`
- `x509_cert_not_before`
- `x509_cert_scan_time`

Exporter scan health and counters are also exposed:

- `certs_scanner_scan_success`
- `certs_scanner_last_success_timestamp`
- `certs_scanner_last_scan_duration_seconds`
- `certs_scanner_files_seen_total`
- `certs_scanner_files_parsed_total`
- `certs_scanner_files_skipped_total`
- `certs_scanner_apps_seen_total`
- `certs_scanner_apps_parsed_total`
- `certs_scanner_kubernetes_objects_seen_total`
- `certs_scanner_certificates_total`
- `certs_scanner_parse_errors_total`

Labels:

```text
new_instance, nodename, new_env, new_is, new_job, filename, filepath,
issuer_CN, subject_CN, serial, san, key_usage, ext_key_usage, sig_alg,
key_size, akid, skid, issuer_serial, is_ca, scan_time
```

`sha256` is kept in CSV output only and is not exported as a Prometheus label.
The `certs_scanner_*` exporter metrics use the common labels
`new_instance`, `nodename`, `new_env`, `new_is`, `new_job`, and `scan_time`.
The `certs_scanner_parse_errors_total` metric also has a `reason` label.

CSV rows keep the same field order as `certs_scanner_table_headers` in
`example/main.yml`.

## Field Sources

File certificates are parsed from `openssl x509`. PKCS#7/CMS files are first
expanded with `openssl pkcs7 -print_certs`. Application certificates are first
fetched with `openssl s_client -showcerts`, then parsed with the same
`openssl x509` logic.

| Field | OpenSSL source | Notes |
| --- | --- | --- |
| `not_after` / CSV `Not_after` | `openssl x509 -noout -dates`, `notAfter=` | Prometheus value is epoch seconds; CSV value is local `dd-mm-YYYY HH:MM:SS`. |
| `not_before` / CSV `Not_before` | `openssl x509 -noout -dates`, `notBefore=` | Prometheus value is epoch seconds; CSV value is local `dd-mm-YYYY HH:MM:SS`. |
| `expired` | Computed from `notAfter` and current time | `1` when `notAfter` is earlier than current time, else `0`. |
| `issuer_CN` | `openssl x509 -noout -issuer -nameopt utf8` | Text after the last `CN =` pattern, matching legacy parsing. |
| `subject_CN` | `openssl x509 -noout -subject -nameopt utf8` | Text after the last `CN =` pattern, matching legacy parsing. |
| `serial` | `openssl x509 -noout -serial` | Value after `serial=`. |
| `san` | `openssl x509 -noout -text`, `X509v3 Subject Alternative Name` | DNS entries are compacted and separated with `;`. |
| `key_usage` | `openssl x509 -noout -text`, `X509v3 Key Usage` | Last value line with spaces removed. |
| `ext_key_usage` | `openssl x509 -noout -text`, `X509v3 Extended Key Usage` | Last value line with spaces removed. |
| `sig_alg` | `openssl x509 -noout -text`, first `Signature Algorithm:` | Same value as legacy `SIG_ALG`. |
| `key_size` | `openssl x509 -noout -text`, `Public-Key:` or `Key-Length:` | Numeric bit size, same value as legacy `KEY_SIZE`. |
| CSV `sha256` | `openssl x509 -noout -fingerprint -sha256` | Value after `SHA256 Fingerprint=`; CSV only. |
| `akid` | `X509v3 Authority Key Identifier`, `keyid:` | Colons are removed, same as legacy `AKID`. |
| `skid` | `X509v3 Subject Key Identifier` | Colons and leading whitespace are removed, same as legacy `SKID`. |
| `issuer_serial` | `X509v3 Authority Key Identifier`, `serial:` | Colons are removed, same as legacy `ISSUER_SERIAL`. |
| `is_ca` | `X509v3 Basic Constraints`, line containing `CA:` | Same value as legacy `IS_CA`, for example `CA:FALSE`. |
| `scan_time` / CSV `Scan_time` | Exporter scan timestamp | Prometheus value is epoch seconds; CSV value is local `dd-mm-YYYY HH:MM:SS`. |

## Configuration

The repository includes `certs_scanner_exporter.yml` with the legacy exclude
list from `example/main.yml`, plus `/proc` and `/run/user`.

Example:

```yaml
roots:
  - "/"

certs_scanner_env: "prod"
certs_scanner_is: "billing"

metrics_host: "0.0.0.0"
metrics_port: 9104
csv_host: "0.0.0.0"
csv_port: 9105
http_tls_enabled: false
http_tls_cert_file: ""
http_tls_key_file: ""
http_max_request_line: 4096
http_max_headers_size: 16384
http_max_concurrent_clients: 100
scan_interval: 86400

certs_scanner_cert_extentions:
  - "cer"
  - "crt"
  - "pem"
  - "der"
  - "p7"
  - "p7b"
  - "p7c"
  - "p7s"

certs_scanner_exclude_certs:
  - "/proc"
  - "/run/user"
  - "cacert"
  - "/etc/pki"

certs_scanner_apps:
  - name: "kafka"
    port: 9092

kubernetes_enabled: true
kubernetes_api_url: "https://127.0.0.1:35865"
kubernetes_token_file: "/etc/certs-scanner-exporter/kubernetes-token"
kubernetes_ca_file: "/etc/certs-scanner-exporter/kubernetes-ca.crt"
kubernetes_namespace_file: ""
kubernetes_namespaces: []
kubernetes_all_namespaces: true
kubernetes_include_secrets: true
kubernetes_include_configmaps: true
kubernetes_key_extensions:
  - "cer"
  - "crt"
  - "pem"
  - "der"
  - "p7"
  - "p7b"
  - "p7c"
  - "p7s"
```

CLI arguments override environment variables, environment variables override
YAML, and YAML overrides built-in defaults.

Useful overrides:

```bash
python3 certs_scanner_exporter.py \
  --root /etc --root /opt \
  --exclude /etc/pki --exclude ca-bundle \
  --env prod --new-is billing \
  --metrics-port 9104 --csv-port 9105 \
  --scan-interval 86400
```

Environment variables use the `CERTS_SCANNER_` prefix, for example:

```bash
CERTS_SCANNER_ROOTS=/etc,/opt
CERTS_SCANNER_SCAN_INTERVAL=86400
```

## Kubernetes RBAC

Reading Kubernetes Secrets is sensitive: the API returns every key in the
allowed Secret objects, including private keys, tokens, and passwords. Keep RBAC
as narrow as possible.

Recommended approaches:

- to collect certificates from the whole Kubernetes cluster, enable
  `kubernetes_all_namespaces: true` and bind the ServiceAccount with a
  ClusterRole
- to limit the scan scope, use `kubernetes_namespaces` and namespace-scoped
  Role/RoleBinding
- prefer labels and separate namespaces operationally, even though the exporter
  currently does not add Kubernetes labels to Prometheus metrics
- grant `list/get` for `configmaps` more broadly only if needed
- grant `list/get` for `secrets` only where certificate Secrets are expected
- ready-to-use ServiceAccount scripts live in `test-sa/`

Minimal namespace-scoped RBAC example:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: certs-scanner
  namespace: prod
rules:
  - apiGroups: [""]
    resources: ["secrets", "configmaps"]
    verbs: ["get", "list"]
```

## External Filesystems

`skip_external_filesystems` is enabled by default. The exporter reads
`/proc/self/mountinfo` and prunes mount points with network or external
filesystem types such as `nfs`, `nfs4`, `cifs`, `smb3`, `sshfs`, `ceph`, and
`glusterfs`.

Disable it only when scanning remote mounts is intentional:

```bash
python3 certs_scanner_exporter.py --no-skip-external-filesystems
```

Additional standard paths often worth excluding for scan-time reasons:

- `/sys`: kernel pseudo filesystem, usually no useful certificate inventory
- `/dev`: device nodes and pseudo files, not useful for certificate scans
- `/run`: volatile runtime state; keep `/run/user` excluded at minimum
- `/tmp` and `/var/tmp`: optional, depends on whether applications store
  relevant certificates there

## One-shot Mode

```bash
python3 certs_scanner_exporter.py --root /etc --dump prometheus
python3 certs_scanner_exporter.py --root /etc --dump csv
```

## Author

**Tarasov Dmitry**
- Email: dtarasov7@gmail.com

## Attribution
Parts of this code were generated with assistance
