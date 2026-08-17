# Helper-backed exporter

This directory contains a split deployment variant:

- `certs_scanner_exporter_with_helper.py` runs as an ordinary user and serves
  HTTP endpoints.
- `certs_scanner_helper.py` runs as root through `sudo -n`, performs the scan,
  including file, app TLS, and Kubernetes API sources, and writes JSON records
  to stdout.
- `certs_scanner_common.py` contains the local scanner, renderer, config, and
  HTTP code used by both scripts.

The directory is self-contained and does not import `../certs_scanner_exporter.py`.

PlantUML diagram for this variant: `diagram/helper-architecture-ru.puml`.

`/metrics`, `/csv`, `/health`, and `/config` share the listener configured by
`http_host` and `http_port` (`0.0.0.0:9104` by default). TLS and HTTP limits use
the same settings as the main exporter: `http_tls_enabled`,
`http_tls_cert_file`, `http_tls_key_file`, `http_max_request_line`,
`http_max_headers_size`, and
`http_max_concurrent_clients`.

Certificate parsing, including DER and PKCS#7/CMS files, and the
`certs_scanner_*` scan metrics match the main exporter. Prometheus metrics use
the `nodename`, `env`, `is`, and `group` common labels.

Example sudoers rule:

```sudoers
certscan ALL=(root) NOPASSWD: /usr/local/libexec/certs_scanner_helper.py --config /etc/certs_scanner_exporter.yml
```

Example exporter command:

```bash
python3 with-helper/certs_scanner_exporter_with_helper.py \
  --config /etc/certs_scanner_exporter.yml \
  --helper-command "/usr/local/libexec/certs_scanner_helper.py" \
  --helper-timeout 3600
```

For local testing without sudo:

```bash
python3 with-helper/certs_scanner_exporter_with_helper.py \
  --config "" \
  --root example \
  --no-sudo \
  --helper-command "python3 with-helper/certs_scanner_helper.py --config '' --root example" \
  --dump prometheus
```

The helper script and its config should be owned by `root:root` and must not be
writable by the exporter user.

For the strictest sudoers rule, keep scan roots, excludes, and app targets in
the root-owned helper config and use a fixed helper command.
