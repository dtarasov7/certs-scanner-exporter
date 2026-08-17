# Exporter с helper

В этом каталоге находится split-вариант запуска:

- `certs_scanner_exporter_with_helper.py` работает от обычного пользователя и
  отдает HTTP endpoints.
- `certs_scanner_helper.py` запускается от root через `sudo -n`, выполняет
  файловое, app TLS и Kubernetes API сканирование и пишет JSON records в
  stdout.
- `certs_scanner_common.py` содержит локальный scanner, renderer, config и
  HTTP-код, используемый обоими скриптами.

Каталог самодостаточный и не импортирует `../certs_scanner_exporter.py`.

PlantUML-диаграмма этого варианта: `diagram/helper-architecture-ru.puml`.

`/metrics`, `/csv`, `/health` и `/config` используют общий listener,
настраиваемый через `http_host` и `http_port` (по умолчанию `0.0.0.0:9104`).
TLS и HTTP-лимиты настраиваются теми же параметрами, что и в основном exporter:
`http_tls_enabled`, `http_tls_cert_file`, `http_tls_key_file`,
`http_max_request_line`, `http_max_headers_size`, `http_max_concurrent_clients`.

Разбор сертификатов, включая DER и PKCS#7/CMS-файлы, и scan metrics
`certs_scanner_*` совпадают с основным exporter. Prometheus metrics используют
общие labels `nodename`, `env`, `is` и `group`.

Пример sudoers:

```sudoers
certscan ALL=(root) NOPASSWD: /usr/local/libexec/certs_scanner_helper.py --config /etc/certs_scanner_exporter.yml
```

Пример запуска exporter:

```bash
python3 with-helper/certs_scanner_exporter_with_helper.py \
  --config /etc/certs_scanner_exporter.yml \
  --helper-command "/usr/local/libexec/certs_scanner_helper.py" \
  --helper-timeout 3600
```

Локальная проверка без sudo:

```bash
python3 with-helper/certs_scanner_exporter_with_helper.py \
  --config "" \
  --root example \
  --no-sudo \
  --helper-command "python3 with-helper/certs_scanner_helper.py --config '' --root example" \
  --dump prometheus
```

Helper script и его config должны принадлежать `root:root` и не должны быть
доступны на запись пользователю exporter.

Для самого строгого sudoers правила храните roots, excludes и app targets в
root-owned config helper и используйте фиксированную helper command.
