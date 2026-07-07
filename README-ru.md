# certs_scanner_exporter

[![Версия 1.1.0](https://img.shields.io/badge/version-1.1.0-blue.svg)](CHANGELOG-ru.md)

Асинхронный exporter на Python 3.8 для инвентаризации локальных X.509
сертификатов.

Exporter в фоне сканирует файлы сертификатов, получает сертификаты от
настроенных локальных TLS-приложений и отдает последний завершенный результат
на отдельных HTTP-портах для Prometheus и CSV. Имена метрик и labels совместимы
с legacy-реализацией на Ansible/bash в каталоге `example/`.

## Требования

- Python 3.8
- `openssl` в `PATH` или `--openssl-bin /path/to/openssl`
- Обязательных Python-пакетов нет
- Опционально: PyYAML. Если он не установлен, встроенный parser поддерживает
  простой YAML-формат из `certs_scanner_exporter.yml`.

## Быстрый старт

```bash
python3 certs_scanner_exporter.py
```

Если в текущем каталоге есть `certs_scanner_exporter.yml`, он загружается
автоматически. Чтобы использовать другой файл:

```bash
python3 certs_scanner_exporter.py --config /etc/certs_scanner_exporter.yml
```

## Варианты запуска

Root exporter:

- запускайте `certs_scanner_exporter.py` от root, если exporter должен
  сканировать весь хост;
- используйте hardened пример unit-файла
  `certs-scanner-exporter-root.service` из этого репозитория;
- unit оставляет сервис read-only и ограничивает capabilities до
  `CAP_DAC_READ_SEARCH`.

Exporter с helper:

- используйте файлы из `with-helper/`, если HTTP exporter должен работать от
  обычного пользователя;
- каталог `with-helper/` самодостаточный и не импортирует top-level exporter
  module;
- `with-helper/certs_scanner_helper.py` запускается от root через `sudo -n` и
  печатает JSON;
- `with-helper/certs_scanner_exporter_with_helper.py` отдает HTTP и рендерит
  Prometheus/CSV из JSON helper;
- примеры sudoers и запуска есть в `with-helper/README-ru.md`.

## HTTP endpoints

Порты по умолчанию:

- Prometheus: `0.0.0.0:9104`
- CSV: `0.0.0.0:9105`

Endpoints:

- `/metrics` отдает Prometheus text format на metrics-порту
- `/csv` отдает CSV с разделителем `;` на CSV-порту
- `/config` отдает фактический runtime config в YAML на обоих портах
- `/health` отдает `ok` на обоих портах

TLS для обоих HTTP listener-ов включается одной парой cert/key:

```yaml
http_tls_enabled: true
http_tls_cert_file: "/etc/certs-scanner-exporter/http.crt"
http_tls_key_file: "/etc/certs-scanner-exporter/http.key"
```

После включения TLS оба порта работают как HTTPS. Для защиты от слишком
крупных или медленных запросов есть лимиты:

```yaml
http_max_request_line: 4096
http_max_headers_size: 16384
http_max_concurrent_clients: 100
```

## Сканирование

Сканирование файлов:

- корни по умолчанию: `/`
- расширения по умолчанию: `.cer`, `.crt`, `.pem`, `.der`, `.p7`, `.p7b`,
  `.p7c`, `.p7s`
- интервал сканирования по умолчанию: `86400` секунд, один раз в день
- PEM bundles разделяются для всех настроенных расширений, включая `.cer`,
  `.crt`, `.pem` и PKCS#7-style расширения
- DER-файлы без PEM-блоков разбираются как один сертификат fallback-режимом
- PKCS#7/CMS-файлы разбираются через `openssl pkcs7 -print_certs`, затем
  каждый вложенный сертификат разбирается той же логикой `openssl x509`
- исключения являются substring-совпадениями, как legacy `grep -v`

Сканирование приложений:

- настраивается через `certs_scanner_apps`
- проверяет, открыт ли TCP-порт
- запускает `openssl s_client -showcerts`
- разбирает первый возвращенный сертификат
- выставляет labels как `filename="<app_name>"` и
  `filepath="<app_name>:<port>"`

Сканирование Kubernetes API:

- при запуске через systemd exporter работает на хосте и ходит в Kubernetes
  API по URL из `kubernetes_api_url`
- использует Kubernetes API напрямую, без `kubectl` в runtime
- `kubectl` нужен только для подготовки ServiceAccount, RBAC, token и CA-файла
- читает похожие на сертификаты ключи из Secrets и ConfigMaps
- расширения ключей по умолчанию: `.cer`, `.crt`, `.pem`, `.der`, `.p7`,
  `.p7b`, `.p7c`, `.p7s`
- значения Secret читаются из `data` и base64-декодируются
- значения ConfigMap читаются из `data` как текст и из `binaryData` как base64
- для Kubernetes сертификатов `filename` равен URL Kubernetes API, а
  `filepath` имеет вид `k8s://<namespace>/<secret|cm>/<object-name>/<key>`
- `namespace` здесь означает Kubernetes namespace, где лежат Secret/ConfigMap,
  а не systemd/Linux namespace и не место запуска exporter

## Метрики

Exporter отдает те же имена метрик, что legacy-шаблон:

- `x509_cert_expired`
- `x509_cert_not_after`
- `x509_cert_not_before`
- `x509_cert_scan_time`

Также exporter отдает метрики состояния и счетчики сканирования:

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

`sha256` остается только в CSV и не экспортируется как Prometheus label.
Метрики exporter `certs_scanner_*` используют общие labels `new_instance`,
`nodename`, `new_env`, `new_is`, `new_job` и `scan_time`.
У `certs_scanner_parse_errors_total` дополнительно есть label `reason`.

CSV-строки сохраняют порядок полей из `certs_scanner_table_headers` в
`example/main.yml`.

## Источники полей

Файловые сертификаты разбираются через `openssl x509`. PKCS#7/CMS-файлы сначала
раскрываются через `openssl pkcs7 -print_certs`. Сертификаты приложений сначала
получаются через `openssl s_client -showcerts`, затем разбираются той же логикой
`openssl x509`.

| Поле | Источник OpenSSL | Примечание |
| --- | --- | --- |
| `not_after` / CSV `Not_after` | `openssl x509 -noout -dates`, `notAfter=` | В Prometheus значение в epoch seconds; в CSV локальное время `dd-mm-YYYY HH:MM:SS`. |
| `not_before` / CSV `Not_before` | `openssl x509 -noout -dates`, `notBefore=` | В Prometheus значение в epoch seconds; в CSV локальное время `dd-mm-YYYY HH:MM:SS`. |
| `expired` | Вычисляется из `notAfter` и текущего времени | `1`, если `notAfter` меньше текущего времени, иначе `0`. |
| `issuer_CN` | `openssl x509 -noout -issuer -nameopt utf8` | Текст после последнего шаблона `CN =`, как в legacy parsing. |
| `subject_CN` | `openssl x509 -noout -subject -nameopt utf8` | Текст после последнего шаблона `CN =`, как в legacy parsing. |
| `serial` | `openssl x509 -noout -serial` | Значение после `serial=`. |
| `san` | `openssl x509 -noout -text`, `X509v3 Subject Alternative Name` | DNS-записи уплотняются и разделяются через `;`. |
| `key_usage` | `openssl x509 -noout -text`, `X509v3 Key Usage` | Последняя строка значения без пробелов. |
| `ext_key_usage` | `openssl x509 -noout -text`, `X509v3 Extended Key Usage` | Последняя строка значения без пробелов. |
| `sig_alg` | `openssl x509 -noout -text`, первый `Signature Algorithm:` | То же значение, что legacy `SIG_ALG`. |
| `key_size` | `openssl x509 -noout -text`, `Public-Key:` или `Key-Length:` | Размер ключа в битах, то же значение, что legacy `KEY_SIZE`. |
| CSV `sha256` | `openssl x509 -noout -fingerprint -sha256` | Значение после `SHA256 Fingerprint=`; только CSV. |
| `akid` | `X509v3 Authority Key Identifier`, `keyid:` | Двоеточия удаляются, как в legacy `AKID`. |
| `skid` | `X509v3 Subject Key Identifier` | Двоеточия и начальные пробелы удаляются, как в legacy `SKID`. |
| `issuer_serial` | `X509v3 Authority Key Identifier`, `serial:` | Двоеточия удаляются, как в legacy `ISSUER_SERIAL`. |
| `is_ca` | `X509v3 Basic Constraints`, строка с `CA:` | То же значение, что legacy `IS_CA`, например `CA:FALSE`. |
| `scan_time` / CSV `Scan_time` | Timestamp сканирования exporter | В Prometheus значение в epoch seconds; в CSV локальное время `dd-mm-YYYY HH:MM:SS`. |

## Конфигурация

В репозитории есть `certs_scanner_exporter.yml` со списком исключений из
`example/main.yml`, плюс `/proc` и `/run/user`.

Пример:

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

Приоритет настроек: CLI-аргументы выше переменных окружения, переменные
окружения выше YAML, YAML выше встроенных default-значений.

Пример переопределения:

```bash
python3 certs_scanner_exporter.py \
  --root /etc --root /opt \
  --exclude /etc/pki --exclude ca-bundle \
  --env prod --new-is billing \
  --metrics-port 9104 --csv-port 9105 \
  --scan-interval 86400
```

Переменные окружения используют префикс `CERTS_SCANNER_`, например:

```bash
CERTS_SCANNER_ROOTS=/etc,/opt
CERTS_SCANNER_SCAN_INTERVAL=86400
```

## Kubernetes RBAC

Чтение Kubernetes Secrets чувствительно: API возвращает все ключи в доступных
Secret objects, включая private keys, tokens и passwords. RBAC нужно ограничить
максимально узко.

Рекомендации:

- если нужно получить сертификаты из всего Kubernetes, включить
  `kubernetes_all_namespaces: true` и выдать ServiceAccount ClusterRole
- если нужен только ограниченный набор Kubernetes namespaces, использовать
  `kubernetes_namespaces` и namespace-scoped Role/RoleBinding
- операционно отделять certificate Secrets через labels и namespaces, хотя
  exporter пока не добавляет Kubernetes labels в Prometheus metrics
- `list/get` для `configmaps` давать шире только при необходимости
- `list/get` для `secrets` давать только там, где ожидаются certificate Secrets
- готовые тестовые скрипты для ServiceAccount лежат в `test-sa/`

Минимальный namespace-scoped RBAC пример:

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

## Внешние файловые системы

`skip_external_filesystems` включен по умолчанию. Exporter читает
`/proc/self/mountinfo` и исключает mount points с сетевыми или внешними типами
ФС: `nfs`, `nfs4`, `cifs`, `smb3`, `sshfs`, `ceph`, `glusterfs` и другими.

Отключайте это только если удаленные mount points нужно сканировать намеренно:

```bash
python3 certs_scanner_exporter.py --no-skip-external-filesystems
```

Другие стандартные пути, которые часто стоит исключить ради времени
сканирования:

- `/sys`: kernel pseudo filesystem, обычно не содержит полезного inventory
  сертификатов
- `/dev`: device nodes и pseudo files, для поиска сертификатов не нужен
- `/run`: временное runtime-состояние; минимум стоит оставлять `/run/user`
  исключенным
- `/tmp` и `/var/tmp`: опционально, зависит от того, хранят ли приложения там
  релевантные сертификаты

## One-shot режим

```bash
python3 certs_scanner_exporter.py --root /etc --dump prometheus
python3 certs_scanner_exporter.py --root /etc --dump csv
```

## Автор

**Tarasov Dmitry**
- Email: dtarasov7@gmail.com

## Атрибуция
Части этого кода были сгенерированы с помощью ассистента
