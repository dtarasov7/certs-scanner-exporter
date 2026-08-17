# Журнал изменений

## [1.2.0] - 2026-07-22

### Изменено

- `/metrics`, `/csv`, `/health` и `/config` теперь используют один HTTP
  listener на порту `9104` по умолчанию.

### Добавлено

- Prometheus label и CSV-столбец `group`.

## [1.1.0] - 2026-06-29

### Добавлено

- Сканирование файлов и Kubernetes keys с расширениями `.der`, `.p7`, `.p7b`,
  `.p7c` и `.p7s` по умолчанию.
- Разбор PKCS#7/CMS через `openssl pkcs7 -print_certs`.
- Метрики состояния и счетчики сканирования exporter с префиксом
  `certs_scanner_*`.
- Prometheus label `scan_time` у метрик сертификатов и exporter.

## [1.0.0] - 2026-06-25

### Добавлено

- Асинхронный exporter сертификатов на Python 3.8.
- Фоновое сканирование файлов `.cer`, `.crt` и `.pem`.
- Поддержка PEM bundle для каждого настроенного расширения сертификатов.
- Сканирование TLS-приложений через `openssl s_client -showcerts`.
- Prometheus endpoint `/metrics`.
- CSV endpoint `/csv`.
- Endpoint effective configuration `/config`.
- YAML-конфигурация с совместимостью с legacy Ansible variables.
- Интервал сканирования по умолчанию один раз в день: `86400` секунд.
- Исключение внешних файловых систем для NFS, CIFS, SSHFS, Ceph, GlusterFS и похожих типов mount points.
- Prometheus labels, совместимые с legacy-ролью и расширенные metadata подписи и ключа.
- Документация на английском и русском языках.
- Архитектурные диаграммы PlantUML.
- Helper-backed вариант exporter для запуска HTTP-части без root и scan-helper через sudo.
- Пример hardened systemd unit для запуска root exporter.
- Самодостаточный код `with-helper`, не импортирующий top-level exporter module.
- Опциональный Kubernetes API source для сертификатов из Secrets и ConfigMaps.
