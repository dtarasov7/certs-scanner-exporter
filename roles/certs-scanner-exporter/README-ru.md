# Роль certs-scanner-exporter

Версия: 1.2.0

Роль устанавливает `certs_scanner_exporter` на целевой сервер как systemd-сервис.
Поддерживаются два режима:

- `standalone` - exporter запускается от `root` и сам выполняет сканирование;
- `helper` - HTTP exporter запускается от системного пользователя
  `sys_certs_scanner`, а privileged scan выполняет
  `certs_scanner_helper.py` через `sudo -n`.

Исполняемые файлы размещаются в `/srv/certs-scanner`, конфигурация - в
`/etc/certs-scanner`.

## Основные переменные

Все переменные имеют префикс `certs_scanner_exporter_`.

| Переменная | Значение по умолчанию | Описание |
| --- | --- | --- |
| `certs_scanner_exporter_role_version` | `1.2.0` | Версия роли. |
| `certs_scanner_exporter_mode` | `standalone` | Режим работы: `standalone` или `helper`. |
| `certs_scanner_exporter_source_dir` | `{{ role_path }}/../..` | Каталог с единственным экземпляром standalone exporter source на control node. |
| `certs_scanner_exporter_helper_source_dir` | `{{ certs_scanner_exporter_source_dir }}/with-helper` | Каталог с единственным экземпляром helper-mode source на control node. |
| `certs_scanner_exporter_service_name` | `certs-scanner-exporter` | Имя systemd unit. |
| `certs_scanner_exporter_exec_dir` | `/srv/certs-scanner` | Каталог исполняемых файлов. |
| `certs_scanner_exporter_config_dir` | `/etc/certs-scanner` | Каталог конфигурации. |
| `certs_scanner_exporter_config_file` | `/etc/certs-scanner/certs_scanner_exporter.yml` | Итоговый YAML-конфиг exporter. |
| `certs_scanner_exporter_user` | `sys_certs_scanner` | Пользователь для helper-режима. |
| `certs_scanner_exporter_group` | `sys_certs_scanner` | Группа для helper-режима. |
| `certs_scanner_exporter_roots` | `["/"]` | Корни файлового сканирования. |
| `certs_scanner_exporter_env` | `nd` | Значение label `env` и CSV поля Env. |
| `certs_scanner_exporter_is` | `nd` | Значение label `is` и CSV поля InfomSys. |
| `certs_scanner_exporter_metrics_group` | `nd` | Значение label `group` и CSV поля Group. |
| `certs_scanner_exporter_http_host` | `0.0.0.0` | Адрес общего HTTP listener-а. |
| `certs_scanner_exporter_http_port` | `9104` | Общий порт listener-а для `/metrics`, `/csv`, `/health` и `/config`. |
| `certs_scanner_exporter_http_tls_enabled` | `false` | Включить HTTPS для `/metrics` и `/csv`. |
| `certs_scanner_exporter_http_tls_cert_file` | `""` | Путь к TLS certificate chain. |
| `certs_scanner_exporter_http_tls_key_file` | `""` | Путь к TLS private key. |
| `certs_scanner_exporter_http_max_request_line` | `4096` | Максимальный размер request line. |
| `certs_scanner_exporter_http_max_headers_size` | `16384` | Максимальный суммарный размер headers. |
| `certs_scanner_exporter_http_max_concurrent_clients` | `100` | Максимум одновременных HTTP-клиентов. |
| `certs_scanner_exporter_scan_interval` | `86400` | Интервал сканирования в секундах. |
| `certs_scanner_exporter_openssl_bin` | `openssl` | Команда или путь к openssl. |
| `certs_scanner_exporter_openssl_timeout` | `10` | Таймаут openssl-вызовов. |
| `certs_scanner_exporter_tcp_timeout` | `2` | Таймаут TCP-проверок приложений. |
| `certs_scanner_exporter_cert_extensions` | `cer`, `crt`, `pem`, `der`, `p7`, `p7b`, `p7c`, `p7s` | Расширения файлов сертификатов. |
| `certs_scanner_exporter_exclude_certs` | см. `defaults/main.yml` | Подстроки путей, которые исключаются из сканирования. |
| `certs_scanner_exporter_apps` | `[]` | TLS-приложения для проверки, список словарей `name`, `port`, опционально `host`, `server_name`. |
| `certs_scanner_exporter_kubernetes_enabled` | `false` | Включить чтение сертификатов из Kubernetes API. |
| `certs_scanner_exporter_kubernetes_api_url` | `https://kubernetes.default.svc` | URL Kubernetes API. |
| `certs_scanner_exporter_kubernetes_token_file` | serviceaccount token path | Файл bearer token. |
| `certs_scanner_exporter_kubernetes_ca_file` | serviceaccount CA path | Файл CA для проверки Kubernetes API TLS. |
| `certs_scanner_exporter_kubernetes_namespaces` | `[]` | Список Kubernetes namespaces для namespace-scoped scan. |
| `certs_scanner_exporter_kubernetes_all_namespaces` | `false` | Читать Secrets/ConfigMaps во всех Kubernetes namespaces. |
| `certs_scanner_exporter_kubernetes_include_secrets` | `true` | Читать Kubernetes Secrets. |
| `certs_scanner_exporter_kubernetes_include_configmaps` | `true` | Читать Kubernetes ConfigMaps. |
| `certs_scanner_exporter_log_level` | `INFO` | Уровень логирования Python. |

Полный список переменных находится в `defaults/main.yml`.

## Вывод exporter

Устанавливаемый exporter поддерживает PEM bundles, DER-сертификаты и
PKCS#7/CMS-файлы. Prometheus-метрики сертификатов и scan metrics exporter
содержат label `scan_time`. Метрики состояния и счетчики сканирования exporter
используют префикс `certs_scanner_*`.

## Теги

- `pre-req` - проверки ОС и установка пакетов;
- `user` - пользователь, группа и каталоги;
- `install` - установка Python-файлов exporter;
- `ssl` - проверка TLS cert/key, если включен HTTPS;
- `config` - config, systemd unit, sudoers, logrotate и запуск сервиса;
- `clean` - удаление роли, запускается только явно вместе с `never`.

## Пример inventory

Standalone-режим:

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

Helper-режим:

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

## Пример playbook

```yaml
---
- name: Install certificate scanner exporter
  hosts: cert_scanner_nodes
  become: true
  roles:
    - role: certs-scanner-exporter
```

Удаление:

```bash
ansible-playbook playbook.yml --tags clean,never
```

## Molecule

Сценарии `molecule/default` и `molecule/helper` используют Docker driver и
systemd-контейнер на базе `geerlingguy/docker-rockylinux9-ansible`.
Проверяются:

- активность systemd-сервиса;
- наличие исполняемого файла;
- наличие конфигурационного файла;
- ответы `/health`, `/metrics` и `/csv`.

Сценарий `helper` дополнительно проверяет пользователя, группу, helper-файл и
sudoers-правило.

Запуск:

```bash
cd roles/certs-scanner-exporter
molecule test
molecule test -s helper
```
