# Test ServiceAccount for Kubernetes certificate scan

Эти скрипты создают Kubernetes ServiceAccount для exporter, который
запускается на хосте через systemd и читает Kubernetes API снаружи кластера.
Exporter не запускается в Kubernetes.

Важно: Kubernetes ServiceAccount всегда является namespaced object. Поэтому
`SA_NAMESPACE=cert-scanner` нужен только как место хранения самого
ServiceAccount в Kubernetes. Это не ограничивает сканирование. Доступ на
чтение выдается через `ClusterRole`, поэтому exporter может читать
`secrets` и `configmaps` во всех Kubernetes namespaces.

Значения по умолчанию:

- `SA_NAMESPACE=cert-scanner`
- `SERVICE_ACCOUNT=cert-scanner`
- `ROLE_NAME=cert-scanner-read`

Создание RBAC и подготовка файлов для systemd:

```bash
./test-sa/00-apply-rbac.sh
./test-sa/01-check-rbac.sh
sudo ./test-sa/03-write-systemd-k8s-files.sh
```

`03-write-systemd-k8s-files.sh` пишет host-файлы для
`certs_scanner_exporter.yml`:

- `/etc/certs-scanner-exporter/kubernetes-token`
- `/etc/certs-scanner-exporter/kubernetes-ca.crt`
- `/etc/certs-scanner-exporter/kubernetes-api-url`

Для сканирования всего Kubernetes в конфиге exporter нужны такие параметры:

```yaml
kubernetes_enabled: true
kubernetes_all_namespaces: true
kubernetes_token_file: "/etc/certs-scanner-exporter/kubernetes-token"
kubernetes_ca_file: "/etc/certs-scanner-exporter/kubernetes-ca.crt"
```

Токен ограничен по времени. Скрипты запрашивают `8760h` по умолчанию, но API
server может ограничить фактический срок жизни. Токен нужно ротировать до
истечения срока или задать `DURATION` явно.

Опциональный kubeconfig для ручных проверок через `kubectl`:

```bash
./test-sa/04-make-kubeconfig.sh
```

Удаление созданных ресурсов:

```bash
./test-sa/99-delete-rbac.sh
```

Security note: read access to Secrets also allows reading private keys,
tokens, and passwords stored in those Secrets.
