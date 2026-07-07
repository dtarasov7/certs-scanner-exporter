#!/usr/bin/env python3
"""Self-contained common code for the helper-backed certificate exporter.

This module intentionally does not import the top-level exporter. It keeps the
with-helper deployment variant movable as an independent directory.

Модуль намеренно не импортирует exporter из родительского каталога, чтобы
вариант with-helper можно было переносить как самостоятельный каталог.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import calendar
import csv
import io
import json
import logging
import os
import re
import socket
import ssl
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib import error, parse, request


LOGGER = logging.getLogger("certs_scanner_common")

__VERSION__ = "1.1.0"
__AUTHOR__ = "Tarasov Dmitry"

DEFAULT_CONFIG_PATH = "certs_scanner_exporter.yml"
DEFAULT_EXTENSIONS = ("cer", "crt", "pem", "der", "p7", "p7b", "p7c", "p7s")
PKCS7_EXTENSIONS = ("p7", "p7b", "p7c", "p7s")
DEFAULT_SKIP_EXTERNAL_FILESYSTEMS = True
DEFAULT_EXTERNAL_FS_TYPES = (
    "9p",
    "afs",
    "ceph",
    "cifs",
    "davfs",
    "fuse.ceph",
    "fuse.glusterfs",
    "fuse.sshfs",
    "glusterfs",
    "ncpfs",
    "nfs",
    "nfs4",
    "smb2",
    "smb3",
    "sshfs",
)
DEFAULT_EXCLUDES = (
    "/proc",
    "/run/user",
    "cacert",
    "ca.crt",
    "ca-bundle",
    "docker",
    "ca-certificates",
    "CA_Promsvyazbank_PJSC",
    "kaspersky",
    "ca-trust",
    "rootCA",
    "root_ad",
    "root_new",
    "/etc/cups",
    "python",
    "golang/src",
    "golang-",
    "gocode/src",
    "/home/",
    "cprocsp/tmp",
    ".der.",
    "LoadTesting",
    "JMeter",
    "php7-devel",
    "/opt/DBOCORP/build",
    "/opt/sitepsb_bckp",
    "/opt/sitepsb/bckp",
    "/etc/pki",
    "/etc/ssl",
    "/usr/share/doc",
    "containerd",
    "kubelet/pods",
)
DEFAULT_HTTP_TLS_ENABLED = False
DEFAULT_HTTP_TLS_CERT_FILE = ""
DEFAULT_HTTP_TLS_KEY_FILE = ""
DEFAULT_HTTP_MAX_REQUEST_LINE = 4096
DEFAULT_HTTP_MAX_HEADERS_SIZE = 16384
DEFAULT_HTTP_MAX_CONCURRENT_CLIENTS = 100
DEFAULT_HTTP_REQUEST_TIMEOUT = 5.0

PROMETHEUS_LABELS = (
    "new_instance",
    "nodename",
    "new_env",
    "new_is",
    "new_job",
    "filename",
    "filepath",
    "issuer_CN",
    "subject_CN",
    "serial",
    "san",
    "key_usage",
    "ext_key_usage",
    "sig_alg",
    "key_size",
    "akid",
    "skid",
    "issuer_serial",
    "is_ca",
    "scan_time",
)

SCAN_PROMETHEUS_LABELS = (
    "new_instance",
    "nodename",
    "new_env",
    "new_is",
    "new_job",
    "scan_time",
)

PEM_CERT_RE = re.compile(
    br"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)
PKCS7_PEM_RE = re.compile(br"-----BEGIN (?:PKCS7|CMS)-----")


@dataclass(frozen=True)
class CertificateRecord:
    """Parsed certificate data used for Prometheus and CSV output.

    Разобранные данные сертификата для Prometheus и CSV.
    """

    filename: str
    filepath: str
    issuer_cn: str
    subject_cn: str
    serial: str
    san: str
    key_usage: str
    ext_key_usage: str
    expired: int
    sig_alg: str
    key_size: str
    sha256: str
    akid: str
    skid: str
    issuer_serial: str
    is_ca: str
    not_before_epoch: int
    not_after_epoch: int
    scan_time_epoch: int
    not_before_text: str
    not_after_text: str
    scan_time_text: str


@dataclass(frozen=True)
class ScanStats:
    scanned_at: int
    duration_seconds: float
    files_seen: int
    files_parsed: int
    files_skipped: int
    apps_seen: int
    apps_parsed: int
    k8s_objects_seen: int
    certificates: int
    success: int
    parse_errors: Tuple[Tuple[str, int], ...] = ()

    def error_count(self, reason: str) -> int:
        return dict(self.parse_errors).get(reason, 0)


@dataclass(frozen=True)
class Snapshot:
    """Rendered scan snapshot.

    Отрендеренный результат сканирования.
    """

    metrics: str
    csv_text: str
    records_count: int
    scanned_at: int
    error: str = ""


class HTTPRequestTooLarge(ValueError):
    """Signal an oversized HTTP request component."""

    def __init__(self, status_code: int, reason: str, message: bytes) -> None:
        super().__init__(message.decode("ascii", "replace").strip())
        self.status_code = status_code
        self.reason = reason
        self.message = message


@dataclass(frozen=True)
class AppTarget:
    """TLS application endpoint to query with openssl s_client.

    TLS endpoint приложения для запроса через openssl s_client.
    """

    name: str
    port: int
    host: str = ""
    server_name: str = ""


def build_http_ssl_context(
    tls_enabled: bool,
    cert_file: str,
    key_file: str,
) -> Optional[ssl.SSLContext]:
    """Build the server-side TLS context for HTTP listeners."""
    if not tls_enabled:
        return None
    if not cert_file or not key_file:
        raise ValueError("http TLS requires http_tls_cert_file and http_tls_key_file")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    return context


@dataclass(frozen=True)
class KubernetesConfig:
    """Kubernetes API certificate source settings.

    Настройки источника сертификатов Kubernetes API.
    """

    enabled: bool = False
    api_url: str = ""
    token: str = ""
    token_file: str = "/var/run/secrets/kubernetes.io/serviceaccount/token"
    ca_file: str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
    namespace_file: str = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
    namespaces: Tuple[str, ...] = ()
    all_namespaces: bool = False
    include_secrets: bool = True
    include_configmaps: bool = True
    key_extensions: Tuple[str, ...] = DEFAULT_EXTENSIONS
    timeout: float = 10.0
    verify_tls: bool = True


def split_csv_env(value: str) -> List[str]:
    """Split comma-separated text into stripped non-empty items.

    Разбивает comma-separated строку на непустые элементы.
    """
    return [item.strip() for item in value.split(",") if item.strip()]


def strip_yaml_comment(line: str) -> str:
    """Remove an unquoted YAML comment from one line.

    Удаляет YAML-комментарий вне кавычек.
    """
    quote = ""
    escaped = False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = ""
            continue
        if char in ("'", '"'):
            quote = char
            continue
        if char == "#":
            return line[:index]
    return line


def parse_yaml_scalar(value: str) -> Any:
    """Parse the small YAML scalar subset used by the fallback parser.

    Разбирает простые YAML scalar значения встроенного parser.
    """
    value = value.strip()
    if not value:
        return ""
    if value[0:1] in ("'", '"') and value[-1:] == value[0]:
        return value[1:-1]

    lowered = value.lower()
    if lowered in ("true", "yes", "on"):
        return True
    if lowered in ("false", "no", "off"):
        return False
    if lowered in ("null", "none", "~"):
        return None

    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        return value


def yaml_key_value(line: str) -> Tuple[str, str]:
    key, value = line.split(":", 1)
    return key.strip(), value.strip()


def read_simple_yaml(path: str) -> Dict[str, Any]:
    """Read a simple YAML mapping without external dependencies.

    Читает простой YAML mapping без внешних зависимостей.
    """
    with open(path, "r", encoding="utf-8") as config_file:
        raw_lines = config_file.readlines()

    lines = []
    for raw_line in raw_lines:
        line = strip_yaml_comment(raw_line.rstrip("\n"))
        if not line.strip() or line.strip() == "---":
            continue
        lines.append(line.rstrip())

    result: Dict[str, Any] = {}
    index = 0
    while index < len(lines):
        line = lines[index]
        if line.startswith(" ") or ":" not in line:
            index += 1
            continue

        key, value = yaml_key_value(line)
        if value:
            result[key] = parse_yaml_scalar(value)
            index += 1
            continue

        index += 1
        items = []
        while index < len(lines) and lines[index].startswith(" "):
            item_line = lines[index].strip()
            if not item_line.startswith("- "):
                index += 1
                continue

            item_value = item_line[2:].strip()
            if ":" in item_value and not item_value.startswith(("'", '"')):
                item_key, item_scalar = yaml_key_value(item_value)
                item: Dict[str, Any] = {item_key: parse_yaml_scalar(item_scalar)}
                index += 1
                while index < len(lines) and lines[index].startswith("    "):
                    nested_line = lines[index].strip()
                    if nested_line.startswith("- "):
                        break
                    if ":" in nested_line:
                        nested_key, nested_value = yaml_key_value(nested_line)
                        item[nested_key] = parse_yaml_scalar(nested_value)
                    index += 1
                items.append(item)
            else:
                items.append(parse_yaml_scalar(item_value))
                index += 1
        result[key] = items

    return result


def load_yaml_config(path: str) -> Dict[str, Any]:
    """Load YAML config with PyYAML or the local fallback parser.

    Загружает YAML через PyYAML или локальный fallback parser.
    """
    if not path:
        return {}
    if not os.path.exists(path):
        raise FileNotFoundError(path)
    try:
        import yaml  # type: ignore

        with open(path, "r", encoding="utf-8") as config_file:
            data = yaml.safe_load(config_file) or {}
        if not isinstance(data, dict):
            raise ValueError("YAML config root must be a mapping")
        return data
    except ModuleNotFoundError:
        return read_simple_yaml(path)


def config_value(config: Dict[str, Any], *names: str) -> Any:
    for name in names:
        if name in config and config[name] is not None:
            return config[name]
    return None


def to_string_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return split_csv_env(value)
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if item is not None]
    return [str(value)]


def normalize_extensions(values: Iterable[str]) -> Tuple[str, ...]:
    extensions = []
    for value in values:
        extension = value.strip().lower().lstrip(".")
        if extension:
            extensions.append(extension)
    return tuple(dict.fromkeys(extensions))


def parse_app_target(value: Any) -> Optional[AppTarget]:
    if isinstance(value, AppTarget):
        return value
    if isinstance(value, dict):
        name = value.get("name")
        port = value.get("port")
        if name is None or port is None:
            return None
        return AppTarget(
            name=str(name),
            port=int(port),
            host=str(value.get("host") or ""),
            server_name=str(value.get("server_name") or value.get("servername") or ""),
        )
    if isinstance(value, str):
        if ":" not in value:
            return None
        name, port = value.rsplit(":", 1)
        if not name or not port:
            return None
        return AppTarget(name=name, port=int(port))
    return None


def parse_app_targets(values: Any) -> Tuple[AppTarget, ...]:
    if values is None:
        return ()
    if isinstance(values, str):
        raw_values: Iterable[Any] = split_csv_env(values)
    elif isinstance(values, (list, tuple)):
        raw_values = values
    else:
        raw_values = [values]
    targets = []
    for value in raw_values:
        target = parse_app_target(value)
        if target is not None:
            targets.append(target)
    return tuple(targets)


def parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in ("1", "true", "yes", "on", "y")


def yaml_escape(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return '"%s"' % text


def app_target_to_dict(app: AppTarget) -> Dict[str, Any]:
    item: Dict[str, Any] = {"name": app.name, "port": app.port}
    if app.host:
        item["host"] = app.host
    if app.server_name:
        item["server_name"] = app.server_name
    return item


def render_yaml_value(key: str, value: Any) -> List[str]:
    if isinstance(value, (list, tuple)):
        lines = ["%s:" % key]
        for item in value:
            if isinstance(item, dict):
                pairs = list(item.items())
                if not pairs:
                    lines.append("  - {}")
                    continue
                first_key, first_value = pairs[0]
                lines.append("  - %s: %s" % (first_key, yaml_escape(first_value)))
                for nested_key, nested_value in pairs[1:]:
                    lines.append("    %s: %s" % (nested_key, yaml_escape(nested_value)))
            else:
                lines.append("  - %s" % yaml_escape(item))
        return lines
    return ["%s: %s" % (key, yaml_escape(value))]


def render_effective_config(config: Dict[str, Any]) -> str:
    lines = []
    for key, value in config.items():
        lines.extend(render_yaml_value(key, value))
    return "\n".join(lines) + "\n"


def effective_config_from_args(args: argparse.Namespace) -> Dict[str, Any]:
    return {
        "config": args.config,
        "roots": list(args.root),
        "certs_scanner_env": args.environment,
        "certs_scanner_is": args.info_system,
        "hostname": args.hostname,
        "metrics_host": args.metrics_host,
        "metrics_port": args.metrics_port,
        "csv_host": args.csv_host,
        "csv_port": args.csv_port,
        "http_tls_enabled": args.http_tls_enabled,
        "http_tls_cert_file": args.http_tls_cert_file,
        "http_tls_key_file": args.http_tls_key_file,
        "http_max_request_line": args.http_max_request_line,
        "http_max_headers_size": args.http_max_headers_size,
        "http_max_concurrent_clients": args.http_max_concurrent_clients,
        "scan_interval": args.scan_interval,
        "openssl_bin": args.openssl_bin,
        "openssl_timeout": args.openssl_timeout,
        "tcp_timeout": args.tcp_timeout,
        "skip_external_filesystems": args.skip_external_filesystems,
        "external_fs_types": list(args.external_fs_types),
        "certs_scanner_cert_extentions": list(args.extension),
        "certs_scanner_exclude_certs": list(args.exclude),
        "certs_scanner_apps": [app_target_to_dict(app) for app in args.apps],
        "kubernetes_enabled": args.kubernetes_enabled,
        "kubernetes_api_url": args.kubernetes_api_url,
        "kubernetes_token_file": args.kubernetes_token_file,
        "kubernetes_ca_file": args.kubernetes_ca_file,
        "kubernetes_namespace_file": args.kubernetes_namespace_file,
        "kubernetes_namespaces": list(args.kubernetes_namespaces),
        "kubernetes_all_namespaces": args.kubernetes_all_namespaces,
        "kubernetes_include_secrets": args.kubernetes_include_secrets,
        "kubernetes_include_configmaps": args.kubernetes_include_configmaps,
        "kubernetes_key_extensions": list(args.kubernetes_key_extensions),
        "kubernetes_timeout": args.kubernetes_timeout,
        "kubernetes_verify_tls": args.kubernetes_verify_tls,
        "log_level": args.log_level,
    }


def decode_mountinfo_path(value: str) -> str:
    def replace_match(match: re.Match[str]) -> str:
        return chr(int(match.group(1), 8))

    return re.sub(r"\\([0-7]{3})", replace_match, value)


def parse_mountinfo_line(line: str) -> Tuple[str, str]:
    fields = line.strip().split()
    if "-" not in fields or len(fields) < 10:
        return "", ""
    separator = fields.index("-")
    return decode_mountinfo_path(fields[4]), fields[separator + 1]


def default_kubernetes_api_url() -> str:
    host = os.getenv("KUBERNETES_SERVICE_HOST")
    port = os.getenv("KUBERNETES_SERVICE_PORT", "443")
    if host:
        return "https://%s:%s" % (host, port)
    return "https://kubernetes.default.svc"


def read_text_file(path: str) -> str:
    if not path or not os.path.exists(path):
        return ""
    with open(path, "r", encoding="utf-8") as text_file:
        return text_file.read().strip()


def key_has_certificate_extension(key: str, extensions: Sequence[str]) -> bool:
    extension = os.path.splitext(key)[1].lower().lstrip(".")
    return extension in normalize_extensions(extensions)


def decode_kubernetes_data_value(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"), validate=True)


def parse_openssl_date(value: str) -> int:
    cleaned = " ".join(value.strip().split())
    if cleaned.endswith(" GMT") or cleaned.endswith(" UTC"):
        cleaned = cleaned[:-4]
    parsed = datetime.strptime(cleaned, "%b %d %H:%M:%S %Y")
    return calendar.timegm(parsed.timetuple())


def format_local_time(epoch: int) -> str:
    return datetime.fromtimestamp(epoch).strftime("%d-%m-%Y %H:%M:%S")


def get_prefixed_line(text: str, prefix: str) -> str:
    for line in text.splitlines():
        if line.startswith(prefix):
            return line[len(prefix) :].strip()
    return ""


def extract_common_name(value: str, replace_double_quotes: bool = False) -> str:
    if "CN" in value:
        value = re.sub(r".*CN\s*=\s*", "", value).strip()
    if replace_double_quotes:
        value = value.replace('"', "'")
    return value


def first_signature_algorithm(text: str) -> str:
    for line in text.splitlines():
        marker = "Signature Algorithm:"
        if marker in line:
            return line.split(marker, 1)[1].strip()
    return ""


def public_key_size(text: str) -> str:
    public_key = re.search(r"Public-Key:\s*\((\d+)\s+bit\)", text)
    if public_key:
        return public_key.group(1)
    key_length = re.search(r"Key-Length:\s*(\d+)\s*bit", text)
    if key_length:
        return key_length.group(1)
    return ""


def extension_lines(text: str, title: str) -> List[str]:
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if title in line:
            values = []
            for next_line in lines[index + 1 :]:
                stripped = next_line.strip()
                if not stripped:
                    continue
                if re.match(r"X509v3 .+:", stripped):
                    break
                if stripped.startswith("Signature Algorithm:"):
                    break
                if stripped.startswith("Signature Value:"):
                    break
                values.append(stripped)
            return values
    return []


def subject_alt_name(text: str) -> str:
    values = []
    for line in extension_lines(text, "X509v3 Subject Alternative Name"):
        if "DNS" in line:
            values.append(line.replace(", ", ";").replace(" ", ""))
    return ";".join(values)


def compact_last_extension_line(text: str, title: str) -> str:
    values = extension_lines(text, title)
    if not values:
        return ""
    return values[-1].replace(" ", "")


def authority_key_identifier(text: str) -> str:
    for line in extension_lines(text, "X509v3 Authority Key Identifier"):
        if line.startswith("keyid:"):
            return line.split("keyid:", 1)[1].strip().replace(":", "")
    return ""


def subject_key_identifier(text: str) -> str:
    values = extension_lines(text, "X509v3 Subject Key Identifier")
    if not values:
        return ""
    return values[-1].strip().replace(":", "")


def authority_issuer_serial(text: str) -> str:
    for line in extension_lines(text, "X509v3 Authority Key Identifier"):
        if line.startswith("serial:"):
            return line.split("serial:", 1)[1].strip().replace(":", "")
    return ""


def basic_constraints_ca(text: str) -> str:
    for line in extension_lines(text, "X509v3 Basic Constraints"):
        if "CA:" in line:
            return line.strip()
    return ""


def prometheus_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


class CertificateScanner:
    """Scan files and TLS applications and render results.

    Сканирует файлы и TLS-приложения и рендерит результаты.
    """

    def __init__(
        self,
        roots: Sequence[str],
        extensions: Sequence[str],
        excludes: Sequence[str],
        hostname: str,
        environment: str,
        info_system: str,
        apps: Sequence[AppTarget] = (),
        kubernetes: KubernetesConfig = KubernetesConfig(),
        openssl_bin: str = "openssl",
        openssl_timeout: float = 10.0,
        tcp_timeout: float = 2.0,
        skip_external_filesystems: bool = DEFAULT_SKIP_EXTERNAL_FILESYSTEMS,
        external_fs_types: Sequence[str] = DEFAULT_EXTERNAL_FS_TYPES,
    ) -> None:
        self.roots = tuple(roots)
        self.extensions = normalize_extensions(extensions)
        self.excludes = tuple(item for item in excludes if item)
        self.hostname = hostname
        self.environment = environment
        self.info_system = info_system
        self.apps = tuple(apps)
        self.kubernetes = kubernetes
        self.openssl_bin = openssl_bin
        self.openssl_timeout = openssl_timeout
        self.tcp_timeout = tcp_timeout
        self.skip_external_filesystems = skip_external_filesystems
        self.external_fs_types = tuple(fs_type.lower() for fs_type in external_fs_types)

    def scan_once(self) -> Snapshot:
        scan_started = time.monotonic()
        scan_time = int(time.time())
        records = []
        files_seen = 0
        files_parsed = 0
        files_skipped = 0
        apps_seen = 0
        apps_parsed = 0
        k8s_objects_seen = 0
        parse_errors: Dict[str, int] = {}
        for path in self.iter_certificate_files():
            files_seen += 1
            try:
                file_records = self.parse_file(path, scan_time)
                if file_records:
                    files_parsed += 1
                else:
                    files_skipped += 1
                records.extend(file_records)
            except Exception as exc:
                parse_errors["file"] = parse_errors.get("file", 0) + 1
                LOGGER.warning("failed to parse certificate file %s: %s", path, exc)
        for app in self.apps:
            apps_seen += 1
            try:
                app_records = self.parse_app(app, scan_time)
                if app_records:
                    apps_parsed += 1
                records.extend(app_records)
            except Exception as exc:
                parse_errors["app"] = parse_errors.get("app", 0) + 1
                LOGGER.warning(
                    "failed to parse certificate from %s:%s: %s",
                    app.name,
                    app.port,
                    exc,
                )
        try:
            k8s_records, k8s_objects_seen = self.parse_kubernetes(scan_time)
            records.extend(k8s_records)
        except Exception as exc:
            parse_errors["kubernetes"] = parse_errors.get("kubernetes", 0) + 1
            LOGGER.warning("failed to scan Kubernetes certificates: %s", exc)
        duration_seconds = time.monotonic() - scan_started
        stats = ScanStats(
            scanned_at=scan_time,
            duration_seconds=duration_seconds,
            files_seen=files_seen,
            files_parsed=files_parsed,
            files_skipped=files_skipped,
            apps_seen=apps_seen,
            apps_parsed=apps_parsed,
            k8s_objects_seen=k8s_objects_seen,
            certificates=len(records),
            success=0 if parse_errors else 1,
            parse_errors=tuple(sorted(parse_errors.items())),
        )
        LOGGER.info(
            "scan completed: files=%s apps=%s k8s_objects=%s certificates=%s duration=%.3fs",
            files_seen,
            apps_seen,
            k8s_objects_seen,
            len(records),
            duration_seconds,
        )
        return Snapshot(
            metrics=self.render_prometheus(records, stats),
            csv_text=self.render_csv(records),
            records_count=len(records),
            scanned_at=scan_time,
        )

    def iter_certificate_files(self) -> Iterable[str]:
        external_mounts = self.find_external_mounts()
        for root in self.roots:
            if os.path.isfile(root):
                if (
                    self.is_certificate_path(root)
                    and not self.is_excluded(root)
                    and not self.is_under_external_mount(root, external_mounts)
                ):
                    yield root
                continue
            if self.is_under_external_mount(root, external_mounts):
                continue
            for current_dir, dirnames, filenames in os.walk(
                root,
                topdown=True,
                onerror=self.walk_error,
                followlinks=False,
            ):
                if self.is_excluded(current_dir) or self.is_under_external_mount(
                    current_dir,
                    external_mounts,
                ):
                    dirnames[:] = []
                    continue
                dirnames[:] = [
                    dirname
                    for dirname in dirnames
                    if not self.is_excluded(os.path.join(current_dir, dirname))
                    and not self.is_under_external_mount(
                        os.path.join(current_dir, dirname),
                        external_mounts,
                    )
                ]
                for filename in filenames:
                    path = os.path.join(current_dir, filename)
                    if self.is_certificate_path(path) and not self.is_excluded(path):
                        yield path

    def walk_error(self, error: OSError) -> None:
        LOGGER.debug("cannot scan %s: %s", getattr(error, "filename", "?"), error)

    def is_excluded(self, path: str) -> bool:
        return any(pattern in path for pattern in self.excludes)

    def is_certificate_path(self, path: str) -> bool:
        return os.path.splitext(path)[1].lower().lstrip(".") in self.extensions

    def is_pkcs7_content(self, path: str, data: bytes) -> bool:
        extension = os.path.splitext(path)[1].lower().lstrip(".")
        return extension in PKCS7_EXTENSIONS or bool(PKCS7_PEM_RE.search(data))

    def find_external_mounts(self) -> Tuple[str, ...]:
        if not self.skip_external_filesystems:
            return ()
        mounts = []
        try:
            with open("/proc/self/mountinfo", "r", encoding="utf-8") as mountinfo:
                for line in mountinfo:
                    mount_path, fs_type = parse_mountinfo_line(line)
                    if fs_type.lower() in self.external_fs_types:
                        mounts.append(mount_path)
        except OSError as exc:
            LOGGER.warning("failed to read /proc/self/mountinfo: %s", exc)
        return tuple(sorted(set(mounts), key=len, reverse=True))

    def is_under_external_mount(self, path: str, external_mounts: Sequence[str]) -> bool:
        absolute_path = os.path.abspath(path)
        for mount_path in external_mounts:
            if absolute_path == mount_path:
                return True
            if absolute_path.startswith(mount_path.rstrip("/") + "/"):
                return True
        return False

    def parse_file(self, path: str, scan_time: int) -> List[CertificateRecord]:
        with open(path, "rb") as cert_file:
            data = cert_file.read()
        return self.parse_certificate_data(data, path, scan_time)

    def parse_certificate_data(
        self,
        data: bytes,
        source_path: str,
        scan_time: int,
        filename: Optional[str] = None,
        filepath: Optional[str] = None,
    ) -> List[CertificateRecord]:
        blocks = PEM_CERT_RE.findall(data)
        if blocks:
            return [
                record
                for block in blocks
                for record in self.parse_blob(
                    block + b"\n",
                    "PEM",
                    source_path,
                    scan_time,
                    filename=filename,
                    filepath=filepath,
                )
            ]
        if self.is_pkcs7_content(source_path, data):
            records = self.parse_pkcs7(
                data,
                source_path,
                scan_time,
                filename=filename,
                filepath=filepath,
            )
            if records:
                return records
        for inform in ("PEM", "DER"):
            records = self.parse_blob(
                data,
                inform,
                source_path,
                scan_time,
                filename=filename,
                filepath=filepath,
            )
            if records:
                return records
        return []

    def parse_pkcs7(
        self,
        data: bytes,
        source_path: str,
        scan_time: int,
        filename: Optional[str] = None,
        filepath: Optional[str] = None,
    ) -> List[CertificateRecord]:
        for inform in ("PEM", "DER"):
            try:
                output = self.openssl_pkcs7(data, inform)
            except ValueError as exc:
                LOGGER.debug(
                    "openssl pkcs7 failed for %s as %s: %s",
                    source_path,
                    inform,
                    exc,
                )
                continue
            blocks = PEM_CERT_RE.findall(output)
            if blocks:
                return [
                    record
                    for block in blocks
                    for record in self.parse_blob(
                        block + b"\n",
                        "PEM",
                        source_path,
                        scan_time,
                        filename=filename,
                        filepath=filepath,
                    )
                ]
        return []

    def parse_blob(
        self,
        data: bytes,
        inform: str,
        source_path: str,
        scan_time: int,
        filename: Optional[str] = None,
        filepath: Optional[str] = None,
    ) -> List[CertificateRecord]:
        try:
            details = self.openssl_x509(
                data,
                inform,
                (
                    "-noout",
                    "-nameopt",
                    "utf8",
                    "-dates",
                    "-issuer",
                    "-subject",
                    "-serial",
                    "-fingerprint",
                    "-sha256",
                    "-text",
                ),
            )
        except ValueError as exc:
            LOGGER.debug("openssl failed for %s as %s: %s", source_path, inform, exc)
            return []
        not_after_text = get_prefixed_line(details, "notAfter=")
        not_before_text = get_prefixed_line(details, "notBefore=")
        if not not_after_text or not not_before_text:
            return []
        not_after_epoch = parse_openssl_date(not_after_text)
        not_before_epoch = parse_openssl_date(not_before_text)
        issuer = get_prefixed_line(details, "issuer=")
        subject = get_prefixed_line(details, "subject=")
        return [
            CertificateRecord(
                filename=filename or os.path.basename(source_path),
                filepath=filepath or source_path,
                issuer_cn=extract_common_name(issuer, replace_double_quotes=True),
                subject_cn=extract_common_name(subject),
                serial=get_prefixed_line(details, "serial="),
                san=subject_alt_name(details),
                key_usage=compact_last_extension_line(details, "X509v3 Key Usage"),
                ext_key_usage=compact_last_extension_line(
                    details,
                    "X509v3 Extended Key Usage",
                ),
                expired=1 if not_after_epoch < int(time.time()) else 0,
                sig_alg=first_signature_algorithm(details),
                key_size=public_key_size(details),
                sha256=get_prefixed_line(details, "SHA256 Fingerprint="),
                akid=authority_key_identifier(details),
                skid=subject_key_identifier(details),
                issuer_serial=authority_issuer_serial(details),
                is_ca=basic_constraints_ca(details),
                not_before_epoch=not_before_epoch,
                not_after_epoch=not_after_epoch,
                scan_time_epoch=scan_time,
                not_before_text=format_local_time(not_before_epoch),
                not_after_text=format_local_time(not_after_epoch),
                scan_time_text=format_local_time(scan_time),
            )
        ]

    def parse_app(self, app: AppTarget, scan_time: int) -> List[CertificateRecord]:
        host = app.host or self.hostname
        server_name = app.server_name or self.hostname
        if not self.tcp_port_open(host, app.port):
            return []
        try:
            data = self.openssl_s_client(host, app.port, server_name)
        except ValueError as exc:
            LOGGER.debug("openssl s_client failed for %s:%s: %s", host, app.port, exc)
            return []
        blocks = PEM_CERT_RE.findall(data)
        if not blocks:
            return []
        return self.parse_blob(
            blocks[0] + b"\n",
            "PEM",
            "%s:%s" % (app.name, app.port),
            scan_time,
            filename=app.name,
            filepath="%s:%s" % (app.name, app.port),
        )

    def parse_kubernetes(self, scan_time: int) -> Tuple[List[CertificateRecord], int]:
        if not self.kubernetes.enabled:
            return [], 0
        records: List[CertificateRecord] = []
        objects_seen = 0
        for resource_kind, items in self.iter_kubernetes_objects():
            for item in items:
                objects_seen += 1
                records.extend(
                    self.parse_kubernetes_object(resource_kind, item, scan_time)
                )
        return records, objects_seen

    def iter_kubernetes_objects(self) -> Iterable[Tuple[str, List[Dict[str, Any]]]]:
        if self.kubernetes.all_namespaces:
            namespaces: Sequence[str] = ("",)
        else:
            namespaces = self.kubernetes.namespaces or (
                read_text_file(self.kubernetes.namespace_file) or "default",
            )
        resources = []
        if self.kubernetes.include_secrets:
            resources.append("secrets")
        if self.kubernetes.include_configmaps:
            resources.append("configmaps")
        for namespace in namespaces:
            for resource in resources:
                for page in self.kubernetes_list_resource(resource, namespace):
                    yield resource, page

    def kubernetes_list_resource(
        self,
        resource: str,
        namespace: str,
    ) -> Iterable[List[Dict[str, Any]]]:
        continue_token = ""
        while True:
            query = {"limit": "500"}
            if continue_token:
                query["continue"] = continue_token
            if namespace:
                path = "/api/v1/namespaces/%s/%s" % (
                    parse.quote(namespace, safe=""),
                    resource,
                )
            else:
                path = "/api/v1/%s" % resource
            payload = self.kubernetes_get_json(path, query)
            yield payload.get("items", [])
            continue_token = payload.get("metadata", {}).get("continue") or ""
            if not continue_token:
                break

    def kubernetes_get_json(
        self,
        path: str,
        query: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        base_url = self.kubernetes.api_url.rstrip("/")
        url = base_url + path
        if query:
            url += "?" + parse.urlencode(query)
        headers = {"Accept": "application/json"}
        token = self.kubernetes.token or read_text_file(self.kubernetes.token_file)
        if token:
            headers["Authorization"] = "Bearer %s" % token
        if self.kubernetes.verify_tls:
            cafile = (
                self.kubernetes.ca_file
                if os.path.exists(self.kubernetes.ca_file)
                else None
            )
            context = ssl.create_default_context(cafile=cafile)
        else:
            context = ssl._create_unverified_context()
        req = request.Request(url, headers=headers)
        try:
            with request.urlopen(
                req,
                timeout=self.kubernetes.timeout,
                context=context,
            ) as response:
                return json.loads(response.read().decode("utf-8"))
        except error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")
            raise RuntimeError("Kubernetes API %s failed: %s" % (url, body)) from exc

    def parse_kubernetes_object(
        self,
        resource_kind: str,
        item: Dict[str, Any],
        scan_time: int,
    ) -> List[CertificateRecord]:
        metadata = item.get("metadata", {})
        namespace = metadata.get("namespace") or "default"
        name = metadata.get("name") or "unknown"
        records: List[CertificateRecord] = []
        resource_path_kind = {
            "secrets": "secret",
            "configmaps": "cm",
        }.get(resource_kind, resource_kind)
        for key, data in self.iter_kubernetes_certificate_data(resource_kind, item):
            filepath = "k8s://%s/%s/%s/%s" % (
                namespace,
                resource_path_kind,
                name,
                key,
            )
            source_path = "%s/%s/%s/%s" % (
                namespace,
                resource_path_kind,
                name,
                key,
            )
            records.extend(
                self.parse_certificate_data(
                    data,
                    source_path,
                    scan_time,
                    filename=self.kubernetes.api_url,
                    filepath=filepath,
                )
            )
        return records

    def iter_kubernetes_certificate_data(
        self,
        resource_kind: str,
        item: Dict[str, Any],
    ) -> Iterable[Tuple[str, bytes]]:
        if resource_kind == "secrets":
            for key, value in item.get("data", {}).items():
                if not key_has_certificate_extension(key, self.kubernetes.key_extensions):
                    continue
                try:
                    yield key, decode_kubernetes_data_value(value)
                except ValueError as exc:
                    LOGGER.debug("skip invalid base64 secret key %s: %s", key, exc)
        elif resource_kind == "configmaps":
            for key, value in item.get("data", {}).items():
                if key_has_certificate_extension(key, self.kubernetes.key_extensions):
                    yield key, value.encode("utf-8")
            for key, value in item.get("binaryData", {}).items():
                if not key_has_certificate_extension(key, self.kubernetes.key_extensions):
                    continue
                try:
                    yield key, decode_kubernetes_data_value(value)
                except ValueError as exc:
                    LOGGER.debug("skip invalid base64 configmap key %s: %s", key, exc)

    def tcp_port_open(self, host: str, port: int) -> bool:
        try:
            with socket.create_connection((host, port), timeout=self.tcp_timeout):
                return True
        except OSError as exc:
            LOGGER.debug("TCP port is not open %s:%s: %s", host, port, exc)
            return False

    def openssl_x509(self, data: bytes, inform: str, args: Sequence[str]) -> str:
        command = [self.openssl_bin, "x509", "-inform", inform] + list(args)
        completed = subprocess.run(
            command,
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=self.openssl_timeout,
            check=False,
        )
        if completed.returncode != 0:
            stderr = completed.stderr.decode("utf-8", "replace").strip()
            raise ValueError(stderr or "openssl x509 returned non-zero exit status")
        return completed.stdout.decode("utf-8", "replace")

    def openssl_pkcs7(self, data: bytes, inform: str) -> bytes:
        command = [self.openssl_bin, "pkcs7", "-inform", inform, "-print_certs"]
        completed = subprocess.run(
            command,
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=self.openssl_timeout,
            check=False,
        )
        if completed.returncode != 0:
            stderr = completed.stderr.decode("utf-8", "replace").strip()
            raise ValueError(stderr or "openssl pkcs7 returned non-zero exit status")
        return completed.stdout

    def openssl_s_client(self, host: str, port: int, server_name: str) -> bytes:
        command = [
            self.openssl_bin,
            "s_client",
            "-showcerts",
            "-servername",
            server_name,
            "-connect",
            "%s:%s" % (host, port),
        ]
        completed = subprocess.run(
            command,
            input=b"",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=self.openssl_timeout,
            check=False,
        )
        if completed.returncode != 0 and not PEM_CERT_RE.search(completed.stdout):
            stderr = completed.stderr.decode("utf-8", "replace").strip()
            raise ValueError(stderr or "openssl s_client returned non-zero exit status")
        return completed.stdout

    def render_prometheus(
        self,
        records: Sequence[CertificateRecord],
        stats: Optional[ScanStats] = None,
    ) -> str:
        lines = self.render_scan_prometheus(stats) if stats else []
        for record in records:
            rendered_labels = ",".join(
                '%s="%s"' % (name, prometheus_escape(value))
                for name, value in zip(PROMETHEUS_LABELS, self.prometheus_labels(record))
            )
            lines.append("x509_cert_expired{%s} %s" % (rendered_labels, record.expired))
            lines.append(
                "x509_cert_not_after{%s} %s"
                % (rendered_labels, record.not_after_epoch)
            )
            lines.append(
                "x509_cert_not_before{%s} %s"
                % (rendered_labels, record.not_before_epoch)
            )
            lines.append(
                "x509_cert_scan_time{%s} %s"
                % (rendered_labels, record.scan_time_epoch)
            )
        return "\n".join(lines) + ("\n" if lines else "")

    def render_scan_prometheus(self, stats: ScanStats) -> List[str]:
        rendered_labels = self.render_scan_labels(str(stats.scanned_at))
        success_timestamp = stats.scanned_at if stats.success else 0
        lines = [
            "certs_scanner_scan_success{%s} %s" % (rendered_labels, stats.success),
            "certs_scanner_last_success_timestamp{%s} %s"
            % (rendered_labels, success_timestamp),
            "certs_scanner_last_scan_duration_seconds{%s} %.6f"
            % (rendered_labels, stats.duration_seconds),
            "certs_scanner_files_seen_total{%s} %s"
            % (rendered_labels, stats.files_seen),
            "certs_scanner_files_parsed_total{%s} %s"
            % (rendered_labels, stats.files_parsed),
            "certs_scanner_files_skipped_total{%s} %s"
            % (rendered_labels, stats.files_skipped),
            "certs_scanner_apps_seen_total{%s} %s"
            % (rendered_labels, stats.apps_seen),
            "certs_scanner_apps_parsed_total{%s} %s"
            % (rendered_labels, stats.apps_parsed),
            "certs_scanner_kubernetes_objects_seen_total{%s} %s"
            % (rendered_labels, stats.k8s_objects_seen),
            "certs_scanner_certificates_total{%s} %s"
            % (rendered_labels, stats.certificates),
        ]
        for reason in ("file", "app", "kubernetes"):
            lines.append(
                'certs_scanner_parse_errors_total{%s,reason="%s"} %s'
                % (rendered_labels, reason, stats.error_count(reason))
            )
        return lines

    def render_scan_labels(self, scan_time: str) -> str:
        values = (
            self.hostname,
            self.hostname,
            self.environment,
            self.info_system,
            "certs_scanner",
            scan_time,
        )
        return ",".join(
            '%s="%s"' % (name, prometheus_escape(value))
            for name, value in zip(SCAN_PROMETHEUS_LABELS, values)
        )

    def prometheus_labels(self, record: CertificateRecord) -> Tuple[str, ...]:
        return (
            self.hostname,
            self.hostname,
            self.environment,
            self.info_system,
            "certs_scanner",
            record.filename,
            record.filepath,
            record.issuer_cn,
            record.subject_cn,
            record.serial,
            record.san,
            record.key_usage,
            record.ext_key_usage,
            record.sig_alg,
            record.key_size,
            record.akid,
            record.skid,
            record.issuer_serial,
            record.is_ca,
            str(record.scan_time_epoch),
        )

    def render_csv(self, records: Sequence[CertificateRecord]) -> str:
        output = io.StringIO()
        writer = csv.writer(
            output,
            delimiter=";",
            quotechar='"',
            quoting=csv.QUOTE_ALL,
            lineterminator="\n",
        )
        for record in records:
            writer.writerow(
                (
                    self.hostname,
                    self.environment,
                    self.info_system,
                    record.filename,
                    record.filepath,
                    record.issuer_cn,
                    record.subject_cn,
                    record.serial,
                    record.san,
                    record.key_usage,
                    record.ext_key_usage,
                    "%s " % record.expired,
                    record.sig_alg,
                    record.key_size,
                    record.sha256,
                    record.akid,
                    record.skid,
                    record.issuer_serial,
                    record.is_ca,
                    record.not_before_text,
                    record.not_after_text,
                    record.scan_time_text,
                )
            )
        return output.getvalue()


class ExporterServer:
    """Minimal async HTTP server for metrics, CSV, health, and config.

    Минимальный async HTTP server для metrics, CSV, health и config.
    """

    def __init__(
        self,
        scanner: Any,
        metrics_host: str,
        metrics_port: int,
        csv_host: str,
        csv_port: int,
        scan_interval: float,
        config_text: str,
        http_tls_enabled: bool = DEFAULT_HTTP_TLS_ENABLED,
        http_tls_cert_file: str = DEFAULT_HTTP_TLS_CERT_FILE,
        http_tls_key_file: str = DEFAULT_HTTP_TLS_KEY_FILE,
        http_max_request_line: int = DEFAULT_HTTP_MAX_REQUEST_LINE,
        http_max_headers_size: int = DEFAULT_HTTP_MAX_HEADERS_SIZE,
        http_max_concurrent_clients: int = DEFAULT_HTTP_MAX_CONCURRENT_CLIENTS,
    ) -> None:
        self.scanner = scanner
        self.metrics_host = metrics_host
        self.metrics_port = metrics_port
        self.csv_host = csv_host
        self.csv_port = csv_port
        self.scan_interval = scan_interval
        self.config_text = config_text
        self.http_tls_enabled = http_tls_enabled
        self.http_tls_cert_file = http_tls_cert_file
        self.http_tls_key_file = http_tls_key_file
        self.http_max_request_line = max(1, int(http_max_request_line))
        self.http_max_headers_size = max(1, int(http_max_headers_size))
        self.http_max_concurrent_clients = max(1, int(http_max_concurrent_clients))
        self.snapshot = Snapshot("", "", 0, 0)
        self.snapshot_lock: Optional[asyncio.Lock] = None
        self.client_semaphore: Optional[asyncio.Semaphore] = None

    def get_snapshot_lock(self) -> asyncio.Lock:
        if self.snapshot_lock is None:
            self.snapshot_lock = asyncio.Lock()
        return self.snapshot_lock

    def get_client_semaphore(self) -> asyncio.Semaphore:
        if self.client_semaphore is None:
            self.client_semaphore = asyncio.Semaphore(self.http_max_concurrent_clients)
        return self.client_semaphore

    async def run(self) -> None:
        tls_context = build_http_ssl_context(
            self.http_tls_enabled,
            self.http_tls_cert_file,
            self.http_tls_key_file,
        )
        scheme = "https" if tls_context else "http"
        stream_limit = max(self.http_max_request_line, self.http_max_headers_size) + 2
        metrics_server = await asyncio.start_server(
            lambda reader, writer: self.handle_http(reader, writer, "metrics"),
            self.metrics_host,
            self.metrics_port,
            ssl=tls_context,
            limit=stream_limit,
        )
        try:
            csv_server = await asyncio.start_server(
                lambda reader, writer: self.handle_http(reader, writer, "csv"),
                self.csv_host,
                self.csv_port,
                ssl=tls_context,
                limit=stream_limit,
            )
        except Exception:
            metrics_server.close()
            await metrics_server.wait_closed()
            raise
        scan_task = asyncio.create_task(self.scan_loop())
        LOGGER.info(
            "serving prometheus metrics on %s://%s:%s",
            scheme,
            self.metrics_host,
            self.metrics_port,
        )
        LOGGER.info("serving csv on %s://%s:%s", scheme, self.csv_host, self.csv_port)
        async with metrics_server, csv_server:
            await asyncio.gather(
                scan_task,
                metrics_server.serve_forever(),
                csv_server.serve_forever(),
            )

    async def scan_loop(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            try:
                snapshot = await loop.run_in_executor(None, self.scanner.scan_once)
                async with self.get_snapshot_lock():
                    self.snapshot = snapshot
            except Exception as exc:
                LOGGER.exception("scan failed")
                async with self.get_snapshot_lock():
                    self.snapshot = Snapshot("", "", 0, int(time.time()), str(exc))
            await asyncio.sleep(self.scan_interval)

    async def handle_http(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        output_kind: str,
    ) -> None:
        acquired = False
        try:
            try:
                await asyncio.wait_for(
                    self.get_client_semaphore().acquire(),
                    timeout=0.1,
                )
                acquired = True
            except asyncio.TimeoutError:
                await self.write_response(
                    writer,
                    503,
                    "Service Unavailable",
                    b"too many concurrent requests\n",
                    "text/plain; charset=utf-8",
                )
                return

            request_line = await self.read_limited_line(
                reader,
                self.http_max_request_line,
                414,
                "URI Too Long",
                b"request line too large\n",
            )
            if not request_line:
                return
            headers_size = 0
            while True:
                header_line = await self.read_limited_line(
                    reader,
                    self.http_max_headers_size,
                    431,
                    "Request Header Fields Too Large",
                    b"request headers too large\n",
                )
                headers_size += len(header_line)
                if headers_size > self.http_max_headers_size:
                    raise HTTPRequestTooLarge(
                        431,
                        "Request Header Fields Too Large",
                        b"request headers too large\n",
                    )
                if header_line in (b"\r\n", b"\n", b""):
                    break
            method, path = parse_request_line(request_line)
            if not method:
                await self.write_response(
                    writer,
                    400,
                    "Bad Request",
                    b"bad request\n",
                    "text/plain; charset=utf-8",
                )
                return
            if method not in ("GET", "HEAD"):
                await self.write_response(
                    writer,
                    405,
                    "Method Not Allowed",
                    b"method not allowed\n",
                    "text/plain; charset=utf-8",
                    include_body=method != "HEAD",
                )
                return
            if path == "/health":
                body = b"ok\n"
                content_type = "text/plain; charset=utf-8"
            elif path == "/config":
                body = self.config_text.encode("utf-8")
                content_type = "text/yaml; charset=utf-8"
            else:
                async with self.get_snapshot_lock():
                    snapshot = self.snapshot
                if output_kind == "metrics":
                    body = snapshot.metrics.encode("utf-8")
                    content_type = "text/plain; version=0.0.4; charset=utf-8"
                else:
                    body = snapshot.csv_text.encode("utf-8")
                    content_type = "text/csv; charset=utf-8"
            await self.write_response(
                writer,
                200,
                "OK",
                body,
                content_type,
                include_body=method != "HEAD",
            )
        except HTTPRequestTooLarge as exc:
            await self.write_response(
                writer,
                exc.status_code,
                exc.reason,
                exc.message,
                "text/plain; charset=utf-8",
            )
        except asyncio.TimeoutError:
            await self.write_response(
                writer,
                408,
                "Request Timeout",
                b"request timeout\n",
                "text/plain; charset=utf-8",
            )
        except Exception as exc:
            LOGGER.warning("http request failed: %s", exc)
        finally:
            if acquired:
                self.get_client_semaphore().release()
            writer.close()
            try:
                await writer.wait_closed()
            except Exception as exc:
                LOGGER.debug("failed to close client connection: %s", exc)

    async def read_limited_line(
        self,
        reader: asyncio.StreamReader,
        max_bytes: int,
        too_large_status: int,
        too_large_reason: str,
        too_large_message: bytes,
    ) -> bytes:
        try:
            line = await asyncio.wait_for(
                reader.readuntil(b"\n"),
                timeout=DEFAULT_HTTP_REQUEST_TIMEOUT,
            )
        except asyncio.IncompleteReadError as exc:
            line = exc.partial
        except asyncio.LimitOverrunError as exc:
            raise HTTPRequestTooLarge(
                too_large_status,
                too_large_reason,
                too_large_message,
            ) from exc

        if len(line) > max_bytes:
            raise HTTPRequestTooLarge(
                too_large_status,
                too_large_reason,
                too_large_message,
            )
        return line

    async def write_response(
        self,
        writer: asyncio.StreamWriter,
        status_code: int,
        reason: str,
        body: bytes,
        content_type: str,
        include_body: bool = True,
    ) -> None:
        headers = (
            "HTTP/1.1 %s %s\r\n"
            "Content-Type: %s\r\n"
            "Content-Length: %s\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n"
            "\r\n"
        ) % (status_code, reason, content_type, len(body))
        writer.write(headers.encode("ascii"))
        if include_body:
            writer.write(body)
        await writer.drain()


def parse_request_line(request_line: bytes) -> Tuple[str, str]:
    try:
        decoded = request_line.decode("ascii", "replace").strip()
        method, path, _ = decoded.split(None, 2)
        return method.upper(), path
    except ValueError:
        return "", ""


def default_config_path() -> str:
    env_path = os.getenv("CERTS_SCANNER_CONFIG")
    if env_path:
        return env_path
    if os.path.exists(DEFAULT_CONFIG_PATH):
        return DEFAULT_CONFIG_PATH
    return ""


def env_or_config(
    env_name: str,
    config: Dict[str, Any],
    config_names: Sequence[str],
    default: Any,
) -> Any:
    env_value = os.getenv(env_name)
    if env_value is not None:
        return env_value
    config_item = config_value(config, *config_names)
    if config_item is not None:
        return config_item
    return default


def env_or_config_list(
    env_name: str,
    config: Dict[str, Any],
    config_names: Sequence[str],
    default: Sequence[str],
) -> List[str]:
    value = env_or_config(env_name, config, config_names, None)
    if value is None:
        return list(default)
    return to_string_list(value)


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    pre_parser = argparse.ArgumentParser(add_help=False)
    pre_parser.add_argument(
        "--config",
        default=default_config_path(),
        help="YAML config path. Env: CERTS_SCANNER_CONFIG.",
    )
    pre_args, _ = pre_parser.parse_known_args(argv)
    config = load_yaml_config(pre_args.config) if pre_args.config else {}

    parser = argparse.ArgumentParser(
        description="Scan local certificate files and export Prometheus/CSV data.",
        parents=[pre_parser],
    )
    parser.add_argument(
        "--version",
        action="version",
        version="%(prog)s " + __VERSION__,
        help="Print exporter version and exit.",
    )
    parser.add_argument("--root", action="append", default=None)
    parser.add_argument("--extension", action="append", default=None)
    parser.add_argument("--exclude", action="append", default=None)
    parser.add_argument("--app", action="append", default=None)
    parser.add_argument("--hostname", default=None)
    parser.add_argument("--env", dest="environment", default=None)
    parser.add_argument("--new-is", dest="info_system", default=None)
    parser.add_argument("--metrics-host", default=None)
    parser.add_argument("--metrics-port", type=int, default=None)
    parser.add_argument("--csv-host", default=None)
    parser.add_argument("--csv-port", type=int, default=None)
    http_tls_group = parser.add_mutually_exclusive_group()
    http_tls_group.add_argument(
        "--http-tls-enabled",
        dest="http_tls_enabled",
        action="store_true",
        default=None,
    )
    http_tls_group.add_argument(
        "--no-http-tls-enabled",
        dest="http_tls_enabled",
        action="store_false",
        default=None,
    )
    parser.add_argument("--http-tls-cert-file", default=None)
    parser.add_argument("--http-tls-key-file", default=None)
    parser.add_argument("--http-max-request-line", type=int, default=None)
    parser.add_argument("--http-max-headers-size", type=int, default=None)
    parser.add_argument("--http-max-concurrent-clients", type=int, default=None)
    parser.add_argument("--scan-interval", type=float, default=None)
    parser.add_argument("--openssl-bin", default=None)
    parser.add_argument("--openssl-timeout", type=float, default=None)
    parser.add_argument("--tcp-timeout", type=float, default=None)
    skip_external_group = parser.add_mutually_exclusive_group()
    skip_external_group.add_argument(
        "--skip-external-filesystems",
        dest="skip_external_filesystems",
        action="store_true",
        default=None,
    )
    skip_external_group.add_argument(
        "--no-skip-external-filesystems",
        dest="skip_external_filesystems",
        action="store_false",
        default=None,
    )
    parser.add_argument("--external-fs-type", action="append", default=None)
    kubernetes_group = parser.add_mutually_exclusive_group()
    kubernetes_group.add_argument(
        "--kubernetes-enabled",
        dest="kubernetes_enabled",
        action="store_true",
        default=None,
    )
    kubernetes_group.add_argument(
        "--no-kubernetes-enabled",
        dest="kubernetes_enabled",
        action="store_false",
        default=None,
    )
    parser.add_argument("--kubernetes-api-url", default=None)
    parser.add_argument("--kubernetes-token", default=None)
    parser.add_argument("--kubernetes-token-file", default=None)
    parser.add_argument("--kubernetes-ca-file", default=None)
    parser.add_argument("--kubernetes-namespace-file", default=None)
    parser.add_argument("--kubernetes-namespace", action="append", default=None)
    kubernetes_namespace_group = parser.add_mutually_exclusive_group()
    kubernetes_namespace_group.add_argument(
        "--kubernetes-all-namespaces",
        dest="kubernetes_all_namespaces",
        action="store_true",
        default=None,
    )
    kubernetes_namespace_group.add_argument(
        "--no-kubernetes-all-namespaces",
        dest="kubernetes_all_namespaces",
        action="store_false",
        default=None,
    )
    kubernetes_secret_group = parser.add_mutually_exclusive_group()
    kubernetes_secret_group.add_argument(
        "--kubernetes-include-secrets",
        dest="kubernetes_include_secrets",
        action="store_true",
        default=None,
    )
    kubernetes_secret_group.add_argument(
        "--no-kubernetes-include-secrets",
        dest="kubernetes_include_secrets",
        action="store_false",
        default=None,
    )
    kubernetes_configmap_group = parser.add_mutually_exclusive_group()
    kubernetes_configmap_group.add_argument(
        "--kubernetes-include-configmaps",
        dest="kubernetes_include_configmaps",
        action="store_true",
        default=None,
    )
    kubernetes_configmap_group.add_argument(
        "--no-kubernetes-include-configmaps",
        dest="kubernetes_include_configmaps",
        action="store_false",
        default=None,
    )
    parser.add_argument("--kubernetes-key-extension", action="append", default=None)
    parser.add_argument("--kubernetes-timeout", type=float, default=None)
    kubernetes_tls_group = parser.add_mutually_exclusive_group()
    kubernetes_tls_group.add_argument(
        "--kubernetes-verify-tls",
        dest="kubernetes_verify_tls",
        action="store_true",
        default=None,
    )
    kubernetes_tls_group.add_argument(
        "--no-kubernetes-verify-tls",
        dest="kubernetes_verify_tls",
        action="store_false",
        default=None,
    )
    parser.add_argument("--log-level", default=None)
    parser.add_argument("--dump", choices=("prometheus", "csv"))
    args = parser.parse_args(argv)

    if args.root is None:
        args.root = env_or_config_list(
            "CERTS_SCANNER_ROOTS",
            config,
            ("roots", "certs_scanner_roots"),
            ("/",),
        )
    if args.extension is None:
        args.extension = env_or_config_list(
            "CERTS_SCANNER_EXTENSIONS",
            config,
            ("extensions", "certs_scanner_cert_extentions"),
            DEFAULT_EXTENSIONS,
        )
    if args.exclude is None:
        args.exclude = env_or_config_list(
            "CERTS_SCANNER_EXCLUDES",
            config,
            ("excludes", "certs_scanner_exclude_certs"),
            DEFAULT_EXCLUDES,
        )
    if args.app is None:
        args.apps = parse_app_targets(
            env_or_config("CERTS_SCANNER_APPS", config, ("apps", "certs_scanner_apps"), ())
        )
    else:
        args.apps = parse_app_targets(args.app)
    if args.hostname is None:
        args.hostname = str(
            env_or_config(
                "CERTS_SCANNER_HOSTNAME",
                config,
                ("hostname", "certs_scanner_hostname"),
                socket.gethostname(),
            )
        )
    if args.environment is None:
        args.environment = str(
            env_or_config(
                "CERTS_SCANNER_ENV",
                config,
                ("environment", "env", "certs_scanner_env"),
                "nd",
            )
        )
    if args.info_system is None:
        args.info_system = str(
            env_or_config(
                "CERTS_SCANNER_IS",
                config,
                ("info_system", "new_is", "certs_scanner_is"),
                "nd",
            )
        )
    if args.metrics_host is None:
        args.metrics_host = str(
            env_or_config(
                "CERTS_SCANNER_METRICS_HOST",
                config,
                ("metrics_host", "certs_scanner_metrics_host"),
                "0.0.0.0",
            )
        )
    if args.metrics_port is None:
        args.metrics_port = int(
            env_or_config(
                "CERTS_SCANNER_METRICS_PORT",
                config,
                ("metrics_port", "certs_scanner_metrics_port"),
                9104,
            )
        )
    if args.csv_host is None:
        args.csv_host = str(
            env_or_config(
                "CERTS_SCANNER_CSV_HOST",
                config,
                ("csv_host", "certs_scanner_csv_host"),
                "0.0.0.0",
            )
        )
    if args.csv_port is None:
        args.csv_port = int(
            env_or_config(
                "CERTS_SCANNER_CSV_PORT",
                config,
                ("csv_port", "certs_scanner_csv_port"),
                9105,
            )
        )
    if args.http_tls_enabled is None:
        args.http_tls_enabled = parse_bool(
            env_or_config(
                "CERTS_SCANNER_HTTP_TLS_ENABLED",
                config,
                ("http_tls_enabled", "certs_scanner_http_tls_enabled"),
                DEFAULT_HTTP_TLS_ENABLED,
            )
        )
    if args.http_tls_cert_file is None:
        args.http_tls_cert_file = str(
            env_or_config(
                "CERTS_SCANNER_HTTP_TLS_CERT_FILE",
                config,
                ("http_tls_cert_file", "certs_scanner_http_tls_cert_file"),
                DEFAULT_HTTP_TLS_CERT_FILE,
            )
        )
    if args.http_tls_key_file is None:
        args.http_tls_key_file = str(
            env_or_config(
                "CERTS_SCANNER_HTTP_TLS_KEY_FILE",
                config,
                ("http_tls_key_file", "certs_scanner_http_tls_key_file"),
                DEFAULT_HTTP_TLS_KEY_FILE,
            )
        )
    if args.http_max_request_line is None:
        args.http_max_request_line = int(
            env_or_config(
                "CERTS_SCANNER_HTTP_MAX_REQUEST_LINE",
                config,
                ("http_max_request_line", "certs_scanner_http_max_request_line"),
                DEFAULT_HTTP_MAX_REQUEST_LINE,
            )
        )
    if args.http_max_headers_size is None:
        args.http_max_headers_size = int(
            env_or_config(
                "CERTS_SCANNER_HTTP_MAX_HEADERS_SIZE",
                config,
                ("http_max_headers_size", "certs_scanner_http_max_headers_size"),
                DEFAULT_HTTP_MAX_HEADERS_SIZE,
            )
        )
    if args.http_max_concurrent_clients is None:
        args.http_max_concurrent_clients = int(
            env_or_config(
                "CERTS_SCANNER_HTTP_MAX_CONCURRENT_CLIENTS",
                config,
                (
                    "http_max_concurrent_clients",
                    "certs_scanner_http_max_concurrent_clients",
                ),
                DEFAULT_HTTP_MAX_CONCURRENT_CLIENTS,
            )
        )
    if args.scan_interval is None:
        args.scan_interval = float(
            env_or_config(
                "CERTS_SCANNER_SCAN_INTERVAL",
                config,
                ("scan_interval", "certs_scanner_scan_interval"),
                86400,
            )
        )
    if args.openssl_bin is None:
        args.openssl_bin = str(
            env_or_config(
                "CERTS_SCANNER_OPENSSL_BIN",
                config,
                ("openssl_bin", "certs_scanner_openssl_bin"),
                "openssl",
            )
        )
    if args.openssl_timeout is None:
        args.openssl_timeout = float(
            env_or_config(
                "CERTS_SCANNER_OPENSSL_TIMEOUT",
                config,
                ("openssl_timeout", "certs_scanner_openssl_timeout"),
                10,
            )
        )
    if args.tcp_timeout is None:
        args.tcp_timeout = float(
            env_or_config(
                "CERTS_SCANNER_TCP_TIMEOUT",
                config,
                ("tcp_timeout", "certs_scanner_tcp_timeout"),
                2,
            )
        )
    if args.skip_external_filesystems is None:
        args.skip_external_filesystems = parse_bool(
            env_or_config(
                "CERTS_SCANNER_SKIP_EXTERNAL_FILESYSTEMS",
                config,
                ("skip_external_filesystems", "certs_scanner_skip_external_filesystems"),
                DEFAULT_SKIP_EXTERNAL_FILESYSTEMS,
            )
        )
    if args.external_fs_type is None:
        args.external_fs_types = tuple(
            fs_type.lower()
            for fs_type in env_or_config_list(
                "CERTS_SCANNER_EXTERNAL_FS_TYPES",
                config,
                ("external_fs_types", "certs_scanner_external_fs_types"),
                DEFAULT_EXTERNAL_FS_TYPES,
            )
        )
    else:
        args.external_fs_types = tuple(fs_type.lower() for fs_type in args.external_fs_type)
    if args.kubernetes_enabled is None:
        args.kubernetes_enabled = parse_bool(
            env_or_config(
                "CERTS_SCANNER_KUBERNETES_ENABLED",
                config,
                ("kubernetes_enabled", "certs_scanner_kubernetes_enabled"),
                False,
            )
        )
    if args.kubernetes_api_url is None:
        args.kubernetes_api_url = str(
            env_or_config(
                "CERTS_SCANNER_KUBERNETES_API_URL",
                config,
                ("kubernetes_api_url", "certs_scanner_kubernetes_api_url"),
                default_kubernetes_api_url(),
            )
        )
    if args.kubernetes_token is None:
        args.kubernetes_token = str(
            env_or_config(
                "CERTS_SCANNER_KUBERNETES_TOKEN",
                config,
                ("kubernetes_token", "certs_scanner_kubernetes_token"),
                "",
            )
        )
    if args.kubernetes_token_file is None:
        args.kubernetes_token_file = str(
            env_or_config(
                "CERTS_SCANNER_KUBERNETES_TOKEN_FILE",
                config,
                ("kubernetes_token_file", "certs_scanner_kubernetes_token_file"),
                "/var/run/secrets/kubernetes.io/serviceaccount/token",
            )
        )
    if args.kubernetes_ca_file is None:
        args.kubernetes_ca_file = str(
            env_or_config(
                "CERTS_SCANNER_KUBERNETES_CA_FILE",
                config,
                ("kubernetes_ca_file", "certs_scanner_kubernetes_ca_file"),
                "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
            )
        )
    if args.kubernetes_namespace_file is None:
        args.kubernetes_namespace_file = str(
            env_or_config(
                "CERTS_SCANNER_KUBERNETES_NAMESPACE_FILE",
                config,
                (
                    "kubernetes_namespace_file",
                    "certs_scanner_kubernetes_namespace_file",
                ),
                "/var/run/secrets/kubernetes.io/serviceaccount/namespace",
            )
        )
    if args.kubernetes_namespace is None:
        args.kubernetes_namespaces = tuple(
            env_or_config_list(
                "CERTS_SCANNER_KUBERNETES_NAMESPACES",
                config,
                ("kubernetes_namespaces", "certs_scanner_kubernetes_namespaces"),
                (),
            )
        )
    else:
        args.kubernetes_namespaces = tuple(args.kubernetes_namespace)
    if args.kubernetes_all_namespaces is None:
        args.kubernetes_all_namespaces = parse_bool(
            env_or_config(
                "CERTS_SCANNER_KUBERNETES_ALL_NAMESPACES",
                config,
                (
                    "kubernetes_all_namespaces",
                    "certs_scanner_kubernetes_all_namespaces",
                ),
                False,
            )
        )
    if args.kubernetes_include_secrets is None:
        args.kubernetes_include_secrets = parse_bool(
            env_or_config(
                "CERTS_SCANNER_KUBERNETES_INCLUDE_SECRETS",
                config,
                (
                    "kubernetes_include_secrets",
                    "certs_scanner_kubernetes_include_secrets",
                ),
                True,
            )
        )
    if args.kubernetes_include_configmaps is None:
        args.kubernetes_include_configmaps = parse_bool(
            env_or_config(
                "CERTS_SCANNER_KUBERNETES_INCLUDE_CONFIGMAPS",
                config,
                (
                    "kubernetes_include_configmaps",
                    "certs_scanner_kubernetes_include_configmaps",
                ),
                True,
            )
        )
    if args.kubernetes_key_extension is None:
        args.kubernetes_key_extensions = tuple(
            normalize_extensions(
                env_or_config_list(
                    "CERTS_SCANNER_KUBERNETES_KEY_EXTENSIONS",
                    config,
                    (
                        "kubernetes_key_extensions",
                        "certs_scanner_kubernetes_key_extensions",
                    ),
                    args.extension,
                )
            )
        )
    else:
        args.kubernetes_key_extensions = tuple(
            normalize_extensions(args.kubernetes_key_extension)
        )
    if args.kubernetes_timeout is None:
        args.kubernetes_timeout = float(
            env_or_config(
                "CERTS_SCANNER_KUBERNETES_TIMEOUT",
                config,
                ("kubernetes_timeout", "certs_scanner_kubernetes_timeout"),
                10,
            )
        )
    if args.kubernetes_verify_tls is None:
        args.kubernetes_verify_tls = parse_bool(
            env_or_config(
                "CERTS_SCANNER_KUBERNETES_VERIFY_TLS",
                config,
                ("kubernetes_verify_tls", "certs_scanner_kubernetes_verify_tls"),
                True,
            )
        )
    if args.log_level is None:
        args.log_level = str(
            env_or_config(
                "CERTS_SCANNER_LOG_LEVEL",
                config,
                ("log_level", "certs_scanner_log_level"),
                "INFO",
            )
        )
    args.effective_config = effective_config_from_args(args)
    args.config_text = render_effective_config(args.effective_config)
    return args


def build_scanner(args: argparse.Namespace) -> CertificateScanner:
    return CertificateScanner(
        roots=args.root,
        extensions=args.extension,
        excludes=args.exclude,
        hostname=args.hostname,
        environment=args.environment,
        info_system=args.info_system,
        apps=args.apps,
        kubernetes=KubernetesConfig(
            enabled=args.kubernetes_enabled,
            api_url=args.kubernetes_api_url,
            token=args.kubernetes_token,
            token_file=args.kubernetes_token_file,
            ca_file=args.kubernetes_ca_file,
            namespace_file=args.kubernetes_namespace_file,
            namespaces=tuple(args.kubernetes_namespaces),
            all_namespaces=args.kubernetes_all_namespaces,
            include_secrets=args.kubernetes_include_secrets,
            include_configmaps=args.kubernetes_include_configmaps,
            key_extensions=tuple(args.kubernetes_key_extensions),
            timeout=args.kubernetes_timeout,
            verify_tls=args.kubernetes_verify_tls,
        ),
        openssl_bin=args.openssl_bin,
        openssl_timeout=args.openssl_timeout,
        tcp_timeout=args.tcp_timeout,
        skip_external_filesystems=args.skip_external_filesystems,
        external_fs_types=args.external_fs_types,
    )


def configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
