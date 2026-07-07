#!/usr/bin/env python3
"""Non-root exporter variant that delegates scanning to a root helper.

The HTTP exporter runs as an ordinary user. The helper command performs the
privileged scan and returns JSON records.

HTTP exporter работает от обычного пользователя. Helper-команда выполняет
privileged scan и возвращает JSON records.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


CURRENT_DIR = Path(__file__).resolve().parent
if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))

import certs_scanner_common as common  # noqa: E402


LOGGER = logging.getLogger("certs_scanner_exporter_with_helper")
DEFAULT_HELPER_TIMEOUT = 3600.0


class HelperBackedScanner:
    """Produce exporter snapshots by invoking a privileged helper.

    Создает exporter snapshots через запуск privileged helper.
    """

    def __init__(
        self,
        renderer: common.CertificateScanner,
        helper_command: Sequence[str],
        helper_timeout: float,
    ) -> None:
        """Initialize helper-backed scanner.

        Инициализирует scanner, использующий helper.

        Args:
            renderer: Base scanner used only for Prometheus/CSV rendering.
            helper_command: Command executed for each scan.
            helper_timeout: Helper process timeout in seconds.
        """
        self.renderer = renderer
        self.helper_command = tuple(helper_command)
        self.helper_timeout = helper_timeout

    def scan_once(self) -> common.Snapshot:
        """Run helper once and render returned records.

        Запускает helper один раз и рендерит возвращенные records.

        Returns:
            Snapshot with Prometheus and CSV payloads.

        Raises:
            ValueError: If helper exits with an error or returns invalid JSON.
            subprocess.TimeoutExpired: If helper exceeds timeout.
        """
        LOGGER.info("running helper: %s", shlex.join(self.helper_command))
        completed = subprocess.run(
            list(self.helper_command),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=self.helper_timeout,
            check=False,
        )
        if completed.stderr:
            LOGGER.info("helper stderr: %s", completed.stderr.strip())
        if completed.returncode != 0:
            raise ValueError(
                "helper exited with status %s: %s"
                % (completed.returncode, completed.stderr.strip())
            )

        try:
            payload = json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            raise ValueError("helper returned invalid JSON: %s" % exc) from exc

        records = [
            common.CertificateRecord(**record)
            for record in payload.get("records", [])
        ]
        scanned_at = int(payload.get("scanned_at") or 0)
        parse_errors = payload.get("parse_errors") or {}
        stats = common.ScanStats(
            scanned_at=scanned_at,
            duration_seconds=float(payload.get("duration_seconds") or 0.0),
            files_seen=int(payload.get("files_seen") or 0),
            files_parsed=int(payload.get("files_parsed") or 0),
            files_skipped=int(payload.get("files_skipped") or 0),
            apps_seen=int(payload.get("apps_seen") or 0),
            apps_parsed=int(payload.get("apps_parsed") or 0),
            k8s_objects_seen=int(payload.get("k8s_objects_seen") or 0),
            certificates=len(records),
            success=int(payload.get("success", 1)),
            parse_errors=tuple(
                sorted((str(key), int(value)) for key, value in parse_errors.items())
            ),
        )
        LOGGER.info(
            "helper scan completed: files=%s apps=%s k8s_objects=%s certificates=%s",
            payload.get("files_seen", 0),
            payload.get("apps_seen", 0),
            payload.get("k8s_objects_seen", 0),
            len(records),
        )
        return common.Snapshot(
            metrics=self.renderer.render_prometheus(records, stats),
            csv_text=self.renderer.render_csv(records),
            records_count=len(records),
            scanned_at=scanned_at,
        )


def helper_config_value(config: Dict[str, Any], *names: str) -> Any:
    """Return the first non-empty helper config value.

    Возвращает первое непустое значение helper config.

    Args:
        config: Parsed YAML config.
        names: Candidate config keys.

    Returns:
        Config value or None.
    """
    for name in names:
        value = config.get(name)
        if value not in (None, ""):
            return value
    return None


def split_helper_args(
    argv: Optional[Sequence[str]],
) -> Tuple[argparse.Namespace, List[str]]:
    """Parse helper-specific options and leave base exporter options intact.

    Разбирает helper-specific options и оставляет base exporter options.

    Args:
        argv: Optional argument list.

    Returns:
        Helper namespace and remaining arguments for base parser.
    """
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--helper-command", default=None)
    parser.add_argument("--helper-timeout", type=float, default=None)
    parser.add_argument("--sudo-bin", default=None)
    parser.add_argument("--no-sudo", action="store_true", default=False)
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    return parser.parse_known_args(raw_argv)


def resolve_helper_settings(
    base_args: argparse.Namespace,
    helper_args: argparse.Namespace,
) -> Tuple[List[str], float, Dict[str, Any]]:
    """Resolve helper command settings from CLI, env, YAML, and defaults.

    Разрешает настройки helper command из CLI, env, YAML и defaults.

    Args:
        base_args: Resolved base exporter arguments.
        helper_args: Parsed helper-specific arguments.

    Returns:
        Command list, timeout, and effective helper config mapping.
    """
    config = common.load_yaml_config(base_args.config) if base_args.config else {}
    helper_path = Path(__file__).with_name("certs_scanner_helper.py")
    configured_command = (
        helper_args.helper_command
        or os.getenv("CERTS_SCANNER_HELPER_COMMAND")
        or helper_config_value(config, "helper_command", "certs_scanner_helper_command")
        or str(helper_path)
    )
    helper_timeout = float(
        helper_args.helper_timeout
        or os.getenv("CERTS_SCANNER_HELPER_TIMEOUT")
        or helper_config_value(config, "helper_timeout", "certs_scanner_helper_timeout")
        or DEFAULT_HELPER_TIMEOUT
    )
    sudo_bin = (
        helper_args.sudo_bin
        or os.getenv("CERTS_SCANNER_SUDO_BIN")
        or helper_config_value(config, "sudo_bin", "certs_scanner_sudo_bin")
        or "sudo"
    )
    use_sudo = not helper_args.no_sudo and common.parse_bool(
        os.getenv("CERTS_SCANNER_USE_SUDO")
        or helper_config_value(config, "use_sudo", "certs_scanner_use_sudo")
        or True
    )

    command = shlex.split(str(configured_command))
    if base_args.config and "--config" not in command:
        command.extend(["--config", base_args.config])
    if use_sudo:
        command = [str(sudo_bin), "-n"] + command

    effective = {
        "helper_command": configured_command,
        "helper_timeout": helper_timeout,
        "sudo_bin": sudo_bin,
        "use_sudo": use_sudo,
    }
    return command, helper_timeout, effective


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run the non-root helper-backed exporter.

    Запускает non-root exporter, использующий helper.

    Args:
        argv: Optional argument list; None reads sys.argv.

    Returns:
        Process exit code.
    """
    helper_args, base_argv = split_helper_args(argv)
    args = common.parse_args(base_argv)
    helper_command, helper_timeout, helper_config = resolve_helper_settings(
        args,
        helper_args,
    )
    args.effective_config.update(helper_config)
    args.config_text = common.render_effective_config(args.effective_config)

    common.configure_logging(args.log_level)
    LOGGER.info(
        "starting helper-backed certs_scanner_exporter version=%s author=%s",
        common.__VERSION__,
        common.__AUTHOR__,
    )

    renderer = common.build_scanner(args)
    scanner = HelperBackedScanner(
        renderer=renderer,
        helper_command=helper_command,
        helper_timeout=helper_timeout,
    )

    if args.dump:
        snapshot = scanner.scan_once()
        if args.dump == "prometheus":
            sys.stdout.write(snapshot.metrics)
        else:
            sys.stdout.write(snapshot.csv_text)
        return 0

    server = common.ExporterServer(
        scanner=scanner,
        metrics_host=args.metrics_host,
        metrics_port=args.metrics_port,
        csv_host=args.csv_host,
        csv_port=args.csv_port,
        scan_interval=args.scan_interval,
        config_text=args.config_text,
        http_tls_enabled=args.http_tls_enabled,
        http_tls_cert_file=args.http_tls_cert_file,
        http_tls_key_file=args.http_tls_key_file,
        http_max_request_line=args.http_max_request_line,
        http_max_headers_size=args.http_max_headers_size,
        http_max_concurrent_clients=args.http_max_concurrent_clients,
    )
    try:
        asyncio.run(server.run())
    except KeyboardInterrupt:
        LOGGER.info("stopped by signal")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
