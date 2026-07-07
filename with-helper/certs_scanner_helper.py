#!/usr/bin/env python3
"""Privileged certificate scan helper for certs_scanner_exporter.

The helper is intended to run as root through sudo and print only JSON records
to stdout. Logs and errors go to stderr.

Helper предназначен для запуска от root через sudo и печатает в stdout только
JSON-записи. Логи и ошибки пишутся в stderr.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence


CURRENT_DIR = Path(__file__).resolve().parent
if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))

import certs_scanner_common as common  # noqa: E402


LOGGER = logging.getLogger("certs_scanner_helper")


def collect_records(scanner: common.CertificateScanner) -> Dict[str, Any]:
    """Run privileged file and app scans and return serializable records.

    Выполняет privileged scan файлов и приложений и возвращает serializable
    records.

    Args:
        scanner: Configured base CertificateScanner.

    Returns:
        JSON-serializable scan result with records and counters.
    """
    scan_started = time.monotonic()
    scan_time = int(time.time())
    records: List[common.CertificateRecord] = []
    files_seen = 0
    files_parsed = 0
    files_skipped = 0
    apps_seen = 0
    apps_parsed = 0
    k8s_objects_seen = 0
    parse_errors: Dict[str, int] = {}

    for path in scanner.iter_certificate_files():
        files_seen += 1
        try:
            file_records = scanner.parse_file(path, scan_time)
            if file_records:
                files_parsed += 1
            else:
                files_skipped += 1
            records.extend(file_records)
        except Exception as exc:
            parse_errors["file"] = parse_errors.get("file", 0) + 1
            LOGGER.warning("failed to parse certificate file %s: %s", path, exc)

    for app in scanner.apps:
        apps_seen += 1
        try:
            app_records = scanner.parse_app(app, scan_time)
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
        k8s_records, k8s_objects_seen = scanner.parse_kubernetes(scan_time)
        records.extend(k8s_records)
    except Exception as exc:
        parse_errors["kubernetes"] = parse_errors.get("kubernetes", 0) + 1
        LOGGER.warning("failed to scan Kubernetes certificates: %s", exc)

    duration_seconds = time.monotonic() - scan_started
    return {
        "version": common.__VERSION__,
        "scanned_at": scan_time,
        "duration_seconds": duration_seconds,
        "files_seen": files_seen,
        "files_parsed": files_parsed,
        "files_skipped": files_skipped,
        "apps_seen": apps_seen,
        "apps_parsed": apps_parsed,
        "k8s_objects_seen": k8s_objects_seen,
        "records_count": len(records),
        "success": 0 if parse_errors else 1,
        "parse_errors": dict(sorted(parse_errors.items())),
        "records": [asdict(record) for record in records],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run one privileged scan and print JSON to stdout.

    Выполняет одно privileged scan и печатает JSON в stdout.

    Args:
        argv: Optional argument list; None reads sys.argv.

    Returns:
        Process exit code.
    """
    args = common.parse_args(argv)
    common.configure_logging(args.log_level)
    LOGGER.info(
        "starting certs_scanner_helper version=%s uid=%s",
        common.__VERSION__,
        os.getuid(),
    )
    scanner = common.build_scanner(args)
    result = collect_records(scanner)
    json.dump(result, sys.stdout, ensure_ascii=False, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
