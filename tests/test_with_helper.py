import importlib.util
import base64
import json
import os
import sys
import unittest
from dataclasses import asdict


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


WITH_HELPER_DIR = os.path.join(os.getcwd(), "with-helper")
if WITH_HELPER_DIR not in sys.path:
    sys.path.insert(0, WITH_HELPER_DIR)

import certs_scanner_common as common  # noqa: E402

helper_exporter = load_module(
    "helper_exporter",
    os.path.join(WITH_HELPER_DIR, "certs_scanner_exporter_with_helper.py"),
)


class HelperBackedScannerTest(unittest.TestCase):
    def make_record(self):
        return common.CertificateRecord(
            filename="sample.crt",
            filepath="/secure/sample.crt",
            issuer_cn="issuer",
            subject_cn="subject",
            serial="01",
            san="DNS:example.test",
            key_usage="DigitalSignature",
            ext_key_usage="TLSWebServerAuthentication",
            expired=0,
            sig_alg="sha256WithRSAEncryption",
            key_size="2048",
            sha256="AA:BB",
            akid="AABB",
            skid="CCDD",
            issuer_serial="EEFF",
            is_ca="CA:FALSE",
            not_before_epoch=100,
            not_after_epoch=200,
            scan_time_epoch=123,
            not_before_text="01-01-1970 00:01:40",
            not_after_text="01-01-1970 00:03:20",
            scan_time_text="01-01-1970 00:02:03",
        )

    def test_helper_backed_scanner_renders_helper_json(self):
        record = self.make_record()
        payload = {
            "scanned_at": 123,
            "files_seen": 1,
            "apps_seen": 0,
            "records_count": 1,
            "records": [asdict(record)],
        }
        command = [
            sys.executable,
            "-c",
            "import json; print(json.dumps(%r))" % payload,
        ]
        renderer = common.CertificateScanner(
            roots=[],
            extensions=["crt"],
            excludes=[],
            hostname="test-host",
            environment="test-env",
            info_system="test-is",
            group="test-group",
        )
        scanner = helper_exporter.HelperBackedScanner(
            renderer=renderer,
            helper_command=command,
            helper_timeout=5,
        )

        snapshot = scanner.scan_once()

        self.assertEqual(snapshot.records_count, 1)
        self.assertEqual(snapshot.scanned_at, 123)
        self.assertIn('filename="sample.crt"', snapshot.metrics)
        self.assertIn('nodename="test-host"', snapshot.metrics)
        self.assertIn('env="test-env"', snapshot.metrics)
        self.assertIn('is="test-is"', snapshot.metrics)
        self.assertIn('group="test-group"', snapshot.metrics)
        self.assertIn('sig_alg="sha256WithRSAEncryption"', snapshot.metrics)
        self.assertIn(
            '"test-host";"test-env";"test-is";"test-group"',
            snapshot.csv_text,
        )

    def test_helper_backed_scanner_rejects_invalid_json(self):
        renderer = common.CertificateScanner(
            roots=[],
            extensions=["crt"],
            excludes=[],
            hostname="test-host",
            environment="test-env",
            info_system="test-is",
        )
        scanner = helper_exporter.HelperBackedScanner(
            renderer=renderer,
            helper_command=[sys.executable, "-c", "print('not-json')"],
            helper_timeout=5,
        )

        with self.assertRaises(ValueError):
            scanner.scan_once()

    def test_common_kubernetes_secret_data_iterator(self):
        scanner = common.CertificateScanner(
            roots=[],
            extensions=["crt"],
            excludes=[],
            hostname="test-host",
            environment="test-env",
            info_system="test-is",
            kubernetes=common.KubernetesConfig(
                enabled=True,
                api_url="https://kube-api.example",
                key_extensions=("crt",),
            ),
        )
        item = {
            "data": {
                "tls.crt": base64.b64encode(b"cert").decode("ascii"),
                "password": base64.b64encode(b"skip").decode("ascii"),
            }
        }

        values = list(scanner.iter_kubernetes_certificate_data("secrets", item))

        self.assertEqual(values, [("tls.crt", b"cert")])

    def test_common_http_tls_and_limits_args(self):
        args = common.parse_args(
            [
                "--config",
                "",
                "--root",
                "example",
                "--http-tls-enabled",
                "--http-tls-cert-file",
                "/etc/certs/tls.crt",
                "--http-tls-key-file",
                "/etc/certs/tls.key",
                "--http-max-request-line",
                "2048",
                "--http-max-headers-size",
                "8192",
                "--http-max-concurrent-clients",
                "25",
                "--group",
                "platform",
            ]
        )

        self.assertTrue(args.http_tls_enabled)
        self.assertEqual(args.http_tls_cert_file, "/etc/certs/tls.crt")
        self.assertEqual(args.http_tls_key_file, "/etc/certs/tls.key")
        self.assertEqual(args.http_max_request_line, 2048)
        self.assertEqual(args.http_max_headers_size, 8192)
        self.assertEqual(args.http_max_concurrent_clients, 25)
        self.assertEqual(args.group, "platform")

    def test_common_kubernetes_paths_include_resource_kind(self):
        scanner = common.CertificateScanner(
            roots=[],
            extensions=["crt"],
            excludes=[],
            hostname="test-host",
            environment="test-env",
            info_system="test-is",
            kubernetes=common.KubernetesConfig(
                enabled=True,
                api_url="https://kube-api.example",
                key_extensions=("crt",),
            ),
        )
        calls = []
        scanner.iter_kubernetes_certificate_data = lambda resource_kind, item: [
            ("ca.crt", b"cert")
        ]

        def fake_parse_certificate_data(
            data,
            source_path,
            scan_time,
            filename=None,
            filepath=None,
        ):
            calls.append((source_path, filepath))
            return []

        scanner.parse_certificate_data = fake_parse_certificate_data

        scanner.parse_kubernetes_object(
            "configmaps",
            {"metadata": {"namespace": "kube-system", "name": "kube-root-ca.crt"}},
            123,
        )
        scanner.parse_kubernetes_object(
            "secrets",
            {"metadata": {"namespace": "prod", "name": "web-tls"}},
            123,
        )

        self.assertEqual(
            calls,
            [
                (
                    "kube-system/cm/kube-root-ca.crt/ca.crt",
                    "k8s://kube-system/cm/kube-root-ca.crt/ca.crt",
                ),
                (
                    "prod/secret/web-tls/ca.crt",
                    "k8s://prod/secret/web-tls/ca.crt",
                ),
            ],
        )


if __name__ == "__main__":
    unittest.main()
