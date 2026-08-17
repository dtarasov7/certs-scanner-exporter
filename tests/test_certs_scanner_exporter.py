import asyncio
import base64
import csv
import contextlib
import io
import os
import ssl
import subprocess
import tempfile
import unittest

import certs_scanner_exporter as exporter


class FakeWriter:
    def __init__(self):
        self.data = bytearray()
        self.closed = False

    def write(self, data):
        self.data.extend(data)

    async def drain(self):
        return None

    def close(self):
        self.closed = True

    async def wait_closed(self):
        return None


class CertificateScannerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=os.getcwd())
        self.addCleanup(self.tmp.cleanup)
        self.cert_path = os.path.join(self.tmp.name, "sample.crt")
        self.cer_bundle_path = os.path.join(self.tmp.name, "bundle.cer")
        self.der_path = os.path.join(self.tmp.name, "sample.der")
        self.pkcs7_path = os.path.join(self.tmp.name, "bundle.p7b")
        self.key_path = os.path.join(self.tmp.name, "sample.key")
        self.bundle_path = os.path.join(self.tmp.name, "bundle.pem")
        self._generate_certificate()
        self._generate_der_certificate()
        self._generate_pkcs7_bundle()
        with open(self.cert_path, "rb") as source:
            cert = source.read()
        with open(self.bundle_path, "wb") as bundle:
            bundle.write(cert)
            bundle.write(cert)
        with open(self.cer_bundle_path, "wb") as bundle:
            bundle.write(cert)
            bundle.write(cert)

    def _generate_certificate(self):
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                self.key_path,
                "-out",
                self.cert_path,
                "-days",
                "30",
                "-nodes",
                "-subj",
                "/CN=example.test",
                "-addext",
                "subjectAltName = DNS:example.test, DNS:www.example.test",
                "-addext",
                "keyUsage = digitalSignature, keyEncipherment",
                "-addext",
                "extendedKeyUsage = serverAuth",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )

    def _generate_der_certificate(self):
        subprocess.run(
            [
                "openssl",
                "x509",
                "-in",
                self.cert_path,
                "-outform",
                "DER",
                "-out",
                self.der_path,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )

    def _generate_pkcs7_bundle(self):
        subprocess.run(
            [
                "openssl",
                "crl2pkcs7",
                "-nocrl",
                "-certfile",
                self.cert_path,
                "-out",
                self.pkcs7_path,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )

    def make_scanner(self):
        return exporter.CertificateScanner(
            roots=[self.tmp.name],
            extensions=["crt", "pem", "cer", "der", "p7b"],
            excludes=[],
            hostname="test-host",
            environment="test-env",
            info_system="test-is",
            group="test-group",
        )

    def test_scan_renders_prometheus_with_current_labels(self):
        snapshot = self.make_scanner().scan_once()

        self.assertEqual(snapshot.records_count, 7)
        self.assertIn("certs_scanner_scan_success{", snapshot.metrics)
        self.assertIn("certs_scanner_files_seen_total{", snapshot.metrics)
        self.assertIn("certs_scanner_files_parsed_total{", snapshot.metrics)
        self.assertIn("certs_scanner_files_skipped_total{", snapshot.metrics)
        self.assertIn("certs_scanner_parse_errors_total{", snapshot.metrics)
        self.assertIn("x509_cert_expired{", snapshot.metrics)
        self.assertIn('nodename="test-host"', snapshot.metrics)
        self.assertIn('env="test-env"', snapshot.metrics)
        self.assertIn('is="test-is"', snapshot.metrics)
        self.assertIn('group="test-group"', snapshot.metrics)
        self.assertIn(
            'certs_scanner_scan_success{nodename="test-host",env="test-env",'
            'is="test-is",group="test-group",scan_time="',
            snapshot.metrics,
        )
        self.assertIn('filename="sample.crt"', snapshot.metrics)
        self.assertIn('issuer_CN="example.test"', snapshot.metrics)
        self.assertIn('subject_CN="example.test"', snapshot.metrics)
        self.assertIn('san="DNS:example.test;DNS:www.example.test"', snapshot.metrics)
        self.assertIn('key_usage="DigitalSignature,KeyEncipherment"', snapshot.metrics)
        self.assertIn('ext_key_usage="TLSWebServerAuthentication"', snapshot.metrics)
        self.assertIn('sig_alg="', snapshot.metrics)
        self.assertIn('key_size="2048"', snapshot.metrics)
        self.assertIn('akid="', snapshot.metrics)
        self.assertIn('skid="', snapshot.metrics)
        self.assertIn('issuer_serial="', snapshot.metrics)
        self.assertIn('is_ca="', snapshot.metrics)
        self.assertIn('scan_time="', snapshot.metrics)
        self.assertNotIn('sha256="', snapshot.metrics)

    def test_scan_renders_legacy_csv_columns(self):
        snapshot = self.make_scanner().scan_once()
        rows = list(csv.reader(snapshot.csv_text.splitlines(), delimiter=";"))

        self.assertEqual(len(rows), 7)
        self.assertEqual(len(rows[0]), 23)
        self.assertEqual(rows[0][0], "test-host")
        self.assertEqual(rows[0][1], "test-env")
        self.assertEqual(rows[0][2], "test-is")
        self.assertEqual(rows[0][3], "test-group")
        self.assertIn(rows[0][4], ("sample.crt", "bundle.pem"))
        self.assertEqual(rows[0][6], "example.test")
        self.assertEqual(rows[0][7], "example.test")
        self.assertEqual(rows[0][12], "0 ")
        self.assertTrue(rows[0][13])
        self.assertEqual(rows[0][14], "2048")
        self.assertTrue(rows[0][15])

    def test_der_file_is_parsed(self):
        scanner = exporter.CertificateScanner(
            roots=[self.der_path],
            extensions=["der"],
            excludes=[],
            hostname="test-host",
            environment="test-env",
            info_system="test-is",
        )

        snapshot = scanner.scan_once()

        self.assertEqual(snapshot.records_count, 1)
        self.assertIn('filename="sample.der"', snapshot.metrics)

    def test_pkcs7_bundle_is_parsed(self):
        scanner = exporter.CertificateScanner(
            roots=[self.pkcs7_path],
            extensions=["p7b"],
            excludes=[],
            hostname="test-host",
            environment="test-env",
            info_system="test-is",
        )

        snapshot = scanner.scan_once()

        self.assertEqual(snapshot.records_count, 1)
        self.assertIn('filename="bundle.p7b"', snapshot.metrics)

    def test_app_certificate_uses_legacy_app_labels(self):
        scanner = exporter.CertificateScanner(
            roots=[],
            extensions=["crt"],
            excludes=[],
            hostname="test-host",
            environment="test-env",
            info_system="test-is",
            apps=[exporter.AppTarget(name="api", port=9443)],
        )
        with open(self.cert_path, "rb") as cert_file:
            cert_data = cert_file.read()
        scanner.tcp_port_open = lambda host, port: True
        scanner.openssl_s_client = lambda host, port, server_name: cert_data

        snapshot = scanner.scan_once()

        self.assertEqual(snapshot.records_count, 1)
        self.assertIn('filename="api"', snapshot.metrics)
        self.assertIn('filepath="api:9443"', snapshot.metrics)

    def test_cer_bundle_is_split_into_multiple_certificates(self):
        scanner = exporter.CertificateScanner(
            roots=[self.cer_bundle_path],
            extensions=["cer"],
            excludes=[],
            hostname="test-host",
            environment="test-env",
            info_system="test-is",
        )

        snapshot = scanner.scan_once()

        self.assertEqual(snapshot.records_count, 2)

    def test_http_tls_context_loads_cert_and_key(self):
        context = exporter.build_http_ssl_context(
            True,
            self.cert_path,
            self.key_path,
        )

        self.assertIsInstance(context, ssl.SSLContext)

    def test_kubernetes_secret_and_configmap_certificates_use_requested_paths(self):
        with open(self.cert_path, "rb") as cert_file:
            cert_data = cert_file.read()
        encoded_cert = base64.b64encode(cert_data).decode("ascii")
        scanner = exporter.CertificateScanner(
            roots=[],
            extensions=["crt"],
            excludes=[],
            hostname="test-host",
            environment="test-env",
            info_system="test-is",
            kubernetes=exporter.KubernetesConfig(
                enabled=True,
                api_url="https://kube-api.example",
                namespaces=("prod",),
                include_secrets=True,
                include_configmaps=True,
                key_extensions=("crt", "pem"),
                verify_tls=False,
            ),
        )

        def fake_get_json(path, query=None):
            if path.endswith("/secrets"):
                return {
                    "metadata": {},
                    "items": [
                        {
                            "metadata": {"namespace": "prod", "name": "web-tls"},
                            "data": {
                                "tls.crt": encoded_cert,
                                "token": base64.b64encode(b"skip").decode("ascii"),
                            },
                        }
                    ],
                }
            if path.endswith("/configmaps"):
                return {
                    "metadata": {},
                    "items": [
                        {
                            "metadata": {"namespace": "prod", "name": "ca-bundle"},
                            "data": {"ca.pem": cert_data.decode("ascii")},
                        }
                    ],
                }
            self.fail("unexpected Kubernetes API path %s" % path)

        scanner.kubernetes_get_json = fake_get_json

        snapshot = scanner.scan_once()

        self.assertEqual(snapshot.records_count, 2)
        self.assertIn('filename="https://kube-api.example"', snapshot.metrics)
        self.assertIn('filepath="k8s://prod/secret/web-tls/tls.crt"', snapshot.metrics)
        self.assertIn('filepath="k8s://prod/cm/ca-bundle/ca.pem"', snapshot.metrics)


class ArgumentParsingTest(unittest.TestCase):
    def test_version_constants(self):
        self.assertEqual(exporter.__VERSION__, "1.2.0")
        self.assertEqual(exporter.__AUTHOR__, "Tarasov Dmitry")

    def test_version_argument_prints_version(self):
        output = io.StringIO()

        with self.assertRaises(SystemExit) as cm:
            with contextlib.redirect_stdout(output):
                exporter.parse_args(["--version"])

        self.assertEqual(cm.exception.code, 0)
        self.assertIn("1.2.0", output.getvalue())

    def test_explicit_root_replaces_default_root(self):
        args = exporter.parse_args(["--root", "example"])

        self.assertEqual(args.root, ["example"])

    def test_default_scan_interval_is_one_day_without_config(self):
        args = exporter.parse_args(["--config", "", "--root", "example"])

        self.assertEqual(args.scan_interval, 86400)

    def test_config_file_loads_legacy_excludes_and_apps(self):
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as config:
            config.write(
                "\n".join(
                    [
                        "roots:",
                        '  - "/tmp/certs"',
                        "certs_scanner_exclude_certs:",
                        '  - "cacert"',
                        '  - "/etc/pki"',
                        "certs_scanner_apps:",
                        '  - name: "api"',
                        "    port: 9443",
                        "http_port: 19104",
                        'certs_scanner_group: "platform"',
                        "http_tls_enabled: true",
                        'http_tls_cert_file: "/etc/certs/tls.crt"',
                        'http_tls_key_file: "/etc/certs/tls.key"',
                        "http_max_request_line: 2048",
                        "http_max_headers_size: 8192",
                        "http_max_concurrent_clients: 25",
                    ]
                )
            )
            config_path = config.name
        self.addCleanup(os.unlink, config_path)

        args = exporter.parse_args(["--config", config_path])

        self.assertEqual(args.root, ["/tmp/certs"])
        self.assertEqual(args.exclude, ["cacert", "/etc/pki"])
        self.assertEqual(args.http_port, 19104)
        self.assertEqual(args.group, "platform")
        self.assertEqual(args.apps, (exporter.AppTarget(name="api", port=9443),))
        self.assertTrue(args.http_tls_enabled)
        self.assertEqual(args.http_tls_cert_file, "/etc/certs/tls.crt")
        self.assertEqual(args.http_tls_key_file, "/etc/certs/tls.key")
        self.assertEqual(args.http_max_request_line, 2048)
        self.assertEqual(args.http_max_headers_size, 8192)
        self.assertEqual(args.http_max_concurrent_clients, 25)

    def test_external_filesystem_options_are_in_effective_config(self):
        args = exporter.parse_args(
            [
                "--config",
                "",
                "--root",
                "example",
                "--no-skip-external-filesystems",
                "--external-fs-type",
                "nfs",
            ]
        )

        self.assertFalse(args.skip_external_filesystems)
        self.assertEqual(args.external_fs_types, ("nfs",))
        self.assertIn("skip_external_filesystems: false", args.config_text)

    def test_mountinfo_parser_decodes_external_mount_path(self):
        line = (
            "36 25 0:32 / /mnt/share\\040one rw,relatime - "
            "cifs //server/share rw,vers=3.0\n"
        )

        mount_path, fs_type = exporter.parse_mountinfo_line(line)

        self.assertEqual(mount_path, "/mnt/share one")
        self.assertEqual(fs_type, "cifs")


class HttpHandlerTest(unittest.TestCase):
    def run_request(self, server, request):
        async def do_request():
            reader = asyncio.StreamReader()
            reader.feed_data(request)
            reader.feed_eof()
            writer = FakeWriter()
            await server.handle_http(reader, writer)
            return writer

        return asyncio.run(do_request())

    def test_metrics_handler_returns_snapshot(self):
        scanner = exporter.CertificateScanner(
            roots=["."],
            extensions=["crt"],
            excludes=[],
            hostname="test-host",
            environment="test-env",
            info_system="test-is",
        )
        server = exporter.ExporterServer(
            scanner=scanner,
            http_host="127.0.0.1",
            http_port=0,
            scan_interval=300,
            config_text="roots:\n  - \".\"\n",
        )
        server.snapshot = exporter.Snapshot(
            metrics="x509_cert_expired{} 0\n",
            csv_text='"test-host"\n',
            records_count=1,
            scanned_at=123,
        )
        writer = self.run_request(
            server,
            b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        response = writer.data.decode("utf-8")

        self.assertTrue(writer.closed)
        self.assertIn("HTTP/1.1 200 OK", response)
        self.assertIn("text/plain; version=0.0.4; charset=utf-8", response)
        self.assertTrue(response.endswith("x509_cert_expired{} 0\n"))

    def test_csv_handler_returns_snapshot_on_same_listener(self):
        scanner = exporter.CertificateScanner(
            roots=["."],
            extensions=["crt"],
            excludes=[],
            hostname="test-host",
            environment="test-env",
            info_system="test-is",
        )
        server = exporter.ExporterServer(
            scanner=scanner,
            http_host="127.0.0.1",
            http_port=0,
            scan_interval=300,
            config_text="",
        )
        server.snapshot = exporter.Snapshot(
            metrics="x509_cert_expired{} 0\n",
            csv_text='"test-host"\n',
            records_count=1,
            scanned_at=123,
        )

        writer = self.run_request(
            server,
            b"GET /csv HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        response = writer.data.decode("utf-8")

        self.assertIn("HTTP/1.1 200 OK", response)
        self.assertIn("text/csv; charset=utf-8", response)
        self.assertTrue(response.endswith('"test-host"\n'))

    def test_config_handler_returns_effective_config(self):
        scanner = exporter.CertificateScanner(
            roots=["."],
            extensions=["crt"],
            excludes=[],
            hostname="test-host",
            environment="test-env",
            info_system="test-is",
        )
        server = exporter.ExporterServer(
            scanner=scanner,
            http_host="127.0.0.1",
            http_port=0,
            scan_interval=300,
            config_text='roots:\n  - "."\n',
        )
        writer = self.run_request(
            server,
            b"GET /config HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        response = writer.data.decode("utf-8")

        self.assertIn("HTTP/1.1 200 OK", response)
        self.assertIn("text/yaml; charset=utf-8", response)
        self.assertTrue(response.endswith('roots:\n  - "."\n'))

    def test_request_line_limit_returns_414(self):
        scanner = exporter.CertificateScanner(
            roots=["."],
            extensions=["crt"],
            excludes=[],
            hostname="test-host",
            environment="test-env",
            info_system="test-is",
        )
        server = exporter.ExporterServer(
            scanner=scanner,
            http_host="127.0.0.1",
            http_port=0,
            scan_interval=300,
            config_text="",
            http_max_request_line=16,
        )

        writer = self.run_request(
            server,
            b"GET /this/path/is/too/long HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        response = writer.data.decode("utf-8")

        self.assertIn("HTTP/1.1 414 URI Too Long", response)

    def test_headers_size_limit_returns_431(self):
        scanner = exporter.CertificateScanner(
            roots=["."],
            extensions=["crt"],
            excludes=[],
            hostname="test-host",
            environment="test-env",
            info_system="test-is",
        )
        server = exporter.ExporterServer(
            scanner=scanner,
            http_host="127.0.0.1",
            http_port=0,
            scan_interval=300,
            config_text="",
            http_max_headers_size=24,
        )

        writer = self.run_request(
            server,
            b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nX-Test: too-large\r\n\r\n",
        )
        response = writer.data.decode("utf-8")

        self.assertIn("HTTP/1.1 431 Request Header Fields Too Large", response)


if __name__ == "__main__":
    unittest.main()
