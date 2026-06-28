python3 certs_scanner_exporter_with_helper.py \
  --config /home/devuser/cert-scaner-role/with-helper/certs_scanner_exporter.yml \
  --helper-command "/home/devuser/cert-scaner-role/with-helper/certs_scanner_helper.py" \
  --helper-timeout 3600 "$@"
