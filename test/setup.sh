#!/bin/bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Baut mailheim mit Race-Detector, legt Zertifikat, Konfiguration und Testnutzer an und
# startet den Server. Aufruf: test/setup.sh [web]   (web: zusätzlich ein Verwalter)
# Danach die Tests im Testverzeichnis starten, z. B.:
#   cd /tmp/mailheim-test && python3 <quellen>/test/e2e.py
set -eu
SRC=$(cd "$(dirname "$0")/.." && pwd)
DIR=${MAILHEIM_TEST_DIR:-/tmp/mailheim-test}
export MAILHEIM_BIN=${MAILHEIM_BIN:-/tmp/mailheim-merged}
export MAILHEIM_PASSWORD='korrekt-pferd-batterie' # nur für die Testnutzer
[ -n "${SKIP_BUILD:-}" ] || (cd "$SRC" && go build -race -o "$MAILHEIM_BIN" .)
mkdir -p "$DIR"; cd "$DIR"
pkill -x "$(basename "$MAILHEIM_BIN" | cut -c1-15)" || true; sleep 1
rm -rf data data2 data3 fresh*.json server*.log
if ! openssl x509 -in cert.pem -noout -checkend 3456000 >/dev/null 2>&1; then
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
		-keyout key.pem -out cert.pem -subj /CN=localhost \
		-addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' 2>/dev/null
	chmod 0600 key.pem
fi
cat > mailheim.json <<'JSON'
{"hostname":"localhost","data_dir":"./data","tls_mode":"files","tls_cert":"cert.pem","tls_key":"key.pem",
 "listen_smtp":"127.0.0.1:2525","listen_submission":"127.0.0.1:2587","listen_smtps":"127.0.0.1:2465",
 "listen_imap":"127.0.0.1:2143","listen_imaps":"127.0.0.1:2993","listen_admin":"127.0.0.1:2843",
 "admin_allow":["127.0.0.0/8","::1/128","192.168.0.0/16","fc00::/7"],"max_message_mb":2,"dkim_selector":"mail","outbound_tls":"opportunistic",
 "smarthost":{"addr":"localhost:2526","username":"relay","password":"relaypw"}}
JSON
chmod 0600 mailheim.json; cp mailheim.json mailheim.json.orig # web.py leitet weitere Fälle daraus ab
G=$MAILHEIM_BIN
$G domain add example.test; $G user add alice@example.test Alice Beispiel; $G user add bob@example.test Bob
$G alias add info@example.test alice@example.test; $G alias add @example.test bob@example.test
$G user push alice@example.test http://localhost:2580/geheim-topic full tok123; $G dkim example.test > dkimrec.txt
if [ "${1:-}" = web ]; then $G user add chef@example.test Chef; $G user admin chef@example.test on; fi
(HTTPS_PROXY=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 SSL_CERT_FILE=$PWD/cert.pem setsid "$G" serve > server.log 2>&1 &)
sleep 1.5
