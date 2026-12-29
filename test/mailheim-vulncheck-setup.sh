#!/bin/bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# mailheim-vulncheck-setup.sh – richtet einen monatlichen Abgleich von mailheim mit der
# Go-Schwachstellendatenbank ein (govulncheck, Prüfung des installierten Programms).
#
#   - Ergebnis steht im Protokoll:      journalctl -u mailheim-vulncheck
#   - Bei einem Treffer oder wenn die Prüfung scheitert:
#       * der Dienst gilt als fehlgeschlagen (systemctl --failed zeigt ihn),
#       * eine Mail geht über das eigene mailheim (Port 25, lokal) an EMPFAENGER.
#
# Aufruf:  sudo bash mailheim-vulncheck-setup.sh <empfaenger@domain> [pfad/zu/govulncheck]
#   Ohne Pfad wird govulncheck nur unter /root/go/bin gesucht. Liegt es woanders, den Pfad
#   angeben: Das Programm wird danach als root installiert, es muss also vertrauenswürdig sein.
#
# Sicherheit: govulncheck wird nach /usr/local/bin kopiert (gehört root). Der Dienst
# startet also nie ein Programm aus einem Home-Verzeichnis, das ein normaler Nutzer
# austauschen könnte. Er läuft mit einem kurzlebigen Nutzer ohne Rechte (DynamicUser)
# und darf nur lesen, ins Netz (vuln.go.dev, lokaler Mailport) und in seinen Cache.
#
# Entfernen:
#   sudo systemctl disable --now mailheim-vulncheck.timer
#   sudo rm /etc/systemd/system/mailheim-vulncheck.{service,timer} \
#           /usr/local/sbin/mailheim-vulncheck /etc/default/mailheim-vulncheck
#   sudo systemctl daemon-reload

set -eu
say() { printf '%s\n' "$*"; }
die() { printf 'FEHLER: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "bitte mit sudo starten"
RCPT=${1:-}
case $RCPT in *@*.*) ;; *) die "Empfängeradresse fehlt, z. B.: sudo bash $0 admin@example.org";; esac
case $RCPT in *[!A-Za-z0-9.@_+-]*) die "ungültige Empfängeradresse: $RCPT";; esac

SRC=${2:-}
if [ -z "$SRC" ]; then
	for c in /root/go/bin/govulncheck; do
		[ -x "$c" ] && { SRC=$c; break; }
	done
fi
[ -n "$SRC" ] && [ -x "$SRC" ] || die "govulncheck nicht gefunden – Pfad als zweites Argument angeben"
[ -x /usr/local/bin/mailheim ] || die "/usr/local/bin/mailheim fehlt"
command -v python3 >/dev/null || die "python3 fehlt (für die Benachrichtigung per Mail)"

say "govulncheck: $SRC  ->  /usr/local/bin/govulncheck"
install -o root -g root -m 0755 "$SRC" /usr/local/bin/govulncheck.neu
mv -f /usr/local/bin/govulncheck.neu /usr/local/bin/govulncheck

umask 022
cat > /etc/default/mailheim-vulncheck <<EOF
# Empfänger der Warnung bei einem Treffer (Zustellung über mailheim, Port 25 lokal)
RCPT=$RCPT
EOF

cat > /usr/local/sbin/mailheim-vulncheck <<'RUN'
#!/bin/bash
# Monatlicher Abgleich des installierten mailheim mit vuln.go.dev (aufgerufen vom Timer).
set -u
BIN=/usr/local/bin/mailheim
RCPT=${RCPT:-}
SMTP_PORT=${SMTP_PORT:-25}

OUT=$(/usr/local/bin/govulncheck -mode=binary "$BIN" 2>&1); RC=$?
SUM=$(sha256sum "$BIN" | cut -c1-64)
printf '%s\n' "$OUT"

case $RC in
	0) echo "mailheim-vulncheck: keine bekannten Schwachstellen (mailheim sha256 $SUM)"; exit 0 ;;
	3) SUBJ="WARNUNG: bekannte Schwachstelle in mailheim auf $(hostname)"
	   INTRO="govulncheck hat im installierten mailheim bekannte Schwachstellen gefunden. Da mailheim nur die Go-Standardbibliothek nutzt, betreffen sie die Go-Version, mit der es gebaut ist. Abhilfe: mit einer aktuellen Go-Version neu bauen und einen neuen Installer einspielen." ;;
	*) SUBJ="mailheim-vulncheck: Prüfung auf $(hostname) fehlgeschlagen (Code $RC)"
	   INTRO="Der monatliche Abgleich konnte nicht durchgeführt werden (z. B. kein Netz zu vuln.go.dev). Bitte von Hand wiederholen: sudo systemctl start mailheim-vulncheck" ;;
esac
echo "$SUBJ"

if [ -n "$RCPT" ]; then
	BODY="$INTRO

Rechner:  $(hostname)
Programm: $BIN
sha256:   $SUM
Zeit:     $(date -Is)

Ausgabe von govulncheck:
$OUT" SUBJ="$SUBJ" RCPT="$RCPT" SMTP_PORT="$SMTP_PORT" python3 -I - <<'PY' || echo "mailheim-vulncheck: Mail an $RCPT nicht zustellbar"
import os, smtplib, socket
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
m = EmailMessage()
m["From"] = "mailheim-vulncheck <mailheim-vulncheck@localhost>"
m["To"] = os.environ["RCPT"]
m["Subject"] = os.environ["SUBJ"]
m["Date"] = formatdate(localtime=True)
m["Message-ID"] = make_msgid(domain="localhost")
m["Auto-Submitted"] = "auto-generated"
m.set_content(os.environ["BODY"])
with smtplib.SMTP("127.0.0.1", int(os.environ["SMTP_PORT"]), local_hostname=socket.gethostname(), timeout=60) as s:
    s.send_message(m, from_addr="", to_addrs=[os.environ["RCPT"]])   # Umschlag-Absender <> wie bei Systemmeldungen
print("mailheim-vulncheck: Mail an " + os.environ["RCPT"] + " übergeben")
PY
fi
exit 1
RUN
chmod 0755 /usr/local/sbin/mailheim-vulncheck

cat > /etc/systemd/system/mailheim-vulncheck.service <<'UNIT'
[Unit]
Description=Abgleich von mailheim mit der Go-Schwachstellendatenbank
Wants=network-online.target
After=network-online.target mailheim.service

[Service]
Type=oneshot
EnvironmentFile=/etc/default/mailheim-vulncheck
ExecStart=/usr/local/sbin/mailheim-vulncheck
DynamicUser=yes
CacheDirectory=mailheim-vulncheck
Environment=HOME=/var/cache/mailheim-vulncheck XDG_CACHE_HOME=/var/cache/mailheim-vulncheck
CapabilityBoundingSet=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
UMask=0077
TimeoutStartSec=10min
Nice=10
UNIT

cat > /etc/systemd/system/mailheim-vulncheck.timer <<'UNIT'
[Unit]
Description=Monatlicher Abgleich von mailheim mit der Go-Schwachstellendatenbank

[Timer]
OnCalendar=monthly
RandomizedDelaySec=6h
Persistent=true

[Install]
WantedBy=timers.target
UNIT

systemctl daemon-reload
systemctl enable --now mailheim-vulncheck.timer >/dev/null
say "Timer eingerichtet: $(systemctl show -p NextElapseUSecRealtime --value mailheim-vulncheck.timer 2>/dev/null || echo monatlich)"
say ""
say "Probelauf (dauert einige Sekunden) ..."
if systemctl start mailheim-vulncheck.service; then
	say "Probelauf: keine bekannten Schwachstellen."
else
	say "Probelauf meldet einen Treffer oder Fehler – Mail an $RCPT geschickt, Einzelheiten:"
fi
journalctl -u mailheim-vulncheck -n 15 --no-pager -o cat
