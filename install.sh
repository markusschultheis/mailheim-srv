#!/bin/sh
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Richtet mailheim als Dienst ein (Raspberry Pi OS / Debian mit systemd) oder aktualisiert ihn.
#
#   sudo sh install.sh [programm] [--von <verzeichnis>] [--sicherung] [--ja]
#
#   programm      das mailheim-Programm, Standard: mailheim-linux-arm64 neben diesem Skript
#   --von DIR     bisherige Installation aus DIR übernehmen (Verzeichnis mit mailheim.json);
#                 ohne Angabe sucht das Skript selbst danach
#   --sicherung   tägliche Sicherung nach /var/backups/mailheim einrichten (14 Tage aufbewahrt)
#   --ja          keine Rückfragen
#
# Das Skript
#   1. findet eine von Hand gestartete mailheim-Instanz (oder deren mailheim.json) und beendet sie,
#   2. übernimmt Konfiguration, Nutzer, Postfächer und Zertifikate nach /var/lib/mailheim,
#   3. legt den Dienstnutzer mailheim an, installiert Programm und Dienst, schaltet den Autostart ein,
#   4. richtet den Befehl mailheimctl für die Kommandozeile ein,
#   5. startet den Dienst und prüft, ob er läuft und auf welchen Ports er lauscht.
# Ohne vorhandene Installation legt mailheim beim ersten Start alles neu an; die Einrichtung
# folgt dann im Browser. Erneut aufgerufen aktualisiert das Skript nur Programm und Dienst.
set -eu

STATE=/var/lib/mailheim
CONF=$STATE/mailheim.json
BIN=/usr/local/bin/mailheim
CTL=/usr/local/sbin/mailheimctl
HERE=$(cd "$(dirname "$0")" && pwd)

BIN_SRC=""; FROM=""; BACKUP=0; YES=0
while [ $# -gt 0 ]; do
	case "$1" in
		--von) [ $# -ge 2 ] || { echo "--von braucht ein Verzeichnis." >&2; exit 1; }; FROM=$2; shift 2 ;;
		--sicherung) BACKUP=1; shift ;;
		--ja|-y) YES=1; shift ;;
		-h|--help) sed -n '2,20p' "$0"; exit 0 ;;
		-*) echo "Unbekannte Option: $1" >&2; exit 1 ;;
		*) BIN_SRC=$1; shift ;;
	esac
done
[ -n "$BIN_SRC" ] || BIN_SRC=$HERE/mailheim-linux-arm64
UNIT_SRC=$HERE/mailheim.service

say()  { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
die()  { printf 'Fehler: %s\n' "$*" >&2; exit 1; }
ask()  { # ask <frage> – liefert 0 bei ja
	[ "$YES" -eq 1 ] && return 0
	[ -t 0 ] || die "Rückfrage nicht möglich (keine Eingabe). Mit --ja ausführen: $1"
	printf '%s [j/N] ' "$1"; read -r a; case "$a" in j|J|ja|Ja|y|Y) return 0 ;; esac; return 1
}

# --- Voraussetzungen ---------------------------------------------------------
[ "$(id -u)" -eq 0 ] || die "Bitte mit sudo ausführen."
[ -f "$BIN_SRC" ] || die "Programm nicht gefunden: $BIN_SRC (Aufruf: sudo sh install.sh <programm>)"
[ -f "$UNIT_SRC" ] || die "mailheim.service fehlt neben install.sh."
command -v systemctl >/dev/null 2>&1 || die "systemd wird benötigt."
case "$(uname -m)" in
	aarch64|arm64) ;;
	*) say "Hinweis: Rechnerarchitektur ist $(uname -m); das Programm muss dazu passen." ;;
esac
"$BIN_SRC" help >/dev/null 2>&1 || die "$BIN_SRC lässt sich auf diesem Rechner nicht ausführen (falsche Architektur?)."
if ! command -v python3 >/dev/null 2>&1; then
	say "Installiere python3 (für die Übernahme der Konfiguration) ..."
	apt-get install -y -q python3-minimal >/dev/null || die "python3 konnte nicht installiert werden."
fi

# --- Bestehende Instanzen und Installation finden ----------------------------
# Das Hilfsprogramm unten sucht laufende, von Hand gestartete mailheim-Prozesse (nicht den
# Dienst) und die Konfiguration, mit der sie laufen; ohne laufende Instanz sucht es nach
# einer mailheim.json. Es übernimmt auf Wunsch Konfiguration und Daten nach /var/lib/mailheim.
#
# python3 läuft hier stets mit -I: sonst sucht Python Module auch neben dem Hilfsprogramm in
# /tmp und im aktuellen Verzeichnis, und eine dort abgelegte json.py liefe mit root-Rechten.
HELPER=$(mktemp); trap 'rm -f "$HELPER"' EXIT
cat > "$HELPER" <<'PY'
import json, os, shutil, sys, time

STATE = "/var/lib/mailheim"
CONF = os.path.join(STATE, "mailheim.json")

# Von selbst übernommen und beendet wird nur, was root oder dem Aufrufer von sudo gehört. Andere
# Nutzer dieses Rechners könnten sonst eine "alte Installation" vortäuschen und root dazu
# bringen, fremde Dateien zu kopieren oder fremde Prozesse zu beenden.
TRUSTED = {0}
if os.environ.get("SUDO_UID", "").isdigit():
    TRUSTED.add(int(os.environ["SUDO_UID"]))

def trusted(path):
    try:
        return os.stat(path).st_uid in TRUSTED
    except OSError:
        return False

def clean(s):
    return s.isprintable()

def skipped(what):
    print(f"Hinweis: {ascii(what)} gehört einem anderen Nutzer und wird nicht beachtet.", file=sys.stderr)

def main_pid():
    try:
        import subprocess
        out = subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", "mailheim"],
                             capture_output=True, text=True, timeout=10).stdout.strip()
        return int(out or 0)
    except Exception:
        return 0

def manual_instances():
    """Liefert (pid, konfigurationspfad, arbeitsverzeichnis) laufender mailheim-Server außer dem Dienst."""
    skip = {main_pid(), os.getpid(), os.getppid()}
    found = []
    for name in os.listdir("/proc"):
        if not name.isdigit() or int(name) in skip:
            continue
        try:
            args = open(f"/proc/{name}/cmdline", "rb").read().split(b"\0")
            args = [a.decode("utf-8", "replace") for a in args if a]
            if not args or "mailheim" not in os.path.basename(args[0]) or "serve" not in args[1:]:
                continue
            cwd = os.readlink(f"/proc/{name}/cwd")
            env = {}
            for kv in open(f"/proc/{name}/environ", "rb").read().split(b"\0"):
                k, _, v = kv.decode("utf-8", "replace").partition("=")
                env[k] = v
        except OSError:
            continue
        cfg = None
        if "-c" in args[1:-1]:
            cfg = args[args.index("-c") + 1]
        elif env.get("MAILHEIM_CONFIG"):
            cfg = env["MAILHEIM_CONFIG"]
        elif os.path.exists(os.path.join(cwd, "mailheim.json")):
            cfg = "mailheim.json"
        else:
            cfg = CONF
        cfg = os.path.normpath(os.path.join(cwd, cfg))
        if cfg == CONF:
            continue  # läuft mit der Dienst-Konfiguration: das ist der Dienst selbst
        if not trusted(f"/proc/{name}") or not trusted(cfg) or not clean(cfg) or not clean(cwd):
            skipped(f"Prozess {name}")
            continue
        found.append((int(name), cfg, cwd))
    return found

def search_configs():
    roots = ["/root", "/opt", "/srv", "/usr/local"] + [os.path.join("/home", d) for d in sorted(os.listdir("/home"))] if os.path.isdir("/home") else ["/root", "/opt", "/srv", "/usr/local"]
    out = []
    for root in roots:
        if not os.path.isdir(root):
            continue
        base = root.rstrip("/").count("/")
        for dirpath, dirnames, filenames in os.walk(root):
            if dirpath.count("/") - base >= 4 or "/." in dirpath:
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in dirnames if d not in ("node_modules", "proc", "data") and not d.startswith(".")]
            if "mailheim.json" in filenames:
                p = os.path.join(dirpath, "mailheim.json")
                if not trusted(p) or not trusted(dirpath) or not clean(p):
                    skipped(p)
                    continue
                try:
                    c = json.load(open(p))
                    if isinstance(c, dict) and "hostname" in c and "data_dir" in c:
                        out.append(p)
                except (OSError, ValueError):
                    pass
    return out

def migrate(cfg_path, base):
    """Kopiert Konfiguration und Daten nach /var/lib/mailheim. base: Arbeitsverzeichnis,
    gegen das relative Pfade der alten Konfiguration aufgelöst werden."""
    c = json.load(open(cfg_path))
    def absolute(p):
        return os.path.normpath(p if os.path.isabs(p) else os.path.join(base, p))
    data = absolute(c.get("data_dir") or "data")
    if not os.path.isdir(os.path.join(data)):
        sys.exit(f"Datenverzeichnis {data} aus {cfg_path} nicht gefunden.")
    # Symbolische Links in den Daten könnten auf fremde Dateien zeigen; mailheim legt keine an.
    for dirpath, dirnames, filenames in os.walk(data):
        for n in dirnames + filenames:
            if os.path.islink(os.path.join(dirpath, n)):
                sys.exit(f"Symbolischer Link im Datenverzeichnis, bitte vorher prüfen und entfernen: {ascii(os.path.join(dirpath, n))}")
    if not os.path.exists(os.path.join(data, "accounts.json")):
        print(f"Hinweis: in {data} gibt es noch keine Nutzer (accounts.json fehlt).")
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    target = os.path.join(STATE, "data")
    if os.path.exists(target):
        aside = target + ".vorher-" + time.strftime("%Y%m%d-%H%M%S")
        os.rename(target, aside)
        print(f"Vorhandenes {target} beiseitegelegt: {aside}")
    shutil.copytree(data, target, symlinks=True)
    c["data_dir"] = target
    if c.get("tls_mode") == "files" or (not c.get("tls_mode") and c.get("tls_cert")):
        certdir = os.path.join(STATE, "zertifikat")
        os.makedirs(certdir, mode=0o700, exist_ok=True)
        for key in ("tls_cert", "tls_key"):
            if c.get(key):
                src = absolute(c[key])
                dst = os.path.join(certdir, os.path.basename(src))
                shutil.copy2(src, dst)
                c[key] = dst
        print(f"Eigene Zertifikatsdateien nach {certdir} kopiert. Nach einer Erneuerung dort ersetzen.")
    tmp = CONF + ".neu"
    with open(tmp, "w") as f:
        json.dump(c, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONF)
    print(f"Übernommen: {cfg_path}  ->  {CONF}")
    print(f"            {data}  ->  {target}")

cmd = sys.argv[1]
if cmd == "instances":
    for pid, cfg, cwd in manual_instances():
        print(f"{pid}\t{cfg}\t{cwd}")
elif cmd == "search":
    for p in search_configs():
        print(p)
elif cmd == "migrate":
    migrate(sys.argv[2], sys.argv[3])
PY

INSTANCES=$(python3 -I "$HELPER" instances)
if [ -f "$CONF" ]; then
	MODE=update
else
	MODE=neu
	SRC_CFG=""; SRC_BASE=""
	if [ -n "$FROM" ]; then
		[ -f "$FROM/mailheim.json" ] || die "In $FROM liegt keine mailheim.json."
		OWNER=$(stat -L -c %u "$FROM/mailheim.json")
		if [ "$OWNER" != 0 ] && [ "$OWNER" != "${SUDO_UID:-0}" ]; then
			say "Achtung: $FROM/mailheim.json gehört dem Nutzer mit der Nummer $OWNER. Übernommen werden auch"
			say "alle Dateien, die darin genannt sind. Nur fortfahren, wenn du diesem Nutzer vertraust."
			ask "Trotzdem übernehmen?" || die "Abgebrochen, nichts verändert."
		fi
		SRC_CFG=$(cd "$FROM" && pwd)/mailheim.json; SRC_BASE=$(cd "$FROM" && pwd)
		# Läuft die alte Instanz noch aus genau diesem Verzeichnis, gelten ihre relativen Pfade.
		RUN=$(printf '%s\n' "$INSTANCES" | awk -F '\t' -v c="$SRC_CFG" '$2==c {print $3; exit}')
		[ -n "$RUN" ] && SRC_BASE=$RUN
	elif [ -n "$INSTANCES" ]; then
		N=$(printf '%s\n' "$INSTANCES" | awk -F '\t' '{print $2}' | sort -u | grep -vx "$CONF" | wc -l)
		[ "$N" -le 1 ] || { say "Mehrere laufende mailheim-Instanzen mit verschiedener Konfiguration:"; printf '%s\n' "$INSTANCES" | awk -F '\t' '{print "  PID " $1 ": " $2}'; die "Bitte mit --von <verzeichnis> angeben, welche übernommen wird."; }
		SRC_CFG=$(printf '%s\n' "$INSTANCES" | awk -F '\t' -v c="$CONF" '$2!=c {print $2; exit}')
		SRC_BASE=$(printf '%s\n' "$INSTANCES" | awk -F '\t' -v c="$CONF" '$2!=c {print $3; exit}')
	else
		FOUND=$(python3 -I "$HELPER" search)
		N=$(printf '%s' "$FOUND" | grep -c . || true)
		if [ "$N" -gt 1 ]; then
			say "Mehrere mailheim.json gefunden:"; printf '%s\n' "$FOUND" | sed 's/^/  /'
			die "Bitte mit --von <verzeichnis> angeben, welche übernommen wird."
		elif [ "$N" -eq 1 ]; then
			SRC_CFG=$FOUND; SRC_BASE=$(dirname "$FOUND")
		fi
	fi
	[ -n "$SRC_CFG" ] && MODE=uebernahme
fi

case "$MODE" in
	update)     say "Vorhandene Dienst-Installation in $STATE gefunden: aktualisiere Programm und Dienst." ;;
	uebernahme) say "Bisherige Installation gefunden: $SRC_CFG"
	            say "Sie wird nach $STATE übernommen (das alte Verzeichnis bleibt unverändert)."
	            ask "Fortfahren?" || die "Abgebrochen, nichts verändert." ;;
	neu)        say "Keine bisherige Installation gefunden: mailheim wird neu eingerichtet." ;;
esac

# --- Von Hand gestartete Instanzen beenden ------------------------------------
PIDS=$(printf '%s\n' "$INSTANCES" | awk -F '\t' 'NF {print $1}')
if [ -n "$PIDS" ]; then
	step "Beende von Hand gestartete mailheim-Instanz(en): $(echo $PIDS)"
	kill $PIDS 2>/dev/null || true
	i=0
	while [ $i -lt 10 ]; do
		ALIVE=""; for p in $PIDS; do kill -0 "$p" 2>/dev/null && ALIVE="$ALIVE $p"; done
		[ -z "$ALIVE" ] && break
		i=$((i + 1)); sleep 1
	done
	[ -z "$ALIVE" ] || { kill -9 $ALIVE 2>/dev/null || true; sleep 1; }
fi

# --- Dienstnutzer und Daten ----------------------------------------------------
step "Dienstnutzer und Verzeichnis"
if ! id mailheim >/dev/null 2>&1; then
	useradd --system --home-dir "$STATE" --no-create-home --shell /usr/sbin/nologin mailheim
	say "Nutzer mailheim angelegt."
else
	say "Nutzer mailheim vorhanden."
fi
install -d -m 0700 "$STATE"
if [ "$MODE" = uebernahme ]; then
	step "Übernehme Konfiguration und Daten"
	python3 -I "$HELPER" migrate "$SRC_CFG" "$SRC_BASE"
fi
chown -R mailheim:mailheim "$STATE"
chmod 0700 "$STATE"
# (keinem symbolischen Link folgen: das Verzeichnis gehört dem Dienstnutzer)
if [ -f "$CONF" ] && [ ! -L "$CONF" ]; then chmod 0600 "$CONF"; fi

# --- Programm, Dienst, Kommandozeile ------------------------------------------
step "Programm und Dienst"
install -m 0755 "$BIN_SRC" "$BIN.neu" && mv -f "$BIN.neu" "$BIN"
install -m 0644 "$UNIT_SRC" /etc/systemd/system/mailheim.service
cat > "$CTL" <<'CTL'
#!/bin/sh
# mailheim-Befehle als Dienstnutzer gegen die Dienst-Konfiguration, z. B. "mailheimctl user list".
if [ "$(id -u)" -eq 0 ]; then
	exec runuser -u mailheim -- /usr/local/bin/mailheim -c /var/lib/mailheim/mailheim.json "$@"
fi
exec sudo -u mailheim /usr/local/bin/mailheim -c /var/lib/mailheim/mailheim.json "$@"
CTL
chmod 0755 "$CTL"
say "Programm: $BIN, Dienst: /etc/systemd/system/mailheim.service, Befehl: mailheimctl"

if [ "$BACKUP" -eq 1 ]; then
	step "Tägliche Sicherung"
	install -d -m 0700 /var/backups/mailheim
	cat > /usr/local/sbin/mailheim-sicherung <<'BAK'
#!/bin/sh
# Sichert /var/lib/mailheim nach /var/backups/mailheim und löscht Sicherungen älter als 14 Tage.
set -eu
umask 077
D=/var/backups/mailheim
tar czf "$D/mailheim-$(date +%F).tar.gz.neu" -C /var/lib mailheim
mv -f "$D/mailheim-$(date +%F).tar.gz.neu" "$D/mailheim-$(date +%F).tar.gz"
find "$D" -name 'mailheim-*.tar.gz' -mtime +14 -delete
BAK
	chmod 0700 /usr/local/sbin/mailheim-sicherung
	cat > /etc/systemd/system/mailheim-sicherung.service <<'UNIT'
[Unit]
Description=Sicherung von mailheim

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/mailheim-sicherung
Nice=10
IOSchedulingClass=idle
UNIT
	cat > /etc/systemd/system/mailheim-sicherung.timer <<'UNIT'
[Unit]
Description=Tägliche Sicherung von mailheim

[Timer]
OnCalendar=*-*-* 03:17:00
RandomizedDelaySec=10min
Persistent=true

[Install]
WantedBy=timers.target
UNIT
	say "Täglich gegen 03:17 nach /var/backups/mailheim, 14 Tage aufbewahrt."
	say "Die Sicherungen liegen auf derselben Speicherkarte: regelmäßig auf einen anderen Rechner kopieren."
fi

step "Starte Dienst"
systemctl daemon-reload
systemctl enable mailheim >/dev/null 2>&1
[ "$BACKUP" -eq 1 ] && systemctl enable --now mailheim-sicherung.timer >/dev/null 2>&1
systemctl restart mailheim

# --- Prüfen -------------------------------------------------------------------
i=0
while [ $i -lt 20 ]; do
	[ -f "$CONF" ] && systemctl is-active --quiet mailheim && [ "$MODE" != neu -o -f "$STATE/data/setup-code" ] && break
	i=$((i + 1)); sleep 1
done
if ! systemctl is-active --quiet mailheim; then
	say "mailheim ist nicht gestartet. Protokoll:" >&2
	journalctl -u mailheim -n 30 --no-pager >&2 || true
	exit 1
fi
sleep 2

jget() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2], ""))' "$CONF" "$1" 2>/dev/null; }
port() { printf '%s' "$1" | sed -n 's/.*:\([0-9][0-9]*\)$/\1/p'; }
listening() { command -v ss >/dev/null 2>&1 && ss -ltnH "sport = :$1" 2>/dev/null | grep -q .; }

step "Ergebnis"
IP=$(hostname -I 2>/dev/null | awk '{print $1}')
for pair in "SMTP-Empfang:listen_smtp" "Versand (STARTTLS):listen_submission" "Versand (TLS):listen_smtps" \
            "IMAP (STARTTLS):listen_imap" "IMAP (TLS):listen_imaps" "Weboberfläche:listen_admin"; do
	label=${pair%%:*}; key=${pair#*:}
	addr=$(jget "$key"); p=$(port "$addr")
	if [ -z "$addr" ] || [ "$addr" = off ]; then state="abgeschaltet"
	elif [ -n "$p" ] && listening "$p"; then state="läuft (Port $p)"
	else state="aus (Port ${p:-?}) – Grund auf der Übersicht der Weboberfläche"; fi
	printf '  %s: %s\n' "$label" "$state"
done

ADMIN_PORT=$(port "$(jget listen_admin)")
if [ -f "$STATE/data/setup-code" ]; then
	say ""
	say "Ersteinrichtung im Browser:  https://${IP:-<server>}:${ADMIN_PORT:-8443}/setup"
	say "Einmal-Code:                 $(cat "$STATE/data/setup-code")"
	say "Der Browser warnt beim ersten Aufruf vor dem Zertifikat; das ist zu bestätigen."
else
	say ""
	say "Weboberfläche (nur im Heimnetz):  https://${IP:-<server>}:${ADMIN_PORT:-8443}/"
fi
# Hinweis, wenn die Weboberfläche noch aus allen privaten Netzen erreichbar ist (Voreinstellung).
# Dann erreicht sie auch jeder Prozess auf diesem Rechner – über 127.0.0.1 oder die eigene LAN-Adresse.
WIDE=$(python3 -I -c '
import json, sys
c = json.load(open(sys.argv[1]))
la = str(c.get("listen_admin", ""))
if la in ("", "off") or la.startswith("127.") or la.startswith("[::1]"):
    sys.exit()
wide = {"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"}
hit = [n for n in (c.get("admin_allow") or []) if n in wide]
if hit:
    print(" ".join(hit))
' "$CONF" 2>/dev/null)
if [ -n "$WIDE" ]; then
	say ""
	say "Hinweis: Die Weboberfläche ist aus allen privaten Netzen erreichbar ($WIDE)."
	say "  Damit kann sie auch jeder Prozess auf diesem Rechner aufrufen, etwa ein anderer Dienst"
	say "  nach einer Lücke. Nach der Einrichtung unter „Server“ › admin_allow nur das Netz eintragen,"
	say "  aus dem verwaltet wird (z. B. 192.168.178.0/24), oder einzelne Rechner (z. B. 192.168.178.20)."
fi
[ "$MODE" = uebernahme ] && say "Das alte Verzeichnis $(dirname "$SRC_CFG") wurde nicht verändert; löschen, sobald alles läuft."
say "Kommandozeile:  mailheimctl user list   ·   Protokoll:  journalctl -u mailheim -f"
