#!/bin/bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# mailheim-local-audit.sh – lokale Sicherheitsprüfung von mailheim auf dem Raspberry Pi.
#
# Annahme: Ein Angreifer hat bereits einen Fuß auf dem Pi – als gewöhnlicher Nutzer oder
# über einen anderen Dienst (Webanwendung, Datenbank, Container …). Geprüft wird, wie gut mailheim
# davon getrennt ist: Dateirechte, Geheimnisse, Sicherungen, Erreichbarkeit der
# Weboberfläche von lokal, systemd-Einschränkungen, andere Dienste auf dem Pi.
#
# Das Skript ÄNDERT NICHTS. Es liest nur und gibt den Bericht auf der Konsole aus;
# Geheimnisse (Passwörter, Schlüssel) werden nie ausgegeben, nur ob sie lesbar sind.
#
# Aufruf:   sudo bash mailheim-local-audit.sh | tee mailheim-local-audit.txt
# Optional: CONF=/pfad/mailheim.json  PROBE_USER=nobody

set -u
export LC_ALL=C.UTF-8
CONF=${CONF:-/var/lib/mailheim/mailheim.json}
STATE=$(dirname "$CONF")
PROBE_USER=${PROBE_USER:-nobody}   # Stellvertreter für „ein anderer Nutzer auf dem Pi“
BIN=/usr/local/bin/mailheim
UNIT=/etc/systemd/system/mailheim.service
BACKUP=/var/backups/mailheim

N_OK=0; N_WARN=0; N_INFO=0
ok()   { N_OK=$((N_OK+1));     printf '[OK  ] %s\n' "$*"; }
warn() { N_WARN=$((N_WARN+1)); printf '[WARN] %s\n' "$*"; }
info() { N_INFO=$((N_INFO+1)); printf '[INFO] %s\n' "$*"; }
head_() { printf '\n==============================================================================\n%s\n==============================================================================\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }

if [ "$(id -u)" -ne 0 ]; then
	echo "Bitte mit sudo starten (das Skript muss alle Dateien sehen können; es ändert nichts)." >&2
	exit 1
fi
if ! id "$PROBE_USER" >/dev/null 2>&1; then
	echo "Prüfnutzer $PROBE_USER fehlt – PROBE_USER=<nutzer> angeben." >&2
	exit 1
fi
# als Prüfnutzer ausführen (ohne Login-Shell, ohne Umgebung von root)
as_probe() { runuser -u "$PROBE_USER" -- env -i PATH=/usr/bin:/bin "$@"; }

echo "mailheim – lokale Sicherheitsprüfung"
echo "Rechner: $(hostname)  |  $(date -Is)  |  Prüfnutzer: $PROBE_USER"
[ -r /etc/os-release ] && . /etc/os-release && echo "System:  ${PRETTY_NAME:-?}  |  Kernel $(uname -r)"

# --------------------------------------------------------------------------------------
head_ "1. Programm, Dienst und Konfiguration"
# --------------------------------------------------------------------------------------
perm() { stat -c '%a %U:%G' "$1" 2>/dev/null; }

check_root_file() { # Datei muss root gehören und darf für niemand sonst beschreibbar sein
	local f=$1 p
	if [ ! -e "$f" ]; then info "$f nicht vorhanden"; return; fi
	p=$(stat -c '%a %U' "$f")
	if [ "$(stat -c %U "$f")" = root ] && [ -z "$(find "$f" -maxdepth 0 -perm /022)" ]; then
		ok "$f: $(perm "$f") (nur root kann ändern)"
	else
		warn "$f: $p – andere Nutzer können die Datei ändern und so Code als mailheim/root einschleusen"
	fi
}
check_root_file "$BIN"
check_root_file "$UNIT"
check_root_file /usr/local/sbin/mailheimctl
[ -e "$BIN" ] && info "Programm sha256: $(sha256sum "$BIN" | cut -c1-64)"
# Verzeichnisse auf dem Weg zum Programm
for d in /usr/local /usr/local/bin; do
	[ -z "$(find "$d" -maxdepth 0 -perm /022)" ] && [ "$(stat -c %U "$d")" = root ] || warn "$d ist für andere beschreibbar: $(perm "$d")"
done

SYSTEMD=0; [ -d /run/systemd/system ] && SYSTEMD=1
if [ "$SYSTEMD" = 1 ] && systemctl is-active --quiet mailheim 2>/dev/null; then
	PID=$(systemctl show -p MainPID --value mailheim)
	U=$(ps -o user= -p "$PID" 2>/dev/null | tr -d ' ')
	if [ "$U" = mailheim ]; then ok "Dienst läuft als Nutzer mailheim (PID $PID)"; else warn "Dienst läuft als '$U', erwartet mailheim"; fi
	CAPS=$(grep -E '^Cap(Eff|Bnd)' /proc/"$PID"/status 2>/dev/null | awk '{print $1 $2}' | tr '\n' ' ')
	if have capsh; then
		EFF=$(capsh --decode="$(awk '/^CapEff/{print $2}' /proc/"$PID"/status)" 2>/dev/null | sed 's/.*=//')
		if [ "$EFF" = cap_net_bind_service ] || [ -z "$EFF" ]; then ok "Rechte des Prozesses: ${EFF:-keine}"; else warn "Prozess hat zusätzliche Rechte: $EFF"; fi
	else
		info "Rechte des Prozesses: $CAPS (capsh nicht installiert – erwartet nur cap_net_bind_service = 0x400)"
	fi
	MM=$(systemctl show -p MemoryMax --value mailheim)
	[ "$MM" = infinity ] && warn "MemoryMax nicht gesetzt" || ok "MemoryMax=$MM"
else
	PID=""
	PID=$(pgrep -xo mailheim 2>/dev/null || true)
	if [ "$SYSTEMD" = 0 ]; then info "kein systemd – Prüfungen zum Dienst entfallen"; else warn "Dienst mailheim läuft nicht – einige Prüfungen entfallen"; fi
fi

# Konfiguration auslesen, ohne Geheimnisse auszugeben
CFGINFO=""
if [ -r "$CONF" ] && have python3; then
	CFGINFO=$(python3 -I - "$CONF" "$STATE" <<'PY'
import json, os, sys
c = json.load(open(sys.argv[1]))
state = sys.argv[2]
dd = c.get("data_dir") or "./data"
if not os.path.isabs(dd):
    dd = os.path.normpath(os.path.join(state, dd))
print("DATA=" + dd)
print("LISTEN_ADMIN=" + str(c.get("listen_admin", "")))
print("ADMIN_ALLOW=" + " ".join(c.get("admin_allow") or []))
print("TLS_MODE=" + str(c.get("tls_mode", "")))
for k in ("tls_cert", "tls_key"):
    if c.get(k):
        print(k.upper() + "=" + c[k])
print("INSECURE_AUTH=" + str(bool(c.get("allow_insecure_auth"))))
sh = c.get("smarthost") or {}
print("HAS_SMARTHOST_PW=" + str(bool(sh.get("password"))))
a = c.get("acme") or {}
print("HAS_INWX_PW=" + str(bool(a.get("inwx_password"))))
print("HAS_INWX_TOTP=" + str(bool(a.get("inwx_totp_secret"))))
PY
)
fi
cfg() { printf '%s\n' "$CFGINFO" | sed -n "s/^$1=//p"; }
DATA=$(cfg DATA); [ -n "$DATA" ] || DATA=$STATE/data
info "Konfiguration: $CONF  |  Daten: $DATA"
[ "$(cfg INSECURE_AUTH)" = True ] && warn "allow_insecure_auth ist eingeschaltet (Anmeldung ohne TLS möglich)"
[ "$(cfg HAS_SMARTHOST_PW)" = True ] && info "mailheim.json enthält das Smarthost-Passwort"
[ "$(cfg HAS_INWX_PW)" = True ] && info "mailheim.json enthält das INWX-Passwort$([ "$(cfg HAS_INWX_TOTP)" = True ] && echo ' und das TOTP-Geheimnis')"

# --------------------------------------------------------------------------------------
head_ "2. Dateirechte im Datenverzeichnis"
# --------------------------------------------------------------------------------------
for d in "$STATE" "$DATA"; do
	[ -d "$d" ] || { warn "$d fehlt"; continue; }
	if [ "$(stat -c '%U %a' "$d")" = "mailheim 700" ]; then ok "$d: $(perm "$d")"; else warn "$d: $(perm "$d") – erwartet 700 mailheim"; fi
done
# Elternverzeichnisse dürfen nur root gehören (sonst ließe sich das Datenverzeichnis austauschen)
p=$STATE
while [ "$p" != / ]; do
	p=$(dirname "$p")
	if [ "$(stat -c %U "$p")" != root ] || [ -n "$(find "$p" -maxdepth 0 -perm /022)" ]; then
		warn "Elternverzeichnis $p: $(perm "$p") – sollte root gehören und nicht für andere beschreibbar sein"
	fi
done
if [ -d "$STATE" ]; then
	n=$(find "$STATE" \( ! -user mailheim -o ! -group mailheim \) | wc -l)
	[ "$n" -eq 0 ] && ok "alle Einträge gehören mailheim:mailheim" || { warn "$n Einträge gehören nicht mailheim:mailheim:"; find "$STATE" \( ! -user mailheim -o ! -group mailheim \) -printf '       %M %u:%g %p\n' | head -20; }
	n=$(find "$STATE" -perm /077 ! -type l | wc -l)
	[ "$n" -eq 0 ] && ok "keine Datei für Gruppe oder andere lesbar/beschreibbar" || { warn "$n Einträge mit Rechten für Gruppe/andere:"; find "$STATE" -perm /077 ! -type l -printf '       %M %u:%g %p\n' | head -20; }
	n=$(find "$STATE" -type l | wc -l)
	[ "$n" -eq 0 ] && ok "keine symbolischen Links" || { warn "$n symbolische Links (könnten aus dem Verzeichnis zeigen):"; find "$STATE" -type l -printf '       %p -> %l\n' | head -20; }
	[ -e "$DATA/setup-code" ] && warn "Einrichtungscode $DATA/setup-code liegt noch da – kein Verwalter angelegt?" || ok "kein offener Einrichtungscode"
	for k in "$CONF" "$DATA/accounts.json"; do
		[ -e "$k" ] && { [ "$(stat -c %a "$k")" = 600 ] && ok "$(basename "$k"): $(perm "$k")" || warn "$k: $(perm "$k") – erwartet 600"; }
	done
	nk=$(find "$DATA/dkim" "$DATA/tls" -name '*.pem' 2>/dev/null | wc -l)
	info "$nk Schlüssel-/Zertifikatsdateien unter dkim/ und tls/"
fi
# Zertifikatsdateien außerhalb des Datenverzeichnisses (tls_mode files)
for k in TLS_CERT TLS_KEY; do
	f=$(cfg "$k"); [ -n "$f" ] || continue
	case $f in /*) ;; *) f=$STATE/$f;; esac
	if [ ! -e "$f" ]; then info "$k $f nicht vorhanden"; continue; fi
	info "$k liegt außerhalb der Standardablage: $f ($(perm "$f"))"
	if [ "$k" = TLS_KEY ] && [ -n "$(find "$f" -maxdepth 0 -perm /044)" ]; then
		warn "privater TLS-Schlüssel $f ist für Gruppe/andere lesbar"
	fi
done

# --------------------------------------------------------------------------------------
head_ "3. Was ein anderer Nutzer auf dem Pi erreicht (als $PROBE_USER)"
# --------------------------------------------------------------------------------------
try_read() { # $1 Beschreibung, $2 Pfad
	if [ ! -e "$2" ]; then return; fi
	if as_probe test -r "$2"; then
		if [ -d "$2" ] && ! as_probe ls "$2" >/dev/null 2>&1; then ok "$1 nicht auflistbar"; return; fi
		warn "$1 ($2) ist für $PROBE_USER LESBAR"
	else
		ok "$1 nicht lesbar"
	fi
}
try_read "Datenverzeichnis" "$STATE"
try_read "Konfiguration mit Zugangsdaten" "$CONF"
try_read "Nutzerkonten (Passwort-Hashes)" "$DATA/accounts.json"
try_read "Postfächer" "$DATA/mail"
try_read "DKIM-Schlüssel" "$DATA/dkim"
try_read "TLS-Schlüssel" "$DATA/tls"
f=$(cfg TLS_KEY); [ -n "$f" ] && try_read "eigener TLS-Schlüssel" "$f"
if [ -n "$PID" ]; then
	if as_probe cat /proc/"$PID"/environ >/dev/null 2>&1; then warn "Umgebung des mailheim-Prozesses ist für $PROBE_USER lesbar"; else ok "Umgebung des mailheim-Prozesses nicht lesbar"; fi
	if tr '\0' '\n' < /proc/"$PID"/environ | grep -qiE 'PASS|SECRET|TOKEN'; then
		warn "Umgebung des Dienstes enthält Variablen mit PASS/SECRET/TOKEN: $(tr '\0' '\n' < /proc/"$PID"/environ | grep -iE 'PASS|SECRET|TOKEN' | cut -d= -f1 | tr '\n' ' ')"
	else
		ok "keine Passwörter in der Umgebung des Dienstes"
	fi
	if tr '\0' ' ' < /proc/"$PID"/cmdline | grep -qiE 'pass|secret'; then warn "Befehlszeile des Dienstes enthält pass/secret"; else ok "Befehlszeile ohne Geheimnisse: $(tr '\0' ' ' < /proc/"$PID"/cmdline)"; fi
fi
if [ -n "$(find /tmp /var/tmp /dev/shm -maxdepth 2 -user mailheim 2>/dev/null | head -1)" ]; then
	warn "Dateien von mailheim in gemeinsamen Temp-Verzeichnissen gefunden"
else
	ok "keine Dateien von mailheim in /tmp, /var/tmp, /dev/shm (PrivateTmp)"
fi

# Weboberfläche von lokal
LA=$(cfg LISTEN_ADMIN)
if [ -n "$LA" ] && [ "$LA" != off ]; then
	port=${LA##*:}
	info "Weboberfläche: listen_admin=$LA  |  admin_allow=$(cfg ADMIN_ALLOW)"
	if have curl; then
		code=$(as_probe curl -sk -o /dev/null -w '%{http_code}' --max-time 5 "https://127.0.0.1:$port/login" 2>/dev/null)
		case $code in
			200) warn "Weboberfläche ist für jeden lokalen Prozess erreichbar (https://127.0.0.1:$port, HTTP 200). Schutz dort nur durch Passwort und IP-Sperre; von der Kontosperre ist 127.0.0.1 ausgenommen. Abhilfe: admin_allow auf das Netz beschränken, aus dem verwaltet wird (z. B. 192.168.178.0/24). Nur 127.0.0.0/8 zu entfernen genügt nicht, solange das Netz des Pi selbst zugelassen ist: lokale Prozesse erreichen die Oberfläche dann über dessen eigene LAN-Adresse." ;;
			403) ok "Weboberfläche lehnt Anfragen von 127.0.0.1 ab (403)" ;;
			000|"") ok "Weboberfläche über 127.0.0.1:$port nicht erreichbar" ;;
			*) info "Weboberfläche über 127.0.0.1:$port antwortet mit HTTP $code" ;;
		esac
	else
		info "curl fehlt – Erreichbarkeit der Weboberfläche von lokal nicht geprüft"
	fi
fi

# --------------------------------------------------------------------------------------
head_ "4. Sicherungen"
# --------------------------------------------------------------------------------------
if [ -d "$BACKUP" ]; then
	[ "$(stat -c '%U %a' "$BACKUP")" = "root 700" ] && ok "$BACKUP: $(perm "$BACKUP")" || warn "$BACKUP: $(perm "$BACKUP") – erwartet 700 root"
	n=$(find "$BACKUP" -type f -perm /077 | wc -l)
	[ "$n" -eq 0 ] && ok "Sicherungsdateien nur für root lesbar ($(find "$BACKUP" -type f | wc -l) Dateien)" || warn "$n Sicherungsdateien für Gruppe/andere lesbar"
	try_read "Sicherungen" "$BACKUP"
	l=$(ls -1t "$BACKUP"/mailheim-*.tar.gz 2>/dev/null | head -1)
	[ -n "$l" ] && info "letzte Sicherung: $(basename "$l") ($(du -h "$l" | cut -f1)) – enthält Mails und Zugangsdaten unverschlüsselt" || warn "keine Sicherung vorhanden"
	[ "$SYSTEMD" = 1 ] && systemctl is-enabled --quiet mailheim-sicherung.timer 2>/dev/null && ok "Sicherungs-Timer aktiv" || info "Sicherungs-Timer nicht aktiv"
else
	info "keine Sicherungen unter $BACKUP (bei der Installation nicht gewählt?)"
fi

# --------------------------------------------------------------------------------------
head_ "5. Wer kann mailheim werden oder root werden"
# --------------------------------------------------------------------------------------
m=$(getent group mailheim | cut -d: -f4)
[ -z "$m" ] && ok "Gruppe mailheim hat keine weiteren Mitglieder" || warn "weitere Mitglieder der Gruppe mailheim: $m"
sh=$(getent passwd mailheim | cut -d: -f7)
case $sh in */nologin|*/false) ok "Nutzer mailheim ohne Login-Shell ($sh)";; *) warn "Nutzer mailheim hat Login-Shell $sh";; esac
for g in sudo docker lxd adm systemd-journal disk; do
	m=$(getent group "$g" | cut -d: -f4)
	[ -n "$m" ] || continue
	case $g in
		sudo) info "Gruppe sudo (kann root werden): $m" ;;
		docker|lxd|disk) warn "Gruppe $g (entspricht root): $m" ;;
		adm|systemd-journal) info "Gruppe $g (liest das Protokoll von mailheim mit Adressen und IPs): $m" ;;
	esac
done
if [ -d /etc/sudoers.d ] || [ -f /etc/sudoers ]; then
	nopw=$(grep -rhsE '^[^#].*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null)
	[ -n "$nopw" ] && warn "sudo ohne Passwort erlaubt: $(echo "$nopw" | tr '\n' ';' | cut -c1-200)" || ok "keine sudo-Regel ohne Passwort"
	asg=$(grep -rhsE '^[^#].*\(mailheim\)' /etc/sudoers /etc/sudoers.d 2>/dev/null)
	[ -n "$asg" ] && info "sudo-Regeln für den Nutzer mailheim: $asg"
fi
if have sshd; then
	S=$(sshd -T 2>/dev/null)
	pr=$(echo "$S" | awk '/^permitrootlogin /{print $2}')
	pa=$(echo "$S" | awk '/^passwordauthentication /{print $2}')
	[ "$pr" = no ] || [ "$pr" = prohibit-password ] && ok "SSH: PermitRootLogin $pr" || warn "SSH: PermitRootLogin $pr"
	[ "$pa" = no ] && ok "SSH: nur Schlüssel (PasswordAuthentication no)" || info "SSH: Passwortanmeldung erlaubt – Schlüssel empfohlen"
fi

# --------------------------------------------------------------------------------------
head_ "6. Andere Dienste auf dem Pi (Nachbarn von mailheim)"
# --------------------------------------------------------------------------------------
if have ss; then
	echo "Offene TCP-Ports (Adresse, Port, Prozess, Nutzer):"
	ss -Htlnp 2>/dev/null | while read -r _ _ _ local _ proc; do
		pid=$(echo "$proc" | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1)
		name=$(echo "$proc" | sed -n 's/.*(("\([^"]*\)".*/\1/p')
		user=$( [ -n "$pid" ] && ps -o user= -p "$pid" 2>/dev/null | tr -d ' ')
		printf '       %-28s %-16s %s\n' "$local" "${name:-?}" "${user:-?}"
		addr=${local%:*}
		case $addr in 127.*|\[::1\]|::1) continue;; esac
		[ "$name" = mailheim ] && continue
		if [ "$user" = root ]; then
			if [ "$name" = sshd ]; then
				info "sshd lauscht auf $local (läuft üblicherweise als root; Einstellungen siehe Abschnitt 5)"
			else
				warn "${name:-unbekannter Prozess} lauscht als root auf $local (von außerhalb des Pi erreichbar) – Lücke dort = root auf dem Pi = Zugriff auf alle Mails"
			fi
		else
			info "${name:-unbekannter Prozess} (${user:-?}) lauscht auf $local – eine Lücke dort gäbe einen Fuß auf dem Pi (Fall von Abschnitt 3)"
		fi
	done
else
	info "ss nicht vorhanden – Ports nicht geprüft"
fi
if have docker && docker ps -q >/dev/null 2>&1; then
	info "Docker-Container: $(docker ps --format '{{.Names}}' | tr '\n' ' ')"
	priv=$(docker ps -q | xargs -r docker inspect --format '{{.Name}} {{.HostConfig.Privileged}} {{.HostConfig.NetworkMode}}' 2>/dev/null | awk '$2=="true"||$3=="host"{print $1"("($2=="true"?"privileged":"host-Netz")")"}')
	[ -n "$priv" ] && warn "Container mit erweiterten Rechten: $priv" || ok "keine privilegierten Container"
fi

# --------------------------------------------------------------------------------------
head_ "7. Einschränkungen durch systemd"
# --------------------------------------------------------------------------------------
if [ "$SYSTEMD" = 1 ] && have systemd-analyze; then
	line=$(systemd-analyze security mailheim --no-pager 2>/dev/null | tail -1)
	score=$(echo "$line" | grep -oE '[0-9]+\.[0-9]+' | head -1)
	if [ -n "$score" ]; then
		if awk "BEGIN{exit !($score <= 3.0)}"; then ok "systemd-analyze security: $line"; else warn "systemd-analyze security: $line (≤ 3,0 wäre gut)"; fi
		echo "       Offene Punkte mit hohem Gewicht (✗):"
		systemd-analyze security mailheim --no-pager 2>/dev/null | grep '✗' | awk '{w=$NF; if (w+0 >= 0.2) print "       " $0}' | head -15
	else
		info "systemd-analyze security lieferte kein Ergebnis"
	fi
fi
[ "$SYSTEMD" = 1 ] && for k in NoNewPrivileges ProtectSystem ProtectHome PrivateTmp PrivateDevices RestrictAddressFamilies MemoryDenyWriteExecute; do
	v=$(systemctl show -p "$k" --value mailheim 2>/dev/null)
	info "$k=$v"
done

# --------------------------------------------------------------------------------------
head_ "ZUSAMMENFASSUNG"
# --------------------------------------------------------------------------------------
echo "OK: $N_OK   WARN: $N_WARN   INFO: $N_INFO"
echo "Jede WARN-Zeile oben bezeichnet eine Stelle, an der ein Angreifer mit lokalem Zugang weiter käme"
echo "als nötig. INFO-Zeilen sind Hinweise zur Einordnung, keine Fehler."
echo "Das Skript hat nichts verändert."
