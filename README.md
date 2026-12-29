<img src="static/icon.svg" alt="" width="96" height="96">

# Mailheim

![Die Übersicht der Weboberfläche: alle Dienste laufen (SMTP, Versand, IMAP, Weboberfläche)](static/uebersicht.png)

**Deine Mail. Dein Zuhause.**

**Deutsch** | [English](README.en.md)

## Wofür ist Mailheim?

Mailheim ist ein kleiner Mailserver für zu Hause. Er ist für Einzelne und Familien gedacht,
die Mailadressen unter ihrer eigenen Domain haben und die Mails auf eigener Hardware
aufbewahren wollen, zum Beispiel auf einem Raspberry Pi.

**Ein typisches Beispiel:** Eine Familie besitzt eine eigene Domain. Jeder bekommt ein
Postfach und liest seine Mails wie gewohnt in Apple Mail, Thunderbird oder einem anderen
IMAP-Programm. Mailheim nimmt die Mails an, filtert Spam und bewahrt sie zu Hause auf.
Eingerichtet und verwaltet wird alles im Browser.

**Passt gut, wenn du**

- eine eigene Domain hast und deren DNS-Einträge ändern kannst,
- eine öffentlich erreichbare Adresse und Zugriff auf deinen Router hast,
- wenige Postfächer brauchst und ein einziges, überschaubares Programm möchtest,
- bereit bist, Updates, Sicherungen und Protokolle selbst im Blick zu behalten.

**Passt nicht, wenn du**

- Mail für eine Firma, eine Behörde oder besonders schutzbedürftige Kommunikation brauchst,
- Ausfallsicherheit, Webmail, Kalender oder Kontakte erwartest,
- neue Mails auf dem iPhone sofort sehen musst (siehe
  [Neue Mails auf dem iPhone](#neue-mails-auf-dem-iphone)).

**Stand:** Mailheim ist ein privates Projekt in einem frühen Stadium. Eine Vorfassung läuft
im Alltag auf einem Raspberry Pi. Diese Fassung ist mit den Go-Tests und den Tests der
Weboberfläche geprüft, aber noch nicht auf einem echten Raspberry Pi oder mit einem echten iPhone.
Auch der [Schwachstellen-Scan](#schwachstellen-scan-selbst-ausführen) steht für diese Fassung noch aus. Der Protokollcode
ist selbst geschrieben und nicht von Dritten geprüft.

**Bevor du anfängst:** Teste zuerst mit einer Nebendomain. Lass Passwort-Zurücksetzungen
wichtiger Konten nicht allein über diesen Server laufen. Große Anbieter nehmen Mails von
privaten Anschlüssen oft nicht an, deshalb brauchst du für den Versand meist einen
[Smarthost](#versand-über-smarthost).

## Funktionen

Ein einziges Go-Programm ohne fremde Bibliotheken (nur Go-Standardbibliothek, Go 1.26 oder neuer).

- **SMTP-Empfang** (Port 25) für die eigenen Domänen
- **Versand** für angemeldete Nutzer (Port 465 mit TLS, Port 587 mit STARTTLS),
  direkt an fremde Mailserver oder über einen Smarthost, mit DKIM-Signatur
- **IMAP** (Port 993 mit TLS, Port 143 mit STARTTLS) für Apple Mail auf iPhone/iPad/Mac,
  Thunderbird, Outlook, K-9 und andere
- **Weboberfläche** für die gesamte Einrichtung und den Betrieb: Ersteinrichtung, Nutzer,
  Aliase, Domänen mit DNS-Einträgen, Zertifikat, Versand und Warteschlange,
  Servereinstellungen, Protokoll, Neustart; jeder Nutzer kann dort sein Passwort und
  seine Push-Einstellungen selbst ändern
- **Let's Encrypt** mit automatischer Verlängerung: über einen kurz laufenden eigenen Server auf
  Port 443 (ohne weiteres Konto) oder über einen DNS-Eintrag beim Registrar INWX
- **Kommandozeile** für Skripte und als Notzugang (Domänen, Nutzer, Aliase, Catch-all)
- **Push** bei neuer Mail über ntfy, freiwillig und ab Werk aus, pro Nutzer einstellbar
- **Konfigurationsprofil** für das iPhone (`mailheim mobileconfig`)

Sicherheitseigenschaften, Abgleich mit BSI-Richtlinien und OWASP Top 10 sowie
die offenen Punkte stehen in [SECURITY.md](SECURITY.md).

## Bauen

    go build -o mailheim .

Für einen Raspberry Pi oder anderen ARM-Server:

    GOOS=linux GOARCH=arm64 go build -o mailheim-linux-arm64 .

## Installation auf dem Raspberry Pi

Vorbereitet werden muss nichts – keine Konfigurationsdatei, kein Verzeichnis, kein Nutzer.
Programm (`mailheim-linux-arm64`), `install.sh` und `mailheim.service` in ein Verzeichnis
auf dem Pi kopieren, dann:

    sudo sh install.sh                     # Programm neben dem Skript
    sudo sh install.sh --sicherung         # zusätzlich tägliche Sicherung einrichten

Das Skript

1. findet eine von Hand gestartete mailheim-Instanz (oder eine `mailheim.json` unter `/home`,
   `/root`, `/opt`, `/srv`, `/usr/local`), fragt nach und beendet sie,
2. übernimmt Konfiguration, Nutzer, Postfächer und Zertifikate nach `/var/lib/mailheim`
   (das alte Verzeichnis bleibt unverändert),
3. legt den Dienstnutzer `mailheim` an, installiert Programm und Dienst, schaltet den Autostart ein,
4. richtet den Befehl `mailheimctl` für die Kommandozeile ein,
5. startet den Dienst und zeigt, welche Dienste auf welchen Ports laufen; bei einer
   Neuinstallation Adresse und Einmal-Code der Ersteinrichtung.

Weitere Optionen: `--von <verzeichnis>` legt fest, welche alte Installation übernommen
wird (nötig, wenn mehrere gefunden werden), `--ja` beantwortet Rückfragen mit ja.

    /var/lib/mailheim/mailheim.json     Konfiguration (0600), wird von der Weboberfläche gepflegt
    /var/lib/mailheim/data/           Konten, Postfächer, Warteschlange, Schlüssel, Zertifikate

Für eine neue Programmversion dasselbe Skript erneut aufrufen; Konfiguration und Daten
bleiben erhalten.

## Ersteinrichtung im Browser

Ohne Installation als Dienst genügt auch

    mailheim serve

Fehlt die Konfigurationsdatei, legt der Server sie samt Verzeichnis mit Voreinstellungen
an (Rechte 0700/0600). Ohne `-c` ist das `mailheim.json` im aktuellen Verzeichnis; das
Datenverzeichnis `data` entsteht daneben oder dort, wohin `MAILHEIM_DATA_DIR` zeigt.
Andere Befehle (`user`, `domain`, …) legen keine Konfiguration an, sondern melden, dass
zuerst der Server gestartet werden muss.

Beim ersten Start gibt es noch kein Zertifikat und keinen Verwalter:

- Der Server erzeugt ein selbstsigniertes Zertifikat, das **nur die Weboberfläche** schützt.
  Der Browser warnt davor; das ist beim ersten Aufruf zu bestätigen.
- Die Maildienste (SMTP, IMAP) bleiben aus, bis ein vertrauenswürdiges Zertifikat
  eingerichtet ist. Mit einem selbstsignierten, einem abgelaufenen oder einem
  Testzertifikat bietet der Server nie Maildienste an – auch dann nicht, wenn ein solches
  als eigene Zertifikatsdatei eingetragen ist: jedes Zertifikat wird gegen die
  Vertrauensanker des Betriebssystems und auf den Hostnamen geprüft.
- In der Programmausgabe (`journalctl -u mailheim`) steht die Adresse der Ersteinrichtung
  mit einem einmaligen Code, zum Beispiel

      Ersteinrichtung: https://192.168.1.20:8443/setup  Code: 3f9c…

  Derselbe Code steht in der Datei `setup-code` im Datenverzeichnis.

Im Browser `https://<server>:8443/` öffnen. Die Einrichtungsseite fragt den Code, den
Hostnamen des Servers, die erste Maildomäne sowie Adresse und Passwort des Verwalters ab.
Danach ist der Verwalter angemeldet; die Übersicht zeigt die noch offenen Schritte
(Neustart, Zertifikat, DKIM, Smarthost) mit Verweis auf die passende Seite. Sobald ein
Verwalter existiert, ist `/setup` nicht mehr erreichbar und der Code ungültig.

Die Weboberfläche ist in neuen Konfigurationen im lokalen Netz erreichbar
(`"listen_admin": ":8443"`), aber nur aus den Netzen in `admin_allow`. Voreinstellung:
der Server selbst und private Netze (127.0.0.0/8, ::1, 10.0.0.0/8, 172.16.0.0/12,
192.168.0.0/16, fc00::/7, fe80::/10). Alle anderen Adressen erhalten nur eine Fehlerseite.
Den Port 8443 trotzdem nicht am Router ins Internet weiterleiten. Bestehende
Konfigurationen behalten ihren Wert für `listen_admin`; fehlt dort `admin_allow`, gilt
dieselbe Voreinstellung.

### Menüs der Weboberfläche

| Menü | Inhalt |
|---|---|
| Übersicht | laufende Dienste, Zertifikat, Warteschlange, Bestand, offene Einrichtungsschritte |
| Nutzer | Postfächer anlegen, bearbeiten, entfernen; Passwort, Push, iPhone-Profil |
| Aliase | Weiterleitungen und Catch-all |
| Domänen | Domänen anlegen und entfernen, DKIM-Schlüssel erzeugen, DNS-Einträge mit den passenden Werten |
| Zertifikat | Let's Encrypt (über Port 443 oder INWX) oder eigene Zertifikatsdateien; Stand und Protokoll der Anforderung |
| Versand | Smarthost, TLS-Vorgabe, DKIM-Selektor; Warteschlange mit „jetzt erneut versuchen“ und „löschen“ |
| Spam | Spamschutz: Schwellen, Greylisting, Sperrlisten, erlaubte und gesperrte Absender; Zähler, Lernstand, letzte Entscheidungen mit Gründen |
| Server | Hostname, Adressen der Dienste, maximale Nachrichtengröße, zugelassene Netze |
| Protokoll | die letzten 500 Protokollzeilen |

Nutzer ohne Verwalterrolle sehen nur ihr eigenes Konto.

Einstellungen auf den Seiten Zertifikat, Versand und Server verlangen zur Bestätigung das
Passwort des Verwalters. Dasselbe gilt auf der Seite eines Nutzers für drei Aktionen: die
Verwalterrolle vergeben oder entziehen, das Passwort eines anderen Kontos setzen und ein
Konto entfernen. Nutzer anlegen geht ohne erneute Abfrage. Sie werden geprüft, in `mailheim.json` gespeichert und **nach einem
Neustart wirksam**; solange erscheint oben ein Hinweis mit der Schaltfläche „Neustart“.
Der Neustart (ebenfalls mit Passwort) startet das Programm neu, unterbricht Mailverbindungen
für wenige Sekunden und beendet alle Anmeldungen an der Oberfläche; solange eine
Zertifikatsanforderung läuft, wird er abgelehnt. Sofort wirken
Änderungen an Nutzern, Aliasen und Domänen, neue DKIM-Schlüssel und ein neu ausgestelltes
Zertifikat. Gespeicherte Passwörter (Smarthost, INWX) zeigt die Oberfläche nie an; ein
leeres Feld behält den gespeicherten Wert.

Wer sich ausgesperrt hat (`admin_allow`, `listen_admin`): `mailheim.json` von Hand
korrigieren und den Dienst neu starten. Die Seite Server warnt vorher und speichert eine
solche Kombination nur mit ausdrücklicher Bestätigung. Dieselbe Bestätigung verlangt sie
für Netze außerhalb privater Adressbereiche (etwa `0.0.0.0/0`). Zwei Dienste auf derselben
Adresse und Adressen, die sich auf dem Rechner nicht belegen lassen, speichert sie gar nicht.

Die Weboberfläche nicht hinter einen Reverse-Proxy stellen: `admin_allow` und die Sperre
nach Fehlversuchen richten sich nach der Adresse der TCP-Verbindung.

### Als Dienst

`install.sh` erledigt alles (siehe oben). Von Hand wären es diese Schritte:

    useradd --system --home-dir /var/lib/mailheim --no-create-home --shell /usr/sbin/nologin mailheim
    install -m 0755 mailheim-linux-arm64 /usr/local/bin/mailheim
    install -m 0644 mailheim.service /etc/systemd/system/
    systemctl daemon-reload && systemctl enable --now mailheim
    journalctl -u mailheim            # zeigt Adresse und Code der Ersteinrichtung

Bei eigenen Zertifikatsdateien braucht der Dienstnutzer Lesezugriff auf Zertifikat und Schlüssel.

### Kommandozeile

Alle bisherigen Befehle funktionieren weiter, etwa für Skripte oder wenn das Passwort
des Verwalters verloren ging. Beim installierten Dienst über `mailheimctl`; es ruft mailheim
als Nutzer `mailheim` mit der Dienst-Konfiguration auf:

    sudo mailheimctl domain add example.org
    sudo mailheimctl user add markus@example.org Markus Beispiel
    sudo mailheimctl user passwd markus@example.org
    sudo mailheimctl user admin markus@example.org on           # Verwalterrolle
    sudo mailheimctl alias add info@example.org markus@example.org
    sudo mailheimctl alias add @example.org markus@example.org  # Catch-all
    sudo mailheimctl dkim example.org

Direkt als root verweigert mailheim diese Befehle, solange die Dateien dem Nutzer `mailheim`
gehören: neu geschriebene Dateien gehörten sonst root, und der Dienst könnte sie nicht
mehr lesen. Die Fehlermeldung nennt den passenden Aufruf.

Änderungen an Nutzern, Domänen und Aliasen wirken sofort.

### DNS-Einträge je Domäne

Die Seite Domänen zeigt diese Einträge je Domäne mit den tatsächlichen Werten an.

| Typ | Name | Wert |
|---|---|---|
| A/AAAA | mail.example.org | IP-Adresse des Servers |
| MX | example.org | `10 mail.example.org.` |
| TXT | example.org | `v=spf1 mx -all` (bei Smarthost dessen SPF-Angabe ergänzen) |
| TXT | mail._domainkey.example.org | Ausgabe von `mailheim dkim example.org` |
| TXT | _dmarc.example.org | `v=DMARC1; p=quarantine; rua=mailto:postmaster@example.org` |

Zusätzlich sollte der Reverse-DNS-Eintrag (PTR) der Server-IP auf `mail.example.org` zeigen.

### Zertifikat von Let's Encrypt

Let's Encrypt prüft vor jeder Ausstellung, dass die Namen im Zertifikat zu diesem Server
gehören. Dafür gibt es zwei Verfahren; gewählt wird auf der Seite Zertifikat.

| | über Port 443 | über DNS bei INWX |
|---|---|---|
| Fachname | TLS-ALPN-01 | DNS-01 |
| Konto beim DNS-Anbieter | nicht nötig | INWX-Zugangsdaten in `mailheim.json` |
| Port aus dem Internet | 443 (TCP), auch bei jeder Verlängerung | keiner |
| Namen mit Platzhalter (`*.example.org`) | nein | ja |

Neue Installationen beginnen mit Port 443. Wer Mailheim schon mit INWX benutzt, muss nichts
ändern: ohne Umschalten bleibt es dabei. **Port 80 wird bei keinem der beiden Verfahren gebraucht.**

#### Prüfung über Port 443

Mailheim öffnet für die Prüfung einen eigenen kleinen Server, meist für wenige Sekunden,
und schließt ihn danach wieder. Er beantwortet nur die Anfrage von Let's Encrypt und
liefert sonst nichts aus. Voraussetzungen:

- Jeder Name im Zertifikat zeigt im DNS auf deinen Anschluss (A-Eintrag, bei IPv6 AAAA).
- Der Router leitet Port 443 (TCP) dauerhaft an diesen Rechner weiter, denn auch die
  Verlängerung braucht ihn. Gibt es einen AAAA-Eintrag, muss Port 443 auch über IPv6
  erreichbar sein; Let's Encrypt versucht IPv6 zuerst.
- Port 443 ist auf diesem Rechner frei. Außerhalb der Prüfung lauscht Mailheim dort nicht.

Ist Port 443 auf diesem Rechner schon belegt, lässt sich als „Adresse des Prüfservers“ ein
anderer Port eintragen, etwa `:8444`; der Router muss dann den äußeren Port 443 auf diesen
Port weiterleiten. Let's Encrypt fragt immer Port 443 an. Steht ein Proxy davor, muss er die
TLS-Verbindung unverändert durchreichen und darf den Prüfserver nicht vorab auf
Erreichbarkeit testen, weil dieser nur während der Prüfung läuft.

Liegt die Weboberfläche selbst auf Port 443, beantwortet sie die Prüfung mit. Empfohlen ist
das nicht: Mit der Weiterleitung wäre sie aus dem Internet ansprechbar. Lass sie auf 8443.

#### Prüfung über INWX

Den Eintrag `_acme-challenge.<name>` legt der Server über die Schnittstelle von INWX selbst
an und entfernt ihn wieder. Er muss dafür nicht aus dem Internet erreichbar sein.
Voraussetzung: die Domäne des Hostnamens wird bei INWX verwaltet (Nameserver von INWX). Ein
`_acme-challenge`-Name, der per CNAME in eine andere Zone verweist, wird nicht unterstützt.

Einzutragen sind INWX-Nutzername und -Passwort; ist am INWX-Konto die Zwei-Faktor-Anmeldung
aktiv, zusätzlich das TOTP-Geheimnis (die Zeichenfolge, die INWX beim Einrichten der
Zwei-Faktor-Anmeldung anzeigt). „Verbindung zu INWX testen“ zeigt nach dem Speichern die
Zonen des Kontos oder die Fehlermeldung.

Die INWX-Zugangsdaten stehen im Klartext in `mailheim.json` (Rechte 0600), weil der Server
sie für jede Verlängerung braucht. Sie erlauben Änderungen am INWX-Konto; wenn INWX für
das Konto einen eingeschränkten Zugang nur für DNS anbietet, diesen verwenden. Nach einem
Wechsel auf Port 443 werden sie nicht mehr gebraucht und lassen sich auf der Seite löschen.

#### Zertifikat anfordern

Auf der Seite Zertifikat eintragen: Betriebsart „Let's Encrypt“, E-Mail-Adresse, Namen im
Zertifikat (Voreinstellung: der Hostname des Servers) und das Verfahren. Domänen mit
Umlauten (IDN) werden nicht unterstützt.

1. **Testmodus** ankreuzen, speichern, „Zertifikat jetzt anfordern“. Der Testmodus nutzt die
   Staging-Umgebung von Let's Encrypt mit großzügigen Grenzen; so fallen Fehler auf, ohne
   das Kontingent der echten Umgebung zu verbrauchen. Die Seite zeigt Zustand und
   Protokoll des Laufs und nennt bei einem Fehler die Abhilfe. Über Port 443 dauert das
   meist unter einer Minute, über DNS einige Minuten. Kann der Server die Verteilung des
   DNS-Eintrags nicht selbst bestätigen (etwa weil der Router DNS-Anfragen umleitet), steht
   dort eine Warnung, und er fährt nach kurzer Wartezeit fort.
2. Testmodus abwählen, speichern, erneut anfordern.
3. Neustart: erst danach starten die Maildienste mit dem neuen Zertifikat. War schon ein
   gültiges in Gebrauch, ist kein Neustart nötig.

Steht im Protokoll „ist bereits autorisiert“, hat Let's Encrypt sich eine frühere Prüfung
gemerkt und Port 443 diesmal **nicht** geprüft. Das kommt kurz nach einem Wechsel des
Verfahrens vor; ein Fehler am Router fiele dann erst bei einer späteren Verlängerung auf.

Ein Testzertifikat ist nicht vertrauenswürdig. Es wird getrennt abgelegt und nur von der
Weboberfläche verwendet; die Maildienste starten damit nicht.

Zweimal täglich prüft der Server die Restlaufzeit und verlängert, sobald weniger als
30 Tage bleiben – das Produktivzertifikat auch dann, wenn der Testmodus noch angekreuzt
ist. Das neue Zertifikat wird ohne Neustart geladen; war das alte beim Start schon
abgelaufen oder unbrauchbar (die Maildienste liefen also nicht), ist danach ein Neustart nötig. Schlägt die Verlängerung
fehl, steht der Grund auf der Seite Zertifikat und im Protokoll; die Übersicht warnt,
wenn weniger als 15 Tage bleiben.

### Eigene Zertifikatsdateien

Betriebsart „eigene Zertifikatsdateien“ und die Pfade zu Zertifikat (mit Kette) und
Schlüssel im PEM-Format eintragen. Gespeichert wird nur, wenn beide Dateien gewöhnliche
Dateien (höchstens 1 MiB) sind, zusammenpassen und das Zertifikat vertrauenswürdig ist:
ausgestellt von einer Zertifizierungsstelle, der das Betriebssystem vertraut (die
Zwischenzertifikate gehören mit in die Datei), auf den Hostnamen des Servers, und nicht
abgelaufen. Die Meldung nennt andernfalls den Grund. Ändern sich die Dateien später (z. B.
durch certbot), lädt der Server sie ohne Neustart neu – ein Zertifikat, das die Prüfung
nicht besteht, übernimmt er dabei nicht. Besteht das Zertifikat die Prüfung beim Start
nicht (etwa weil es abgelaufen ist), bleiben die Maildienste aus und die Übersicht nennt
den Grund. Auf einem System ohne installierte Stammzertifikate (Paket `ca-certificates`)
besteht kein Zertifikat die Prüfung.

### Versand über Smarthost

Von Privatanschlüssen ist Port 25 nach außen meist gesperrt, und Mails von solchen
Adressen werden oft abgelehnt. Dann auf der Seite Versand einen Smarthost eintragen
(Server und Port, Nutzername, Passwort). Die Verbindung zum Smarthost wird immer
verschlüsselt und das Zertifikat geprüft. Dieselbe Seite zeigt die Warteschlange:
Nachrichten, die noch nicht zugestellt werden konnten, mit dem letzten Fehler.

### Konfigurationsdatei

`mailheim.json` lässt sich weiterhin von Hand bearbeiten (danach Neustart). Beim Start
wird sie geprüft; Fehler nennt der Server mit Feldname. Neue Felder: `tls_mode`
(`acme`, `files` oder `none`), `acme` (`challenge`: `tls-alpn-01` oder `dns-01`, `listen`,
`email`, `staging`, `names`, `inwx_user`, `inwx_password`, `inwx_totp_secret`) und `admin_allow` (Liste von Netzen).
`"listen_admin": "off"` schaltet die Oberfläche ab. Kann ein Maildienst seine Adresse
nicht belegen, startet der Server trotzdem und zeigt den Fehler in der Übersicht. Kann die
Weboberfläche ihre Adresse nicht belegen, laufen die Maildienste ohne sie weiter (Meldung
im Protokoll); nur wenn gar kein Dienst starten kann, endet das Programm mit Fehlercode.
Zwei Dienste auf derselben Adresse lehnt die Prüfung beim Start ab.

## iPhone und andere Clients

Am einfachsten: `mailheim mobileconfig markus@example.org > markus.mobileconfig`,
die Datei aufs iPhone bringen (AirDrop), antippen und unter
Einstellungen → Profil geladen installieren. Das Passwort fragt das iPhone selbst ab;
es steht nicht im Profil. Das Profil ist nicht signiert, iOS weist darauf hin.

Manuell (alle Clients):

| | Server | Port | Sicherheit | Nutzername |
|---|---|---|---|---|
| IMAP | mail.example.org | 993 | SSL/TLS | vollständige Adresse |
| SMTP | mail.example.org | 465 | SSL/TLS | vollständige Adresse |

Die Ordner Sent, Drafts, Trash, Junk und Archive sind als Spezialordner
gekennzeichnet und werden von Apple Mail automatisch zugeordnet.

### Neue Mails auf dem iPhone

Apple Mail holt Mails eines IMAP-Kontos in Abständen ab und meldet sie dann selbst. Ein
Zusatzdienst ist dafür nicht nötig. Den Abstand stellt man auf dem iPhone ein:

1. Einstellungen › Apps › Mail › Mail-Accounts › Datenabgleich öffnen (auf älteren
   iOS-Versionen Einstellungen › Mail › Accounts › Datenabgleich).
2. Beim Konto „Laden“ (Fetch) wählen, falls dort etwas anderes steht.
3. Unten einen Zeitplan wählen, zum Beispiel „Alle 15 Minuten“.
4. Unter Einstellungen › Apps › Mail › Mitteilungen die Mitteilungen erlauben.

**Es ist kein sofortiges Push.** Eine neue Mail erscheint erst beim nächsten Abruf, bei
„Alle 15 Minuten“ also mit entsprechender Verzögerung. iOS bestimmt den genauen Zeitpunkt,
es kann auch länger dauern. Beim Öffnen von Mail wird sofort abgerufen. Zwei Fälle bremsen
zusätzlich:

- **„Automatisch“:** das iPhone holt im Hintergrund nur dann Mails, wenn es lädt und im
  WLAN ist.
- **Stromsparmodus:** iOS schaltet den Abruf ab, solange er eingeschaltet ist.

Wer wichtige Codes oder Links per Mail erwartet, öffnet Mail am besten von Hand.

Programme mit IMAP IDLE (Thunderbird, K-9, FairEmail, Apple Mail auf dem Mac) erfahren
von neuen Mails sofort.

## Push-Benachrichtigungen über ntfy (freiwillig)

Wer auf dem iPhone sofort benachrichtigt werden will, kann zusätzlich
[ntfy](https://ntfy.sh) nutzen. Das ist ein eigener Dienst mit eigener App. Ab Werk ist er
aus, und mailheim schickt dann nichts dorthin.

1. ntfy-App auf dem iPhone installieren und ein Topic mit langem, zufälligem Namen abonnieren.
2. `mailheim user push markus@example.org https://ntfy.sh/<zufälliges-topic> sender`
   (oder der Nutzer trägt die Adresse auf seiner eigenen Seite der Weboberfläche ein)

Detailstufen: `full` (Absender als Titel, Betreff als Text), `sender` (nur Absender),
`minimal` (nur „Neue E-Mail“). Bei einem öffentlichen ntfy-Server sieht dessen
Betreiber den Inhalt der Benachrichtigung; dafür `minimal` wählen oder ntfy selbst
betreiben (bei eigenem ntfy-Server die ntfy-Dokumentation zu iOS beachten).
Ein Access-Token kann als viertes Argument angegeben werden. `off` schaltet Push ab.

## Spamschutz

Eingehende Mails von anderen Servern (Port 25) prüft mailheim selbst; eingeschaltet ist das
von Anfang an. Einstellungen, Zähler und die letzten Entscheidungen samt Gründen stehen in
der Weboberfläche unter **Spam**.

| Stufe | Prüfung |
|---|---|
| Verbindung | Frühstarter (senden vor der Begrüßung) werden abgewiesen. IP gegen Sperrlisten (Voreinstellung: Spamhaus ZEN, SpamCop, PSBL), Reverse-DNS, HELO-Name. |
| Absender | SPF beim MAIL FROM; nach dem Empfang DKIM und DMARC. Verlangt die Absenderdomäne per DMARC „reject“ und stammt die Mail nicht von ihr (gefälschte Bank, Paketdienst …), wird sie abgelehnt. Fälschungen der eigenen Domäne kosten Punkte. |
| Greylisting | Fällt ein Absender schon bei der Verbindung auf (z. B. kein Reverse-DNS), erhält er beim ersten Versuch „später erneut versuchen“. Echte Server liefern nach einigen Minuten nach, Spam-Schleudern meist nicht. Unauffällige Absender werden nicht verzögert. |
| Inhalt | Empfänger nicht in To/Cc (stärker, wenn dort nur eine fremde Adresse steht), Zustellung nur über Catch-all, fehlendes Datum, Message-ID fehlt oder ohne Domäne, Bild statt Text, Anzeigename mit fremder Adresse, keine DKIM-Signatur (große Versender signieren seit 2024 alle), Absenderdomäne ohne MX/A, häufig für Spam genutzte Endungen (.online, .solutions …). |
| Domänen-Sperrlisten | Absender- und Linkdomänen gegen Spamhaus DBL, SURBL und URIBL. Erkennt Wegwerf-Domänen, deren Server noch auf keiner IP-Sperrliste stehen. |
| Lernender Filter | Lernt aus dem Ordner „Junk“: Spam im Mailprogramm nach „Junk“ verschieben (Apple Mail: „In Werbung bewegen“), Fehlsortiertes zurück in den Posteingang. Bewertet ab je 20 Beispielen mit. Absender, denen jemand schon geschrieben hat, gelten als vertrauenswürdiger. |
| Listen | Erlaubte Absender (wirken nur, wenn SPF oder DKIM den Absender bestätigen, sonst ließe sich die Liste mit gefälschtem Absender ausnutzen) und gesperrte Absender oder IP-Netze. |

Jede Auffälligkeit bringt Punkte. Ab 5 Punkten landet die Mail im Ordner „Junk“ (ohne
Push-Benachrichtigung), ab 12 wird sie abgelehnt; der Absender erhält dann eine
Fehlermeldung seines eigenen Servers, und mailheim erzeugt keine Rückläufer. Jede
angenommene Mail trägt die Kopfzeilen `Authentication-Results` und `X-Mailheim-Spam-Score`
mit den Gründen. Absender aus dem eigenen Netz werden nicht gegen Sperrlisten geprüft.

Spamhaus beantwortet keine Abfragen über öffentliche DNS-Resolver (Google, Cloudflare)
und oft auch nicht über große Provider. Die Seite Spam meldet das. Abhilfe: bei Spamhaus
kostenlos einen DQS-Schlüssel anlegen und `SCHLÜSSEL.zen.dq.spamhaus.net` (IP-Liste) sowie
`SCHLÜSSEL.dbl.dq.spamhaus.net` und `SCHLÜSSEL.zrd.dq.spamhaus.net` (Domänen; ZRD enthält
Domänen, die erst vor Stunden registriert wurden) eintragen.

Die Empfängeradresse im Umschlag prüft mailheim immer: fremde Domänen werden ohne Anmeldung
abgewiesen (kein offenes Relay), unbekannte Nutzer eigener Domänen mit 550. Die Zeile „An:“
in der Mail selbst ist dagegen frei wählbarer Text – Massenversender schreiben dort eine
beliebige Adresse hinein und schicken die Mail per Bcc an die eigentlichen Empfänger.

Häufige Spamquelle ist ein Catch-all-Alias (`@domäne` → Nutzer): er nimmt Mail an jede
erfundene Adresse an. Wird er nicht gebraucht, unter Aliase entfernen.

## Datenablage

    data/accounts.json                    Domänen, Nutzer (Passwort-Hash), Aliase
    data/mail/<adresse>/<ordner>/         index.json + je Nachricht <uid>.eml
    data/queue/                           ausgehende Nachrichten
    data/dkim/<domäne>.pem                DKIM-Schlüssel
    data/spam/bayes.gob, greylist.json    Spamschutz: Gelerntes (nur Prüfsummen), Greylisting
    data/tls/acme-cert.pem, acme-key.pem  Zertifikat von Let's Encrypt
    data/tls/acme-staging-*.pem           Testzertifikat (nur Weboberfläche)
    data/tls/acme-account-*.pem           Kontoschlüssel bei Let's Encrypt
    data/tls/selfsigned-*.pem             selbstsigniertes Zertifikat (nur Weboberfläche)
    data/setup-code                       Einrichtungscode, nur bis der erste Verwalter existiert

Sicherung: das Verzeichnis `data/` und `mailheim.json` kopieren (beide enthalten Geheimnisse).

## Grenzen dieser Version

- Kein Virenfilter; der Spamschutz kennt die Public Suffix List nur näherungsweise (für DMARC-Abgleich bei Domänen wie `example.co.uk`)
- Keine Kontingente je Postfach
- Kein POP3, kein Webmail
- IMAP: kein CONDSTORE/QRESYNC, keine Abonnementverwaltung (alle Ordner gelten als abonniert),
  das Kennzeichen `\Recent` wird nicht geführt
- Volltextsuche liest die Nachrichten bei jeder Suche von der Platte (für
  Familienpostfächer ausreichend, bei sehr großen Postfächern langsam)

## Tests

`go test -race .` prüft ohne Netz: den ACME-Client, die Prüfung über Port 443 und die INWX-Anbindung gegen
nachgebaute Gegenstellen, die Zertifikatsverwaltung, die Prüfung der Konfiguration, die
Schutzhüllen aller Routen der Weboberfläche und die Korrekturen aus der zweiten
Durchsicht (`TestFixed…`, siehe SECURITY.md). Mit Race-Detector dauert das je nach Rechner einige Minuten.

Die Python-Tests laufen gegen einen lokal gestarteten Server (`test/setup.sh` baut den
Race-Build und legt Zertifikat, Konfiguration und Testnutzer in einem eigenen
Verzeichnis an, Voreinstellung `/tmp/mailheim-test`; die Tests dort starten). `test/e2e.py` prüft Empfang, Versand, IMAP, Push und DKIM
(benötigt `aiosmtpd` und `dkimpy`). `test/web.py` prüft die Weboberfläche: Rechte je
Rolle, alle Menüseiten und Formulare, erneute Passwortabfragen, Ersteinrichtung,
`admin_allow`, Lauschadressen, Warteschlange, Neustart und den Start mit nicht
vertrauenswürdigem Zertifikat; es startet dafür weitere Serverinstanzen.
`test/shots.py` bedient die Oberfläche in Chromium (Playwright) und legt Bildschirmfotos
ab. `test/fuzz.py` schickt fehlerhafte Eingaben und prüft die Anmeldesperre.

Das Testzertifikat ist selbstsigniert. Der Server nimmt es nur an, wenn er mit
`SSL_CERT_FILE=<pfad>/cert.pem` gestartet wird (so macht es `test/setup.sh`); es muss auf
`localhost` ausgestellt und noch gültig sein. Kein Test spricht mit dem echten
Let's Encrypt oder dem echten INWX.

## Schwachstellen-Scan selbst ausführen

Mit `govulncheck`, dem Prüfwerkzeug des Go-Projekts, kannst du selbst nachsehen, ob Mailheim von
bekannten Schwachstellen in Go betroffen ist. **Für diese Fassung ist der Scan noch nicht gelaufen.**

Du brauchst dafür Go (1.26 oder neuer), den Quellcode dieses Repositorys und eine
Internetverbindung, denn das Werkzeug fragt die Go-Schwachstellendatenbank `vuln.go.dev` ab.
Im Ordner mit dem Quellcode:

    go install golang.org/x/vuln/cmd/govulncheck@latest
    "$(go env GOPATH)/bin/govulncheck" ./...

Ein fertig gebautes Programm lässt sich ebenso prüfen:

    "$(go env GOPATH)/bin/govulncheck" -mode=binary ./mailheim

Bei einem Treffer nennt die Ausgabe die Schwachstelle und die Go-Version, die sie behebt. Weil
Mailheim nur die Go-Standardbibliothek nutzt, hilft dann in der Regel: Go aktualisieren und
Mailheim neu bauen. Betrifft ein Treffer den Code von Mailheim selbst, melde ihn bitte wie in
[SECURITY.md](SECURITY.md) beschrieben. Der Scan findet nur bereits bekannte Schwachstellen und ersetzt
keine Prüfung des Mailheim-Codes.

Für einen monatlichen Scan auf dem Server gibt es `test/mailheim-vulncheck-setup.sh`. Der Aufruf
steht am Anfang des Skripts.

## Lizenz und rechtliche Hinweise

Copyright (C) 2026 Markus Schultheis

Lizenziert unter der PolyForm Noncommercial License 1.0.0.

mailheim darf von jedermann eingesehen, genutzt, geändert und weitergegeben werden,
solange die Nutzung **nicht kommerziell** ist (Lizenz `PolyForm-Noncommercial-1.0.0`,
Text in [LICENSE](LICENSE)). Ausdrücklich erlaubt ist auch die Nutzung durch gemeinnützige
Organisationen, Bildungs- und Forschungseinrichtungen, öffentliche Stellen und Behörden.
Für eine **kommerzielle** Nutzung ist eine gesonderte Vereinbarung mit dem Urheber nötig.

**Hinweis:** der Quelltext ist einsehbar (source-available), mailheim ist damit aber **weder „freie
Software" noch „Open Source"** im Sinne von FSF oder OSI, da diese eine kommerzielle
Nutzung einschließen. Es gibt keine Gewährleistung. Verbindlich ist allein der Lizenztext.
Der Quellcode-Link im Fuß der Weboberfläche ist freiwillig; die Lizenz verlangt keine
Herausgabe des Quellcodes.

    go build -ldflags "-X main.sourceURL=https://…" -o mailheim .

**Marken.** Apple, iPhone, iPad und Mac sind Marken von Apple. Die Namen beschreiben hier
nur die Kompatibilität. mailheim ist mit Apple nicht verbunden und von Apple nicht geprüft
oder empfohlen.

**Entstehung.** Der Code wurde mit Unterstützung einer KI (Claude von Anthropic) geschrieben.

Sicherheitslücken bitte nicht öffentlich melden, sondern vertraulich über GitHub oder per Mail
an <sec-mailheim@computer-barssel.de>. Näheres steht in [SECURITY.md](SECURITY.md).
