# Sicherheit

Dieses Dokument beschreibt, welche Vorgaben beim Bau berücksichtigt wurden,
wie das geprüft wurde und was offen ist. Der Server ist **nicht zertifiziert**
und der selbst geschriebene Protokollcode ist nicht von Dritten geprüft worden.
Für private Postfächer ist das vertretbar; für dienstliche oder besonders
schutzbedürftige Kommunikation ist er in diesem Stand nicht gedacht.

## Sicherheitslücken melden

Bitte vertraulich melden, nicht als öffentliches Issue. Zwei Wege sind möglich:

- über „Report a vulnerability“ im Reiter „Security“ des Repositorys
- per Mail an <sec-mailheim@computer-barssel.de>

Reports in English are welcome.

mailheim ist ein privates Projekt: Antworten kommen nach Möglichkeit,
eine Frist ist nicht zugesagt.

## BSI-Richtlinien

| Richtlinie | Stand in mailheim |
|---|---|
| **TR-02102-2** (TLS) | Mindestens TLS 1.2; unter TLS 1.2 nur ECDHE mit AES-GCM (Forward Secrecy), Kurven P-384/P-256. Unter TLS 1.3 zuerst hybride Post-Quanten-Verfahren nach RFC 10024 (SecP384r1MLKEM1024, SecP256r1MLKEM768, X25519MLKEM768), danach P-384/P-256; X25519 allein ist nicht zugelassen (Test `TestTLSHybridPQCKeyExchange`). TLS 1.0/1.1, CBC-Suiten und ChaCha20 unter TLS 1.2 werden abgelehnt (Test `TestReviewTLSConfigRejectsWeakParameters`). Welche der zugelassenen Suiten ausgehandelt wird, bestimmt Go nach eigener Rangfolge. Die Suiten für TLS 1.3 legt Go fest; sie sind nicht einstellbar und wurden nicht einzeln gegen die aktuelle Fassung der TR abgeglichen. Dieselben Vorgaben gelten für die Weboberfläche. Das selbstsignierte Zertifikat der Ersteinrichtung nutzt ECDSA P-384. Für die Maildienste wird nie ein selbstsigniertes, ein abgelaufenes oder ein Testzertifikat verwendet – in beiden Betriebsarten: das Zertifikat (eigene Dateien ebenso wie das von Let's Encrypt) wird beim Start und bei jedem Nachladen gegen die Vertrauensanker des Betriebssystems geprüft (Kette über die weiteren Zertifikate der Datei, Name = Hostname des Servers, aktuelle Zeit). Besteht es die Prüfung nicht, bleiben die Maildienste aus, die Weboberfläche nutzt ihr selbstsigniertes Zertifikat und nennt den Grund auf den Seiten Übersicht und Zertifikat. Eigene Dateien, die die Prüfung nicht bestehen, speichert die Oberfläche gar nicht erst. Einzige Ausnahme ist der Testschalter `allow_insecure_auth`. |
| **TR-02102-1** (Schlüssellängen, Passwörter) | DKIM mit RSA 3072 Bit. **Abweichung:** Die TR empfiehlt Argon2id für Passwort-Hashes. Die Go-Standardbibliothek enthält Argon2 nicht, deshalb wird PBKDF2-HMAC-SHA256 mit 600 000 Iterationen und 16 Byte Salt verwendet (OWASP-Empfehlung für PBKDF2). Das Hash-Format trägt eine Verfahrenskennung, ein Wechsel auf Argon2id ist ohne Datenmigration möglich. |
| **TR-03108** (Sicherer E-Mail-Transport) | Clients: Anmeldung ausschließlich über TLS. Server-zu-Server eingehend: STARTTLS wird angeboten. Ausgehend: TLS, sobald die Gegenstelle es anbietet (`outbound_tls: "opportunistic"`), oder Pflicht mit Zertifikatsprüfung (`"require"`); zum Smarthost immer Pflicht mit Prüfung. **Offen:** DANE/DNSSEC, MTA-STS und TLS-RPT. |
| **TR-03182** (E-Mail-Authentifizierung) | Ausgehende Mails werden DKIM-signiert (rsa-sha256, relaxed/relaxed; Signatur mit dkimpy gegengeprüft). SPF und DMARC sind DNS-Einträge, siehe README. Eingehende Mails werden auf SPF, DKIM und DMARC geprüft (Abschnitt Spamschutz). |
| **IT-Grundschutz** (Betrieb) | Betrieb als unprivilegierter Dienstnutzer mit gehärteter systemd-Unit, Dateirechte 0600/0700, Protokollierung sicherheitsrelevanter Ereignisse. Spamschutz ist eingebaut (Abschnitt Spamschutz). **Offen:** Schadsoftwareschutz, Datensicherungskonzept, Verschlüsselung der Daten auf der Platte (z. B. LUKS). |

## OWASP Top 10 (2021)

| Kategorie | Maßnahme |
|---|---|
| A01 Zugriffskontrolle | Kein offenes Relay: Port 25 nimmt nur Mail für eigene Adressen an. Versand nur nach Anmeldung und nur mit eigener Absenderadresse oder einem Alias, der auf den Nutzer zeigt. Jede IMAP-Sitzung sieht nur das Postfach des angemeldeten Nutzers. |
| A02 Kryptografie | TLS-Vorgaben siehe oben; Passwörter nur als gesalzener Hash; Vergleich in konstanter Zeit; Zufall aus `crypto/rand`. |
| A03 Injection | Ordnernamen und Adressen werden geprüft und für das Dateisystem kodiert (kein `..`, keine Pfadtrenner). Zeilenenden ohne CR beenden eine Nachricht nicht und führen zur Ablehnung (SMTP Smuggling). Nach STARTTLS werden gepufferte Klartext-Eingaben verworfen. Fremde Werte werden vor der Übernahme in Kopfzeilen und Push-Texte von Steuerzeichen befreit. Es gibt keine Shell-Aufrufe mit fremden Daten und keine SQL-Datenbank. |
| A04 Unsicheres Design | Grenzen für Nachrichtengröße, Zeilenlänge, Empfänger je Mail, Verbindungen gesamt und je IP, Verschachtelungstiefe von MIME und Suchausdrücken; Zeitlimits auf allen Verbindungen; Erkennung von Mailschleifen. |
| A05 Fehlkonfiguration | Sichere Voreinstellung: ohne vertrauenswürdiges TLS-Zertifikat starten die Maildienste nicht (nur die Weboberfläche, um eines einzurichten); die Einstellungen werden beim Start und vor jedem Speichern geprüft. Die Weboberfläche speichert nichts, was diese Prüfung nicht besteht; dazu gehört, dass keine zwei Dienste dieselbe Adresse tragen (`:25` gilt als dieselbe Adresse wie `0.0.0.0:25` und `127.0.0.1:25`) und dass sich jede geänderte Lauschadresse beim Speichern probeweise belegen lässt. Nicht verhinderbar ist, dass ein Port später – bis zum Neustart oder danach – von einem anderen Programm belegt wird oder eine Adresse vom Rechner verschwindet: dann bleibt der betroffene Dienst aus, der Server läuft mit den übrigen weiter (auch ohne Weboberfläche; die Abhilfe steht im Protokoll) und endet nur dann mit Fehlercode, wenn gar kein Dienst starten konnte. Eine von Hand bearbeitete Datei mit fehlerhaften Einstellungen lehnt der Server beim Start mit Meldung ab; eigene Zertifikatsdateien, die nicht (mehr) vertrauenswürdig sind, führen dagegen nur dazu, dass die Maildienste aus bleiben; die Weboberfläche ist nur aus den Netzen in `admin_allow` erreichbar (Voreinstellung: private Netze; Netze außerhalb privater Adressbereiche wie `0.0.0.0/0` speichert die Oberfläche nur mit ausdrücklicher Bestätigung und warnt danach auf der Seite Server); Klartext-Anmeldung nur mit ausdrücklichem Testschalter und Warnung im Protokoll; VRFY/EXPN geben keine Auskunft über Adressen. |
| A06 Komponenten | Keine fremden Bibliotheken. Zu pflegen ist allein die Go-Version; Sicherheitsupdates von Go erfordern einen Neubau. |
| A07 Authentifizierung | Mindestens 12 Zeichen Passwortlänge; 2 Sekunden Verzögerung je Fehlversuch und Sperre der IP-Adresse nach 10 Fehlversuchen in 10 Minuten (für IMAP, SMTP und Weboberfläche gemeinsam; IPv6-Adressen zählen nach ihrem /64-Netz, verjährte Einträge werden laufend entfernt). Für unbekannte Nutzer wird genau eine Schlüsselableitung gegen einen Platzhalter-Hash gerechnet, derselbe Aufwand wie für ein bekanntes Konto mit falschem Passwort. Nicht ausgeglichen ist der Fall eines bekannten Kontos mit dem richtigen, kurz zuvor schon geprüften Passwort (Zwischenspeicher für Mailprogramme) – er verrät nichts über fremde Konten. **Offen:** Zwei-Faktor-Anmeldung bzw. App-Passwörter. |
| A08 Integrität | Alle Dateien werden atomar geschrieben; der Postfachindex wird beim Start mit den vorhandenen Dateien abgeglichen. |
| A09 Protokollierung | Anmeldungen, Fehlversuche, abgelehnte Relay- und Absenderversuche sowie Zustellungen werden mit IP-Adresse protokolliert. Passwörter, Push-URLs und unbekannte Nutzernamen (häufig vertippte Passwörter) erscheinen nicht im Protokoll. Text, den eine Gegenstelle bestimmt (Antworten fremder Mailserver beim Versand, Fehlertexte von INWX und der Zertifizierungsstelle), wird vor dem Protokollieren und vor dem Ablegen in der Warteschlange entschärft: einzeilig, ohne Steuerzeichen, in der Länge begrenzt. Fremde Adressen aus SMTP-Sitzungen werden in Anführungszeichen mit maskierten Sonderzeichen ausgegeben. Eine mehrzeilige Antwort kann so keine eigenen Protokollzeilen vortäuschen. |
| A10 SSRF | Das Push-Ziel legt jeder Nutzer für sein eigenes Konto selbst fest (nicht nur der Verwalter). Erlaubt ist nur https (http ausschließlich für localhost); eine Einschränkung auf bestimmte Server gibt es nicht, auch Adressen im internen Netz sind möglich. Der Server sendet dorthin bei neuer Mail einen HTTPS-POST, wertet die Antwort nicht aus (nur der Statuscode wird protokolliert, die Adresse nicht) und folgt keinen Weiterleitungen: ein „blinder“ Aufruf, mit dem ein Nutzer Geräte im Netz des Servers ansprechen, aber nichts von ihnen lesen kann. Wer das ausschließen will, vergibt Konten nur an Personen, denen er das zutraut. Die Adressen von Let's Encrypt und INWX sind fest im Programm hinterlegt und nicht einstellbar (nur die Wahl Testmodus/Produktiv). |

## Weboberfläche

| Thema | Maßnahme |
|---|---|
| Erreichbarkeit | Immer über TLS (notfalls selbstsigniert). Anfragen von Adressen außerhalb von `admin_allow` erhalten vor jeder weiteren Verarbeitung eine Fehlerseite (403); maßgeblich ist die Adresse der TCP-Verbindung, Header wie `X-Forwarded-For` werden nicht ausgewertet. Voreinstellung für neue Konfigurationen: Port 8443 auf allen Adressen, zugelassen nur Loopback und private Netze (RFC 1918, IPv6 ULA und link-local). |
| Ersteinrichtung | Solange kein Verwalter existiert, führt jede Anfrage auf `/setup`. Die Einrichtung verlangt einen einmaligen Code (128 Bit Zufall), der nur in der Programmausgabe und in der Datei `setup-code` (0600) steht, nicht im Protokollpuffer der Weboberfläche. Vergleich in konstanter Zeit, Fehlversuche zählen für die IP-Sperre. Mit dem ersten Verwalter wird der Code ungültig, die Datei gelöscht und `/setup` liefert 404. |
| Anmeldung | Gleiche Konten, Passwortregeln und IP-Sperre wie IMAP/SMTP; neutrale Fehlermeldung; neue Sitzungskennung bei jeder Anmeldung. |
| Sitzung | 256 Bit Zufall, nur im Arbeitsspeicher des Servers; Cookie mit `__Host-`-Präfix, `Secure`, `HttpOnly`, `SameSite=Strict`; Ablauf nach 30 Minuten Inaktivität, spätestens nach 8 Stunden; ein Passwortwechsel beendet alle anderen Sitzungen des Kontos. |
| CSRF | Token in jedem Formular (Vergleich in konstanter Zeit), zusätzlich Prüfung von `Origin` und `Sec-Fetch-Site`. |
| Zugriffskontrolle (A01) | Die Verwalter-Rolle wird bei jeder Anfrage neu aus den Kontodaten gelesen. Nutzer ohne diese Rolle erreichen nur ihr eigenes Konto; sie können sich die Rolle nicht selbst geben. Der eigene Passwortwechsel verlangt das aktuelle Passwort und ist von einer gesperrten IP-Adresse aus nicht möglich. Verwalter können sich nicht selbst löschen oder herabstufen. Alle Seiten für Einstellungen, Warteschlange, Protokoll und Neustart sind Verwaltern vorbehalten. |
| Erneute Passwortabfrage | Das eigene Passwort des handelnden Verwalters verlangen: das Speichern von Zertifikats-, Versand- und Servereinstellungen, der Neustart, das Vergeben oder Entziehen der Verwalterrolle, das Setzen des Passworts eines anderen Kontos und das Entfernen eines Kontos. Fehlversuche werden protokolliert und zählen für die IP-Sperre. Eine übernommene Sitzung allein genügt für diese Aktionen nicht – insbesondere lässt sich damit kein zweiter Verwalter schaffen. **Ohne** erneute Passwortabfrage bleibt mit einer Verwalter-Sitzung möglich: gewöhnliche Nutzer anlegen (sie erhalten keine Rechte), Namen und Push-Einstellungen von Nutzern ändern, Aliase und Domänen anlegen und entfernen (damit lässt sich Mail umleiten), DKIM-Schlüssel erzeugen, die Warteschlange bearbeiten, eine Zertifikatsanforderung oder den INWX-Test anstoßen und das Protokoll lesen. |
| Geheimnisse | Smarthost-Passwort, INWX-Passwort und TOTP-Geheimnis sind in der Oberfläche nur schreibbar: sie werden nie in eine Seite ausgegeben, ein leeres Feld behält den gespeicherten Wert. Fehlermeldungen und das Protokoll der Zertifikatsanforderung werden vor der Anzeige von diesen Werten bereinigt. |
| Konfiguration | Die laufende Konfiguration wird nie verändert. Jede Änderung entsteht an einer Kopie, wird vollständig geprüft, atomar mit Rechten 0600 gespeichert und erst nach einem Neustart wirksam. Ein Schutz gegen versehentliches Aussperren greift in genau drei Fällen und lässt sich mit ausdrücklicher Bestätigung übergehen: die Weboberfläche würde abgeschaltet, die eigene Adresse stünde nicht mehr in `admin_allow`, oder `listen_admin` nennt eine andere Adresse als die, über die der Verwalter gerade verbunden ist. Er erkennt nicht, ob der neue Port von einer Firewall gesperrt ist oder ob der Verwalter die neue Adresse erreichen kann. Zertifikatsdateien werden nur gelesen, wenn es gewöhnliche Dateien bis 1 MiB sind; diese Prüfung hält die übrige Oberfläche nicht auf. |
| Neustart | Nur per Formular mit CSRF-Token und Passwort, und nicht, solange eine Zertifikatsanforderung läuft (sonst bräche die Prüfung ab, und TXT-Einträge bei INWX blieben stehen). Das Programm startet sich selbst mit denselben Argumenten neu (`execve`), ohne Shell und ohne zusätzliche Rechte; alle Sitzungen gehen dabei verloren. |
| XSS / Injection (A03) | Kein JavaScript. Alle Ausgaben laufen durch `html/template`; Content-Security-Policy `default-src 'none'` erlaubt nur das eigene Stylesheet. Passwort-Hashes und Push-Token werden nie an den Browser gesendet. Die Protokollseite gibt Zeilen als reinen Text aus. Die Zertifikats- und die Neustart-Seite laden sich über `<meta http-equiv="refresh">` neu, ebenfalls ohne Skript. |
| Weitere Header | `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `Cache-Control: no-store`, HSTS. |
| Protokoll (A09) | Jede Änderung wird mit Verwalter und IP-Adresse protokolliert, ebenso abgewiesene Zugriffe, fehlgeschlagene CSRF-Prüfungen und Passwortbestätigungen, Zugriffe aus nicht zugelassenen Netzen (gedrosselt) und Versuche mit falschem Einrichtungscode. Geheimnisse erscheinen nicht in den Zeilen. Die letzten 500 Zeilen sind für Verwalter in der Oberfläche einsehbar. |

**Offen:** Zwei-Faktor-Anmeldung für Verwalter. Die Oberfläche ist deshalb auf private
Netze begrenzt und sollte nicht aus dem Internet erreichbar gemacht werden (kein
Port-Forwarding für 8443; von unterwegs per VPN).

**Offen:** Die Weboberfläche darf nicht hinter einen Reverse-Proxy gestellt werden.
`admin_allow` und die IP-Sperre richten sich nach der Adresse der TCP-Verbindung; hinter
einem Proxy wäre das für alle Besucher die Adresse des Proxys – die Netzbegrenzung wäre
wirkungslos, und zehn Fehlversuche irgendeines Besuchers sperrten alle aus.

## Zertifikate (Let's Encrypt)

| Thema | Maßnahme |
|---|---|
| Ablauf | Die Anforderung läuft im Hintergrund, nie innerhalb einer Web-Anfrage, und immer nur einmal gleichzeitig. Verlängerung automatisch bei weniger als 30 Tagen Restlaufzeit (Prüfung zweimal täglich). Maßgeblich ist das Zertifikat, das in Gebrauch ist: ein vorhandenes Produktivzertifikat wird in der Produktivumgebung verlängert, auch wenn in den Einstellungen der Testmodus angekreuzt ist. |
| Prüfung über Port 443 (TLS-ALPN-01, RFC 8737) | Ein eigener kleiner Server (`alpn.go`) öffnet Port 443 erst, wenn alle Antworten bereitliegen, und schließt ihn, sobald alle Namen geprüft sind – auch bei Fehler, Abbruch und Zeitüberschreitung, spätestens nach 10 Minuten. Er antwortet nur auf eine TLS-Anfrage, die ausschließlich das Protokoll `acme-tls/1` und genau einen gerade zu prüfenden Namen nennt; alles andere endet ohne Zertifikat, Text oder Weiterleitung. Nutzdaten werden nie gelesen oder gesendet. Eine Verbindung darf höchstens 5 Sekunden dauern, höchstens 512 sind gleichzeitig offen; darüber weicht die älteste, damit stille Verbindungen die Prüfung nicht aussperren. Die Antwort ist an den eigenen Kontoschlüssel gebunden und nützt Fremden nichts. |
| Eigener Dienst auf Port 443 | Lauscht die Weboberfläche selbst auf dieser Adresse, beantwortet sie die Prüfung mit (nur während einer laufenden Anforderung); ihre übrigen Verbindungen und die Zugangsprüfung bleiben unberührt. Sie ist dann aber durch die Portweiterleitung aus dem Internet ansprechbar, geschützt nur durch `admin_allow` und die Anmeldung, und ihr selbstsigniertes Zertifikat nennt interne Adressen des Rechners. Die Oberfläche warnt davor; empfohlen ist ein anderer Port. |
| INWX-Anmeldung | Je Lauf (und je Verbindungstest) genau eine Anmeldung bei INWX, die am Ende auf jedem Weg wieder abgemeldet wird; bei Zwei-Faktor-Konten wird so nur eine TAN verbraucht. Meldet INWX mitten im Lauf eine abgelaufene Sitzung, wird einmal neu angemeldet. |
| DNS-Verteilung | Vor der Prüfung durch Let's Encrypt fragt der Server die Nameserver der Zone direkt (höchstens etwa 3 Minuten). Ein von hier nicht erreichbarer Nameserver hält nicht auf, solange ein anderer den Eintrag bestätigt und keiner ohne ihn antwortet. Lässt sich die Verteilung gar nicht bestätigen (DNS im lokalen Netz umgeleitet oder gesperrt), steht eine Warnung im Protokoll des Laufs, der Server wartet 30 Sekunden und fährt fort; über das Zertifikat entscheidet die Prüfung der Zertifizierungsstelle. |
| Ablage | Schlüssel und Zertifikat unter `data/tls/` mit Rechten 0600 (Verzeichnis 0700), atomar geschrieben, erst der Schlüssel, dann das Zertifikat. Ein erhaltenes Zertifikat wird nur gespeichert, wenn es zum Schlüssel passt, alle bestellten Namen abdeckt und gültig ist; eine ungewöhnlich geordnete Kette führt nur zu einer Warnung. Endet der Prozess zwischen dem Schreiben von Schlüssel und Zertifikat, passen beide nicht zusammen: ein solches Paar wird nie ausgeliefert und bei der nächsten Prüfung (eine Minute nach dem Start, dann zweimal täglich) durch eine neue Ausstellung ersetzt. |
| Trennung | Testzertifikate (Staging) liegen in eigenen Dateien und haben ein eigenes Konto bei Let's Encrypt. Die Maildienste erhalten ausschließlich das Zertifikat der gewählten Betriebsart, nie ein Testzertifikat oder das selbstsignierte, und auch dieses nur, wenn es die oben beschriebene Prüfung gegen die Vertrauensanker des Systems besteht. Ein im Betrieb abgelaufenes Zertifikat wird Mailprogrammen nicht weiter ausgeliefert (der Verbindungsaufbau scheitert). |
| Zugangsdaten | Die INWX-Zugangsdaten stehen im Klartext in `mailheim.json` (0600). Das ist für die unbeaufsichtigte Verlängerung nötig. Die Prüfung über Port 443 braucht keine Zugangsdaten. |

## Anmeldeschutz (alle Dienste)

Gemeinsam für IMAP, SMTP-Submission und die Weboberfläche – ein Angreifer
kann nicht durch Wechsel des Dienstes weiterraten.

| Maßnahme | Stand |
|---|---|
| Je Adresse | 10 Fehlversuche in 10 Minuten (IPv6 je /64) sperren die Adresse. Stufen binnen 24 Stunden: 10 Minuten, 1 Stunde, 6 Stunden, 24 Stunden. Nach jedem Fehlversuch 2 Sekunden Pause. |
| Keine parallelen Versuche | Anmeldeprüfungen derselben Adresse laufen nacheinander. Vorher konnte ein Angreifer über viele gleichzeitige Verbindungen mehr Passwörter prüfen lassen, bevor die Sperre griff; jetzt sind es genau 10 (Test `TestBruteForceParallel`). (Befund aus dem Pentest vom Dezember 2026.) |
| Je Konto | 20 Fehlversuche in einer Stunde aus beliebigen Adressen sperren das Konto für fremde Adressen (Stufen wie oben). Ausgenommen sind Adressen, von denen sich das Konto in den letzten 30 Tagen angemeldet hat, und das eigene Netz. Bekannte Geräte und das Heimnetz bleiben so erreichbar. Ein Gerät mit neuer Adresse, etwa ein Telefon im Mobilfunknetz, kann ein Angreifer damit aber zeitweise aussperren. Die Antwort ist dieselbe wie bei falschem Passwort, damit sich nicht ablesen lässt, welche Konten existieren. Erfundene Namen erzeugen keine Kontosperre. |
| Gesperrt | Bei gesperrter Adresse wird das Passwort nicht geprüft, auch ein richtiges nicht. IMAP antwortet mit NO, SMTP mit 535, die Weboberfläche mit 429. |
| Kontennamen | Unbekannte Konten kosten dieselbe Rechenzeit wie bekannte (Platzhalter-Hash), die Antworten sind gleich. |
| Übersicht | Gesperrte Adressen und Konten mit zuletzt versuchtem Nutzer; Entsperren per Knopf (nur Verwalter). |
| Grenzen | Zähler und die Liste bekannter Adressen liegen im Arbeitsspeicher; ein Neustart setzt sie zurück. |

## SMTP-Smuggling

Als Ende von DATA gilt nur `<CR><LF>.<CR><LF>`: die Zeile „.“ zählt nur nach einer Zeile,
die mit CRLF endete. Bis Dezember 2026 beendete auch `\n.\r\n` (Punkt nach nacktem LF) die
Nachricht; die Mail wurde zwar mit 550 abgelehnt, die danach eingeschleusten Befehle aber
ausgeführt – damit ließ sich in derselben Sitzung eine zweite, gefälschte Nachricht
einschleusen (gefunden mit `mailheim-pentest.py`, Test 8). Jetzt bleiben solche Zeilen
Nachrichtentext. Nachrichten mit nackten CR oder LF lehnt mailheim ganz ab (RFC 5321, 2.3.8),
damit auch nachgelagerte Server sie nicht anders deuten können. Geprüft mit Go-Tests
(fünf Varianten, auch an Puffergrenzen) und gegen den laufenden Server.

## Verbindungen und Zeitgrenzen (gegen Slowloris und das Belegen von Plätzen)

| Dienst | Grenze |
|---|---|
| Alle | Höchstens 30 gleichzeitige Verbindungen je Anschluss (IPv6 je /64-Netz gezählt, sonst ließe sich die Grenze mit beliebig vielen Adressen aus dem eigenen Netz umgehen), insgesamt 500 je Dienst. TLS-Aufbau höchstens 15 Sekunden (vorher 60). |
| SMTP | Je Befehl 5 Minuten (RFC 5321). Submission ohne Anmeldung höchstens 60 Sekunden ab Verbindungsaufbau, Port 25 bis zum ersten MAIL FROM höchstens 2 Minuten (beides durch NOOP o. Ä. nicht verlängerbar), jede Sitzung höchstens 30 Minuten. Mehr als 20 Befehle ohne Fortschritt (NOOP, RSET, HELP, VRFY, EHLO) beenden die Sitzung. Höchstens 8 gleichzeitige DATA-Übertragungen ohne Anmeldung (2 je Adresse), 4 für Angemeldete. Während DATA höchstens 45 Sekunden ohne neue Daten, danach im Mittel mindestens 2 KiB je Sekunde, insgesamt höchstens 10 Minuten. Frühstarter werden abgewiesen. |
| IMAP | Vor der Anmeldung höchstens 60 Sekunden ab Verbindungsaufbau, durch NOOP o. Ä. nicht verlängerbar, je Befehl 30 Sekunden (vorher 30 Minuten ohne jede Eingabe). Angemeldet 30 Minuten Leerlauf (RFC 9051). |
| Weboberfläche | Kopfzeilen 10 Sekunden, Anfrage 30, Antwort 60, Leerlauf 120 Sekunden; nur aus den zugelassenen Netzen erreichbar. |

## Code-Sicherheitsprüfung (Dezember 2026)

Alle Quelldateien wurden KI-gestützt (Claude) Zeile für Zeile auf Schwachstellen durchgesehen (Einordnung nach OWASP
Top 10 und BSI). Automatische Werkzeuge (govulncheck, gosec, staticcheck) ließen sich in
der Prüfumgebung nicht installieren; maschinell lief dort nur `go vet`. `govulncheck` lief
am 25.12.2026 nachträglich gegen ein installiertes Programm (Fassung vor der Veröffentlichung), ohne Treffer, für diese Fassung noch nicht. Die Nummern C2 und C3
fehlen, weil sie einen Programmteil betrafen, den diese Fassung nicht mehr enthält. Behoben:

| Nr. | Befund | Behebung | Test |
|---|---|---|---|
| C1 (mittel) | Über Port 25 konnten Fremde ohne Anmeldung viele große Nachrichten gleichzeitig übertragen; jede hält bis zu `max_message_mb` im Speicher (bis 30 Verbindungen je Adresse). | Höchstens 8 gleichzeitige DATA-Übertragungen ohne Anmeldung, 2 je Adresse (IPv6 je /64), eigener Vorrat von 4 für angemeldete Nutzer; sonst `452 4.3.1`. Zusätzlich `MemoryMax=2G` in der systemd-Unit. | `TestDataGateLimits`, `TestSMTPDataGateReply`, live gegen den Testserver |
| C4 (niedrig) | IMAP-Schlüsselwörter durften beliebige Zeichen enthalten (CR, `{5}`, `]`, Nicht-ASCII, leer) und gingen so in FETCH-Antworten an andere Clients desselben Postfachs. | Nur Atom-Zeichen nach RFC 3501. | `TestIMAPKeywordValidation` |
| C5 (niedrig) | Ein unbekannter Befehl `BDAT` setzte den Zähler für Befehle ohne Fortschritt zurück. | Nur eine angenommene Nachricht zählt als Fortschritt. | `TestSMTPIdleNotResetByBDAT` |
| C6 (niedrig) | Passwortbestätigungen in der Weboberfläche liefen gleichzeitig: mit einer übernommenen Sitzung ließen sich bis zur Sperre mehr Passwörter raten. | Wie bei der Anmeldung nacheinander je Adresse. | kein eigener Test; `test/web.py` läuft weiter ohne Fehler |
| C7 (niedrig) | `install.sh` folgte beim `chmod` der Konfiguration einem symbolischen Link im Datenverzeichnis des Dienstnutzers. | Links werden übergangen. | kein Test (nur Syntaxprüfung `bash -n`) |

Eine letzte Durchsicht am 28.12.2026, ebenfalls KI-gestützt (Claude), fand diese weiteren Punkte. Behoben:

| Nr. | Befund | Behebung | Test |
|---|---|---|---|
| D1 (hoch) | Eine einzige Mail mit sehr langer Feldliste in der DKIM-Signatur belegte einen Prozessorkern für lange Zeit. Einen gültigen Schlüssel brauchte der Absender nicht. | Höchstens 200 Feldnamen, Aufwand nur noch linear; RSA-Schlüssel höchstens 8192 Bit. | `TestReviewDKIMCost`, `TestReviewDKIMKeyTooLong` |
| D2 (hoch) | Die Grenze von 1000 MIME-Teilen galt je Ebene. Verschachtelt brauchte eine Mail ein Vielfaches ihrer Größe an Speicher, bis zum Abbruch des Dienstes. | Höchstens 1000 Teile je Nachricht. | `TestReviewMIMEParts` |
| D3 (hoch, nur örtlich) | `install.sh` startete Python so, dass eine von einem anderen Nutzer in `/tmp` abgelegte Datei mit root-Rechten lief. | Python läuft überall mit `-I`. | von Hand nachgestellt |
| D4 (mittel) | `install.sh` übernahm auch eine vorgetäuschte „alte Installation“ anderer Nutzer und beendete deren angebliche Prozesse. | Von selbst nur noch, was root oder dem Aufrufer von sudo gehört; keine symbolischen Links in den Daten. | von Hand nachgestellt |
| D5 (mittel) | Vier Adressen konnten alle Plätze für DATA belegen, ohne etwas zu senden. | Fristen und Mindesttempo während DATA. | `TestReviewDATAStall` |
| D6 (mittel) | Ein absichtlich kaputtes From umging die Ablehnung nach DMARC. | Ohne genau eine lesbare Absenderadresse gilt nichts als bestätigt, die Mail kommt in „Junk“. | `TestReviewDMARCBadFrom` |
| D7 (mittel) | Die Greylisting-Tabelle wuchs über ihre Grenze. | Voll heißt voll. | `TestReviewGreylistFull` |
| D8 (mittel) | IMAP zählte vor der Anmeldung nur Literale, nicht die Zeilen. | Beides zählt. | `TestReviewIMAPPreAuthMemory` |

Bekannt und noch offen: Angemeldete Nutzer können im sichtbaren From eine andere Adresse angeben
als die eigene; Nutzer dürfen als Push-Ziel auch Dienste auf demselben Rechner eintragen; ein
Passwortwechsel über die Kommandozeile beendet offene Sitzungen der Weboberfläche nicht; die
Weboberfläche begrenzt die Zahl der Verbindungen nicht; es gibt keine Prüfung auf freien
Speicherplatz. Auch mit D5 können viele Adressen zugleich den Empfang verlangsamen.

Nach der lokalen Prüfung auf einem Raspberry Pi (`test/mailheim-local-audit.sh`) kamen hinzu: weitere
Einschränkungen der systemd-Unit (`ProtectClock`, `ProtectKernelLogs`, `ProtectHostname`,
`ProtectProc=invisible`, `RestrictSUIDSGID`, `RestrictRealtime`; Bewertung von
`systemd-analyze security` 1,7 statt 2,4) und ein Hinweis von `install.sh`, wenn die Weboberfläche noch aus allen privaten
Netzen erreichbar ist (dann auch von jedem Prozess auf dem Rechner).

Die Tests zu C4 und C5 schlagen mit der vorigen Fassung fehl und laufen mit der
neuen durch. Bewusst nicht geändert: Catch-all-Inhaber
dürfen als nicht vergebene Adressen ihrer Domäne senden; Push-Ziele sind frei wählbare
https-Adressen (blinde Anfrage mit festem Inhalt, gültiges Zertifikat nötig); ohne
Smarthost wird direkt nur opportunistisch verschlüsselt (kein MTA-STS/DANE); angemeldete
Nutzer können mit teuren Suchen Rechenzeit verbrauchen; das SASL-Feld `authzid` wird
ignoriert, angemeldet wird stets der geprüfte Nutzer.

## Spamschutz

| Thema | Stand |
|---|---|
| Fälschungsschutz | SPF (RFC 7208, mit Grenze von 10 DNS-Abfragen und 2 leeren Antworten), DKIM-Prüfung (RFC 6376; rsa-sha256 ab 1024 Bit und ed25519-sha256; rsa-sha1 gilt nach RFC 8301 als ungültig), DMARC (RFC 7489, relaxed/strict, Rückfall auf die Organisationsdomäne). Kopfzeilen `X-Mailheim-Spam*` und `Authentication-Results` mit dem eigenen Hostnamen werden bei Eingang entfernt, damit sich niemand selbst als geprüft ausweisen kann. |
| Datenschutz | Die Sperrlisten erfahren die IP-Adresse einliefernder Server (keine Inhalte, keine Adressen der Nutzer). Der lernende Filter speichert nur 64-Bit-Prüfsummen von Wörtern und Adressen, keine Texte. |
| Falsch positiv | Ablehnen nur ab 12 Punkten oder bei DMARC p=reject ohne Bestätigung; der Absender erfährt davon. Alles darunter landet in „Junk“, nichts wird stillschweigend verworfen. Der Filter lernt nie aus seinen eigenen Entscheidungen (keine Selbstverstärkung). |
| Verfügbarkeit | Alle DNS-Abfragen mit Zeitgrenze (8 s für die Verbindung, 10 s für den Inhalt); Sperrlisten parallel. Greylisting-Tabelle höchstens 200 000 Einträge, Lernspeicher höchstens 400 000 Merkmale. Je Lernlauf höchstens 5000 gelesene Nachrichten. |
| Geprüft | Go-Tests mit nachgebildetem DNS (SPF-Fälle inkl. Makros, include, redirect, mx, ip6; DKIM gültig, verändert, falscher oder fehlender Schlüssel; DMARC; Greylisting samt Neustart; Lernen aus Junk und Zurückholen; Frühstarter; Junk-Zustellung über SMTP), Fuzzing der Inhaltsprüfung. **Nicht gegen echtes DNS geprüft** (die Testumgebung hat keinen Netzzugang). |

## Geprüft

Stand: Dezember 2026. Alle Prüfungen lassen sich mit `go test -race ./...` und den Skripten
in `test/` wiederholen.

- `go test -race ./...`: 128 Tests und 1 Fuzz-Ziel (nur mit den Startwerten), alle bestanden, kein Befund des Race-Detectors. Darin:
  ACME-Client gegen eine nachgebaute Zertifizierungsstelle, INWX-Anbindung gegen eine
  nachgebaute Schnittstelle (auch beide zusammen und über die Zertifikatsverwaltung),
  Prüfung über Port 443 (`alpn_test.go`: Ausstellung und Verlängerung ohne INWX, mehrere
  Namen, belegter und nicht erreichbarer Port, Abbruch, Zeitlimit, viele stille
  Verbindungen, Mitnutzung der Weboberfläche, unveränderte INWX-Einrichtungen),
  Zertifikatsprüfung für die Maildienste, TLS-Vorgaben (schwache Parameter werden
  abgelehnt), alle Routen der Weboberfläche gegen ihre Schutzhüllen (Sitzung, Rolle,
  CSRF, Herkunft, Netz), Ersteinrichtung, Geheimnisse in Seiten und Protokoll,
  Warteschlange unter gleichzeitigen Zugriffen sowie je ein Test zu jedem Befund der
  zweiten Durchsicht (`TestFixed…`)
- Ende-zu-Ende-Test (`test/e2e.py`, 61 Prüfungen, alle bestanden) inklusive der
  Ablehnungsfälle; die DKIM-Signatur wird darin mit dkimpy gegengeprüft
- `test/fuzz.py`: 4 000 fehlerhafte IMAP-Kommandos und 300 fehlerhafte SMTP-Sitzungen ohne
  Absturz, danach Anmeldesperre nach zehn Fehlversuchen
- Weboberfläche (`test/web.py`, 271 Prüfungen gegen den Race-Build, alle bestanden): Anmeldung,
  CSRF, Rechte je Rolle auf allen Seiten und Aktionen, Maskierung von Eingaben, Sitzungsende;
  jedes Einstellungsformular mit ungültigen Eingaben (Datei bleibt unverändert), erneuter
  Passwortabfrage und gültigem Speichern (Rechte 0600, Neustart-Hinweis); erneute
  Passwortabfrage bei Verwalterrolle, fremdem Passwort und Entfernen; doppelte, belegte und
  nicht vorhandene Lauschadressen; öffentliche Netze in `admin_allow`; Sperre nach
  Fehlversuchen auch für den Passwortwechsel; Geheimnisse in keiner Seite und in keinem
  Protokoll; Aussperrschutz; Warteschlange; Neustart mit geänderter Adresse;
  Ersteinrichtung in einem leeren Verzeichnis; `admin_allow`; Start mit nicht
  vertrauenswürdigen Zertifikatsdateien (Maildienste aus, Grund angezeigt); Start mit
  belegter Adresse der Weboberfläche
- Oberfläche in Chromium bedient (`test/shots.py`, 85 Prüfungen, in der Vorfassung alle bestanden):
  Anmeldung, Speichern von Einstellungen, die neuen Passwortfelder, Ersteinrichtung und
  Neustart mit den Headern eines echten Browsers; die Seiten in 1100 px und 390 px Breite
  gesichtet

In den Python-Tests gilt das selbstsignierte Testzertifikat nur deshalb als
vertrauenswürdig, weil der Server dort mit `SSL_CERT_FILE` auf genau diese Datei gestartet
wird.

Für diese Fassung im Dezember 2026 wiederholt: die Go-Tests, `test/web.py` und
`test/fuzz.py`. `test/e2e.py` und `test/mailheim-pentest.py` (gegen einen lokalen
Testserver, ohne den Smuggling-Teil, noch vor den Korrekturen D1 bis D8) liefen auf früheren Fassungen; seit dem
letzten Lauf von `test/e2e.py` kam nur die Prüfung
über Port 443 hinzu, der Code für Empfang, Versand und IMAP ist unverändert. `test/shots.py` wurde nicht wiederholt, weil in der Prüfumgebung kein
Chromium lief; die Zahl oben stammt von der Vorfassung. `govulncheck` ist für
diese Fassung nicht gelaufen, weil die Schwachstellendatenbank von dort nicht erreichbar war. Wie du
den Scan selbst ausführst, steht in der [README](README.md#schwachstellen-scan-selbst-ausführen).

Nicht systematisch geprüft: reale Mailprogramme und iPhones, Zustellung an große
Anbieter, Direktversand per MX-Auflösung (im Test lief der Versand über einen
Smarthost), Verhalten unter Last. In den Tests wird
nur über 127.0.0.1 geprüft. Eine Vorfassung läuft auf einem Raspberry Pi unter systemd im
Alltag und wurde dort mit `mailheim-pentest.py` und `mailheim-local-audit.sh` geprüft.
**Kein automatischer Test spricht mit dem echten Let's Encrypt oder dem echten INWX:** Zertifizierungsstelle und INWX-Schnittstelle sind in den Go-Tests nach der
jeweiligen Dokumentation nachgebaut, in den Python-Tests sind beide nicht erreichbar.
Abweichungen der echten Dienste vom Nachbau – etwa der Code, mit dem INWX eine
abgelaufene Sitzung meldet (angenommen: 2200) – zeigen sich erst im Betrieb; deshalb zuerst
den Testmodus benutzen (bei INWX auch den Verbindungstest). Die Abfrage der Nameserver (`waitForTXT`)
lief nur gegen nachgebildete Antworten, nie gegen echtes DNS.

## Zweite Durchsicht (November 2026)

Eine zweite, ebenfalls KI-gestützte Durchsicht des Codes – getrennt von dem Lauf, der ihn
geschrieben hat, aber keine Prüfung durch unabhängige Dritte – hat die folgenden Mängel gefunden; sie sind in
dieser Fassung behoben und je durch einen Test belegt (`TestFixed…` in
`integration_test.go`, dazu `test/web.py`).

- **H1** Eigene Zertifikatsdateien wurden für die Maildienste angenommen, auch wenn sie selbstsigniert, abgelaufen oder Testzertifikate waren. Jetzt Prüfung gegen die Vertrauensanker des Systems, beim Speichern und beim Start; ebenso für das Zertifikat von Let's Encrypt.
- **M1** Mit einer übernommenen Verwalter-Sitzung ließ sich ohne Passwort ein zweiter Verwalter schaffen oder ein fremdes Passwort setzen. Jetzt Passwortabfrage bei Verwalterrolle, fremdem Passwort und Entfernen eines Kontos.
- **M2** Eine gespeicherte Konfiguration konnte den Server beim nächsten Start beenden (doppelte oder nicht belegbare Adresse). Jetzt Prüfung auf doppelte Adressen, probeweises Belegen beim Speichern, und die Weboberfläche beendet den Server nicht mehr, wenn ihre Adresse belegt ist.
- **M3** Bei Zwei-Faktor-Konten meldete sich jeder Schritt neu bei INWX an; Reservierungen von TAN-Fenstern liefen voraus, das Aufräumen der DNS-Einträge überschritt seine Frist. Jetzt eine Anmeldung je Lauf, Rücknahme nicht benutzter Reservierungen.
- **M4** Ein einzelner nicht erreichbarer Nameserver oder umgeleitetes DNS im lokalen Netz ließ die Ausstellung scheitern. Jetzt toleriert bzw. Fortsetzung mit Warnung.
- **M5** Mehrzeilige Antworten fremder Mailserver konnten gefälschte Zeilen ins Protokoll schreiben. Jetzt wird fremder Text entschärft.
- **N1** Pfade zu Zertifikatsdateien konnten auf Pipes oder Gerätedateien zeigen und die Oberfläche blockieren. Jetzt nur gewöhnliche Dateien bis 1 MiB, Prüfung außerhalb der Sperre.
- **N2** Unbekannte Konten kosteten bei der Anmeldung doppelt so viel Rechenzeit wie bekannte. Jetzt gleicher Aufwand.
- **N4** Der Passwortwechsel beachtete die IP-Sperre nicht. Jetzt wird sie zuerst geprüft.
- **N5** Nach einem Abbruch zwischen Schlüssel- und Zertifikatsdatei blieben die Maildienste dauerhaft aus. Jetzt gilt das Paar als fällig und wird neu ausgestellt.
- **N6** Ein angekreuzter Testmodus verhinderte die Verlängerung des Produktivzertifikats. Jetzt entscheidet das Zertifikat in Gebrauch.
- **N7** Ein Neustart während einer Zertifikatsanforderung übersprang das Aufräumen bei INWX. Jetzt wird er solange abgelehnt.
- **N8** `admin_allow` ließ sich ohne Rückfrage für das ganze Internet öffnen. Jetzt nur mit Bestätigung, mit Warnung.
- **N10** Die IP-Sperre zählte IPv6-Adressen einzeln und räumte alte Einträge nicht ab. Jetzt /64-Netze und laufendes Aufräumen.
- **N11** Die formale Kettenprüfung konnte gültige Zertifikate ablehnen. Jetzt nur noch Warnung; Schlüssel, Namen und Gültigkeit bleiben harte Fehler.
- **N3, N9** Kein Fehler im Programm, aber falsche Aussagen in diesem Dokument (Push-Ziele, Reichweite des Aussperrschutzes); berichtigt.

## Bekannte Einschränkungen

- Die IP-Sperre trifft alle Nutzer hinter derselben Adresse (z. B. im selben WLAN).
- Ohne Kontingente kann eingehende Mail die Platte füllen.
- Das Smarthost-Passwort und die INWX-Zugangsdaten stehen im Klartext in `mailheim.json`
  (die Weboberfläche schreibt die Datei mit Rechten 0600). Wer die Datei oder eine
  Sicherung davon lesen kann, kann über INWX die DNS-Einträge der Domäne ändern.
- Wer das Passwort eines Verwalters kennt und die Oberfläche erreicht, kann den Server
  vollständig umkonfigurieren (z. B. den Versand über einen fremden Smarthost leiten).
  Es gibt keinen zweiten Faktor.
- Das selbstsignierte Zertifikat der Ersteinrichtung kann der Browser nicht prüfen. Wer
  in diesem Moment im selben Netz Verbindungen umleiten kann, könnte Einrichtungscode
  und Passwort mitlesen. Die Ersteinrichtung daher im eigenen Netz vornehmen.
- Einstellungen wirken erst nach einem Neustart; dieser unterbricht laufende
  Verbindungen. Läuft gerade eine Zustellung aus der Warteschlange, wartet der Neustart
  höchstens fünf Sekunden; die Nachricht kann danach ein zweites Mal zugestellt werden.
- Sitzungen und die Zähler der IP-Sperre liegen im Arbeitsspeicher und gehen beim
  Neustart verloren. Gesperrte Adressen lassen sich auf der Übersicht entsperren.
- Ein Maildienst, dessen Adresse nicht belegt werden kann, bleibt aus, ohne dass der
  Server abbricht; sichtbar ist das nur in der Übersicht und im Protokoll. Kann die
  Weboberfläche ihre Adresse nicht belegen, läuft der Server ohne sie weiter; das steht
  nur im Protokoll (`journalctl -u mailheim`), behoben wird es in `mailheim.json`.
- Die Prüfung über Port 443 kennt keine Namen mit Platzhalter und braucht Port 443 bei jeder
  Verlängerung. Ist er dann von außen nicht erreichbar, scheitert sie; ab 30 Tagen vor dem
  Ablauf wird zweimal täglich neu versucht.
- Ein `_acme-challenge`-Name, der per CNAME auf eine andere Zone verweist, wird nicht
  unterstützt: der TXT-Eintrag wird immer unter dem Namen selbst in der INWX-Zone angelegt.
- Domänen mit Umlauten (IDN) werden nicht unterstützt, auch nicht in Punycode-Schreibweise
  geprüft; das gilt für Maildomänen wie für Namen im Zertifikat.
- Ein Zertifikat, das den Hostnamen des Servers nicht enthält, gilt als nicht verwendbar:
  die Maildienste bleiben dann aus, auch wenn es andere Namen abdeckt.
- Läuft das Zertifikat im Betrieb ab, scheitern neue TLS-Verbindungen der Mailprogramme;
  STARTTLS-Dienste und Port 25 nehmen weiter Verbindungen an, bieten aber kein
  funktionierendes TLS mehr.
- Schlägt die automatische Verlängerung dauerhaft fehl, läuft das Zertifikat ab; eine
  Benachrichtigung (z. B. per Mail oder Push) gibt es dafür nicht, nur den Hinweis in
  der Oberfläche.
- Der Zeitstempel einer Zertifikatsanforderung und ihr Protokoll gehen beim Neustart verloren.
- Push-Benachrichtigungen mit Detailstufe `full` oder `sender` geben Metadaten an den ntfy-Server.
