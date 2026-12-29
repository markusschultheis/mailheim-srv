# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Prüft die Weboberfläche. Aufruf aus dem Testverzeichnis, nachdem der Server mit dem
# Testbestand läuft (siehe setup.sh web): python3 web.py /pfad/zu/mailheim
import urllib.request, urllib.parse, ssl, http.cookiejar, re, sys, json, os, stat, time, subprocess, socket, smtplib, imaplib
G = sys.argv[1] if len(sys.argv) > 1 else '/tmp/mailheim-merged'
ctx = ssl.create_default_context(cafile='cert.pem'); PW = 'korrekt-pferd-batterie'
noverify = ssl.create_default_context(); noverify.check_hostname = False; noverify.verify_mode = ssl.CERT_NONE
fails = []; count = [0]
def check(n, c, i=''):
    count[0] += 1
    print(('OK   ' if c else 'FAIL ') + n, i if not c else '')
    if not c: fails.append(n)
class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
def client(base='https://localhost:2843', sslctx=ctx):
    jar = http.cookiejar.CookieJar()
    o = urllib.request.build_opener(urllib.request.HTTPSHandler(context=sslctx), urllib.request.HTTPCookieProcessor(jar), NoRedir)
    def req(path, data=None, headers={}):
        r = urllib.request.Request(base + path, data=urllib.parse.urlencode(data).encode() if data is not None else None, headers=headers)
        try: resp = o.open(r, timeout=40)
        except urllib.error.HTTPError as e: resp = e
        return resp.status, resp.headers, resp.read().decode()
    return req, jar
def csrf(html): return re.search(r'name="csrf" value="([0-9a-f]{64})"', html).group(1)
def cfgfile(p='mailheim.json'): return open(p, 'rb').read()
def cfg(p='mailheim.json'): return json.loads(cfgfile(p))
def mode(p): return stat.S_IMODE(os.stat(p).st_mode)
def flash(b):
    m = re.search(r'<p class="flash[^"]*" role="status">(.*?)</p>', b, re.S); return m.group(1) if m else ''
def wait_port(port, up=True, t=15):
    end = time.time() + t
    while time.time() < end:
        try: socket.create_connection(('127.0.0.1', port), timeout=1).close(); ok = True
        except OSError: ok = False
        if ok == up: return True
        time.sleep(0.2)
    return False
MENU = ['/', '/users', '/aliases', '/domains', '/tls', '/outbound', '/spam', '/server', '/log']
SECHDR = lambda h: "default-src 'none'; style-src 'self'" in (h['Content-Security-Policy'] or '') and h['X-Frame-Options'] == 'DENY' and h['X-Content-Type-Options'] == 'nosniff' and 'max-age' in (h['Strict-Transport-Security'] or '') and h['Cache-Control'] == 'no-store' and h['Referrer-Policy'] == 'same-origin'
pages = {}   # alle abgerufenen Seiten, am Ende auf <script und Geheimnisse geprüft
def keep(name, b): pages[name + '#' + str(len(pages))] = b; return b

print('--- A: Anmeldung, Rechte, Nutzer/Aliase/Domänen ---')
req, jar = client()
s, h, b = req('/'); check('ohne Anmeldung: Weiterleitung auf /login', s == 303 and h['Location'] == '/login')
s, h, b = req('/domains/add', {'domain': 'x.test'}); check('ohne Anmeldung: POST abgelehnt', s == 403)
for p in MENU[1:]:
    s, h, b = req(p); check('ohne Anmeldung: ' + p + ' → /login', s == 303 and h['Location'] == '/login', s)
s, h, b = req('/setup'); check('/setup: 404, weil ein Verwalter existiert', s == 404)
s, h, b = req('/setup', {'code': '0' * 32, 'hostname': 'mail.x.test', 'domain': 'x.test', 'local': 'boss', 'password': PW, 'password2': PW}); check('/setup POST: 404, weil ein Verwalter existiert', s == 404 and 'boss@x.test' not in open('data/accounts.json').read())
check('keine setup-code-Datei, wenn ein Verwalter existiert', not os.path.exists('data/setup-code'))
s, h, b = req('/login'); keep('login', b)
check('Sicherheits-Header (Anmeldeseite)', SECHDR(h), dict(h))
s, h, b = req('/login', {'user': 'chef@example.test', 'password': 'falsch-falsch-1'}); check('falsches Passwort: 401, neutrale Meldung', s == 401 and 'Adresse oder Passwort ist falsch' in b)
s, h, b = req('/login', {'user': 'chef@example.test', 'password': PW}, {'Origin': 'https://evil.example'}); check('Login von fremder Herkunft abgelehnt', s == 403)
s, h, b = req('/login', {'user': 'chef@example.test', 'password': PW}); ck = h['Set-Cookie']
check('Anmeldung + Cookie-Attribute', s == 303 and ck.startswith('__Host-mailheim=') and 'HttpOnly' in ck and 'Secure' in ck and 'SameSite=Strict' in ck and 'Path=/' in ck, ck)
titles = {'/spam': 'Spamschutz', '/': 'Übersicht', '/users': 'Nutzer', '/aliases': 'Aliase', '/domains': 'Domänen', '/tls': 'Zertifikat', '/outbound': 'Versand', '/server': 'Server', '/log': 'Protokoll'}
for p in MENU:
    s, h, b = req(p); keep(p, b)
    cur = re.findall(r'<a href="([^"]+)" aria-current="page">', b)
    check('Verwalter: Seite ' + p + ' mit Menü, aktiver Punkt markiert, Sicherheits-Header', s == 200 and '<h1>' + titles[p] + '</h1>' in b and cur == [p] and b.count('<li><a href=') == 9 and SECHDR(h), (s, cur))
s, h, b = req('/'); t = csrf(b)
# „Offene Schritte“ erscheinen nur bei Anlass (z. B. Zertifikat läuft binnen 30 Tagen ab) und sind hier nicht gefordert.
check('Übersicht: Dienste, Zertifikat, Bestand', all(x in b for x in ['SMTP-Empfang', '127.0.0.1:2993', 'läuft', 'eigene Zertifikatsdateien', 'Gültig bis', 'Warteschlange']) and 'Kein DKIM' not in b)
check('Übersicht: kein Neustart-Hinweis ohne Änderungen', 'nach einem Neustart wirksam' not in b)
s, h, b = req('/static/icon.svg'); check('Symbol', s == 200 and h['Content-Type'] == 'image/svg+xml' and h['X-Content-Type-Options'] == 'nosniff' and '<script' not in b)
s, h, b = req('/static/style.css'); check('Stylesheet', s == 200 and h['Content-Type'].startswith('text/css') and 'nav ul' in b)
s, h, b = req('/users'); check('Nutzerliste', 'alice@example.test' in b and 'Nutzer anlegen' in b and 'pbkdf2' not in b)
s, h, b = req('/domains/add', {'domain': 'zwei.test'}); check('POST ohne CSRF-Token abgelehnt', s == 403)
s, h, b = req('/domains/add', {'domain': 'zwei.test', 'csrf': '0' * 64}); check('POST mit falschem CSRF-Token abgelehnt', s == 403)
s, h, b = req('/domains/add', {'domain': 'zwei.test', 'csrf': t}, {'Origin': 'https://evil.example'}); check('POST von fremder Herkunft abgelehnt (Origin)', s == 403)
s, h, b = req('/domains/add', {'domain': 'zwei.test', 'csrf': t}, {'Sec-Fetch-Site': 'cross-site'}); check('POST von fremder Herkunft abgelehnt (Sec-Fetch-Site)', s == 403)
s, h, b = req('/domains/add', {'domain': 'zwei.test', 'csrf': t}, {'Origin': 'https://localhost:2843', 'Sec-Fetch-Site': 'same-origin'}); s2, h2, b = req('/domains'); check('Domäne anlegen (mit Origin wie ein Browser)', s == 303 and h['Location'] == '/domains' and 'zwei.test' in b and 'Domäne zwei.test angelegt' in b)
s, h, b = req('/domains'); check('Rückmeldung erscheint nur einmal', 'Domäne zwei.test angelegt' not in b)
check('DNS-Einträge je Domäne mit Hostnamen', '<td>MX</td><td>example.test</td><td class="wrap"><code>10 localhost.</code>' in b and 'v=spf1 mx -all' in b and '_dmarc.zwei.test' in b and 'mail._domainkey.example.test' in b and 'v=DKIM1; k=rsa; p=' in b and 'mail._domainkey.zwei.test' not in b, b[:300])
req('/domains/add', {'domain': '<script>alert(1)</script>', 'csrf': t}); s, h, b = req('/domains'); check('ungültige Domäne: Fehler, sauber maskiert', 'Fehler: ungültiger Domänenname' in b and '<script>' not in b and '&lt;script&gt;' in b, b[:600])
s, h, b = req('/users/add', {'local': 'bob', 'domain': 'zwei.test', 'name': '<b>Bob</b> "O\'Neil"', 'password': PW, 'password2': PW, 'csrf': t}); check('Nutzer anlegen → Nutzerseite', s == 303 and h['Location'] == '/users/edit?addr=bob%40zwei.test', h['Location'])
s, h, b = req(h['Location']); keep('user', b); check('Name maskiert (kein HTML-Einschleusen)', '<b>Bob' not in b and '&lt;b&gt;Bob' in b)
check('Passwort-Hash nie in der Seite', 'pbkdf2' not in b)
req('/users/add', {'local': 'kurz', 'domain': 'zwei.test', 'password': 'kurz', 'password2': 'kurz', 'csrf': t}); s, h, b = req('/users'); check('kurzes Passwort abgelehnt', 'mindestens 12 Zeichen' in flash(b))
req('/users/add', {'local': 'x', 'domain': 'zwei.test', 'password': PW, 'password2': PW + 'x', 'csrf': t}); s, h, b = req('/users'); check('abweichende Passwörter abgelehnt', 'stimmen nicht überein' in b)
req('/users/add', {'local': '../../etc', 'domain': 'zwei.test', 'password': PW, 'password2': PW, 'csrf': t}); s, h, b = req('/users'); check('ungültige Adresse abgelehnt', 'ungültige Adresse' in b)
req('/users/add', {'local': 'x', 'domain': 'fremd.test', 'password': PW, 'password2': PW, 'csrf': t}); s, h, b = req('/users'); check('fremde Domäne abgelehnt', 'nicht angelegt' in b)
req('/aliases/add', {'local': 'info', 'domain': 'zwei.test', 'target': 'bob@zwei.test', 'csrf': t}); s, h, b = req('/aliases/add', {'local': '', 'domain': 'zwei.test', 'target': 'bob@zwei.test', 'csrf': t}); s2, h2, b = req('/aliases'); check('Alias und Catch-all', h['Location'] == '/aliases' and '<td>info@zwei.test</td>' in b and '<td>@zwei.test</td>' in b)
req('/aliases/add', {'local': 'weg', 'domain': 'zwei.test', 'target': 'bob@zwei.test', 'csrf': t}); req('/aliases/del', {'alias': 'weg@zwei.test', 'csrf': t}); s, h, b = req('/aliases'); check('Alias entfernen', 'Alias weg@zwei.test entfernt' in b and '<td>weg@zwei.test</td>' not in b)
req('/users/save', {'addr': 'bob@zwei.test', 'name': 'Bob', 'ntfy_url': 'http://evil.example/x', 'push_detail': 'full', 'csrf': t}); s, h, b = req('/users/edit?addr=bob@zwei.test'); check('Push nur über https', 'nur https ist erlaubt' in b)
req('/users/save', {'addr': 'bob@zwei.test', 'name': 'Bob', 'ntfy_url': 'https://ntfy.example/t0pic', 'ntfy_token': 'tk_geheim', 'push_detail': 'sender', 'admin': '1', 'confirm_password': PW, 'csrf': t}); s, h, b = req('/users/edit?addr=bob@zwei.test'); keep('user', b); check('Push speichern, Token nicht in der Seite; Verwalterrolle mit Passwortbestätigung vergeben', 'https://ntfy.example/t0pic' in b and 'tk_geheim' not in b and 'value="sender" selected' in b and 'checked' in b and json.load(open('data/accounts.json'))['users']['bob@zwei.test'].get('admin') is True)
check('Seite eines anderen Nutzers: Passwortfeld zur Bestätigung bei Rolle, Passwort und Entfernen', b.count('name="confirm_password"') == 3 and 'nur nötig, wenn Sie die Verwalterrolle ändern' in b)
req('/users/save', {'addr': 'bob@zwei.test', 'name': 'Bob', 'ntfy_url': 'https://ntfy.example/t0pic', 'ntfy_token': '', 'push_detail': 'sender', 'confirm_password': PW, 'csrf': t})
a = json.load(open('data/accounts.json'))['users']['bob@zwei.test']; check('leeres Token-Feld behält Token, Verwalter-Haken entfernt', a.get('ntfy_token') == 'tk_geheim' and not a.get('admin'), a)
s, h, b = req('/'); check('Übersicht nennt Domäne ohne DKIM-Schlüssel', 'Kein DKIM-Schlüssel für: zwei.test' in b)
req('/domains/dkim', {'domain': 'zwei.test', 'csrf': t}); s, h, b = req('/domains'); check('DKIM-Schlüssel erzeugen und anzeigen', 'mail._domainkey.zwei.test' in b and 'DKIM-Schlüssel für zwei.test erzeugt' in b)
s, h, b = req('/users/mobileconfig?addr=bob@zwei.test'); check('iPhone-Profil', s == 200 and h['Content-Type'] == 'application/x-apple-aspen-config' and 'bob_zwei.test.mobileconfig' in h['Content-Disposition'] and 'EmailTypeIMAP' in b)
req('/users/del', {'addr': 'chef@example.test', 'confirm': '1', 'csrf': t}); s, h, b = req('/users'); check('eigenes Konto nicht löschbar', 'eigene Konto' in b)
req('/users/del', {'addr': 'bob@zwei.test', 'csrf': t}); s, h, b = req('/users/edit?addr=bob@zwei.test'); check('Löschen ohne Bestätigung abgelehnt', 'nicht bestätigt' in b)
req('/domains/del', {'domain': 'zwei.test', 'csrf': t}); s, h, b = req('/domains'); check('Domäne mit Nutzern nicht löschbar', 'hat noch Nutzer' in b)

print('--- A: normaler Nutzer ---')
r2, j2 = client(); r2('/login', {'user': 'alice@example.test', 'password': PW}); s, h, b = r2('/'); check('Nutzer ohne Verwalterrolle → eigene Seite', s == 303 and h['Location'] == '/users/edit?addr=alice%40example.test')
s, h, b = r2(h['Location']); keep('user-self', b); t2 = csrf(b); check('eigene Seite ohne Verwalterfunktionen und ohne Menü', s == 200 and 'Nutzer entfernen' not in b and 'name="admin"' not in b and 'Aktuelles Passwort' in b and '<nav' not in b and 'href="/server"' not in b and 'Neustart' not in b)
for p in MENU[1:] + ['/restart']:
    s, h, b = r2(p); check('Nutzer: Seite ' + p + ' gesperrt (403)', s == 403 and 'confirm_password' not in b, s)
s, h, b = r2('/users/edit?addr=bob@zwei.test'); check('fremde Nutzerseite gesperrt', s == 403)
s, h, b = r2('/users/mobileconfig?addr=bob@zwei.test'); check('fremdes Profil gesperrt', s == 403)
before = cfgfile()
for p, d in [('/domains/add', {'domain': 'x.test'}), ('/domains/del', {'domain': 'zwei.test'}), ('/domains/dkim', {'domain': 'zwei.test'}), ('/users/add', {'local': 'x', 'domain': 'example.test', 'password': PW, 'password2': PW}), ('/users/del', {'addr': 'bob@zwei.test', 'confirm': '1'}), ('/aliases/add', {'local': 'a', 'domain': 'example.test', 'target': 'alice@example.test'}), ('/aliases/del', {'alias': 'info@example.test'}), ('/users/passwd', {'addr': 'bob@zwei.test', 'password': PW + '1', 'password2': PW + '1'}), ('/users/save', {'addr': 'bob@zwei.test', 'name': 'x'}),
             ('/tls/save', {'tls_mode': 'acme', 'confirm_password': PW}), ('/tls/inwx-test', {}), ('/tls/obtain', {}), ('/outbound/save', {'smarthost_addr': '', 'outbound_tls': 'require', 'dkim_selector': 'x', 'confirm_password': PW}), ('/queue/retry', {'id': '0' * 24}), ('/queue/del', {'id': '0' * 24}), ('/server/save', {'hostname': 'evil.example.org', 'confirm_password': PW}), ('/restart', {'confirm_password': PW})]:
    d['csrf'] = t2; s, h, b = r2(p, d); check('Nutzer darf nicht: ' + p, s == 403, s)
check('Konfiguration durch Nutzer-Anfragen unverändert', cfgfile() == before)
r2('/users/save', {'addr': 'alice@example.test', 'name': 'Alice', 'admin': '1', 'csrf': t2}); a = json.load(open('data/accounts.json'))['users']['alice@example.test']; check('Nutzer kann sich nicht selbst zum Verwalter machen', not a.get('admin'))
r2('/users/passwd', {'addr': 'alice@example.test', 'current': 'falsch-falsch-1', 'password': 'neues-passwort-123', 'password2': 'neues-passwort-123', 'csrf': t2}); s, h, b = r2('/users/edit?addr=alice@example.test'); check('Passwortwechsel verlangt aktuelles Passwort', 'aktuelle Passwort ist falsch' in b)
r3, j3 = client(); r3('/login', {'user': 'alice@example.test', 'password': PW})
r2('/users/passwd', {'addr': 'alice@example.test', 'current': PW, 'password': 'neues-passwort-123', 'password2': 'neues-passwort-123', 'csrf': t2}); s, h, b = r2('/users/edit?addr=alice@example.test'); check('Passwort geändert', 'Passwort für alice@example.test geändert' in b)
s, h, b = r3('/'); check('andere Sitzungen nach Passwortwechsel beendet', s == 303 and h['Location'] == '/login')
M = imaplib.IMAP4_SSL('localhost', 2993, ssl_context=ctx); check('IMAP-Anmeldung mit neuem Passwort', M.login('alice@example.test', 'neues-passwort-123')[0] == 'OK'); M.logout()
M = imaplib.IMAP4_SSL('localhost', 2993, ssl_context=ctx); check('im Web angelegter Nutzer kann IMAP nutzen', M.login('bob@zwei.test', PW)[0] == 'OK'); M.logout()

print('--- A: Versand und Warteschlange ---')
S = smtplib.SMTP_SSL('localhost', 2465, context=ctx); S.login('alice@example.test', 'neues-passwort-123')
S.sendmail('alice@example.test', ['empfaenger@extern.test'], 'From: alice@example.test\r\nTo: empfaenger@extern.test\r\nSubject: Warteschlange\r\n\r\nHallo\r\n'); S.quit()
qid = None
for _ in range(50):
    s, h, b = req('/outbound'); m = re.search(r'<dd><code>([0-9a-f]{24})</code></dd></div>\s*<div><dt>Von</dt><dd>alice@example.test</dd></div>\s*<div><dt>An</dt><dd>empfaenger@extern.test</dd></div>\s*<div><dt>Versuche</dt><dd>(\d+)</dd>', b)
    if m and int(m.group(2)) >= 1: qid = m.group(1); break
    time.sleep(0.2)
keep('/outbound', b)
check('Warteschlange zeigt die wartende Nachricht (Smarthost nicht erreichbar)', qid is not None and 'connection refused' in b and 'jetzt erneut versuchen' in b, b[-1500:])
s, h, b = req('/'); check('Übersicht zeigt Länge der Warteschlange', '1 wartende Nachricht' in b)
s, h, b = req('/queue/retry', {'id': '../../accounts', 'csrf': t}); s, h, b = req('/outbound'); check('Warteschlange: ungültige Kennung abgelehnt', 'ungültige Kennung' in flash(b))
s, h, b = req('/queue/retry', {'id': qid}); check('Warteschlange: erneut versuchen ohne CSRF-Token abgelehnt', s == 403)
s, h, b = req('/queue/retry', {'id': qid, 'csrf': t}); att = 0
for _ in range(50):
    s, h, b = req('/outbound'); m = re.search(qid + r'</code></dd></div>.*?<dt>Versuche</dt><dd>(\d+)</dd>', b, re.S); att = int(m.group(1)) if m else -1
    if att >= 2: break
    time.sleep(0.2)
check('Warteschlange: „jetzt erneut versuchen“ löst sofort einen Versuch aus', att == 2 and os.path.exists('data/queue/%s.eml' % qid), att)
s, h, b = req('/queue/del', {'id': qid, 'csrf': t}); s, h, b = req('/outbound'); check('Warteschlange: löschen', 'gelöscht' in flash(b) and qid not in b.replace(flash(b), '') and 'Die Warteschlange ist leer' in b and not os.path.exists('data/queue/%s.eml' % qid) and not os.path.exists('data/queue/%s.json' % qid))
s, h, b = req('/queue/del', {'id': qid, 'csrf': t}); s, h, b = req('/outbound'); check('Warteschlange: zweites Löschen meldet Fehler', 'nicht (mehr) in der Warteschlange' in flash(b))

check('Smarthost-Passwort der Ausgangsdatei nicht in der Seite', 'relaypw' not in b and 'value="relay"' in b and 'gespeichert – leer lassen zum Behalten' in b)
ob = {'smarthost_addr': 'localhost:2526', 'smarthost_user': 'relay', 'smarthost_password': '', 'outbound_tls': 'opportunistic', 'dkim_selector': 'mail', 'csrf': t}
before = cfgfile()
s, h, b = req('/outbound/save', dict(ob, outbound_tls='require')); s, h, b = req('/outbound'); check('Versand: Speichern ohne Passwortbestätigung abgelehnt', 'Passwort zur Bestätigung ist falsch' in flash(b) and cfgfile() == before)
s, h, b = req('/outbound/save', dict(ob, outbound_tls='require', confirm_password='falsch-falsch-1')); s, h, b = req('/outbound'); check('Versand: falsches Bestätigungspasswort abgelehnt', 'Passwort zur Bestätigung ist falsch' in flash(b) and cfgfile() == before)
for name, bad, msg in [('ungültiger DKIM-Selektor', {'dkim_selector': 'a b!'}, 'DKIM-Selektor'), ('ungültige TLS-Vorgabe', {'outbound_tls': 'none'}, 'outbound_tls'), ('Smarthost ohne Port', {'smarthost_addr': 'smtp.example.org'}, 'Servername:Port'), ('Smarthost-Port zu groß', {'smarthost_addr': 'smtp.example.org:99999'}, 'Servername:Port')]:
    req('/outbound/save', dict(ob, confirm_password=PW, **bad)); s, h, b = req('/outbound'); check('Versand: ' + name + ' → Fehler, Datei unverändert', msg in flash(b) and 'Fehler' in flash(b) and cfgfile() == before, flash(b))
check('ohne gültiges Speichern kein Neustart-Hinweis', 'nach einem Neustart wirksam' not in b)
s, h, b = req('/outbound/save', dict(ob, outbound_tls='require', dkim_selector='s2026', smarthost_addr='smtp.anbieter.example:587', smarthost_user='kunde7', confirm_password=PW)); s, h, b = req('/outbound'); keep('/outbound', b); c = cfg()
check('Versand: gültiges Speichern ändert mailheim.json (0600), leeres Passwortfeld behält das Passwort', 'Versandeinstellungen gespeichert' in flash(b) and c['outbound_tls'] == 'require' and c['dkim_selector'] == 's2026' and c['smarthost'] == {'addr': 'smtp.anbieter.example:587', 'username': 'kunde7', 'password': 'relaypw'} and mode('mailheim.json') == 0o600, c)
check('Neustart-Hinweis nach dem Speichern', 'Änderungen werden erst nach einem Neustart wirksam' in b and 'href="/restart"' in b)
s, h, b = req('/outbound/save', dict(ob, smarthost_addr='smtp.anbieter.example:587', smarthost_password='Smart-Geheim-4711', confirm_password=PW)); s, h, b = req('/outbound'); keep('/outbound', b); check('Versand: neues Smarthost-Passwort gespeichert, nicht in der Seite', cfg()['smarthost']['password'] == 'Smart-Geheim-4711' and 'Smart-Geheim-4711' not in b)
s, h, b = req('/outbound/save', dict(ob, smarthost_addr='smtp.anbieter.example:587', smarthost_password_clear='1', confirm_password=PW)); check('Versand: „gespeichertes Passwort löschen“', 'password' not in cfg()['smarthost'])
s, h, b = req('/outbound/save', dict(ob, smarthost_addr='', confirm_password=PW)); check('Versand: leerer Smarthost = Direktversand', 'smarthost' not in cfg())
s, h, b = req('/outbound/save', dict(ob, smarthost_password='relaypw', confirm_password=PW)); s, h, b = req('/outbound'); check('Versand: zurück auf Ausgangswerte → kein Neustart-Hinweis mehr', cfg()['smarthost']['password'] == 'relaypw' and 'nach einem Neustart wirksam' not in b, flash(b))

print('--- A: Zertifikat ---')
s, h, b = req('/tls'); keep('/tls', b)
check('Zertifikatsseite: Betriebsart „eigene Dateien“, Pfade, Zertifikatsdaten', 'value="files" checked' in b and 'value="cert.pem"' in b and 'value="key.pem"' in b and 'eigene Zertifikatsdateien' in b and 'laufen mit diesem Zertifikat' in b and 'Zertifikat jetzt anfordern' not in b)
tl = {'tls_mode': 'files', 'acme_email': '', 'acme_names': 'localhost', 'inwx_user': '', 'inwx_password': '', 'inwx_totp': '', 'tls_cert': 'cert.pem', 'tls_key': 'key.pem', 'csrf': t}
before = cfgfile()
req('/tls/save', dict(tl, tls_mode='acme', confirm_password='falsch-falsch-1')); s, h, b = req('/tls'); check('Zertifikat: falsches Bestätigungspasswort abgelehnt', 'Passwort zur Bestätigung ist falsch' in flash(b) and cfgfile() == before)
for name, bad, msg in [('nicht vorhandene Zertifikatsdatei', {'tls_cert': '/nicht/da.pem'}, 'lassen sich nicht als Zertifikat'), ('Schlüssel passt nicht (Zertifikat als Schlüssel)', {'tls_key': 'cert.pem'}, 'lassen sich nicht als Zertifikat'), ('unbekannte Betriebsart', {'tls_mode': 'auto'}, 'unbekannte Betriebsart'), ('Betriebsart none nicht wählbar', {'tls_mode': 'none'}, 'unbekannte Betriebsart'), ('ungültige E-Mail-Adresse', {'tls_mode': 'acme', 'acme_email': 'nix'}, 'keine gültige E-Mail-Adresse'), ('ungültiger Name', {'tls_mode': 'acme', 'acme_names': 'mail.example.org\n<script>'}, 'kein gültiger DNS-Name'), ('INWX-Passwort ohne Nutzer', {'tls_mode': 'acme', 'inwx_password': 'x'}, 'fehlt der Nutzername')]:
    req('/tls/save', dict(tl, confirm_password=PW, **bad)); s, h, b = req('/tls'); check('Zertifikat: ' + name + ' → Fehler, Datei unverändert', msg in flash(b) and cfgfile() == before and '<script>' not in b, flash(b))
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '30', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', 'fremd-key.pem', '-out', 'fremd-cert.pem'], capture_output=True)
req('/tls/save', dict(tl, confirm_password=PW, tls_cert='fremd-cert.pem', tls_key='fremd-key.pem')); s, h, b = req('/tls'); check('Zertifikat: selbstsigniertes Zertifikat (passender Schlüssel, richtiger Name) → abgelehnt, Datei unverändert', os.path.exists('fremd-cert.pem') and 'nicht vertrauenswürdig' in flash(b) and 'anerkannten Zertifizierungsstelle' in flash(b) and cfgfile() == before, flash(b))
req('/tls/save', dict(tl, confirm_password=PW, tls_cert='/dev/zero')); s, h, b = req('/tls'); check('Zertifikat: Gerätedatei als Pfad → abgelehnt, ohne zu hängen', 'keine gewöhnliche Datei' in flash(b) and cfgfile() == before, flash(b))
check('Zertifikatsseite nennt die Anforderung an eigene Dateien', 'Selbstsignierte Zertifikate und Testzertifikate werden abgelehnt' in b)
s, h, b = req('/tls/obtain', {'csrf': t}); s, h, b = req('/tls'); check('Anfordern in Betriebsart „Dateien“ abgelehnt', 'nicht Let&#39;s Encrypt gewählt' in flash(b), flash(b))
INWXPW = 'Inwx-Geheim-0815'; TOTP = 'JBSWY3DPEHPK3PXP'
s, h, b = req('/tls/save', dict(tl, tls_mode='acme', acme_email='admin@example.test', acme_names='mail.example.test\nimap.example.test', acme_staging='1', inwx_user='inwxkunde', inwx_password=INWXPW, inwx_totp=TOTP, confirm_password=PW)); s, h, b = req('/tls'); keep('/tls', b); c = cfg()
check('Zertifikat: Wechsel auf Let\'s Encrypt gespeichert (0600)', 'Zertifikatseinstellungen gespeichert' in flash(b) and c['tls_mode'] == 'acme' and c['acme'] == {'email': 'admin@example.test', 'staging': True, 'names': ['mail.example.test', 'imap.example.test'], 'inwx_user': 'inwxkunde', 'inwx_password': INWXPW, 'inwx_totp_secret': TOTP} and mode('mailheim.json') == 0o600, c)
check('Zertifikatsseite: Betriebsart umgeschaltet, Zugangsdaten nur als „gespeichert“', 'value="acme" checked' in b and 'value="inwxkunde"' in b and INWXPW not in b and TOTP not in b and b.count('gespeichert – leer lassen zum Behalten') == 2 and 'name="acme_staging" value="1" checked' in b and 'mail.example.test\nimap.example.test</textarea>' in b and 'nach einem Neustart wirksam' in b)
check('Zertifikatsseite: Aktionen für Let\'s Encrypt vorhanden', 'Verbindung zu INWX testen' in b and 'Zertifikat jetzt anfordern' in b and 'keine Anforderung seit dem Start' in b)
s, h, b = req('/tls/save', dict(tl, tls_mode='acme', acme_email='admin@example.test', acme_names='mail.example.test', acme_staging='1', inwx_user='inwxkunde', confirm_password=PW)); c = cfg(); check('Zertifikat: leere Geheimnisfelder behalten die gespeicherten Werte', c['acme']['inwx_password'] == INWXPW and c['acme']['inwx_totp_secret'] == TOTP and c['acme']['names'] == ['mail.example.test'])
s, h, b = req('/tls'); check('Zertifikat: Dateien ohne Angabe des Verfahrens bleiben bei INWX', 'challenge' not in c['acme'] and 'value="dns-01" checked' in b)
al = dict(tl, tls_mode='acme', acme_email='admin@example.test', acme_names='mail.example.test', acme_staging='1', inwx_user='inwxkunde', confirm_password=PW, acme_challenge='tls-alpn-01')
req('/tls/save', dict(al, acme_listen='443')); s, h, b = req('/tls'); check('Zertifikat: ungültige Adresse des Prüfservers abgelehnt', 'keine gültige Adresse' in flash(b) and 'challenge' not in cfg()['acme'], flash(b))
req('/tls/save', dict(al, acme_names='*.example.test')); s, h, b = req('/tls'); check('Zertifikat: Platzhalter über Port 443 abgelehnt', 'Namen mit Platzhalter gibt es nur mit der Prüfung über DNS' in flash(b) and 'challenge' not in cfg()['acme'], flash(b))
req('/tls/save', dict(al, acme_listen='127.0.0.1:2444')); s, h, b = req('/tls'); keep('/tls', b); c = cfg(); check('Zertifikat: Prüfung über Port 443 gespeichert, INWX-Knopf weg, Hinweis auf den Router', c['acme']['challenge'] == 'tls-alpn-01' and c['acme']['listen'] == '127.0.0.1:2444' and 'value="tls-alpn-01" checked' in b and 'Verbindung zu INWX testen' not in b and 'muss Port 443 (TCP)' in b and c['acme']['inwx_password'] == INWXPW, c)
req('/tls/save', dict(al, acme_challenge='dns-01', acme_listen='')); s, h, b = req('/tls'); c = cfg(); check('Zertifikat: zurück auf INWX', c['acme']['challenge'] == 'dns-01' and 'listen' not in c['acme'] and 'Verbindung zu INWX testen' in b, c)
s, h, b = req('/tls/inwx-test', {}); check('INWX-Test ohne CSRF-Token abgelehnt', s == 403)
s, h, b = req('/tls/inwx-test', {'csrf': t}); s2, h2, b = req('/tls'); keep('/tls', b); check('INWX-Test: Fehler (INWX nicht erreichbar) wird sauber angezeigt', s == 303 and 'Fehler: INWX-Test:' in flash(b) and INWXPW not in b and TOTP not in b, flash(b))
s, h, b = req('/tls/obtain', {'csrf': t}); st = ''
for _ in range(40):
    s2, h2, b = req('/tls')
    if 'letzter Versuch fehlgeschlagen' in b: break
    time.sleep(0.25)
keep('/tls', b)
check('„Zertifikat jetzt anfordern“: läuft im Hintergrund, Fehler (Zertifizierungsstelle nicht erreichbar) im Status und im Protokoll des Laufs', s == 303 and 'letzter Versuch fehlgeschlagen' in b and '<pre class="log">' in b and 'fordere Zertifikat an für mail.example.test (staging)' in b, b[:200])
check('nach dem Lauf kein automatisches Neuladen mehr', 'http-equiv="refresh"' not in b)
check('fehlgeschlagener Lauf hat kein Zertifikat abgelegt', not os.path.exists('data/tls/acme-cert.pem') and not os.path.exists('data/tls/acme-staging-cert.pem'))
s, h, b = req('/tls/save', dict(tl, tls_mode='acme', acme_email='admin@example.test', acme_names='mail.example.test', inwx_user='inwxkunde', inwx_totp_clear='1', confirm_password=PW)); c = cfg(); check('Zertifikat: TOTP-Geheimnis löschen, Testmodus aus', 'inwx_totp_secret' not in c['acme'] and c['acme']['inwx_password'] == INWXPW and not c['acme'].get('staging'))
s, h, b = req('/tls/save', dict(tl, acme_email='admin@example.test', acme_names='mail.example.test', inwx_user='inwxkunde', confirm_password=PW)); s, h, b = req('/tls'); keep('/tls', b); check('Zertifikat: zurück auf eigene Dateien', cfg()['tls_mode'] == 'files' and 'value="files" checked' in b)

print('--- A: Server ---')
s, h, b = req('/server'); keep('/server', b)
check('Serverseite zeigt die Einstellungen', all(x in b for x in ['name="hostname" value="localhost"', 'name="listen_smtp" value="127.0.0.1:2525"', 'name="listen_admin" value="127.0.0.1:2843"', 'name="max_message_mb" value="2"', '192.168.0.0/16', 'fc00::/7', 'von 127.0.0.1 aus verbunden']))
sv = {'hostname': 'localhost', 'listen_smtp': '127.0.0.1:2525', 'listen_submission': '127.0.0.1:2587', 'listen_smtps': '127.0.0.1:2465', 'listen_imap': '127.0.0.1:2143', 'listen_imaps': '127.0.0.1:2993', 'listen_admin': '127.0.0.1:2843', 'max_message_mb': '2', 'admin_allow': '127.0.0.0/8\n::1/128\n192.168.0.0/16', 'csrf': t}
before = cfgfile()
req('/server/save', dict(sv, max_message_mb='5', confirm_password='falsch-falsch-1')); s, h, b = req('/server'); check('Server: falsches Bestätigungspasswort abgelehnt', 'Passwort zur Bestätigung ist falsch' in flash(b) and cfgfile() == before)
for name, bad, msg in [('Hostname kein FQDN', {'hostname': 'mein server'}, 'kein vollständiger Domänenname'), ('Port außerhalb 1–65535', {'listen_imaps': ':99999'}, 'keine gültige Adresse'), ('Adresse ohne Port', {'listen_smtp': '25'}, 'keine gültige Adresse'), ('Größe 0', {'max_message_mb': '0'}, 'zwischen 1 und 200'), ('Größe 500', {'max_message_mb': '500'}, 'zwischen 1 und 200'), ('Größe keine Zahl', {'max_message_mb': 'viel'}, 'muss eine Zahl sein'), ('ungültiges Netz', {'admin_allow': '127.0.0.0/8\n10.0.0.0/40'}, 'kein gültiges Netz')]:
    req('/server/save', dict(sv, confirm_password=PW, **bad)); s, h, b = req('/server'); check('Server: ' + name + ' → Fehler, Datei unverändert', msg in flash(b) and cfgfile() == before, flash(b))
for name, bad, msg in [('admin_allow ohne die eigene Adresse', {'admin_allow': '10.0.0.0/8'}, 'Ihre Adresse 127.0.0.1 wäre nicht mehr zugelassen'), ('leere admin_allow-Liste', {'admin_allow': ''}, 'nicht mehr zugelassen'), ('Weboberfläche abschalten', {'listen_admin': 'off'}, 'würde abgeschaltet'), ('Weboberfläche auf anderer Adresse', {'listen_admin': '192.168.77.1:2843'}, 'nicht mehr erreichbar')]:
    req('/server/save', dict(sv, confirm_password=PW, **bad)); s, h, b = req('/server'); check('Aussperrschutz: ' + name + ' → nicht gespeichert', 'Sie würden sich aussperren' in flash(b) and msg in flash(b) and cfgfile() == before, flash(b))
req('/server/save', dict(sv, confirm_password=PW, listen_admin='127.0.0.2:2843')); s, h, b = req('/server'); check('Aussperrschutz: andere (belegbare) Adresse ohne Haken → nicht gespeichert', 'nicht mehr erreichbar' in flash(b) and cfgfile() == before, flash(b))
req('/server/save', dict(sv, confirm_password=PW, listen_admin='127.0.0.2:2843', confirm_lockout='1')); check('Aussperrschutz: mit Bestätigungshaken wird gespeichert', cfg()['listen_admin'] == '127.0.0.2:2843')
req('/server/save', dict(sv, confirm_password=PW)); before = cfgfile(); check('Server: zurück auf die Ausgangswerte', cfg()['listen_admin'] == '127.0.0.1:2843')
req('/server/save', dict(sv, confirm_password=PW, listen_admin='192.168.77.1:2843', confirm_lockout='1')); s, h, b = req('/server'); check('Server: Adresse, die dieser Rechner nicht hat → abgelehnt (auch mit Haken), Datei unverändert', 'lässt sich auf diesem Rechner nicht belegen' in flash(b) and '192.168.77.1:2843' in flash(b) and cfgfile() == before, flash(b))
for name, bad in [('zwei Dienste auf derselben Adresse', {'listen_imap': '127.0.0.1:2993'}), ('dieselbe Adresse in anderer Schreibweise (:2465 und 127.0.0.1:2465)', {'listen_submission': ':2465'}), ('Weboberfläche auf dem Port eines Maildienstes', {'listen_admin': '127.0.0.1:2525', 'confirm_lockout': '1'})]:
    req('/server/save', dict(sv, confirm_password=PW, **bad)); s, h, b = req('/server'); check('Server: ' + name + ' → abgelehnt, Datei unverändert', 'dieselbe Adresse belegen' in flash(b) and cfgfile() == before, flash(b))
blocker = socket.socket(); blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); blocker.bind(('127.0.0.1', 2850)); blocker.listen(1)
req('/server/save', dict(sv, confirm_password=PW, listen_imap='127.0.0.1:2850')); s, h, b = req('/server'); check('Server: Port, den ein anderes Programm belegt → abgelehnt, Datei unverändert', 'nicht belegen' in flash(b) and 'IMAP (listen_imap)' in flash(b) and cfgfile() == before, flash(b))
blocker.close()
for name, nets in [('0.0.0.0/0', '127.0.0.0/8\n0.0.0.0/0'), ('::/0', '127.0.0.0/8\n::/0'), ('öffentliche Einzeladresse', '127.0.0.0/8\n8.8.8.8')]:
    req('/server/save', dict(sv, confirm_password=PW, admin_allow=nets)); s, h, b = req('/server'); check('admin_allow mit ' + name + ' ohne Haken → nicht gespeichert', 'außerhalb privater Netze' in flash(b) and 'Haken zur Bestätigung' in flash(b) and cfgfile() == before, flash(b))
req('/server/save', dict(sv, confirm_password=PW, admin_allow='127.0.0.0/8\n100.64.0.0/10\nfd00::/8')); check('admin_allow mit privaten Netzen (CGNAT, ULA) ohne Haken gespeichert', cfg()['admin_allow'] == ['127.0.0.0/8', '100.64.0.0/10', 'fd00::/8'])
req('/server/save', dict(sv, confirm_password=PW, admin_allow='127.0.0.0/8\n0.0.0.0/0', confirm_lockout='1')); s, h, b = req('/server'); keep('/server', b); check('admin_allow mit 0.0.0.0/0 und Haken gespeichert, Serverseite warnt', cfg()['admin_allow'] == ['127.0.0.0/8', '0.0.0.0/0'] and 'Achtung: 0.0.0.0/0 liegt außerhalb privater Netze' in b)
s, h, b = req('/server/save', dict(sv, confirm_password=PW, listen_admin='127.0.0.1:2844', max_message_mb='3', listen_imap='off')); s, h, b = req('/server'); keep('/server', b); c = cfg()
check('Server: gültiges Speichern ändert mailheim.json (0600) und zeigt den Neustart-Hinweis', 'Servereinstellungen gespeichert' in flash(b) and c['listen_admin'] == '127.0.0.1:2844' and c['max_message_mb'] == 3 and c['listen_imap'] == 'off' and c['admin_allow'] == ['127.0.0.0/8', '::1/128', '192.168.0.0/16'] and mode('mailheim.json') == 0o600 and 'Änderungen werden erst nach einem Neustart wirksam' in b, c)
check('gespeicherte Datei besteht die Prüfung beim Laden (CLI läuft)', subprocess.run([G, 'domain', 'list'], capture_output=True, text=True).stdout.split() == ['example.test', 'zwei.test'])
s, h, b = req('/'); check('Übersicht nennt den ausstehenden Neustart', 'Gespeicherte Änderungen werden erst nach einem Neustart wirksam' in b and wait_port(2143) and not wait_port(2844, True, 0.5))

print('--- A: Protokoll ---')
s, h, b = req('/log'); keep('/log', b); logtxt = re.search(r'<pre class="log tall">(.*?)</pre>', b, re.S).group(1); L = logtxt.split('\n')
check('Protokoll: Zeilen vorhanden, neueste zuerst', len(L) > 30 and 'Servereinstellungen gespeichert ip=127.0.0.1 durch=chef@example.test' in L[0] + L[1] + L[2] and 'lauscht auf' in L[-1] + L[-2] + L[-3] + L[-4] + L[-5] + L[-6] + L[-7] + L[-8], L[:3])
check('Protokoll: Änderungen mit Verwalter und IP', all(x in logtxt for x in ['web: Versandeinstellungen gespeichert ip=127.0.0.1 durch=chef@example.test', 'web: Zertifikatseinstellungen gespeichert', 'web: Passwortbestätigung fehlgeschlagen ip=127.0.0.1 nutzer=chef@example.test pfad=/server/save', 'web: Zugriff verweigert ip=127.0.0.1 nutzer=alice@example.test pfad=/server/save', 'Warteschlange: Nachricht ' + qid + ' gelöscht']))
check('Protokoll: keine Geheimnisse', not any(x in logtxt for x in [PW, 'relaypw', 'Smart-Geheim-4711', INWXPW, TOTP, 'tk_geheim', 'neues-passwort-123']))
check('Protokoll: als Text maskiert (Anführungszeichen kodiert, kein Markup)', 'von=&#34;alice@example.test&#34;' in logtxt and '<' not in logtxt)

print('--- A: Neustart ---')
pid = subprocess.run(['pgrep', '-x', 'mailheim-merged'], capture_output=True, text=True).stdout.split()
s, h, b = req('/restart'); keep('/restart', b); check('Neustart-Seite mit Passwortabfrage', s == 200 and 'Ihr Passwort zur Bestätigung' in b and 'Anmeldungen an dieser Oberfläche gehen verloren' in b)
s, h, b = req('/restart', {'csrf': t, 'confirm_password': 'falsch-falsch-1'}); s2, h2, b = req('/restart'); check('Neustart: falsches Passwort → kein Neustart', s == 303 and 'Passwort zur Bestätigung ist falsch' in flash(b))
s, h, b = req('/restart', {'confirm_password': PW}); check('Neustart ohne CSRF-Token abgelehnt', s == 403)
s, h, b = req('/restart', {'csrf': t, 'confirm_password': PW}); keep('restarting', b)
check('Neustart: Hinweisseite mit Verweis auf die neue Adresse', s == 200 and 'Der Server startet neu' in b and 'href="https://localhost:2844/login"' in b and 'nicht mehr gültig' in b and SECHDR(h), b[:400])
check('Neustart: geänderte Adresse der Weboberfläche ist aktiv, alte nicht mehr', wait_port(2844) and wait_port(2843, False))
pid2 = subprocess.run(['pgrep', '-x', 'mailheim-merged'], capture_output=True, text=True).stdout.split()
check('Neustart: derselbe Prozess, neu gestartet (genau ein Serverprozess)', len(pid) == 1 and pid == pid2, (pid, pid2))
req4, jar4 = client('https://localhost:2844')
for c_ in jar: jar4.set_cookie(c_)
s, h, b = req4('/'); check('Neustart: alte Sitzung ist ungültig', s == 303 and h['Location'] == '/login')
s, h, b = req4('/login', {'user': 'chef@example.test', 'password': PW}); s, h, b = req4('/'); keep('/', b); t4 = csrf(b)
check('nach dem Neustart: Anmeldung, kein Neustart-Hinweis mehr', s == 200 and 'nach einem Neustart wirksam' not in b and 'IMAP (STARTTLS)</td><td>–</td>' in b and 'abgeschaltet' in b)
check('nach dem Neustart: abgeschalteter Dienst ist aus, die anderen laufen', wait_port(2143, False, 1) and wait_port(2993) and wait_port(2525))
M = imaplib.IMAP4_SSL('localhost', 2993, ssl_context=ctx); check('nach dem Neustart: IMAP-Anmeldung', M.login('bob@zwei.test', PW)[0] == 'OK'); M.logout()
try:
    S = smtplib.SMTP('127.0.0.1', 2525); S.ehlo('x'); S.sendmail('a@remote.test', ['bob@zwei.test'], b'Subject: gross\r\n\r\n' + (b'y' * 70 + b'\r\n') * 36000); check('nach dem Neustart: neue Größengrenze (3 MB) gilt', True); S.quit()
except smtplib.SMTPException as e: check('nach dem Neustart: neue Größengrenze (3 MB) gilt', False, str(e))
s, h, b = req4('/log'); keep('/log', b); check('Protokoll nach Neustart beginnt neu', 'web: Anmeldung ip=127.0.0.1 nutzer=chef@example.test' in b and 'Servereinstellungen gespeichert' not in b)
# Erneute Passwortabfrage (frischer Zähler für Fehlversuche nach dem Neustart; hier entstehen vier)
acct = lambda: json.load(open('data/accounts.json'))['users']
bobsave = {'addr': 'bob@zwei.test', 'name': 'Bob', 'ntfy_url': 'https://ntfy.example/t0pic', 'ntfy_token': '', 'push_detail': 'sender', 'csrf': t4}
req4('/users/save', dict(bobsave, name='Bob ohne Rolle', admin='1')); s, h, b = req4('/users/edit?addr=bob@zwei.test'); check('Verwalterrolle vergeben ohne Passwort → abgelehnt, nichts geändert', 'Passwort zur Bestätigung ist falsch' in flash(b) and not acct()['bob@zwei.test'].get('admin') and acct()['bob@zwei.test']['name'] == 'Bob', flash(b))
req4('/users/save', dict(bobsave, admin='1', confirm_password='falsch-falsch-1')); s, h, b = req4('/users/edit?addr=bob@zwei.test'); check('Verwalterrolle vergeben mit falschem Passwort → abgelehnt', 'Passwort zur Bestätigung ist falsch' in flash(b) and not acct()['bob@zwei.test'].get('admin'), flash(b))
req4('/users/save', dict(bobsave, name='Bob Zwei')); s, h, b = req4('/users/edit?addr=bob@zwei.test'); check('Einstellungen ohne Rollenwechsel: weiterhin ohne Passwort', 'gespeichert' in flash(b) and 'Fehler' not in flash(b) and acct()['bob@zwei.test']['name'] == 'Bob Zwei', flash(b))
req4('/users/save', dict(bobsave, admin='1', confirm_password=PW)); s, h, b = req4('/users/edit?addr=bob@zwei.test'); check('Verwalterrolle vergeben mit richtigem Passwort', 'gespeichert' in flash(b) and acct()['bob@zwei.test'].get('admin') is True, flash(b))
req4('/users/save', dict(bobsave, confirm_password=PW)); check('Verwalterrolle entziehen mit richtigem Passwort', not acct()['bob@zwei.test'].get('admin'))
old = acct()['bob@zwei.test']['pass_hash']
req4('/users/passwd', {'addr': 'bob@zwei.test', 'password': 'gesetzt-vom-chef-1', 'password2': 'gesetzt-vom-chef-1', 'csrf': t4}); s, h, b = req4('/users/edit?addr=bob@zwei.test'); check('fremdes Passwort setzen ohne Passwortbestätigung → abgelehnt', 'Passwort zur Bestätigung ist falsch' in flash(b) and acct()['bob@zwei.test']['pass_hash'] == old, flash(b))
req4('/users/passwd', {'addr': 'bob@zwei.test', 'password': 'gesetzt-vom-chef-1', 'password2': 'gesetzt-vom-chef-1', 'confirm_password': PW, 'csrf': t4}); s, h, b = req4('/users/edit?addr=bob@zwei.test'); check('fremdes Passwort setzen mit Passwortbestätigung', 'Passwort für bob@zwei.test geändert' in flash(b) and acct()['bob@zwei.test']['pass_hash'] != old, flash(b))
M = imaplib.IMAP4_SSL('localhost', 2993, ssl_context=ctx); check('IMAP-Anmeldung mit dem vom Verwalter gesetzten Passwort', M.login('bob@zwei.test', 'gesetzt-vom-chef-1')[0] == 'OK'); M.logout()
req4('/users/del', {'addr': 'bob@zwei.test', 'confirm': '1', 'csrf': t4}); s, h, b = req4('/users/edit?addr=bob@zwei.test'); check('Nutzer entfernen ohne Passwortbestätigung → abgelehnt', s == 200 and 'Passwort zur Bestätigung ist falsch' in flash(b) and 'bob@zwei.test' in acct(), flash(b))
req4('/users/add', {'local': 'carla', 'domain': 'zwei.test', 'password': PW, 'password2': PW, 'csrf': t4}); check('gewöhnlichen Nutzer anlegen: ohne Passwortbestätigung', 'carla@zwei.test' in acct() and not acct()['carla@zwei.test'].get('admin'))
req4('/users/del', {'addr': 'carla@zwei.test', 'confirm': '1', 'confirm_password': PW, 'csrf': t4})
req4('/users/del', {'addr': 'bob@zwei.test', 'confirm': '1', 'confirm_password': PW, 'csrf': t4}); s, h, b = req4('/users'); a = json.load(open('data/accounts.json')); check('Nutzer entfernen mit Passwortbestätigung (Aliase mit entfernt)', 'bob@zwei.test' not in a['users'] and not any('zwei.test' in x for x in a['aliases']) and 'Nutzer bob@zwei.test entfernt' in b, a)
req4('/domains/del', {'domain': 'zwei.test', 'csrf': t4}); s, h, b = req4('/domains'); check('Domäne entfernen', 'Domäne zwei.test entfernt' in b and '<h2>zwei.test</h2>' not in b)
# Sperre nach zu vielen Fehlversuchen (ganz am Ende: sie gilt 10 Minuten für 127.0.0.1 und nur in diesem Serverprozess)
rb, jb = client('https://localhost:2844'); n = 0
for _ in range(12):
    s, h, b = rb('/login', {'user': 'chef@example.test', 'password': 'falsch-falsch-1'}); n += 1
    if s == 429: break
check('Anmeldung: nach zehn Fehlversuchen gesperrt (429)', s == 429 and n == 7, (s, n))
old = acct()['chef@example.test']['pass_hash']
req4('/users/passwd', {'addr': 'chef@example.test', 'current': PW, 'password': 'ganz-neues-passwort-1', 'password2': 'ganz-neues-passwort-1', 'csrf': t4}); s, h, b = req4('/users/edit?addr=chef@example.test'); check('Passwortwechsel von gesperrter Adresse abgelehnt (auch mit richtigem aktuellem Passwort)', 'zu viele Fehlversuche' in flash(b) and acct()['chef@example.test']['pass_hash'] == old, flash(b))
req4('/users/passwd', {'addr': 'alice@example.test', 'password': 'ganz-neues-passwort-1', 'password2': 'ganz-neues-passwort-1', 'confirm_password': PW, 'csrf': t4}); s, h, b = req4('/users/edit?addr=alice@example.test'); check('fremdes Passwort setzen von gesperrter Adresse abgelehnt', 'zu viele Fehlversuche' in flash(b), flash(b))
s, h, b = req4('/logout', {'csrf': t4}); s, h, b = req4('/'); check('Abmelden beendet Sitzung', s == 303 and h['Location'] == '/login')
s, h, b = req4('/nix'); check('unbekannte Seite: 404', s == 404)
subprocess.run(['pkill', '-x', 'mailheim-merged']); time.sleep(1)

print('--- B: Ersteinrichtung in leerem Verzeichnis ---')
TRUST = {'SSL_CERT_FILE': os.path.abspath('cert.pem')}   # wie in setup.sh: nur damit vertraut der Server dem Testzertifikat
def start(cfgname, log, env={}):
    e = dict(os.environ, **{k: v for k, v in env.items() if v is not None}); e.pop('MAILHEIM_PASSWORD', None)
    for k, v in env.items():
        if v is None: e.pop(k, None)
    return subprocess.Popen([G, '-c', cfgname, 'serve'], stdout=open(log, 'w'), stderr=subprocess.STDOUT, env=e, start_new_session=True)
for f in ['fresh.json']:
    if os.path.exists(f): os.remove(f)
subprocess.run(['rm', '-rf', 'data2', 'data3'])
p = start('fresh.json', 'server2.log', {'MAILHEIM_DATA_DIR': 'data2'}); up = wait_port(8443)
c = cfg('fresh.json') if os.path.exists('fresh.json') else {}
check('serve ohne Konfigurationsdatei legt sie mit Voreinstellungen an (0600) und startet', up and c.get('listen_admin') == ':8443' and c.get('tls_mode') == 'acme' and c.get('data_dir') == 'data2' and c.get('admin_allow') == ['127.0.0.0/8', '::1/128', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7', 'fe80::/10'] and mode('fresh.json') == 0o600, c)
B = 'https://localhost:8443'; rq, jq = client(B, noverify)
pem = ssl.get_server_certificate(('localhost', 8443))
try:
    from cryptography import x509; from cryptography.hazmat.primitives.asymmetric import ec
    crt = x509.load_pem_x509_certificate(pem.encode()); pk = crt.public_key()
    check('ohne Zertifikat: selbstsigniert, ECDSA P-384, für den Hostnamen', crt.issuer == crt.subject and isinstance(pk, ec.EllipticCurvePublicKey) and pk.curve.name == 'secp384r1' and 'mail.example.org' in crt.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName))
except ImportError: check('ohne Zertifikat: selbstsigniert (cryptography fehlt, nur Dateiprüfung)', os.path.exists('data2/tls/selfsigned-cert.pem'))
check('selbstsigniertes Zertifikat und Schlüssel liegen mit 0600 im Datenverzeichnis', mode('data2/tls/selfsigned-key.pem') == 0o600 and mode('data2/tls/selfsigned-cert.pem') == 0o600)
check('ohne vertrauenswürdiges Zertifikat starten die Maildienste nicht', not any(wait_port(x, True, 0.3) for x in (25, 587, 465, 143, 993)) and 'Maildienste (SMTP, IMAP) bleiben aus' in open('server2.log').read())
out = open('server2.log').read(); m = re.search(r'Ersteinrichtung: https://\S+:8443/setup  Code: ([0-9a-f]{32})', out); code = m.group(1) if m else ''
check('Einrichtungscode in der Programmausgabe und in setup-code (0600)', m is not None and open('data2/setup-code').read().strip() == code and mode('data2/setup-code') == 0o600)
for path in ['/', '/login', '/users', '/tls', '/nix']:
    s, h, b = rq(path); check('ohne Verwalter: ' + path + ' → /setup', s == 303 and h['Location'] == '/setup', (s, h['Location']))
s, h, b = rq('/login', {'user': 'x@example.org', 'password': PW}); check('ohne Verwalter: Anmeldeversuch → /setup', s == 303 and h['Location'] == '/setup')
s, h, b = rq('/setup'); keep('setup', b); check('Einrichtungsseite', s == 200 and 'Einrichtungscode' in b and 'name="hostname"' in b and code not in b and SECHDR(h))
sd = {'code': code, 'hostname': 'mail.familie.example', 'domain': 'familie.example', 'local': 'markus', 'name': 'Markus <Test>', 'password': PW, 'password2': PW}
s, h, b = rq('/setup', dict(sd, code='0' * 32)); keep('setup', b); check('Ersteinrichtung: falscher Code abgelehnt', s == 403 and 'Einrichtungscode ist falsch' in b and not os.path.exists('data2/accounts.json') and os.path.exists('data2/setup-code') and 'value="mail.familie.example"' in b)
s, h, b = rq('/setup', dict(sd, code='')); check('Ersteinrichtung: leerer Code abgelehnt', s == 403 and not os.path.exists('data2/accounts.json'))
s, h, b = rq('/setup', sd, {'Origin': 'https://evil.example'}); check('Ersteinrichtung: fremde Herkunft abgelehnt', s == 403 and not os.path.exists('data2/accounts.json'))
for name, bad, msg in [('abweichende Passwörter', {'password2': PW + 'x'}, 'stimmen nicht überein'), ('kurzes Passwort', {'password': 'kurz', 'password2': 'kurz'}, 'mindestens 12 Zeichen'), ('Hostname kein FQDN', {'hostname': 'server'}, 'vollständiger Name'), ('ungültige Domäne', {'domain': 'x'}, 'ungültige Maildomäne'), ('ungültige Adresse', {'local': '../x'}, 'ungültige Adresse')]:
    s, h, b = rq('/setup', dict(sd, **bad)); check('Ersteinrichtung: ' + name + ' → Fehler, nichts angelegt', s == 400 and msg in b and not os.path.exists('data2/accounts.json') and cfg('fresh.json')['hostname'] == 'mail.example.org', (s, flash(b)))
s, h, b = rq('/setup', sd); ck = h['Set-Cookie'] or ''; a = json.load(open('data2/accounts.json'))
check('Ersteinrichtung: richtiger Code legt Domäne und Verwalter an und meldet an', s == 303 and h['Location'] == '/' and ck.startswith('__Host-mailheim=') and a['domains'] == ['familie.example'] and a['users']['markus@familie.example'].get('admin') is True and a['users']['markus@familie.example']['name'] == 'Markus <Test>', (s, a))
check('Ersteinrichtung: Hostname in der Konfiguration gespeichert (0600)', cfg('fresh.json')['hostname'] == 'mail.familie.example' and mode('fresh.json') == 0o600)
check('Ersteinrichtung: setup-code-Datei entfernt', not os.path.exists('data2/setup-code'))
s, h, b = rq('/setup'); check('nach der Einrichtung: /setup → 404', s == 404)
rx, jx = client(B, noverify); s, h, b = rx('/setup', dict(sd, local='zweiter')); check('nach der Einrichtung: Code gilt nicht mehr (POST /setup → 404)', s == 404 and 'zweiter@familie.example' not in open('data2/accounts.json').read())
s, h, b = rq('/'); keep('/ (frisch)', b); tq = csrf(b)
check('Übersicht nach Einrichtung: Hinweise auf fehlendes Zertifikat, Neustart, DKIM, Smarthost', s == 200 and 'markus@familie.example' in b and 'noch kein vertrauenswürdiges Zertifikat' in b and 'selbstsigniert' in b and b.count('aus: kein vertrauenswürdiges Zertifikat') == 5 and 'Änderungen werden erst nach einem Neustart wirksam' in b and 'Kein DKIM-Schlüssel für: familie.example' in b and 'Kein Smarthost' in b, b[:300])
for path in MENU[1:]:
    s, h, b = rq(path); keep(path + ' (frisch)', b); check('frischer Server: Seite ' + path, s == 200 and 'markus@familie.example' in b)
s, h, b = rq('/tls'); check('frischer Server: Zertifikatsseite in Betriebsart Let\'s Encrypt, Name = neuer Hostname', 'value="acme" checked' in b and '>mail.familie.example</textarea>' in b and 'Mailprogramme erhalten es nie' in b and 'aus, solange kein vertrauenswürdiges Zertifikat vorliegt' in b)
s, h, b = rq('/tls/obtain', {'csrf': tq}); s, h, b = rq('/tls'); check('Anfordern ohne Zugangsdaten abgelehnt', 'E-Mail-Adresse für Let&#39;s Encrypt fehlt' in flash(b), flash(b))
s, h, b = rq('/tls/inwx-test', {'csrf': tq}); s, h, b = rq('/tls'); check('INWX-Test ohne Zugangsdaten: klare Meldung', 'INWX-Zugangsdaten fehlen' in flash(b), flash(b))
s, h, b = rq('/domains'); check('DNS-Einträge mit dem neuen Hostnamen', '10 mail.familie.example.' in b)
s, h, b = rq('/log'); keep('/log (frisch)', b); check('Protokollseite enthält den Einrichtungscode nicht', s == 200 and code not in b and 'Ersteinrichtung abgeschlossen, Verwalter markus@familie.example angelegt' in b and 'Ersteinrichtung mit falschem Code abgelehnt ip=127.0.0.1' in b and PW not in b)
s, h, b = rq('/restart', {'csrf': tq, 'confirm_password': PW}); time.sleep(2.5); up = wait_port(8443)
rq, jq = client(B, noverify); s, h, b = rq('/login'); out = open('server2.log').read()
check('frischer Server: Neustart, danach Anmeldeseite statt Einrichtung, kein neuer Code', up and s == 200 and out.count('Code: ') == 1 and not os.path.exists('data2/setup-code'))
rq('/login', {'user': 'markus@familie.example', 'password': PW}); s, h, b = rq('/'); check('frischer Server nach Neustart: Hostname aktiv, kein Neustart-Hinweis', 'Server mail.familie.example' in b and 'Änderungen werden erst nach einem Neustart wirksam' not in b)
p.terminate() if p.poll() is None else None; subprocess.run(['pkill', '-x', 'mailheim-merged']); time.sleep(1)

print('--- C: admin_allow ---')
c = cfg('mailheim.json.orig'); c.update({'data_dir': './data3', 'listen_smtp': 'off', 'listen_submission': 'off', 'listen_smtps': 'off', 'listen_imap': 'off', 'listen_imaps': 'off', 'listen_admin': '127.0.0.1:2845', 'admin_allow': ['10.0.0.0/8', '192.168.0.0/16']})
json.dump(c, open('allow.json', 'w')); os.chmod('allow.json', 0o600)
e = dict(os.environ, MAILHEIM_PASSWORD=PW)
subprocess.run([G, '-c', 'allow.json', 'domain', 'add', 'example.test'], env=e); subprocess.run([G, '-c', 'allow.json', 'user', 'add', 'chef@example.test'], env=e); subprocess.run([G, '-c', 'allow.json', 'user', 'admin', 'chef@example.test', 'on'], env=e)
p = start('allow.json', 'server3.log', TRUST); up = wait_port(2845); ra, ja = client('https://localhost:2845')
for path in ['/', '/login', '/setup', '/static/style.css', '/users']:
    s, h, b = ra(path); keep('403', b); check('admin_allow ohne 127.0.0.1: ' + path + ' → 403', up and s == 403 and 'Zugriff verweigert' in b and 'csrf' not in b and SECHDR(h), s)
s, h, b = ra('/login', {'user': 'chef@example.test', 'password': PW}); check('admin_allow: Anmeldung aus nicht zugelassenem Netz → 403, kein Cookie', s == 403 and not h['Set-Cookie'])
s, h, b = ra('/login', None, {'X-Forwarded-For': '10.1.2.3', 'X-Real-IP': '10.1.2.3', 'Forwarded': 'for=10.1.2.3'}); check('admin_allow: X-Forwarded-For wird nicht geglaubt', s == 403)
check('admin_allow: Abweisung protokolliert', 'Zugriff aus nicht zugelassenem Netz abgewiesen ip=127.0.0.1' in open('server3.log').read())
p.terminate(); subprocess.run(['pkill', '-x', 'mailheim-merged']); time.sleep(1)
c['admin_allow'] = ['127.0.0.1']; json.dump(c, open('allow.json', 'w')); p = start('allow.json', 'server3.log', TRUST); up = wait_port(2845)
s, h, b = ra('/login'); check('admin_allow mit einzelner Adresse 127.0.0.1 → erreichbar', up and s == 200)
p.terminate(); subprocess.run(['pkill', '-x', 'mailheim-merged']); time.sleep(1)

print('--- D: eigene Zertifikatsdateien ohne Vertrauensanker ---')
# Dieselbe Konfiguration wie der Hauptlauf (eigene Dateien cert.pem/key.pem, selbstsigniert), aber ohne
# SSL_CERT_FILE: das System vertraut dem Zertifikat nicht. Die Maildienste müssen aus bleiben.
c = cfg('mailheim.json.orig'); c.update({'data_dir': './data3', 'listen_admin': '127.0.0.1:2845'}); c.pop('smarthost', None)
json.dump(c, open('untrusted.json', 'w')); os.chmod('untrusted.json', 0o600)
p = start('untrusted.json', 'server5.log', {'SSL_CERT_FILE': None, 'SSL_CERT_DIR': None}); up = wait_port(2845); rd, jd = client('https://localhost:2845', noverify)
out = open('server5.log').read()
check('nicht vertrauenswürdige Zertifikatsdateien: Server startet, Maildienste bleiben aus, Grund im Protokoll', up and not any(wait_port(x, True, 0.3) for x in (2525, 2587, 2465, 2143, 2993)) and 'Maildienste (SMTP, IMAP) bleiben aus' in out and 'nicht vertrauenswürdig' in out and 'Die eigenen Zertifikatsdateien werden nicht verwendet' in out, out[-600:])
pem = ssl.get_server_certificate(('localhost', 2845)); check('Weboberfläche nutzt dann ihr selbstsigniertes Zertifikat, nicht die abgelehnte Datei', pem.strip() != open('cert.pem').read().strip() and pem.strip() == open('data3/tls/selfsigned-cert.pem').read().strip())
rd('/login', {'user': 'chef@example.test', 'password': PW}); s, h, b = rd('/'); keep('/ (D)', b); td = csrf(b)
check('Übersicht nennt den Grund und zeigt die Maildienste als aus', s == 200 and 'Die eigenen Zertifikatsdateien werden nicht verwendet' in b and 'nicht vertrauenswürdig' in b and b.count('aus: kein vertrauenswürdiges Zertifikat') == 5 and 'selbstsigniert (nur für diese Weboberfläche)' in b, b[:300])
s, h, b = rd('/tls'); keep('/tls (D)', b); check('Zertifikatsseite nennt den Grund', 'Die eigenen Zertifikatsdateien werden nicht verwendet' in b and 'Mailprogramme würden dieses Zertifikat ablehnen' in b and 'aus, solange kein vertrauenswürdiges Zertifikat vorliegt' in b)
tld = {'tls_mode': 'acme', 'acme_email': '', 'acme_names': 'localhost', 'inwx_user': '', 'inwx_password': '', 'inwx_totp': '', 'tls_cert': 'cert.pem', 'tls_key': 'key.pem', 'confirm_password': PW, 'csrf': td}
rd('/tls/save', tld); check('Wechsel auf Let\'s Encrypt bleibt möglich', cfg('untrusted.json')['tls_mode'] == 'acme')
rd('/tls/save', dict(tld, tls_mode='files')); s, h, b = rd('/tls'); check('zurück auf die nicht vertrauenswürdigen Dateien → abgelehnt', 'nicht vertrauenswürdig' in flash(b) and cfg('untrusted.json')['tls_mode'] == 'acme', flash(b))
p.terminate(); subprocess.run(['pkill', '-x', 'mailheim-merged']); time.sleep(1)

print('--- E: nicht belegbare Adressen beim Start ---')
blocker = socket.socket(); blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); blocker.bind(('127.0.0.1', 2845)); blocker.listen(1)
c = cfg('mailheim.json.orig'); c.update({'data_dir': './data3', 'listen_admin': '127.0.0.1:2845', 'listen_submission': 'off', 'listen_smtps': 'off', 'listen_imap': 'off'}); c.pop('smarthost', None)
json.dump(c, open('busy.json', 'w')); os.chmod('busy.json', 0o600)
p = start('busy.json', 'server6.log', TRUST); up = wait_port(2993); time.sleep(0.5); out = open('server6.log').read()
check('Adresse der Weboberfläche belegt: Server läuft ohne Oberfläche weiter, Maildienste starten, deutliche Meldung', up and p.poll() is None and wait_port(2525) and 'FEHLER: die Weboberfläche kann nicht auf 127.0.0.1:2845 lauschen' in out and 'OHNE Weboberfläche' in out, out[-600:])
M = imaplib.IMAP4_SSL('localhost', 2993, ssl_context=ctx); check('… und IMAP ist benutzbar', M.login('chef@example.test', PW)[0] == 'OK'); M.logout()
p.terminate(); subprocess.run(['pkill', '-x', 'mailheim-merged']); time.sleep(1)
c.update({'listen_smtp': 'off', 'listen_imaps': 'off'}); json.dump(c, open('busy.json', 'w'))
p = start('busy.json', 'server6.log', TRUST)
try: rc = p.wait(timeout=10)
except subprocess.TimeoutExpired: rc = None
out = open('server6.log').read(); check('kein einziger Dienst startbar: Programm endet mit Fehlercode und Meldung', rc == 1 and 'kein Dienst konnte gestartet werden' in out, (rc, out[-300:]))
blocker.close(); subprocess.run(['pkill', '-x', 'mailheim-merged']); time.sleep(0.5)

print('--- alle Seiten ---')
allhtml = '\n'.join(pages.values())
check('kein <script in irgendeiner Seite (%d Seiten)' % len(pages), '<script' not in allhtml.lower())
check('keine Geheimnisse in irgendeiner Seite', not any(x in allhtml for x in ['relaypw', 'Smart-Geheim-4711', INWXPW, TOTP, 'tk_geheim', 'pbkdf2', PW]))
check('kein Inline-Stil und keine Ereignisattribute', ' style=' not in allhtml and ' onclick=' not in allhtml and '<style' not in allhtml)
logs = ''.join(open(f).read() for f in ['server.log', 'server2.log', 'server3.log', 'server5.log', 'server6.log'])
check('Serverprotokolle: kein DATA RACE, kein interner Fehler, keine Panik', 'DATA RACE' not in logs and 'interner Fehler' not in logs and 'panic' not in logs)
check('Serverprotokolle: keine Geheimnisse', not any(x in logs for x in ['relaypw', 'Smart-Geheim-4711', INWXPW, TOTP, 'tk_geheim', PW]))
print('\n%d Prüfungen. FEHLER:' % count[0], fails if fails else 'keine')
