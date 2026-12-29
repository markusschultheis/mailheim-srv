# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# Bedient die Weboberfläche in Chromium (echte Origin-/Sec-Fetch-Site-Header) und legt Bildschirmfotos ab.
import subprocess, os, re, time, smtplib, ssl, json, socket, sys
from playwright.sync_api import sync_playwright
G = sys.argv[1] if len(sys.argv) > 1 else './mailheim'; PW = 'korrekt-pferd-batterie'; os.makedirs('shots', exist_ok=True)
fails = []
def check(n, c, i=''):
    print(('OK   ' if c else 'FAIL ') + n, i if not c else '')
    if not c: fails.append(n)
def wait_port(port, up=True, t=15):
    end = time.time() + t
    while time.time() < end:
        try: socket.create_connection(('127.0.0.1', port), timeout=1).close(); ok = True
        except OSError: ok = False
        if ok == up: return True
        time.sleep(0.2)
    return False
ctx = ssl.create_default_context(cafile='cert.pem')
acct = lambda: json.load(open('data/accounts.json'))['users']
for n_ in ('desk', 'phone'): subprocess.run([G, 'user', 'add', f'rolle-{n_}@example.test', 'Rolle'], env=dict(os.environ, MAILHEIM_PASSWORD=PW))
S = smtplib.SMTP_SSL('localhost', 2465, context=ctx); S.login('alice@example.test', PW)
S.sendmail('alice@example.test', ['empfaenger@extern.test', 'zweite.person@noch-ein-langer-name.example'], 'From: alice@example.test\r\nSubject: Warteschlange\r\n\r\nHallo\r\n'); S.quit(); time.sleep(1)
SIZES = [('desk', {'width': 1100, 'height': 900}, 'light'), ('phone', {'width': 390, 'height': 800}, 'dark')]
def overflow(pg): return pg.evaluate('document.documentElement.scrollWidth - window.innerWidth')
with sync_playwright() as p:
    b = p.chromium.launch()
    # --- bestehender Server mit Bestand ---
    B = 'https://localhost:2843'
    for name, vp, scheme in SIZES:
        c = b.new_context(viewport=vp, ignore_https_errors=True, color_scheme=scheme); pg = c.new_page()
        errs = []; pg.on('console', lambda m: errs.append(m.text) if m.type == 'error' else None)
        def shot(tag):
            pg.screenshot(path=f'shots/{name}-{tag}.png', full_page=True)
            check(f'{name}: {tag} ohne waagerechtes Überlaufen', overflow(pg) <= 0, overflow(pg))
        pg.goto(B + '/login'); shot('login')
        pg.fill('input[name=user]', 'chef@example.test'); pg.fill('input[name=password]', PW); pg.click('main button')
        check(f'{name}: Anmeldung im Browser führt zur Übersicht', pg.url == B + '/' and 'Übersicht' in pg.inner_text('h1'), pg.url)
        if name == 'desk':
            # eine Einstellung im Browser speichern (prüft Origin/Sec-Fetch-Site mit echten Headern)
            pg.goto(B + '/outbound'); pg.fill('input[name=dkim_selector]', 'browser1'); pg.fill('input[name=confirm_password]', PW); pg.click('form[action="/outbound/save"] button')
            check('Browser: Einstellung speichern', 'Versandeinstellungen gespeichert' in pg.inner_text('.flash') and json.load(open('mailheim.json'))['dkim_selector'] == 'browser1' and 'Neustart' in pg.inner_text('.banner'), pg.inner_text('main')[:200])
            pg.goto(B + '/tls'); pg.check('input[value=acme]'); pg.fill('input[name=acme_email]', 'admin@example.test'); pg.fill('input[name=inwx_user]', 'inwxkunde'); pg.fill('input[name=inwx_password]', 'Inwx-Geheim-0815'); pg.fill('input[name=confirm_password]', PW); pg.click('form[action="/tls/save"] button')
            check('Browser: Betriebsart auf Let\'s Encrypt', 'gespeichert' in pg.inner_text('.flash') and pg.is_checked('input[value=acme]'))
            pg.click('text=Verbindung zu INWX testen'); check('Browser: INWX-Test zeigt den Fehler (INWX im Test nicht erreichbar)', 'Fehler: INWX-Test:' in pg.inner_text('.flash.err'))
            pg.click('text=Zertifikat jetzt anfordern'); time.sleep(1); pg.reload()
            check('Browser: Anforderung zeigt Status', 'fehlgeschlagen' in pg.inner_text('main'))
            pg.goto(B + '/domains'); pg.fill('form[action="/domains/add"] input[name=domain]', 'zwei.test'); pg.click('form[action="/domains/add"] button'); check('Browser: Domäne anlegen', 'angelegt' in pg.inner_text('.flash'))
        for path, tag in [('/', 'overview'), ('/users', 'users'), ('/users/edit?addr=alice@example.test', 'user'), ('/aliases', 'aliases'), ('/domains', 'domains'), ('/tls', 'tls'), ('/outbound', 'outbound'), ('/server', 'server'), ('/log', 'log'), ('/restart', 'restart')]:
            pg.goto(B + path); shot(tag)
        # --- erneute Passwortabfrage bei Rolle, fremdem Passwort und Entfernen; Prüfungen der Seite Server ---
        target = f'rolle-{name}@example.test'; U = B + '/users/edit?addr=' + target
        save = 'form[action="/users/save"]'; pwf = 'form[action="/users/passwd"]'; dl = 'form[action="/users/del"]'; sf = 'form[action="/server/save"]'
        missing = lambda form: pg.evaluate('f => document.querySelector(f + " input[name=confirm_password]").validity.valueMissing', form)
        pg.goto(U); shot('user-other')
        check(f'{name}: drei sichtbare Passwortfelder zur Bestätigung (Rolle, Passwort, Entfernen)', pg.locator('input[name=confirm_password]').count() == 3 and all(pg.locator('input[name=confirm_password]').nth(i).is_visible() for i in range(3)))
        pg.check(save + ' input[name=admin]'); pg.click(save + ' button')
        check(f'{name}: Verwalterrolle ohne Passwort → Fehlermeldung, nichts geändert', 'Passwort zur Bestätigung ist falsch' in pg.inner_text('.flash.err') and not acct()[target].get('admin')); shot('user-role-denied')
        pg.check(save + ' input[name=admin]'); pg.fill(save + ' input[name=confirm_password]', PW); pg.click(save + ' button')
        check(f'{name}: Verwalterrolle mit Passwort vergeben', 'gespeichert' in pg.inner_text('.flash') and acct()[target].get('admin') is True and pg.is_checked(save + ' input[name=admin]'))
        pg.uncheck(save + ' input[name=admin]'); pg.fill(save + ' input[name=confirm_password]', PW); pg.click(save + ' button')
        check(f'{name}: Verwalterrolle mit Passwort entzogen', not acct()[target].get('admin'))
        old = acct()[target]['pass_hash']; pg.goto(U)
        pg.fill(pwf + ' input[name=password]', 'neu-gesetzt-im-browser'); pg.fill(pwf + ' input[name=password2]', 'neu-gesetzt-im-browser'); pg.click(pwf + ' button')
        check(f'{name}: fremdes Passwort ohne Bestätigung: der Browser schickt das Formular nicht ab (Pflichtfeld)', pg.locator('.flash').count() == 0 and acct()[target]['pass_hash'] == old and missing(pwf))
        pg.fill(pwf + ' input[name=confirm_password]', PW); pg.click(pwf + ' button')
        check(f'{name}: fremdes Passwort mit Bestätigung gesetzt', 'Passwort für ' + target + ' geändert' in pg.inner_text('.flash') and acct()[target]['pass_hash'] != old)
        pg.goto(U); pg.check(dl + ' input[name=confirm]'); pg.click(dl + ' button')
        check(f'{name}: Entfernen ohne Passwort: der Browser schickt das Formular nicht ab (Pflichtfeld)', pg.locator('.flash').count() == 0 and target in acct() and missing(dl))
        pg.fill(dl + ' input[name=confirm_password]', PW); pg.click(dl + ' button')
        check(f'{name}: Entfernen mit Passwort', target not in acct() and 'entfernt' in pg.inner_text('.flash'))
        pg.goto(B + '/users/edit?addr=chef@example.test'); shot('user-self')
        check(f'{name}: eigene Seite mit Feld für das aktuelle Passwort, ohne Bestätigungsfeld', pg.locator('input[name=confirm_password]').count() == 0 and pg.locator('input[name=current]').count() == 1)
        pg.goto(B + '/server'); ta = pg.input_value('textarea[name=admin_allow]')
        pg.fill('textarea[name=admin_allow]', ta + '\n0.0.0.0/0'); pg.fill(sf + ' input[name=confirm_password]', PW); pg.click(sf + ' button')
        check(f'{name}: 0.0.0.0/0 ohne Haken abgelehnt', 'außerhalb privater Netze' in pg.inner_text('.flash.err'))
        pg.fill('textarea[name=admin_allow]', ta + '\n0.0.0.0/0'); pg.check('input[name=confirm_lockout]'); pg.fill(sf + ' input[name=confirm_password]', PW); pg.click(sf + ' button')
        check(f'{name}: 0.0.0.0/0 mit Haken gespeichert, Warnung auf der Seite', 'gespeichert' in pg.inner_text('.flash') and 'Achtung: 0.0.0.0/0' in pg.inner_text('main')); shot('server-public-warning')
        pg.fill('input[name=listen_imap]', '127.0.0.1:2993'); pg.check('input[name=confirm_lockout]'); pg.fill(sf + ' input[name=confirm_password]', PW); pg.click(sf + ' button')
        check(f'{name}: zwei Dienste auf derselben Adresse abgelehnt', 'dieselbe Adresse belegen' in pg.inner_text('.flash.err')); shot('server-duplicate')
        pg.fill('textarea[name=admin_allow]', ta); pg.fill(sf + ' input[name=confirm_password]', PW); pg.click(sf + ' button')
        check(f'{name}: Ausgangswerte wiederhergestellt', 'gespeichert' in pg.inner_text('.flash') and 'Achtung' not in pg.inner_text('main'))
        check(f'{name}: keine Konsolenfehler', errs == [], errs)
        pg.goto(B + '/nix'); shot('404')
        c.close()
    subprocess.run(['pkill', '-f', 'mailheim.* serve']); time.sleep(1)
    # --- frischer Server: Ersteinrichtung im Browser ---
    subprocess.run(['rm', '-rf', 'data4', 'fresh2.json'])
    e = dict(os.environ, MAILHEIM_DATA_DIR='data4'); e.pop('MAILHEIM_PASSWORD', None)
    proc = subprocess.Popen([G, '-c', 'fresh2.json', 'serve'], stdout=open('server4.log', 'w'), stderr=subprocess.STDOUT, env=e, start_new_session=True); wait_port(8443)
    code = re.search(r'Code: ([0-9a-f]{32})', open('server4.log').read()).group(1); B = 'https://localhost:8443'
    for name, vp, scheme in SIZES:
        c = b.new_context(viewport=vp, ignore_https_errors=True, color_scheme=scheme); pg = c.new_page()
        def shot(tag):
            pg.screenshot(path=f'shots/{name}-fresh-{tag}.png', full_page=True)
            check(f'{name}: fresh-{tag} ohne waagerechtes Überlaufen', overflow(pg) <= 0, overflow(pg))
        if name == 'desk':
            pg.goto(B + '/'); check('Browser: frischer Server leitet zur Ersteinrichtung', pg.url == B + '/setup', pg.url); shot('setup')
            def fill(code_):
                pg.fill('input[name=code]', code_); pg.fill('input[name=hostname]', 'mail.familie.example'); pg.fill('input[name=domain]', 'familie.example'); pg.fill('input[name=local]', 'markus'); pg.fill('input[name=name]', 'Markus Beispiel'); pg.fill('input[name=password]', PW); pg.fill('input[name=password2]', PW); pg.click('main button')
            fill('0' * 32); check('Browser: falscher Code abgelehnt', 'Einrichtungscode ist falsch' in pg.inner_text('.flash.err')); shot('setup-error')
            fill(code); check('Browser: Ersteinrichtung führt angemeldet zur Übersicht', pg.url == B + '/' and 'markus@familie.example' in pg.inner_text('header') and not os.path.exists('data4/setup-code'), pg.url)
        else:
            pg.goto(B + '/login'); pg.fill('input[name=user]', 'markus@familie.example'); pg.fill('input[name=password]', PW); pg.click('main button')
        for path, tag in [('/', 'overview'), ('/tls', 'tls'), ('/domains', 'domains'), ('/outbound', 'outbound')]:
            pg.goto(B + path); shot(tag)
        if name == 'phone':
            pg.goto(B + '/restart'); pg.fill('input[name=confirm_password]', PW); pg.click('main form button'); shot('restarting')
            check('Browser: Neustart-Seite', 'startet neu' in pg.inner_text('main'))
            pg.wait_for_url(B + '/login', timeout=20000); check('Browser: nach dem Neustart von selbst zur Anmeldung', 'Anmelden' in pg.inner_text('h1'))
        c.close()
    b.close()
subprocess.run(['pkill', '-f', 'mailheim.* serve']); time.sleep(1.5)
print('\nFEHLER:', fails if fails else 'keine')
