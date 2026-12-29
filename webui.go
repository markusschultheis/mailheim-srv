// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

var webTemplates = `
{{define "head"}}<!DOCTYPE html>
<html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{{if .Refresh}}<meta http-equiv="refresh" content="5">{{end}}
<title>{{.Title}} – Mailheim</title>
<link rel="stylesheet" href="/static/style.css">
<link rel="icon" type="image/svg+xml" href="/static/icon.svg">
<link rel="apple-touch-icon" href="/static/apple-touch-icon.png"></head><body>
<header><a class="brand" href="/"><img src="/static/icon.svg" alt="" width="28" height="28">Mailheim</a>
{{if .Me}}<form method="post" action="/logout"><span class="who">{{.Me.Address}}</span>
<input type="hidden" name="csrf" value="{{.CSRF}}"><button class="link">Abmelden</button></form>{{end}}
</header>
{{if .Me}}{{if .Me.Admin}}{{$n := .Nav}}<nav aria-label="Hauptmenü"><ul>
<li><a href="/"{{if eq $n "overview"}} aria-current="page"{{end}}>Übersicht</a></li>
<li><a href="/users"{{if eq $n "users"}} aria-current="page"{{end}}>Nutzer</a></li>
<li><a href="/aliases"{{if eq $n "aliases"}} aria-current="page"{{end}}>Aliase</a></li>
<li><a href="/domains"{{if eq $n "domains"}} aria-current="page"{{end}}>Domänen</a></li>
<li><a href="/tls"{{if eq $n "tls"}} aria-current="page"{{end}}>Zertifikat</a></li>
<li><a href="/outbound"{{if eq $n "outbound"}} aria-current="page"{{end}}>Versand</a></li>
<li><a href="/spam"{{if eq $n "spam"}} aria-current="page"{{end}}>Spam</a></li>
<li><a href="/server"{{if eq $n "server"}} aria-current="page"{{end}}>Server</a></li>
<li><a href="/log"{{if eq $n "log"}} aria-current="page"{{end}}>Protokoll</a></li>
</ul></nav>{{end}}{{end}}
<main>
{{if .Pending}}<p class="banner" role="status"><span>Änderungen werden erst nach einem Neustart wirksam.</span>
<a class="btn" href="/restart">Neustart …</a></p>{{end}}
{{if .Flash}}<p class="flash{{if .FlashErr}} err{{end}}" role="status">{{.Flash}}</p>{{end}}
{{end}}

{{define "foot"}}</main><footer class="license">` + licenseNote() + `</footer></body></html>{{end}}

{{define "confirm"}}<label>Ihr Passwort zur Bestätigung<input type="password" name="confirm_password" autocomplete="current-password" required maxlength="256"></label>{{end}}

{{define "confirmrole"}}<label>Ihr Passwort zur Bestätigung (nur nötig, wenn Sie die Verwalterrolle ändern)<input type="password" name="confirm_password" autocomplete="current-password" maxlength="256"></label>{{end}}

{{define "message"}}{{template "head" .}}<section class="narrow"><h1>{{.Title}}</h1>
<p><a href="/">Zur Übersicht</a></p></section>{{template "foot" .}}{{end}}

{{define "login"}}{{template "head" .}}<section class="narrow"><img class="logo" src="/static/icon.svg" alt="" width="72" height="72"><h1>Anmelden</h1>
<form method="post" action="/login" class="stack">
<label>E-Mail-Adresse<input type="email" name="user" autocomplete="username" required autofocus></label>
<label>Passwort<input type="password" name="password" autocomplete="current-password" required></label>
<button>Anmelden</button></form></section>{{template "foot" .}}{{end}}

{{define "setup"}}{{template "head" .}}{{$d := .D}}<section class="narrow wide"><img class="logo" src="/static/icon.svg" alt="" width="72" height="72"><h1>Willkommen bei Mailheim</h1>
<p class="muted">Es gibt noch keinen Verwalter. Der Einrichtungscode steht in der Programmausgabe des Servers
(<code>journalctl -u mailheim</code>) und in der Datei <code>setup-code</code> im Datenverzeichnis.</p>
<form method="post" action="/setup" class="stack">
<label>Einrichtungscode<input name="code" required maxlength="64" autocomplete="off" autocapitalize="none" spellcheck="false" autofocus></label>
<label>Hostname dieses Servers (wie er im DNS eingetragen ist)
<input name="hostname" value="{{$d.Hostname}}" placeholder="mail.example.org" required maxlength="253" autocapitalize="none" spellcheck="false"></label>
<label>Erste Maildomäne (der Teil hinter dem @)
<input name="domain" value="{{$d.Domain}}" placeholder="example.org" required maxlength="253" autocapitalize="none" spellcheck="false"></label>
<label>Adresse des Verwalters: Teil vor dem @
<input name="local" value="{{$d.Local}}" required maxlength="64" autocapitalize="none" spellcheck="false"></label>
<label>Anzeigename<input name="name" value="{{$d.Name}}" maxlength="100"></label>
<label>Passwort (mindestens 12 Zeichen)<input type="password" name="password" autocomplete="new-password" minlength="12" required></label>
<label>Passwort wiederholen<input type="password" name="password2" autocomplete="new-password" minlength="12" required></label>
<button>Einrichten</button></form></section>{{template "foot" .}}{{end}}

{{define "overview"}}{{template "head" .}}{{$d := .D}}
<h1>Übersicht</h1>

{{if $d.Todo}}<section><h2>Offene Schritte</h2><ul class="todo">
{{range $d.Todo}}<li><span>{{.Text}}</span>{{if .Link}} <a href="{{.Link}}">→ {{.LinkText}}</a>{{end}}</li>{{end}}
</ul></section>{{else}}<p class="flash">Alles eingerichtet, keine offenen Schritte.</p>{{end}}

{{if $d.Locked}}<section><h2>Gesperrte Adressen und Konten</h2>
<p class="muted small">Nach 10 Fehlversuchen in 10 Minuten ist eine Adresse für alle Anmeldungen gesperrt (Mailprogramme, diese Oberfläche); jede weitere Sperre binnen 24 Stunden dauert länger (10 Minuten, 1, 6, 24 Stunden). Steckt ein eigenes Gerät mit altem Passwort dahinter, erst dort das Passwort berichtigen, sonst sperrt es sich gleich wieder. Ein „Konto“-Eintrag heißt: viele Fehlversuche aus verschiedenen Adressen – das Konto ist nur für fremde Adressen gesperrt, die eigenen Geräte arbeiten weiter.</p>
<div class="scroll"><table><thead><tr><th>Adresse</th><th>Fehlversuche</th><th>Zuletzt versucht</th><th>gesperrt bis</th><th></th></tr></thead><tbody>
{{range $d.Locked}}<tr><td><code>{{.Key}}</code></td><td>{{.Fails}}</td><td>{{or .Who "–"}}</td><td>{{.Until.UTC.Format "15:04"}} UTC</td>
<td><form method="post" action="/unlock"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="key" value="{{.Key}}"><button class="second">Entsperren</button></form></td></tr>{{end}}
</tbody></table></div></section>{{end}}

<section><h2>Dienste</h2>
<div class="scroll"><table><thead><tr><th>Dienst</th><th>Adresse</th><th>Zustand</th></tr></thead><tbody>
{{range $d.Listeners}}<tr><td>{{.Name}}</td><td>{{.Addr}}</td>
<td><span class="badge {{if .Up}}ok{{else}}off{{end}}">{{.State}}</span></td></tr>{{end}}
<tr><td>Weboberfläche</td><td>diese Seite</td><td><span class="badge ok">läuft</span></td></tr>
</tbody></table></div>
<p class="muted small">Server {{$d.Hostname}}, gestartet {{$d.Started.UTC.Format "02.01.2006 15:04"}} UTC</p></section>

<section><h2>Zertifikat</h2><dl class="kv">
<div><dt>Art</dt><dd><span class="badge {{if $d.Cert.Trusted}}ok{{else}}warn{{end}}">{{$d.Cert.Label}}</span></dd></div>
{{if $d.Cert.Names}}<div><dt>Namen</dt><dd>{{range $i, $n := $d.Cert.Names}}{{if $i}}, {{end}}{{$n}}{{end}}</dd></div>
<div><dt>Gültig bis</dt><dd>{{$d.Cert.NotAfter.UTC.Format "02.01.2006"}} (noch {{$d.Cert.Days}} Tage)</dd></div>{{end}}
</dl>{{if $d.Cert.Problem}}<p class="note">{{$d.Cert.Problem}}</p>{{end}}
<p><a href="/tls">Zertifikat verwalten</a></p></section>

<section><h2>Bestand</h2><dl class="kv">
<div><dt>Domänen</dt><dd><a href="/domains">{{$d.Domains}}</a></dd></div>
<div><dt>Nutzer</dt><dd><a href="/users">{{$d.Users}}</a></dd></div>
<div><dt>Aliase</dt><dd><a href="/aliases">{{$d.Aliases}}</a></dd></div>
<div><dt>Warteschlange</dt><dd><a href="/outbound">{{$d.Queue}} wartende Nachricht(en)</a></dd></div>
</dl></section>
{{template "foot" .}}{{end}}

{{define "users"}}{{template "head" .}}{{$csrf := .CSRF}}{{$d := .D}}
<h1>Nutzer</h1>
<section><h2>Postfächer</h2>
{{if $d.Users}}<div class="scroll"><table><thead><tr><th>Adresse</th><th>Name</th><th>Push</th><th>Rolle</th><th></th></tr></thead><tbody>
{{range $d.Users}}<tr><td><a href="/users/edit?addr={{.Address}}">{{.Address}}</a></td><td>{{.Name}}</td>
<td>{{if .NtfyURL}}an{{else}}<span class="muted">aus</span>{{end}}</td>
<td>{{if .Admin}}Verwalter{{end}}</td>
<td class="act"><a class="btn" href="/users/edit?addr={{.Address}}">Bearbeiten</a></td></tr>{{end}}
</tbody></table></div>{{else}}<p class="muted">Noch keine Nutzer.</p>{{end}}
</section>
<section><h2>Nutzer anlegen</h2>
{{if $d.Domains}}
<form method="post" action="/users/add" class="stack"><input type="hidden" name="csrf" value="{{$csrf}}">
<label>Adresse<span class="addr"><input name="local" required maxlength="64" autocapitalize="none" spellcheck="false">
<span>@</span><select name="domain">{{range $d.Domains}}<option>{{.Name}}</option>{{end}}</select></span></label>
<label>Anzeigename<input name="name" maxlength="100"></label>
<label>Passwort (mindestens 12 Zeichen)<input type="password" name="password" autocomplete="new-password" minlength="12" required></label>
<label>Passwort wiederholen<input type="password" name="password2" autocomplete="new-password" minlength="12" required></label>
<button>Nutzer anlegen</button></form>
{{else}}<p class="muted">Zuerst eine <a href="/domains">Domäne anlegen</a>.</p>{{end}}
</section>
{{template "foot" .}}{{end}}

{{define "aliases"}}{{template "head" .}}{{$csrf := .CSRF}}{{$d := .D}}
<h1>Aliase</h1>
<section><h2>Weiterleitungen auf Postfächer</h2>
{{if $d.Aliases}}<div class="scroll"><table><thead><tr><th>Alias</th><th>Zustellung an</th><th></th></tr></thead><tbody>
{{range $d.Aliases}}<tr><td>{{.Alias}}</td><td>{{.Targets}}</td>
<td class="act"><form method="post" action="/aliases/del"><input type="hidden" name="csrf" value="{{$csrf}}">
<input type="hidden" name="alias" value="{{.Alias}}"><button class="danger">Entfernen</button></form></td></tr>{{end}}
</tbody></table></div>{{else}}<p class="muted">Keine Aliase.</p>{{end}}
</section>
<section><h2>Alias anlegen</h2>
{{if $d.Users}}
<form method="post" action="/aliases/add" class="stack"><input type="hidden" name="csrf" value="{{$csrf}}">
<label>Alias (leer lassen für alle sonst unbekannten Adressen der Domäne)
<span class="addr"><input name="local" maxlength="64" autocapitalize="none" spellcheck="false">
<span>@</span><select name="domain">{{range $d.Domains}}<option>{{.Name}}</option>{{end}}</select></span></label>
<label>Zustellung an<select name="target">{{range $d.Users}}<option>{{.Address}}</option>{{end}}</select></label>
<button>Alias anlegen</button></form>
{{else}}<p class="muted">Zuerst einen <a href="/users">Nutzer anlegen</a>.</p>{{end}}
</section>
{{template "foot" .}}{{end}}

{{define "domains"}}{{template "head" .}}{{$csrf := .CSRF}}{{$d := .D}}
<h1>Domänen</h1>
{{range $d.Domains}}<section><div class="row"><h2>{{.Name}}</h2>
<form method="post" action="/domains/del"><input type="hidden" name="csrf" value="{{$csrf}}">
<input type="hidden" name="domain" value="{{.Name}}"><button class="danger">Entfernen</button></form></div>
<p class="muted">Diese Einträge beim DNS-Anbieter der Domäne anlegen:</p>
<div class="scroll"><table class="dns"><thead><tr><th>Typ</th><th>Name</th><th>Wert</th></tr></thead><tbody>
{{range .DNS}}<tr><td>{{.Type}}</td><td>{{.Name}}</td><td class="wrap"><code>{{.Value}}</code></td></tr>{{end}}
</tbody></table></div>
{{if not .HasDKIM}}<form method="post" action="/domains/dkim" class="inlineform"><input type="hidden" name="csrf" value="{{$csrf}}">
<input type="hidden" name="domain" value="{{.Name}}"><span class="muted">Noch kein DKIM-Schlüssel – ausgehende Mails werden nicht signiert.</span>
<button>DKIM-Schlüssel erzeugen</button></form>{{end}}
</section>
{{else}}<section><p class="muted">Noch keine Domäne.</p></section>{{end}}
<section><h2>Domäne anlegen</h2>
<form method="post" action="/domains/add" class="inline"><input type="hidden" name="csrf" value="{{$csrf}}">
<label>Neue Domäne<input name="domain" placeholder="example.org" required maxlength="253" autocapitalize="none" spellcheck="false"></label>
<button>Domäne anlegen</button></form>
<p class="muted small">Zusätzlich braucht der Server {{$d.Hostname}} einen A- bzw. AAAA-Eintrag mit seiner IP-Adresse;
der Reverse-DNS-Eintrag (PTR) dieser Adresse sollte auf {{$d.Hostname}} zeigen. Bei Versand über einen Smarthost
dessen SPF-Angabe im SPF-Eintrag ergänzen.</p>
</section>
{{template "foot" .}}{{end}}

{{define "tls"}}{{template "head" .}}{{$csrf := .CSRF}}{{$d := .D}}
<h1>Zertifikat</h1>

<section><h2>Aktuelles Zertifikat</h2><dl class="kv">
<div><dt>Art</dt><dd><span class="badge {{if $d.Cert.Trusted}}ok{{else}}warn{{end}}">{{$d.Cert.Label}}</span></dd></div>
{{if $d.Cert.Names}}<div><dt>Namen</dt><dd>{{range $i, $n := $d.Cert.Names}}{{if $i}}, {{end}}{{$n}}{{end}}</dd></div>
<div><dt>Gültig bis</dt><dd>{{$d.Cert.NotAfter.UTC.Format "02.01.2006"}} (noch {{$d.Cert.Days}} Tage)</dd></div>{{end}}
<div><dt>Maildienste</dt><dd>{{if $d.MailTLS}}laufen mit diesem Zertifikat{{else}}aus, solange kein vertrauenswürdiges Zertifikat vorliegt{{end}}</dd></div>
</dl>
{{if $d.Cert.Problem}}<p class="note">{{$d.Cert.Problem}}. Mailprogramme würden dieses Zertifikat ablehnen; deshalb bleiben die Maildienste aus.</p>{{end}}
{{if eq $d.Cert.Kind "staging"}}<p class="note">Das Testzertifikat stammt von der Staging-Umgebung von Let's Encrypt. Browser und
Mailprogramme vertrauen ihm nicht; es dient nur dazu, den Ablauf zu prüfen. Für den Betrieb den Testmodus abschalten und erneut anfordern.</p>{{end}}
{{if eq $d.Cert.Kind "selfsigned"}}<p class="note">Das selbstsignierte Zertifikat schützt nur diese Weboberfläche (der Browser warnt davor).
Mailprogramme erhalten es nie.</p>{{end}}
</section>

{{if eq $d.Mode "acme"}}<section><h2>Let's Encrypt</h2><dl class="kv">
<div><dt>Zustand</dt><dd>{{if $d.St.Running}}<span class="badge warn">Anforderung läuft seit {{$d.RunningFor}}</span>
{{else if $d.St.LastErr}}<span class="badge err">letzter Versuch fehlgeschlagen</span>
{{else if not $d.St.LastOK.IsZero}}<span class="badge ok">zuletzt erfolgreich</span>
{{else}}<span class="badge off">keine Anforderung seit dem Start</span>{{end}}</dd></div>
{{if $d.St.LastErr}}<div><dt>Fehler</dt><dd>{{$d.St.LastErr}} <span class="muted">({{$d.St.LastErrAt.UTC.Format "02.01.2006 15:04"}} UTC)</span></dd></div>{{end}}
{{if not $d.St.LastOK.IsZero}}<div><dt>Ausgestellt</dt><dd>{{$d.St.LastOK.UTC.Format "02.01.2006 15:04"}} UTC{{if $d.St.LastStaging}} (Testmodus){{end}}
für {{range $i, $n := $d.St.LastNames}}{{if $i}}, {{end}}{{$n}}{{end}}, gültig bis {{$d.St.LastExpiry.UTC.Format "02.01.2006"}}</dd></div>{{end}}
</dl>
{{if $d.Log}}<pre class="log">{{$d.Log}}</pre>{{end}}
{{if $d.St.Running}}<p class="muted small">Diese Seite lädt sich alle 5 Sekunden neu. {{if $d.ALPN}}Die Prüfung dauert meist unter einer Minute.{{else}}Die DNS-Prüfung kann einige Minuten dauern.{{end}}</p>{{end}}
<div class="actions">
{{if not $d.ALPN}}<form method="post" action="/tls/inwx-test"><input type="hidden" name="csrf" value="{{$csrf}}"><button class="second">Verbindung zu INWX testen</button></form>
{{end}}<form method="post" action="/tls/obtain"><input type="hidden" name="csrf" value="{{$csrf}}"><button{{if $d.St.Running}} disabled{{end}}>Zertifikat jetzt anfordern</button></form>
</div>
{{if $d.ALPN}}<p class="muted small">Während der Prüfung muss Port 443 (TCP) dieses Anschlusses aus dem Internet auf {{$d.ListenAddr}} dieses Rechners zeigen, auch bei jeder Verlängerung.</p>{{end}}
{{if $d.AdminOn443}}<p class="note">Diese Weboberfläche lauscht selbst auf Port 443. Leitet der Router ihn weiter, ist sie aus dem Internet ansprechbar; dann schützt sie nur noch die Liste der erlaubten Netze. Besser unter „Server“ einen anderen Port wählen, z. B. :8443.</p>{{end}}
<p class="muted small">Verwendet werden immer die gespeicherten Einstellungen. Verlängert wird automatisch, sobald weniger als 30 Tage Gültigkeit bleiben.</p>
</section>{{end}}

<section><h2>Einstellungen</h2>
<form method="post" action="/tls/save" class="stack"><input type="hidden" name="csrf" value="{{$csrf}}">
<fieldset><legend>Betriebsart</legend>
<label class="check"><input type="radio" name="tls_mode" value="acme"{{if eq $d.Mode "acme"}} checked{{end}}>Let's Encrypt (kostenlos, wird automatisch verlängert)</label>
<label class="check"><input type="radio" name="tls_mode" value="files"{{if eq $d.Mode "files"}} checked{{end}}>eigene Zertifikatsdateien</label>
{{if eq $d.Mode "none"}}<label class="check"><input type="radio" name="tls_mode" value="none" checked>kein Zertifikat (nur Testbetrieb)</label>{{end}}
</fieldset>
<fieldset><legend>Let's Encrypt</legend>
<label>E-Mail-Adresse für Let's Encrypt (Hinweise zum Ablauf)<input type="email" name="acme_email" value="{{$d.Email}}" maxlength="254"></label>
<label>Namen im Zertifikat, einer je Zeile<textarea name="acme_names" rows="3" autocapitalize="none" spellcheck="false">{{$d.Names}}</textarea></label>
<label class="check"><input type="checkbox" name="acme_staging" value="1"{{if $d.Staging}} checked{{end}}>Testmodus (Staging-Umgebung; Zertifikat ist nicht vertrauenswürdig, Maildienste starten damit nicht)</label>
<p>So prüft Let's Encrypt, dass die Namen zu diesem Server gehören:</p>
<label class="check"><input type="radio" name="acme_challenge" value="tls-alpn-01"{{if $d.ALPN}} checked{{end}}>über Port 443: mailheim öffnet dafür kurz einen eigenen Server (kein Konto beim DNS-Anbieter nötig)</label>
<label class="check"><input type="radio" name="acme_challenge" value="dns-01"{{if not $d.ALPN}} checked{{end}}>über einen DNS-Eintrag bei INWX (kein offener Port nötig, auch für Namen mit Platzhalter)</label>
</fieldset>
<fieldset><legend>Nur für die Prüfung über Port 443</legend>
<label>Adresse des Prüfservers auf diesem Rechner (leer = :443)<input name="acme_listen" value="{{$d.Listen}}" placeholder=":443" maxlength="100" autocapitalize="none" spellcheck="false"></label>
<p class="muted small">Let's Encrypt fragt immer Port 443 an. Eine andere Adresse nur eintragen, wenn der Router Port 443 von außen auf einen anderen Port dieses Rechners weiterleitet. Jeder Name im Zertifikat muss im DNS auf diesen Anschluss zeigen; Namen mit Platzhalter (*.example.org) sind so nicht möglich.</p>
</fieldset>
<fieldset><legend>Nur für die Prüfung über INWX</legend>
<label>INWX-Nutzername<input name="inwx_user" value="{{$d.INWXUser}}" maxlength="256" autocomplete="off" autocapitalize="none" spellcheck="false"></label>
<label>INWX-Passwort{{if $d.HasINWXPw}} (gespeichert – leer lassen zum Behalten){{end}}
<input type="password" name="inwx_password" autocomplete="new-password" maxlength="256"></label>
{{if $d.HasINWXPw}}<label class="check"><input type="checkbox" name="inwx_password_clear" value="1">gespeichertes Passwort löschen</label>{{end}}
<label>INWX: Geheimnis für die Zwei-Faktor-Anmeldung (TOTP, optional{{if $d.HasTOTP}}; gespeichert – leer lassen zum Behalten{{end}})
<input type="password" name="inwx_totp" autocomplete="off" maxlength="256"></label>
{{if $d.HasTOTP}}<label class="check"><input type="checkbox" name="inwx_totp_clear" value="1">gespeichertes TOTP-Geheimnis löschen</label>{{end}}
</fieldset>
<fieldset><legend>Eigene Zertifikatsdateien</legend>
<label>Zertifikat mit Kette (PEM), Pfad auf dem Server<input name="tls_cert" value="{{$d.CertFile}}" maxlength="1000" autocapitalize="none" spellcheck="false"></label>
<label>Privater Schlüssel (PEM), Pfad auf dem Server<input name="tls_key" value="{{$d.KeyFile}}" maxlength="1000" autocapitalize="none" spellcheck="false"></label>
<p class="muted small">Angenommen wird nur ein Zertifikat einer anerkannten Zertifizierungsstelle, das auf den Hostnamen des Servers ausgestellt und noch gültig ist. Selbstsignierte Zertifikate und Testzertifikate werden abgelehnt, weil Mailprogramme ihnen nicht vertrauen.</p>
</fieldset>
{{template "confirm" .}}
<button>Speichern</button></form></section>
{{template "foot" .}}{{end}}

{{define "outbound"}}{{template "head" .}}{{$csrf := .CSRF}}{{$d := .D}}
<h1>Versand</h1>

<section><h2>Warteschlange</h2>
{{if $d.Queue}}{{range $d.Queue}}<div class="item"><dl class="kv">
<div><dt>Kennung</dt><dd><code>{{.ID}}</code></dd></div>
<div><dt>Von</dt><dd>{{.From}}</dd></div>
<div><dt>An</dt><dd>{{range $i, $r := .Rcpts}}{{if $i}}, {{end}}{{$r}}{{end}}</dd></div>
<div><dt>Versuche</dt><dd>{{.Attempts}}</dd></div>
<div><dt>Nächster Versuch</dt><dd>{{if .Busy}}läuft gerade{{else}}{{.Next.UTC.Format "02.01.2006 15:04"}} UTC{{end}}</dd></div>
{{if .LastErr}}<div><dt>Letzter Fehler</dt><dd>{{.LastErr}}</dd></div>{{end}}</dl>
<div class="actions"><form method="post" action="/queue/retry"><input type="hidden" name="csrf" value="{{$csrf}}">
<input type="hidden" name="id" value="{{.ID}}"><button class="second">jetzt erneut versuchen</button></form>
<form method="post" action="/queue/del"><input type="hidden" name="csrf" value="{{$csrf}}">
<input type="hidden" name="id" value="{{.ID}}"><button class="danger">löschen</button></form></div></div>{{end}}
<p class="muted small">Nachrichten werden bis zu drei Tage lang mit wachsendem Abstand erneut versucht. „Löschen“ verwirft ohne Rückmeldung an den Absender.</p>
{{else}}<p class="muted">Die Warteschlange ist leer.</p>{{end}}
</section>

<section><h2>Einstellungen</h2>
<form method="post" action="/outbound/save" class="stack"><input type="hidden" name="csrf" value="{{$csrf}}">
<fieldset><legend>Smarthost (Versand über einen Anbieter)</legend>
<label>Server und Port (leer = Direktversand; gespeicherte Zugangsdaten werden dann entfernt)
<input name="smarthost_addr" value="{{$d.Addr}}" placeholder="smtp.anbieter.example:587" maxlength="260" autocapitalize="none" spellcheck="false"></label>
<label>Nutzername<input name="smarthost_user" value="{{$d.User}}" maxlength="256" autocomplete="off" autocapitalize="none" spellcheck="false"></label>
<label>Passwort{{if $d.HasPassword}} (gespeichert – leer lassen zum Behalten){{end}}
<input type="password" name="smarthost_password" autocomplete="new-password" maxlength="256"></label>
{{if $d.HasPassword}}<label class="check"><input type="checkbox" name="smarthost_password_clear" value="1">gespeichertes Passwort löschen</label>{{end}}
</fieldset>
<label>TLS beim Direktversand an fremde Mailserver<select name="outbound_tls">
<option value="opportunistic"{{if eq $d.OutboundTLS "opportunistic"}} selected{{end}}>verschlüsseln, wenn die Gegenstelle es anbietet</option>
<option value="require"{{if eq $d.OutboundTLS "require"}} selected{{end}}>nur verschlüsselt mit gültigem Zertifikat</option></select></label>
<label>DKIM-Selektor (Teil des DNS-Namens; nach einer Änderung die DNS-Einträge anpassen)
<input name="dkim_selector" value="{{$d.DKIMSelector}}" required maxlength="63" autocapitalize="none" spellcheck="false"></label>
{{template "confirm" .}}
<button>Speichern</button></form>
<p class="muted small">Die Verbindung zum Smarthost wird immer verschlüsselt und sein Zertifikat geprüft (Port 465: TLS, sonst STARTTLS).</p>
</section>
{{template "foot" .}}{{end}}

{{define "spam"}}{{template "head" .}}{{$csrf := .CSRF}}{{$d := .D}}{{$s := .D.S}}
<h1>Spamschutz</h1>
{{if not $s.Enabled}}<p class="note">Der Spamschutz ist abgeschaltet. Eingehende Mails werden ungeprüft zugestellt.</p>{{end}}
{{range $d.Warnings}}<p class="note">Die Sperrliste <code>{{.}}</code> verweigert Abfragen über den DNS-Server dieses Rechners (häufig bei Spamhaus über öffentliche oder große Provider-Resolver). Sie ist damit wirkungslos. Abhilfe: bei Spamhaus kostenlos einen „Data Query Service“-Schlüssel holen und <code>SCHLÜSSEL.zen.dq.spamhaus.net</code> statt <code>zen.spamhaus.org</code> eintragen, oder den Eintrag entfernen.</p>{{end}}

<section><h2>Seit dem Start</h2><dl class="kv">
<div><dt>angenommen</dt><dd>{{$d.Stats.Accepted}}</dd></div>
<div><dt>in „Junk“ einsortiert</dt><dd>{{$d.Stats.Junk}}</dd></div>
<div><dt>abgelehnt</dt><dd>{{$d.Stats.Rejected}}</dd></div>
<div><dt>Greylisting (vorläufig abgewiesen)</dt><dd>{{$d.Stats.Greylisted}}</dd></div>
<div><dt>Frühstarter abgewiesen</dt><dd>{{$d.Stats.Pregreet}}</dd></div>
</dl></section>

<section><h2>Lernender Filter</h2>
<p>Gelernt: {{$d.BayesSpam}} Spam, {{$d.BayesHam}} erwünschte Nachrichten ({{$d.BayesTokens}} Merkmale).
{{if $d.BayesReady}}Der Filter bewertet mit.{{else}}Er bewertet erst ab je 20 Beispielen mit.{{end}}
{{if not $d.BayesLast.IsZero}}Zuletzt gelernt: {{$d.BayesLast.UTC.Format "02.01.2006 15:04"}} UTC.{{end}}</p>
<p class="muted small">So lernt er: Spam, der noch im Posteingang landet, im Mailprogramm in den Ordner „Junk“ (Werbung/Spam) verschieben. Gelesene Mails in den übrigen Ordnern gelten nach zwölf Stunden als erwünscht. Was der Filter fälschlich nach „Junk“ sortiert hat, einfach zurück in den Posteingang ziehen. Er lernt alle 30 Minuten selbst; der Knopf startet es sofort.</p>
<form method="post" action="/spam/train"><input type="hidden" name="csrf" value="{{$csrf}}"><button class="second">Jetzt lernen</button></form></section>

<section><h2>Letzte Entscheidungen</h2>
{{if $d.Recent}}<div class="scroll"><table><thead><tr><th>Zeit (UTC)</th><th>Ergebnis</th><th>Punkte</th><th>Von / An / Betreff</th><th>Gründe</th></tr></thead><tbody>
{{range $d.Recent}}<tr><td>{{.Time.UTC.Format "02.01. 15:04"}}</td><td>{{.Action}}</td><td>{{printf "%.1f" .Score}}</td>
<td>{{.From}}<br><span class="muted small">{{.IP}}{{if .To}} → {{.To}}{{end}}</span>{{if .Subject}}<br>{{.Subject}}{{end}}</td>
<td class="small">{{range .Reasons}}{{if .Points}}{{.Text}} ({{printf "%+g" .Points}})<br>{{end}}{{end}}</td></tr>{{end}}
</tbody></table></div>{{else}}<p class="muted">Seit dem Start ist noch keine Mail von außen eingegangen.</p>{{end}}
</section>

<section><h2>Einstellungen</h2>
<form method="post" action="/spam/save" class="stack"><input type="hidden" name="csrf" value="{{$csrf}}">
<label class="check"><input type="checkbox" name="enabled" value="1"{{if $s.Enabled}} checked{{end}}>Spamschutz eingeschaltet</label>
<div class="grid2">
<label>Ab so vielen Punkten nach „Junk“<input type="number" name="junk_score" value="{{$s.JunkScore}}" min="1" max="50" step="0.5" required></label>
<label>Ab so vielen Punkten ablehnen (0 = nie)<input type="number" name="reject_score" value="{{$s.RejectScore}}" min="0" max="100" step="0.5" required></label>
</div>
<label class="check"><input type="checkbox" name="greylist" value="1"{{if $s.Greylist}} checked{{end}}>Greylisting für auffällige Absender (erste Mail eines unbekannten, verdächtigen Servers kommt etwa 5–15 Minuten später an)</label>
<label>Sperrlisten (DNSBL), eine je Zeile, optional mit Gewicht: <code>bl.spamcop.net=4</code>
<textarea name="dnsbl" rows="4" autocapitalize="none" spellcheck="false">{{$d.DNSBL}}</textarea></label>
<label>Domänen-Sperrlisten (prüfen Absender- und Linkdomänen), eine je Zeile
<textarea name="domainbl" rows="3" autocapitalize="none" spellcheck="false">{{$d.DomainBL}}</textarea></label>
<label>Erlaubte Absender, nie Spam (Adresse oder Domäne; gilt nur, wenn SPF oder DKIM den Absender bestätigt)
<textarea name="allow" rows="4" autocapitalize="none" spellcheck="false">{{$d.Allow}}</textarea></label>
<label>Gesperrte Absender, immer Spam (Adresse, Domäne oder IP-Netz)
<textarea name="block" rows="4" autocapitalize="none" spellcheck="false">{{$d.Block}}</textarea></label>
<label>Vertrauenswürdige vorgeschaltete Server (IP oder Netz; für sie entfallen Sperrlisten, SPF und Greylisting)
<textarea name="trusted_relays" rows="2" autocapitalize="none" spellcheck="false">{{$d.Relays}}</textarea></label>
{{template "confirm" .}}
<button>Speichern</button></form>
<p class="muted small">Abgelehnte Mails erhält der Absender mit einer Fehlermeldung zurück; Mails, deren Absenderdomäne per DMARC „reject“ verlangt und die nicht von ihr stammen, werden immer abgelehnt. Absender aus dem eigenen Netz werden nicht gegen Sperrlisten geprüft.</p>
</section>
{{template "foot" .}}{{end}}

{{define "server"}}{{template "head" .}}{{$csrf := .CSRF}}{{$d := .D}}{{$c := .D.C}}
<h1>Server</h1>
<section><h2>Einstellungen</h2>
<form method="post" action="/server/save" class="stack"><input type="hidden" name="csrf" value="{{$csrf}}">
<label>Hostname (vollständiger Name, wie im DNS)<input name="hostname" value="{{$c.Hostname}}" required maxlength="253" autocapitalize="none" spellcheck="false"></label>
<fieldset><legend>Adressen der Dienste</legend>
<p class="muted small">Jeweils <code>:Port</code>, <code>IP:Port</code> oder <code>off</code> (abgeschaltet).</p>
<div class="grid2">
<label>SMTP-Empfang von anderen Servern<input name="listen_smtp" value="{{$c.ListenSMTP}}" maxlength="60" autocapitalize="none" spellcheck="false"></label>
<label>Versand mit STARTTLS<input name="listen_submission" value="{{$c.ListenSubmission}}" maxlength="60" autocapitalize="none" spellcheck="false"></label>
<label>Versand mit TLS<input name="listen_smtps" value="{{$c.ListenSMTPS}}" maxlength="60" autocapitalize="none" spellcheck="false"></label>
<label>IMAP mit STARTTLS<input name="listen_imap" value="{{$c.ListenIMAP}}" maxlength="60" autocapitalize="none" spellcheck="false"></label>
<label>IMAP mit TLS<input name="listen_imaps" value="{{$c.ListenIMAPS}}" maxlength="60" autocapitalize="none" spellcheck="false"></label>
<label>Weboberfläche<input name="listen_admin" value="{{$c.ListenAdmin}}" maxlength="60" autocapitalize="none" spellcheck="false"></label>
</div></fieldset>
<label>Maximale Nachrichtengröße in MB (1–200)<input type="number" name="max_message_mb" value="{{$c.MaxMessageMB}}" min="1" max="200" required></label>
<label>Netze mit Zugang zur Weboberfläche, eines je Zeile (CIDR)
<textarea name="admin_allow" rows="7" autocapitalize="none" spellcheck="false">{{$d.Allow}}</textarea></label>
<p class="muted small">Sie sind gerade von {{$d.ClientIP}} aus verbunden. Anfragen aus anderen Netzen erhalten nur eine Fehlerseite.
Netze außerhalb privater Adressbereiche (etwa <code>0.0.0.0/0</code> oder <code>::/0</code>) machen die Oberfläche aus dem Internet erreichbar und werden nur mit dem Haken unten gespeichert.</p>
{{if $d.Public}}<p class="note">Achtung: {{range $i, $n := $d.Public}}{{if $i}}, {{end}}{{$n}}{{end}} liegt außerhalb privater Netze. Die Weboberfläche ist damit aus dem Internet erreichbar.</p>{{end}}
<label class="check"><input type="checkbox" name="confirm_lockout" value="1">Auch speichern, wenn ich mich damit selbst aussperre oder die Oberfläche für öffentliche Netze öffne</label>
{{template "confirm" .}}
<button>Speichern</button></form>
<p class="muted small">Änderungen auf dieser Seite werden erst nach einem Neustart wirksam. Zwei Dienste können nicht dieselbe Adresse nutzen; neue Adressen werden beim Speichern probeweise belegt.</p>
</section>
{{template "foot" .}}{{end}}

{{define "log"}}{{template "head" .}}
<h1>Protokoll</h1>
<section><h2>Letzte 500 Zeilen, neueste zuerst</h2>
{{if .D}}<pre class="log tall">{{.D}}</pre>{{else}}<p class="muted">Noch keine Einträge.</p>{{end}}
<p class="muted small">Zeiten in UTC. Das vollständige Protokoll steht im Systemjournal (<code>journalctl -u mailheim</code>).</p></section>
{{template "foot" .}}{{end}}

{{define "restart"}}{{template "head" .}}{{$csrf := .CSRF}}
<h1>Neustart</h1>
<section><h2>Server neu starten</h2>
<p>{{if .D}}Es gibt gespeicherte Änderungen, die erst nach einem Neustart wirksam werden.{{else}}Es stehen keine Änderungen aus.{{end}}
Der Neustart unterbricht laufende Mailverbindungen für wenige Sekunden. Alle Anmeldungen an dieser Oberfläche gehen verloren; Sie müssen sich danach neu anmelden.</p>
<form method="post" action="/restart" class="stack"><input type="hidden" name="csrf" value="{{$csrf}}">
{{template "confirm" .}}
<button>Jetzt neu starten</button></form></section>
{{template "foot" .}}{{end}}

{{define "restarting"}}<!DOCTYPE html>
<html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{{if .D}}<meta http-equiv="refresh" content="8;url={{.D}}">{{end}}
<title>Neustart – Mailheim</title>
<link rel="stylesheet" href="/static/style.css">
<link rel="icon" type="image/svg+xml" href="/static/icon.svg">
<link rel="apple-touch-icon" href="/static/apple-touch-icon.png"></head><body>
<header><a class="brand" href="/"><img src="/static/icon.svg" alt="" width="28" height="28">Mailheim</a></header><main>
<section class="narrow wide"><h1>Der Server startet neu</h1>
<p>Das dauert einige Sekunden. Ihre Anmeldung ist danach nicht mehr gültig.</p>
{{if .D}}<p><a class="btn" href="{{.D}}">Zur Anmeldung</a></p>
<p class="muted small">Diese Seite wechselt in wenigen Sekunden von selbst dorthin.</p>
{{else}}<p class="muted">Die Weboberfläche ist in der gespeicherten Konfiguration abgeschaltet.</p>{{end}}
</section></main></body></html>{{end}}

{{define "user"}}{{template "head" .}}{{$csrf := .CSRF}}{{$d := .D}}{{$u := .D.U}}
{{if .Me.Admin}}<p><a href="/users">← Nutzer</a></p>{{end}}
<h1>{{$u.Address}}</h1>

<section><h2>Einstellungen</h2>
<form method="post" action="/users/save" class="stack"><input type="hidden" name="csrf" value="{{$csrf}}">
<input type="hidden" name="addr" value="{{$u.Address}}">
<label>Anzeigename<input name="name" value="{{$u.Name}}" maxlength="100"></label>
<label>Push: ntfy-Adresse (leer = kein Push)
<input type="url" name="ntfy_url" value="{{$u.NtfyURL}}" placeholder="https://ntfy.sh/langes-zufaelliges-topic" maxlength="500"></label>
<label>Push: Zugangstoken (optional{{if $d.HasToken}}, gespeichert – leer lassen zum Behalten{{end}})
<input type="password" name="ntfy_token" autocomplete="off" maxlength="200"></label>
<label>Push: Inhalt der Benachrichtigung<select name="push_detail">
<option value="full"{{if eq $u.PushDetail "full"}} selected{{end}}>Absender und Betreff</option>
<option value="sender"{{if eq $u.PushDetail "sender"}} selected{{end}}>nur Absender</option>
<option value="minimal"{{if eq $u.PushDetail "minimal"}} selected{{end}}>nur „Neue E-Mail“</option></select></label>
{{if and .Me.Admin (not $d.Self)}}<label class="check"><input type="checkbox" name="admin" value="1"{{if $u.Admin}} checked{{end}}>
Verwalter (darf alle Einstellungen des Servers ändern)</label>
{{template "confirmrole" .}}{{end}}
<button>Speichern</button></form></section>

<section><h2>Passwort ändern</h2>
<form method="post" action="/users/passwd" class="stack"><input type="hidden" name="csrf" value="{{$csrf}}">
<input type="hidden" name="addr" value="{{$u.Address}}">
{{if $d.Self}}<label>Aktuelles Passwort<input type="password" name="current" autocomplete="current-password" required></label>{{end}}
<label>Neues Passwort (mindestens 12 Zeichen)<input type="password" name="password" autocomplete="new-password" minlength="12" required></label>
<label>Neues Passwort wiederholen<input type="password" name="password2" autocomplete="new-password" minlength="12" required></label>
{{if not $d.Self}}{{template "confirm" .}}{{end}}
<button>Passwort ändern</button></form></section>

<section><h2>Mailprogramm einrichten</h2>
<p><a class="btn" href="/users/mobileconfig?addr={{$u.Address}}">Profil für iPhone, iPad und Mac laden</a></p>
<p class="muted small">Auf dem iPhone holt Apple Mail neue Nachrichten in Abständen ab. Wie oft, steht unter Einstellungen › Apps › Mail › Mail-Accounts › Datenabgleich.</p>
<div class="scroll"><table><thead><tr><th></th><th>Server</th><th>Port</th><th>Sicherheit</th><th>Nutzername</th></tr></thead><tbody>
<tr><td>IMAP</td><td>{{$d.Hostname}}</td><td>993</td><td>SSL/TLS</td><td>{{$u.Address}}</td></tr>
<tr><td>SMTP</td><td>{{$d.Hostname}}</td><td>465</td><td>SSL/TLS</td><td>{{$u.Address}}</td></tr></tbody></table></div></section>

{{if and .Me.Admin (not $d.Self)}}<section><h2>Nutzer entfernen</h2>
<p class="muted">Das Konto und seine Aliase werden entfernt. Die gespeicherten Mails bleiben auf dem Server liegen.</p>
<form method="post" action="/users/del" class="stack"><input type="hidden" name="csrf" value="{{$csrf}}">
<input type="hidden" name="addr" value="{{$u.Address}}">
<label class="check"><input type="checkbox" name="confirm" value="1" required>Ja, {{$u.Address}} entfernen</label>
{{template "confirm" .}}
<button class="danger">Nutzer entfernen</button></form></section>{{end}}
{{template "foot" .}}{{end}}
`

const webCSS = `:root{--bg:#f6f5f2;--card:#fff;--ink:#1d2229;--muted:#667080;--line:#dcd9d2;--accent:#1f5f8b;--accent-ink:#fff;--danger:#a3312b;--ok-bg:#e4f1e6;--ok-ink:#1f5130;--err-bg:#f8e3e1;--err-ink:#7c1f1a;--warn-bg:#fbf0d5;--warn-ink:#6b4a05;--off-bg:#eceae5;--off-ink:#566070}
@media(prefers-color-scheme:dark){:root{--bg:#15181c;--card:#1e2329;--ink:#e7e9ec;--muted:#98a2b0;--line:#333a44;--accent:#6fb1dc;--accent-ink:#0d1b26;--danger:#ef8a83;--ok-bg:#1d3324;--ok-ink:#b6e2c1;--err-bg:#3d1f1d;--err-ink:#f5c1bd;--warn-bg:#3a2f12;--warn-ink:#f0d590;--off-bg:#2a3038;--off-ink:#aab3c0}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
header{display:flex;justify-content:space-between;align-items:center;gap:1rem;padding:.75rem 1.25rem;border-bottom:1px solid var(--line);background:var(--card)}
header form{display:flex;align-items:center;gap:.75rem;margin:0;min-width:0}
.brand{display:inline-flex;align-items:center;gap:.55rem;font-weight:700;letter-spacing:.02em;color:var(--ink);text-decoration:none}
.logo{display:block;margin:0 0 .75rem}
.who{color:var(--muted);font-size:.9rem;overflow-wrap:anywhere}
nav{background:var(--card);border-bottom:1px solid var(--line)}
nav ul{display:flex;flex-wrap:wrap;gap:0 .25rem;list-style:none;margin:0 auto;padding:0 1rem;max-width:58rem}
nav a{display:block;padding:.55rem .6rem;color:var(--muted);text-decoration:none;font-size:.95rem;border-bottom:2px solid transparent}
nav a:hover{color:var(--ink)}
nav a[aria-current]{color:var(--ink);font-weight:600;border-bottom-color:var(--accent)}
main{max-width:58rem;margin:0 auto;padding:1.25rem}
.license{max-width:58rem;margin:0 auto;padding:0 1.25rem 1.25rem;font-size:.8rem;opacity:.7}
h1{font-size:1.5rem;margin:.5rem 0 1rem;overflow-wrap:anywhere}
h2{font-size:1.1rem;margin:0 0 .75rem;overflow-wrap:anywhere}
section{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:1.1rem 1.25rem;margin:0 0 1.25rem}
section.narrow{max-width:24rem;margin:3rem auto}
section.narrow.wide{max-width:32rem}
section>:last-child{margin-bottom:0}
a{color:var(--accent)}
.scroll{overflow-x:auto;margin:0 0 .75rem}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:.45rem .9rem .45rem 0;border-bottom:1px solid var(--line);vertical-align:middle;white-space:nowrap}
th{font-size:.8rem;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
td.act{text-align:right;white-space:nowrap;padding-right:0}
td.wrap{white-space:normal;overflow-wrap:anywhere;min-width:14rem}
table.dns td{vertical-align:top}
td form{margin:0}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.85em}
.muted{color:var(--muted)}
.small{font-size:.85rem}
label{display:block;font-size:.9rem;color:var(--muted)}
input,select,textarea{display:block;width:100%;margin-top:.25rem;padding:.5rem .6rem;font:inherit;color:var(--ink);background:var(--bg);border:1px solid var(--line);border-radius:6px}
textarea{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.9rem;resize:vertical}
input:focus,select:focus,textarea:focus,button:focus-visible,a:focus-visible,summary:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.check{display:flex;gap:.5rem;align-items:flex-start;color:var(--ink)}
.check input{width:auto;margin:.3rem 0 0;flex:none}
.addr{display:flex;align-items:center;gap:.4rem}
.addr input,.addr select{flex:1;min-width:0}
.stack{display:grid;gap:.8rem;max-width:34rem}
.stack button{justify-self:start}
.stack p{margin:0}
fieldset{display:grid;gap:.8rem;margin:0;padding:.8rem .9rem .9rem;border:1px solid var(--line);border-radius:8px;min-width:0}
legend{padding:0 .4rem;font-size:.9rem;font-weight:600;color:var(--ink)}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(13rem,1fr));gap:.8rem}
.inline{display:flex;gap:.75rem;align-items:end;flex-wrap:wrap}
.inline label{flex:1;min-width:12rem}
.inlineform{display:flex;align-items:center;gap:.75rem;flex-wrap:wrap;margin:.25rem 0 0}
.actions{display:flex;gap:.6rem;flex-wrap:wrap;margin:.25rem 0 .75rem}
.actions form{margin:0}
.item{border:1px solid var(--line);border-radius:8px;padding:.35rem .9rem .75rem;margin:0 0 .75rem}
.item .actions{margin:0}
button,.btn{display:inline-block;padding:.5rem .9rem;font:inherit;font-size:.9rem;font-weight:600;color:var(--accent-ink);background:var(--accent);border:1px solid var(--accent);border-radius:6px;cursor:pointer;text-decoration:none}
button.danger{background:transparent;color:var(--danger);border-color:var(--danger)}
button.second{background:transparent;color:var(--accent)}
button[disabled]{opacity:.5;cursor:default}
button.link{background:none;border:none;color:var(--accent);padding:0;font-weight:400;text-decoration:underline;white-space:nowrap}
.row{display:flex;justify-content:space-between;align-items:center;gap:1rem;margin-bottom:.5rem}
.row h2{margin:0}
.row form{margin:0}
pre{margin:.5rem 0 0;padding:.75rem;background:var(--bg);border:1px solid var(--line);border-radius:6px;font-size:.8rem;white-space:pre-wrap;overflow-wrap:anywhere}
pre.log{margin:0 0 .75rem;max-height:18rem;overflow:auto;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
pre.log.tall{max-height:70vh}
.flash,.banner,.note{padding:.7rem 1rem;border-radius:8px;margin:0 0 1.25rem}
.flash{background:var(--ok-bg);color:var(--ok-ink);overflow-wrap:anywhere}
.flash.err{background:var(--err-bg);color:var(--err-ink)}
.banner{display:flex;justify-content:space-between;align-items:center;gap:.75rem 1rem;flex-wrap:wrap;background:var(--warn-bg);color:var(--warn-ink);border:1px solid var(--warn-ink)}
.note{background:var(--warn-bg);color:var(--warn-ink);font-size:.9rem;margin:.75rem 0 0}
.badge{display:inline-block;padding:.1rem .55rem;border-radius:999px;font-size:.82rem;font-weight:600;white-space:normal}
.badge.ok{background:var(--ok-bg);color:var(--ok-ink)}
.badge.warn{background:var(--warn-bg);color:var(--warn-ink)}
.badge.err{background:var(--err-bg);color:var(--err-ink)}
.badge.off{background:var(--off-bg);color:var(--off-ink)}
dl.kv{margin:0 0 .75rem}
dl.kv>div{display:grid;grid-template-columns:10rem 1fr;gap:.25rem 1rem;padding:.45rem 0;border-bottom:1px solid var(--line)}
dl.kv>div:last-child{border-bottom:none}
dt{color:var(--muted);font-size:.9rem}
dd{margin:0;overflow-wrap:anywhere;min-width:0}
ul.todo{margin:0;padding-left:1.2rem}
ul.todo li{margin:.35rem 0}
@media(max-width:34rem){th,td{padding-right:.55rem}.badge{font-size:.78rem}table.dns thead{display:none}table.dns tr{display:block;padding:.5rem 0;border-bottom:1px solid var(--line)}table.dns td{display:inline;border:none;padding:0 .5rem 0 0;white-space:normal;overflow-wrap:anywhere}table.dns td.wrap{display:block;padding:.25rem 0 0;min-width:0}dl.kv>div{grid-template-columns:1fr;gap:0}main{padding:1rem .75rem}nav ul{padding:0 .4rem}nav a{padding:.5rem .5rem}header{padding:.6rem .75rem}section{padding:1rem .9rem}}
`
