<img src="static/icon.svg" alt="" width="96" height="96">

# Mailheim

![Overview WebUI: all services running (SMTP, Sending, IMAP, WebUI)](static/uebersicht.png)

**Your mail. Your home.**

[Deutsch](README.md) | **English**

## What is Mailheim for?

Mailheim is a small mail server for your home. It is meant for individuals and families who
have mail addresses under their own domain and want to keep their mail on their own
hardware, for example on a Raspberry Pi.

**A typical example:** A family owns a domain. Everyone gets a mailbox and reads mail as
usual in Apple Mail, Thunderbird or another IMAP app. Mailheim receives the mail, filters
spam and stores everything at home. Setup and administration happen in the browser.

**A good fit if you**

- own a domain and can change its DNS records,
- have a publicly reachable address and access to your router,
- need a few mailboxes and want one single, manageable program,
- are willing to look after updates, backups and logs yourself.

**Not a good fit if you**

- need mail for a company, a public authority or especially sensitive communication,
- expect high availability, webmail, calendars or contacts,
- need to see new mail on the iPhone immediately (see
  [New mail on the iPhone](#new-mail-on-the-iphone)).

**Status:** Mailheim is a private project at an early stage. A previous version is in daily
use on a Raspberry Pi. This version has been checked with the Go tests and the web interface tests, but not yet
on a real Raspberry Pi or with a real iPhone. The
[vulnerability scan](#running-the-vulnerability-scan-yourself) has not been run on this version either. The protocol code is written from scratch and has
not been reviewed by third parties.

**Language:** The web interface, the command line, the code comments and
[SECURITY.md](SECURITY.md) are in German. This page gives the German labels where you need them.

**Before you start:** Test with a spare domain first. Do not rely on this server alone for
password resets of important accounts. Large providers often refuse mail from home
connections, so you will usually need a [smarthost](#sending-through-a-smarthost).

## Features

One single Go program without third-party libraries (Go standard library only, Go 1.26 or newer).

- **Receiving by SMTP** (port 25) for your own domains
- **Sending** for signed-in users (port 465 with TLS, port 587 with STARTTLS), directly to
  other mail servers or through a smarthost, with a DKIM signature
- **IMAP** (port 993 with TLS, port 143 with STARTTLS) for Apple Mail on iPhone, iPad and Mac,
  Thunderbird, Outlook, K-9 and others
- **Web interface** for the whole setup and operation: first setup, users, aliases, domains
  with their DNS records, certificate, sending and queue, server settings, log, restart; every
  user can change their own password and push settings there
- **Let's Encrypt** with automatic renewal: through a short-lived server of its own on port 443
  (no further account needed) or through a DNS record at the registrar INWX
- **Command line** for scripts and as emergency access (domains, users, aliases, catch-all)
- **Push** for new mail through ntfy, optional and off by default, set per user
- **Configuration profile** for the iPhone (`mailheim mobileconfig`)

The security properties, a comparison with BSI guidelines and the OWASP Top 10, and the open
points are in [SECURITY.md](SECURITY.md) (German).

## Building

    go build -o mailheim .

For a Raspberry Pi or another ARM server:

    GOOS=linux GOARCH=arm64 go build -o mailheim-linux-arm64 .

## Installing on a Raspberry Pi

Nothing has to be prepared: no configuration file, no directory, no user. Copy the program
(`mailheim-linux-arm64`), `install.sh` and `mailheim.service` into one directory on the Pi, then:

    sudo sh install.sh                     # program next to the script
    sudo sh install.sh --sicherung         # also sets up a daily backup

The script

1. finds a mailheim instance that was started by hand (or a `mailheim.json` under `/home`,
   `/root`, `/opt`, `/srv`, `/usr/local`), asks you and stops it,
2. takes over configuration, users, mailboxes and certificates to `/var/lib/mailheim`
   (the old directory stays unchanged),
3. creates the service user `mailheim`, installs the program and the service, and enables autostart,
4. sets up the command `mailheimctl` for the command line,
5. starts the service and shows which services run on which ports; on a new installation it
   also shows the address and the one-time code for the first setup.

More options: `--von <directory>` names the old installation to take over (needed when several
are found), `--ja` answers all questions with yes.

    /var/lib/mailheim/mailheim.json     configuration (0600), maintained by the web interface
    /var/lib/mailheim/data/           accounts, mailboxes, queue, keys, certificates

To install a new program version, run the same script again. Configuration and data are kept.

## First setup in the browser

Without installing a service, this is enough:

    mailheim serve

If the configuration file is missing, the server creates it with its directory and default
values (permissions 0700/0600). Without `-c` this is `mailheim.json` in the current directory.
The data directory `data` is created next to it, or where `MAILHEIM_DATA_DIR` points. Other
commands (`user`, `domain`, …) do not create a configuration. They tell you to start the
server first.

On the first start there is no certificate and no administrator yet:

- The server creates a self-signed certificate that protects **only the web interface**. The
  browser warns about it, and you have to confirm this on the first visit.
- The mail services (SMTP, IMAP) stay off until a trusted certificate is set up. The server
  never offers mail services with a self-signed, expired or test certificate, not even when
  you enter such a file as your own certificate. Every certificate is checked against the
  trust anchors of the operating system and against the host name.
- The program output (`journalctl -u mailheim`) shows the address of the first setup with a
  one-time code, for example

      Ersteinrichtung: https://192.168.1.20:8443/setup  Code: 3f9c…

  The same code is in the file `setup-code` in the data directory.

Open `https://<server>:8443/` in the browser. The setup page asks for the code, the host name
of the server, the first mail domain, and the address and password of the administrator.
After that the administrator is signed in. The overview shows the remaining steps (restart,
certificate, DKIM, smarthost) with links to the right pages. Once an administrator exists,
`/setup` can no longer be reached and the code is invalid.

In new configurations the web interface can be reached in the local network
(`"listen_admin": ":8443"`), but only from the networks in `admin_allow`. The default is the
server itself and private networks (127.0.0.0/8, ::1, 10.0.0.0/8, 172.16.0.0/12,
192.168.0.0/16, fc00::/7, fe80::/10). All other addresses only get an error page. Still, do
not forward port 8443 to the internet on your router. Existing configurations keep their value
for `listen_admin`; if `admin_allow` is missing there, the same default applies.

### Menus of the web interface

| Menu | Content |
|---|---|
| Übersicht (overview) | running services, certificate, queue, totals, remaining setup steps |
| Nutzer (users) | create, edit and remove mailboxes; password, push, iPhone profile |
| Aliase (aliases) | forwarding and catch-all |
| Domänen (domains) | add and remove domains, create DKIM keys, DNS records with the right values |
| Zertifikat (certificate) | Let's Encrypt (through port 443 or INWX) or your own certificate files; state and log of the request |
| Versand (sending) | smarthost, TLS policy, DKIM selector; queue with "retry now" and "delete" |
| Spam | spam protection: thresholds, greylisting, block lists, allowed and blocked senders; counters, learning state, latest decisions with reasons |
| Server | host name, addresses of the services, maximum message size, allowed networks |
| Protokoll (log) | the last 500 log lines |

Users without the administrator role only see their own account.

Settings on the pages Zertifikat, Versand and Server ask for the administrator's password.
The same applies to three actions on a user's page: granting or removing the administrator
role, setting the password of another account, and removing an account. Creating users needs
no second password prompt. Settings are checked, saved in `mailheim.json` and **take effect
after a restart**. Until then a notice with the button "Neustart" (restart) is shown at the
top. The restart also needs the password. It interrupts mail connections for a few seconds
and ends all sessions of the web interface. While a certificate request is running, a restart
is refused. Changes to users, aliases and domains, new DKIM keys and a newly issued
certificate take effect immediately. The interface never shows stored passwords (smarthost,
INWX); an empty field keeps the stored value.

If you have locked yourself out (`admin_allow`, `listen_admin`), correct `mailheim.json` by
hand and restart the service. The page Server warns you beforehand and saves such a
combination only after you confirm it. It asks for the same confirmation for networks outside
private address ranges (such as `0.0.0.0/0`). It does not save two services on the same address,
or addresses that cannot be used on this machine.

Do not put the web interface behind a reverse proxy: `admin_allow` and the lock after failed
attempts go by the address of the TCP connection.

### As a service

`install.sh` does all of this (see above). By hand the steps would be:

    useradd --system --home-dir /var/lib/mailheim --no-create-home --shell /usr/sbin/nologin mailheim
    install -m 0755 mailheim-linux-arm64 /usr/local/bin/mailheim
    install -m 0644 mailheim.service /etc/systemd/system/
    systemctl daemon-reload && systemctl enable --now mailheim
    journalctl -u mailheim            # shows address and code of the first setup

With your own certificate files, the service user needs read access to certificate and key.

### Command line

The commands are useful for scripts, or when the administrator's password is lost. With the
installed service use `mailheimctl`, which runs mailheim as the user `mailheim` with the
configuration of the service:

    sudo mailheimctl domain add example.org
    sudo mailheimctl user add markus@example.org Markus Beispiel
    sudo mailheimctl user passwd markus@example.org
    sudo mailheimctl user admin markus@example.org on           # administrator role
    sudo mailheimctl alias add info@example.org markus@example.org
    sudo mailheimctl alias add @example.org markus@example.org  # catch-all
    sudo mailheimctl dkim example.org

Run directly as root, mailheim refuses these commands as long as the files belong to the user
`mailheim`. Newly written files would otherwise belong to root, and the service could no
longer read them. The error message names the right command.

Changes to users, domains and aliases take effect immediately.

### DNS records per domain

The page Domänen shows these records for each domain with the actual values.

| Type | Name | Value |
|---|---|---|
| A/AAAA | mail.example.org | IP address of the server |
| MX | example.org | `10 mail.example.org.` |
| TXT | example.org | `v=spf1 mx -all` (with a smarthost, add its SPF entry) |
| TXT | mail._domainkey.example.org | output of `mailheim dkim example.org` |
| TXT | _dmarc.example.org | `v=DMARC1; p=quarantine; rua=mailto:postmaster@example.org` |

The reverse DNS record (PTR) of the server's IP address should also point to `mail.example.org`.

### Let's Encrypt certificate

Before every certificate, Let's Encrypt checks that the names in it belong to this server.
There are two ways; you choose one on the page Zertifikat.

| | through port 443 | through DNS at INWX |
|---|---|---|
| Technical name | TLS-ALPN-01 | DNS-01 |
| Account at the DNS provider | not needed | INWX credentials in `mailheim.json` |
| Port open to the internet | 443 (TCP), for every renewal too | none |
| Wildcard names (`*.example.org`) | no | yes |

New installations start with port 443. If you already use Mailheim with INWX, you do not have
to change anything: it stays that way until you switch. **Neither way needs port 80.**

#### Check through port 443

For the check, Mailheim opens a small server of its own, usually for a few seconds, and closes
it again. It answers only the request from Let's Encrypt and serves nothing else. Requirements:

- Every name in the certificate points to your connection in DNS (A record, AAAA for IPv6).
- The router permanently forwards port 443 (TCP) to this machine, because renewals need it
  too. If there is an AAAA record, port 443 must also be reachable over IPv6; Let's Encrypt
  tries IPv6 first.
- Port 443 is free on this machine. Outside the check, Mailheim does not listen there.

If port 443 is already taken on this machine, enter another port as "Adresse des Prüfservers"
(address of the check server), for example `:8444`. The router must then forward the outer
port 443 to that port. Let's Encrypt always asks on port 443. A proxy in front has to pass the
TLS connection through unchanged and must not run health checks against the check server,
because it runs only during the check.

If the web interface itself is on port 443, it answers the check as well. This is not
recommended: with the forwarding, it could be reached from the internet. Leave it on 8443.

#### Check through INWX

The server creates the record `_acme-challenge.<name>` itself through the INWX interface and
removes it again. It does not have to be reachable from the internet for this. Requirement:
the domain of the host name is managed at INWX (INWX name servers). An `_acme-challenge` name
that points to another zone by CNAME is not supported.

Enter the INWX user name and password; if two-factor sign-in is active on the INWX account,
also the TOTP secret (the string that INWX shows when you set up two-factor sign-in). After
saving, "Verbindung zu INWX testen" (test the connection) shows the zones of the account or
the error message.

The INWX credentials are stored in plain text in `mailheim.json` (permissions 0600), because
the server needs them for every renewal. They allow changes to the INWX account. If INWX offers
restricted access for DNS only for the account, use that. After a switch to port 443 they are
no longer needed, and you can delete them on the page.

#### Requesting the certificate

Enter on the page Zertifikat: mode "Let's Encrypt", mail address, names in the certificate
(default: the host name of the server) and the way of checking. Domains with special
characters (IDN) are not supported.

1. Tick **Testmodus** (test mode), save, then "Zertifikat jetzt anfordern" (request the
   certificate now). Test mode uses the staging environment of Let's Encrypt with generous
   limits, so mistakes show up without using the quota of the real environment. The page
   shows the state and the log of the run and, after an error, what to do. Through port 443
   this usually takes less than a minute, through DNS several minutes. If the server cannot
   confirm the DNS record itself (for example because the router redirects DNS queries), the
   page shows a warning and the server continues after a short wait.
2. Untick test mode, save, and request again.
3. Restart: only then do the mail services start with the new certificate. If a valid one was
   already in use, no restart is needed.

If the log says "ist bereits autorisiert" (already authorized), Let's Encrypt remembered an
earlier check and did **not** check port 443 this time. This happens shortly after switching
the way of checking; a mistake at the router would then show up only at a later renewal.

A test certificate is not trusted. It is stored separately and used only by the web interface;
the mail services do not start with it.

Twice a day the server checks the remaining lifetime and renews the certificate when fewer
than 30 days are left, the production certificate even when test mode is still ticked. The new
certificate is loaded without a restart. If the old one had already expired or was unusable at
the start (so the mail services were not running), a restart is needed afterwards. If the
renewal fails, the reason is on the page Zertifikat and in the log. The overview warns when
fewer than 15 days are left.

### Your own certificate files

Choose the mode "eigene Zertifikatsdateien" (own certificate files) and enter the paths of the
certificate (with its chain) and the key in PEM format. They are saved only if both files are
regular files (at most 1 MiB), match each other, and the certificate is trusted: issued by an
authority that the operating system trusts (the intermediate certificates belong in the file),
for the host name of the server, and not expired. Otherwise the message names the reason. If
the files change later (for example through certbot), the server reloads them without a
restart. It does not take over a certificate that fails the check. If the certificate fails
the check at the start (for example because it has expired), the mail services stay off and
the overview names the reason. On a system without installed root certificates (package
`ca-certificates`) no certificate passes the check.

### Sending through a smarthost

On home connections, outgoing port 25 is usually blocked, and mail from such addresses is
often refused. In that case enter a smarthost on the page Versand (server and port, user name,
password). The connection to the smarthost is always encrypted and its certificate is checked.
The same page shows the queue: messages that could not be delivered yet, with the latest error.

### Configuration file

You can also edit `mailheim.json` by hand (restart afterwards). It is checked at the start, and
errors name the field. Among the fields are `tls_mode` (`acme`, `files` or `none`), `acme`
(`challenge`: `tls-alpn-01` or `dns-01`, `listen`, `email`, `staging`, `names`, `inwx_user`, `inwx_password`, `inwx_totp_secret`) and
`admin_allow` (list of networks). `"listen_admin": "off"` turns the web interface off. If a mail
service cannot use its address, the server starts anyway and shows the error in the overview.
If the web interface cannot use its address, the mail services keep running without it (message
in the log). The program ends with an error code only if no service can start at all. Two
services on the same address are refused at the start.

## iPhone and other clients

The easiest way: `mailheim mobileconfig markus@example.org > markus.mobileconfig`, send the
file to the iPhone (AirDrop), tap it and install it under Settings → Profile Downloaded. The
iPhone asks for the password itself; it is not in the profile. The profile is not signed, and
iOS points this out.

By hand (all clients):

| | Server | Port | Security | User name |
|---|---|---|---|---|
| IMAP | mail.example.org | 993 | SSL/TLS | full address |
| SMTP | mail.example.org | 465 | SSL/TLS | full address |

The folders Sent, Drafts, Trash, Junk and Archive are marked as special folders, and Apple Mail
assigns them automatically.

### New mail on the iPhone

Apple Mail fetches the mail of an IMAP account at intervals and then notifies you itself. No
extra service is needed for this. You set the interval on the iPhone:

1. Open Settings › Apps › Mail › Mail Accounts › Fetch New Data (on older iOS versions
   Settings › Mail › Accounts › Fetch New Data).
2. Choose Fetch for the account if something else is set there.
3. Choose a schedule at the bottom, for example Every 15 Minutes.
4. Allow notifications under Settings › Apps › Mail › Notifications.

**This is not instant push.** New mail only appears at the next fetch, so with Every 15 Minutes
there is a matching delay. iOS decides on the exact moment, and it can take longer. Opening Mail
fetches right away. Two cases slow it down further:

- **Automatically:** the iPhone fetches in the background only while it is charging and on Wi-Fi.
- **Low Power Mode:** iOS turns fetching off as long as it is on.

If you are waiting for an important code or link by mail, it is best to open Mail yourself.

Programs with IMAP IDLE (Thunderbird, K-9, FairEmail, Apple Mail on the Mac) learn about new
mail immediately.

## Push notifications through ntfy (optional)

If you want to be notified immediately on the iPhone, you can also use [ntfy](https://ntfy.sh).
It is a separate service with its own app. It is off by default, and mailheim then sends
nothing there.

1. Install the ntfy app on the iPhone and subscribe to a topic with a long, random name.
2. `mailheim user push markus@example.org https://ntfy.sh/<random-topic> sender`
   (or the user enters the address on their own page of the web interface)

Levels of detail: `full` (sender as title, subject as text), `sender` (sender only), `minimal`
(only "Neue E-Mail"). With a public ntfy server, its operator sees the content of the
notification. In that case choose `minimal` or run ntfy yourself (for your own ntfy server,
follow the ntfy documentation on iOS). An access token can be given as a fourth argument. `off`
turns push off.

## Spam protection

mailheim checks incoming mail from other servers (port 25) itself. This is on from the start.
Settings, counters and the latest decisions with their reasons are in the web interface under
**Spam**.

| Stage | Check |
|---|---|
| Connection | Clients that send before the greeting are refused. IP address against block lists (default: Spamhaus ZEN, SpamCop, PSBL), reverse DNS, HELO name. |
| Sender | SPF at MAIL FROM; DKIM and DMARC after receipt. If the sender's domain asks for "reject" by DMARC and the mail does not come from it (fake bank, parcel service …), the mail is refused. Forgeries of your own domain cost points. |
| Greylisting | If a sender already looks suspicious at the connection (for example no reverse DNS), the first attempt gets "try again later". Real servers deliver again after a few minutes, spam senders mostly do not. Other senders are not delayed. |
| Content | Recipient not in To/Cc (stronger if only a foreign address is there), delivery only through catch-all, missing date, Message-ID missing or without a domain, image instead of text, display name with a foreign address, no DKIM signature (large senders have all signed since 2024), sender domain without MX/A, endings often used for spam (.online, .solutions …). |
| Domain block lists | Sender and link domains against Spamhaus DBL, SURBL and URIBL. Detects throwaway domains whose servers are not on any IP block list yet. |
| Learning filter | Learns from the folder Junk: move spam to Junk in your mail program (Apple Mail: Move to Junk), and wrongly sorted mail back to the inbox. Takes part from 20 examples of each kind. Senders that someone has already written to count as more trustworthy. |
| Lists | Allowed senders (work only if SPF or DKIM confirms the sender, otherwise a forged sender could abuse the list) and blocked senders or IP networks. |

Every finding adds points. From 5 points the mail goes to the folder Junk (without a push
notification), from 12 points it is refused. The sender then gets an error message from their
own server, and mailheim creates no bounce messages. Every accepted mail carries the headers
`Authentication-Results` and `X-Mailheim-Spam-Score` with the reasons. Senders from your own
network are not checked against block lists.

Spamhaus does not answer queries through public DNS resolvers (Google, Cloudflare), and often
not through large providers either. The page Spam reports this. The remedy is to create a free
DQS key at Spamhaus and to enter `KEY.zen.dq.spamhaus.net` (IP list) as well as
`KEY.dbl.dq.spamhaus.net` and `KEY.zrd.dq.spamhaus.net` (domains; ZRD contains domains that were
registered only hours ago).

mailheim always checks the recipient address of the envelope: foreign domains are refused
without sign-in (no open relay), unknown users of your own domains with 550. The "To:" line in
the mail itself is free text. Bulk senders write any address there and send the mail to the
real recipients by Bcc.

A common source of spam is a catch-all alias (`@domain` → user): it accepts mail to every
invented address. If you do not need it, remove it under Aliase.

## Where data is stored

    data/accounts.json                    domains, users (password hash), aliases
    data/mail/<address>/<folder>/         index.json + one <uid>.eml per message
    data/queue/                           outgoing messages
    data/dkim/<domain>.pem                DKIM keys
    data/spam/bayes.gob, greylist.json    spam protection: learned data (checksums only), greylisting
    data/tls/acme-cert.pem, acme-key.pem  certificate from Let's Encrypt
    data/tls/acme-staging-*.pem           test certificate (web interface only)
    data/tls/acme-account-*.pem           account key at Let's Encrypt
    data/tls/selfsigned-*.pem             self-signed certificate (web interface only)
    data/setup-code                       setup code, only until the first administrator exists

Backup: copy the directory `data/` and `mailheim.json` (both contain secrets).

## Limits of this version

- No virus filter; the spam protection knows the Public Suffix List only approximately (for
  DMARC alignment with domains such as `example.co.uk`)
- No quotas per mailbox
- No POP3, no webmail
- IMAP: no CONDSTORE/QRESYNC, no subscription management (all folders count as subscribed), the
  flag `\Recent` is not kept
- Full-text search reads the messages from disk for every search (enough for family mailboxes,
  slow with very large mailboxes)

## Tests

`go test -race .` checks without a network: the ACME client, the check through port 443 and the INWX connection against
simulated counterparts, certificate management, the configuration check, the protection of all
routes of the web interface, and the corrections from the second review (`TestFixed…`, see
SECURITY.md). With the race detector it takes a few minutes, depending on the machine.

The Python tests run against a locally started server. `test/setup.sh` builds the race build
and creates certificate, configuration and test users in a directory of its own (default
`/tmp/mailheim-test`; start the tests there). `test/e2e.py` checks receiving, sending, IMAP, push
and DKIM (needs `aiosmtpd` and `dkimpy`). `test/web.py` checks the web interface: rights per
role, all pages and forms, repeated password prompts, first setup, `admin_allow`, service
addresses, queue, restart, and the start with an untrusted certificate. It starts more server
instances for this. `test/shots.py` operates the interface in Chromium (Playwright) and saves
screenshots. `test/fuzz.py` sends malformed input and checks the sign-in lock.

The test certificate is self-signed. The server accepts it only when it is started with
`SSL_CERT_FILE=<path>/cert.pem` (`test/setup.sh` does this). It must be issued for `localhost` and
still be valid. No test talks to the real Let's Encrypt or the real INWX.

## Running the vulnerability scan yourself

With `govulncheck`, the checking tool of the Go project, you can find out yourself whether Mailheim
is affected by known vulnerabilities in Go. **The scan has not been run on this version yet.**

You need Go (1.26 or newer), the source code of this repository and an internet connection,
because the tool queries the Go vulnerability database `vuln.go.dev`. In the folder with the
source code:

    go install golang.org/x/vuln/cmd/govulncheck@latest
    "$(go env GOPATH)/bin/govulncheck" ./...

You can also check a program that is already built:

    "$(go env GOPATH)/bin/govulncheck" -mode=binary ./mailheim

If there is a finding, the output names the vulnerability and the Go version that fixes it.
Because Mailheim uses only the Go standard library, the usual remedy is to update Go and build
Mailheim again. If a finding concerns Mailheim's own code, please report it as described in
[SECURITY.md](SECURITY.md). The scan only finds vulnerabilities that are already known and does not
replace a review of the Mailheim code.

For a monthly scan on the server there is `test/mailheim-vulncheck-setup.sh`. How to call it is
explained at the top of the script (in German).

## Licence and legal notes

Copyright (C) 2026 Markus Schultheis

Licensed under the PolyForm Noncommercial License 1.0.0.

Anyone may view, use, modify and share mailheim as long as the use is **noncommercial**
(licence `PolyForm-Noncommercial-1.0.0`, text in [LICENSE](LICENSE)). Use by charitable
organisations, educational and research institutions, and public or government bodies is
expressly permitted. **Commercial** use requires a separate agreement with the author.

**Note:** mailheim is therefore *source-available*, but it is **neither "free software"
nor "open source"** in the FSF or OSI sense, because those require that commercial use be
allowed. There is no warranty. Only the licence text itself is binding. The source-code
link in the web interface footer is optional; the licence does not require you to release
the source code.

    go build -ldflags "-X main.sourceURL=https://…" -o mailheim .

**Trademarks.** Apple, iPhone, iPad and Mac are trademarks of Apple. The names only describe
compatibility here. mailheim is not connected with Apple, and Apple has neither checked nor
recommended it.

**How it was made.** The code was written with the support of an AI (Claude by Anthropic).

Please do not report security issues in public. Report them privately through GitHub or by mail
to <sec-mailheim@computer-barssel.de>. Details are in [SECURITY.md](SECURITY.md).
