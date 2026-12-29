# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import smtplib, imaplib, ssl, threading, http.server, time, base64, socket, sys, re, asyncio
from email.message import EmailMessage
from aiosmtpd.controller import Controller
from aiosmtpd.smtp import AuthResult
import dkim
ctx = ssl.create_default_context(cafile='cert.pem')
PW='korrekt-pferd-batterie'
fails=[]
def check(name, cond, info=''):
    print(('OK   ' if cond else 'FAIL ')+name, info if not cond else '')
    if not cond: fails.append(name)

# fake ntfy
pushes=[]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n=int(self.headers.get('Content-Length',0)); pushes.append((self.path, dict(self.headers), self.rfile.read(n).decode()))
        self.send_response(200); self.end_headers()
    def log_message(self,*a): pass
threading.Thread(target=http.server.HTTPServer(('127.0.0.1',2580),H).serve_forever,daemon=True).start()

# smarthost sink with STARTTLS + AUTH
relayed=[]
class Sink:
    async def handle_DATA(self, server, session, envelope):
        relayed.append((envelope.mail_from, envelope.rcpt_tos, envelope.original_content)); return '250 OK'
def auth(server, session, envelope, mech, data):
    return AuthResult(success=(data.login==b'relay' and data.password==b'relaypw'))
sctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sctx.load_cert_chain('cert.pem','key.pem')
Controller(Sink(),hostname='127.0.0.1',port=2526,tls_context=sctx,require_starttls=True,authenticator=auth,auth_required=True).start()

def mk(frm,to,subj,body='Hallo Welt, Grüße!',attach=True):
    m=EmailMessage(); m['From']=frm; m['To']=to; m['Subject']=subj; m['Message-ID']='<%f@test>'%time.time(); m['Date']='Tue, 24 Nov 2026 12:00:00 +0000'
    m.set_content(body)
    if attach: m.add_attachment(b'PDFDATA'*100, maintype='application', subtype='pdf', filename='bericht.pdf')
    return m

# --- MX inbound ---
s=smtplib.SMTP('127.0.0.1',2525); s.ehlo('sender.test')
check('mx: kein AUTH angeboten', not s.has_extn('auth'))
check('mx: STARTTLS angeboten', s.has_extn('starttls'))
s.send_message(mk('Erika Müller <erika@remote.test>','alice@example.test','Prüfung äöü 1'))
s.send_message(mk('erika@remote.test','info@example.test','Alias-Test', attach=False))
s.send_message(mk('erika@remote.test','alice+tag@example.test','Plus-Test', attach=False))
s.send_message(mk('erika@remote.test','irgendwer@example.test','Catchall', attach=False))
try: s.sendmail('a@remote.test',['x@fremd.test'],'Subject: x\r\n\r\nx'); check('mx: Relay abgelehnt',False)
except smtplib.SMTPRecipientsRefused as e: check('mx: Relay abgelehnt', list(e.recipients.values())[0][0]==554)
try: s.sendmail('a@remote.test',['alice@example.test'],b'Subject: big\r\n\r\n'+b'x'*70+b'\r\n'*1+ (b'y'*70+b'\r\n')*40000); check('mx: Größenlimit',False)
except smtplib.SMTPException as e: check('mx: Größenlimit', '552' in str(e), str(e))
s.quit()
# bare LF / smuggling
k=socket.create_connection(('127.0.0.1',2525)); f=k.makefile('rwb')
def tx(b): f.write(b); f.flush()
f.readline(); tx(b'EHLO x\r\n')
while f.readline()[3:4]==b'-': pass
tx(b'MAIL FROM:<a@remote.test>\r\n'); f.readline(); tx(b'RCPT TO:<alice@example.test>\r\n'); f.readline(); tx(b'DATA\r\n'); f.readline()
tx(b'Subject: smuggle\r\n\r\nx\n.\nMAIL FROM:<evil@x>\r\n.\r\n'); r=f.readline()
check('mx: bare LF abgelehnt', r.startswith(b'550'), r)
tx(b'MAIL FROM:<a@remote.test> SIZE=99999999\r\n'); check('mx: SIZE-Parameter', f.readline().startswith(b'552'))
tx(b'MAIL FROM:<a@re\x00mote.test>\r\n'); check('mx: ungültiger Absender', f.readline().startswith(b'501'))
tx(b'AUTH PLAIN AAAA\r\n'); check('mx: AUTH verweigert', f.readline().startswith(b'503'))
k.close()

# --- submission ---
s=smtplib.SMTP('localhost',2587); s.ehlo()
check('587: kein AUTH vor TLS', not s.has_extn('auth'))
s.starttls(context=ctx); s.ehlo(); check('587: AUTH nach TLS', s.has_extn('auth'))
try: s.sendmail('alice@example.test',['bob@example.test'],'x'); check('587: ohne Anmeldung abgelehnt',False)
except smtplib.SMTPSenderRefused as e: check('587: ohne Anmeldung abgelehnt', e.smtp_code==530)
t0=time.time()
try: s.login('alice@example.test','falsch-falsch-falsch'); check('587: falsches Passwort',False)
except smtplib.SMTPAuthenticationError: check('587: falsches Passwort (verzögert)', time.time()-t0>1.9)
s.close()
s=smtplib.SMTP_SSL('localhost',2465,context=ctx); s.login('alice@example.test',PW)
try: s.sendmail('bob@example.test',['erika@remote.test'],'Subject: spoof\r\n\r\nx'); check('465: fremder Absender abgelehnt',False)
except smtplib.SMTPSenderRefused as e: check('465: fremder Absender abgelehnt', e.smtp_code==550)
s.send_message(mk('alice@example.test','bob@example.test, erika@remote.test','Ausgehend', attach=False), from_addr='info@example.test')
s.quit()
time.sleep(3)
check('smarthost: Nachricht weitergeleitet', len(relayed)==1 and relayed[0][1]==['erika@remote.test'], relayed)
if relayed:
    raw=relayed[0][2]
    pub=re.search(r'p=([A-Za-z0-9+/=]+)', open('dkimrec.txt').read()).group(1)
    ok=dkim.verify(raw, dnsfunc=lambda name, timeout=5: ('v=DKIM1; k=rsa; p='+pub).encode())
    check('dkim: Signatur gültig (dkimpy)', ok)
    check('dkim: Client-IP nicht im Received', b'127.0.0.1' not in raw)

# --- push ---
time.sleep(1)
check('push: 3 Benachrichtigungen für alice, keine für bob', len(pushes)==3 and all(p[0]=='/geheim-topic' for p in pushes), pushes)
if pushes:
    p=pushes[0]; from email.header import decode_header, make_header
    check('push: Titel=Absender, Text=Betreff, Token', str(make_header(decode_header(p[1]['Title'])))=='Erika Müller' and p[2]=='Prüfung äöü 1' and p[1].get('Authorization')=='Bearer tok123', p)

# --- IMAP ---
k=socket.create_connection(('127.0.0.1',2143)); f=k.makefile('rwb'); g=f.readline()
check('143: LOGINDISABLED vor TLS', b'LOGINDISABLED' in g and b'STARTTLS' in g, g)
tx(b'a LOGIN alice@example.test '+PW.encode()+b'\r\n'); check('143: LOGIN ohne TLS abgelehnt', b'PRIVACYREQUIRED' in f.readline()); k.close()
M=imaplib.IMAP4('localhost',2143); M.starttls(ctx); check('143: STARTTLS+Login', M.login('alice@example.test',PW)[0]=='OK'); M.logout()
M=imaplib.IMAP4_SSL('localhost',2993,ssl_context=ctx)
try: M.login('alice@example.test','x'*12); check('imap: falsches Passwort',False)
except imaplib.IMAP4.error: check('imap: falsches Passwort', True)
M=imaplib.IMAP4_SSL('localhost',2993,ssl_context=ctx); M.login('alice@example.test',PW)
typ,boxes=M.list(); names=b' '.join(boxes)
check('imap: LIST mit Special-Use', b'\\Sent' in names and b'\\Trash' in names and b'INBOX' in names, boxes)
typ,d=M.select('INBOX'); check('imap: SELECT 3 Nachrichten', d==[b'3'], d)
typ,d=M.fetch('1','(UID FLAGS RFC822.SIZE INTERNALDATE ENVELOPE BODYSTRUCTURE)'); line=d[0] if isinstance(d[0],bytes) else b''.join(x if isinstance(x,bytes) else b''.join(x) for x in d)
print('     ',line[:400])
check('imap: ENVELOPE/BODYSTRUCTURE', b'"erika" "remote.test"' in line and b'"APPLICATION" "PDF"' in line and b'"MIXED"' in line and b'bericht.pdf' in line, line)
typ,d=M.fetch('1','(BODY.PEEK[HEADER.FIELDS (SUBJECT FROM)])'); check('imap: HEADER.FIELDS', b'Subject:' in d[0][1] and b'Received' not in d[0][1], d)
typ,d=M.fetch('1','(BODY.PEEK[1])'); check('imap: BODY[1] Textteil', 'Hallo Welt, Grüße!' in base64.b64decode(d[0][1]).decode() if b'Hallo' not in d[0][1] else True, d)
typ,d=M.fetch('1','(BODY.PEEK[2])'); check('imap: BODY[2] Anhang', base64.b64decode(d[0][1])==b'PDFDATA'*100)
typ,d=M.fetch('1','(BODY.PEEK[2.MIME])'); check('imap: BODY[2.MIME]', b'application/pdf' in d[0][1])
typ,d=M.fetch('1','(FLAGS)'); check('imap: PEEK setzt kein \\Seen', b'Seen' not in d[0], d)
typ,d=M.fetch('1','(BODY[]<0.20>)'); check('imap: Teilabruf <0.20>', len(d[0][1])==20 and b'BODY[]<0>' in d[0][0], d)
typ,d=M.fetch('1','(FLAGS)'); check('imap: BODY[] setzt \\Seen', b'\\Seen' in d[0], d)
typ,d=M.fetch('2','(BODY.PEEK[])'); check('imap: Return-Path + Received', d[0][1].startswith(b'Return-Path: <erika@remote.test>\r\nReceived: from sender.test ([127.0.0.1])'), d[0][1][:200])
typ,d=M.search(None,'UNSEEN'); check('imap: SEARCH UNSEEN', d==[b'2 3'], d)
typ,d=M.search(None,'SUBJECT','"Alias"'); check('imap: SEARCH SUBJECT', d==[b'2'], d)
typ,d=M.search('UTF-8','SUBJECT','"Prüfung äöü"'.encode()); check('imap: SEARCH kodierter Betreff', d==[b'1'], d)
typ,d=M.search(None,'BODY','"Grüße"'.encode()); check('imap: SEARCH BODY (dekodiert)', d==[b'1 2 3'], d)
typ,d=M.search(None,'OR','FROM','nobody','(SINCE 1-Jan-2020 NOT SEEN LARGER 10)'); check('imap: SEARCH OR/NOT/Gruppe', d==[b'2 3'], d)
typ,d=M.uid('SEARCH','ALL'); check('imap: UID SEARCH', d==[b'1 2 3'], d)
typ,d=M.store('2','+FLAGS','(\\Flagged $Wichtig)'); check('imap: STORE', b'\\Flagged' in d[0] and b'$Wichtig' in d[0], d)
check('imap: CREATE', M.create('Projekte/2026')[0]=='OK'); check('imap: CREATE ../ abgelehnt', M.create('../../etc')[0]=='NO')
typ,d=M.uid('COPY','2','Projekte/2026'); cu=M.response('COPYUID')[1]; check('imap: UID COPY + COPYUID', typ=='OK' and cu and cu[0].endswith(b' 2 1'), (d,cu))
typ,d=M.status('"Projekte/2026"','(MESSAGES UNSEEN UIDNEXT)'); check('imap: STATUS', b'MESSAGES 1 UNSEEN 1 UIDNEXT 2' in d[0], d)
# second session: IDLE gets new mail + expunge
k=ssl.create_default_context(cafile='cert.pem').wrap_socket(socket.create_connection(('localhost',2993)),server_hostname='localhost'); f=k.makefile('rwb'); f.readline()
tx(b'a LOGIN alice@example.test '+PW.encode()+b'\r\n'); f.readline(); tx(b'b SELECT INBOX\r\n')
while not f.readline().startswith(b'b OK'): pass
tx(b'c IDLE\r\n'); check('imap: IDLE startet', f.readline().startswith(b'+'))
s=smtplib.SMTP('127.0.0.1',2525); s.send_message(mk('erika@remote.test','alice@example.test','Während IDLE',attach=False)); s.quit()
k.settimeout(5); r=f.readline(); check('imap: IDLE meldet neue Mail sofort', r==b'* 4 EXISTS\r\n', r); f.readline()
typ,d=M.uid('MOVE','1','Trash'); check('imap: UID MOVE', typ=='OK', d)
r=f.readline(); check('imap: IDLE meldet EXPUNGE aus anderer Sitzung', r==b'* 1 EXPUNGE\r\n', r)
tx(b'DONE\r\n'); check('imap: IDLE DONE', f.readline().startswith(b'c OK'))
tx(b'd FETCH 1:* (UID)\r\n'); l=[]
while True:
    r=f.readline(); l.append(r)
    if r.startswith(b'd '): break
check('imap: Sequenznummern nach EXPUNGE', l[:3]==[b'* 1 FETCH (UID 2)\r\n',b'* 2 FETCH (UID 3)\r\n',b'* 3 FETCH (UID 4)\r\n'], l)
k.close()
typ,d=M.noop(); typ,d=M.select('INBOX'); check('imap: nach MOVE 3 Nachrichten', d==[b'3'], d)
M.store('1','+FLAGS','(\\Deleted)'); typ,d=M.expunge(); check('imap: EXPUNGE', d==[b'1'], d)
msg=mk('alice@example.test','x@y.test','Entwurf',attach=False).as_bytes().replace(b'\n',b'\r\n')
typ,d=M.append('Drafts','(\\Draft)',imaplib.Time2Internaldate(time.time()),msg); check('imap: APPEND + APPENDUID', typ=='OK' and b'APPENDUID' in d[0], d)
M.select('Drafts'); typ,d=M.fetch('1','(FLAGS RFC822)'); check('imap: APPEND Inhalt identisch', d[0][1]==msg and b'\\Draft' in d[0][0])
check('imap: RENAME', M.rename('Projekte','Archiv2')[0]=='OK'); typ,boxes=M.list('""','Archiv2/%'); check('imap: Unterordner mit umbenannt', b'Archiv2/2026' in boxes[0], boxes)
check('imap: DELETE INBOX abgelehnt', M.delete('INBOX')[0]=='NO'); check('imap: DELETE mit Unterordner abgelehnt', M.delete('Archiv2')[0]=='NO'); check('imap: DELETE', M.delete('Archiv2/2026')[0]=='OK')
typ,d=M.select('Sent'); M.logout()
M=imaplib.IMAP4_SSL('localhost',2993,ssl_context=ctx); M.login('bob@example.test',PW); typ,d=M.select('INBOX'); check('imap: bob hat Catch-all + interne Mail', d==[b'2'], d)
typ,d=M.fetch('2','(BODY.PEEK[HEADER])'); check('imap: interne Mail ohne Client-IP', b'authenticated client' in d[0][1] and b'127.0.0.1' not in d[0][1], d[0][1]); M.logout()
print('\nFEHLER:',fails if fails else 'keine')
