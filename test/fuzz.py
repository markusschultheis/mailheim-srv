# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import socket, ssl, random, time
ctx=ssl.create_default_context(cafile='cert.pem'); PW='korrekt-pferd-batterie'
random.seed(7)
frag=['FETCH','UID','STORE','SEARCH','1:*','*','0','4294967296','(',')','[',']','<','>','BODY[','BODY.PEEK[1.2.3.HEADER.FIELDS (','{5}','{99999999999}','{3+}','"','\\','NIL','OR','NOT','(((((((((((((((((((((((((','COPY','MOVE','INBOX','../..','%','LIST','""','APPEND','SELECT','IDLE','DONE','EXPUNGE','FLAGS','+FLAGS','\\Seen','BODY[]<0.0>','BODY[1.MIME]<5.-1>','BODY[9999999999]','HEADER','SENTON','1-Jan-2020','LARGER','x','\x00','\xff','RENAME','CREATE','DELETE','STATUS','(MESSAGES)','CLOSE','BODYSTRUCTURE','ENVELOPE','1,2,,3',':',' ']
def conn():
    k=ctx.wrap_socket(socket.create_connection(('localhost',2993)),server_hostname='localhost'); k.settimeout(0.3)
    k.sendall(b'a LOGIN alice@example.test '+PW.encode()+b'\r\nb SELECT INBOX\r\n'); return k
k=conn(); n=0
for i in range(4000):
    cmd=('t%d '%i+' '.join(random.choice(frag) for _ in range(random.randint(1,7)))+'\r\n').encode('latin1')
    try:
        k.sendall(cmd)
        if i%40==0:
            try:
                while k.recv(65536): pass
            except socket.timeout: pass
    except OSError:
        n+=1; k=conn()
print('IMAP-Fuzz fertig, Verbindungsabbrüche (erwartet bei übergroßen Literalen/IDLE):',n)
# SMTP garbage
for i in range(300):
    k=socket.create_connection(('127.0.0.1',2525)); k.settimeout(0.3)
    try:
        k.sendall(b'EHLO x\r\n'+b''.join((random.choice(['MAIL FROM:','RCPT TO:','DATA','AUTH PLAIN ','STARTTLS','RSET','<','>','@','a@example.test','\r\n','\r\n','.\r\n',' ','SIZE=','\xff','\x00','x'*random.randint(1,6000)])).encode('latin1') for _ in range(40)))
        k.recv(65536)
    except OSError: pass
    k.close()
print('SMTP-Fuzz fertig')
# still alive?
import imaplib
M=imaplib.IMAP4_SSL('localhost',2993,ssl_context=ctx); print('Server lebt:', M.login('alice@example.test',PW)[0]); M.logout()
# brute force lockout
t=time.time(); res=[]
for i in range(12):
    try:
        M=imaplib.IMAP4_SSL('localhost',2993,ssl_context=ctx); M.login('alice@example.test','falsches-passwort-%d'%i); res.append('?')
    except Exception as e: res.append(str(e)[:40])
print('Sperre nach Fehlversuchen:', res[9:], 'Dauer %.0fs'%(time.time()-t))
