#!/usr/bin/env python3
import os, json, sqlite3, secrets, hashlib, hmac, time, base64, binascii, re, threading, tempfile, zipfile, shutil, struct
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlsplit, quote
from datetime import datetime, timezone

os.umask(0o077)
ROOT=Path(__file__).resolve().parent
DATA=Path(os.environ.get('DATA_DIR','/data')); DATA.mkdir(parents=True,exist_ok=True)
DB=DATA/'sternsinger.sqlite3'
SECURE=os.environ.get('COOKIE_SECURE','false').lower() in ('true','1','yes')
MAX_BODY=28*1024*1024
ROLES={'Sternträger','Kaspar','Melchior','Balthasar','Helfer','Begleiter','Mittagessen','Andere Aufgabe',''}
lock=threading.Lock(); attempts={}

def conn():
    c=sqlite3.connect(DB,timeout=20); c.row_factory=sqlite3.Row; return c

def pw_hash(p):
    salt=secrets.token_bytes(16); out=hashlib.scrypt(p.encode(),salt=salt,n=16384,r=8,p=1,dklen=32)
    return salt.hex()+':'+out.hex()
def pw_check(p,stored):
    if not stored: return False
    try:
        salt,expected=stored.split(':'); actual=hashlib.scrypt(p.encode(),salt=bytes.fromhex(salt),n=16384,r=8,p=1,dklen=32)
        return hmac.compare_digest(actual,bytes.fromhex(expected))
    except (ValueError,TypeError): return False

def init():
    with conn() as c:
        c.execute('PRAGMA journal_mode=WAL')
        c.executescript('''CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, role TEXT NOT NULL, csrf TEXT NOT NULL, expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS documents (id TEXT PRIMARY KEY, created TEXT NOT NULL, name TEXT NOT NULL, age TEXT NOT NULL, role TEXT NOT NULL, filename TEXT NOT NULL, pdf BLOB NOT NULL, png BLOB NOT NULL, owner TEXT NOT NULL, digest TEXT NOT NULL, UNIQUE(owner,digest));''')
        if not c.execute("SELECT 1 FROM settings WHERE key='admin'").fetchone():
            password=os.environ.get('ADMIN_PASSWORD','')
            if password and len(password)<12: raise RuntimeError('ADMIN_PASSWORD muss mindestens 12 Zeichen haben.')
            if not password:
                password=secrets.token_urlsafe(18)
                print('ERSTSTART – Administrator-Passwort (jetzt in Portainer-Logs sichern und im Adminbereich ändern): '+password,flush=True)
            c.execute('INSERT INTO settings VALUES (?,?)',('admin',pw_hash(password)))
        c.execute('DELETE FROM sessions WHERE expires<=?',(int(time.time()),))

def setting(c,key):
    r=c.execute('SELECT value FROM settings WHERE key=?',(key,)).fetchone();return r['value'] if r else None

def digest_token(s): return hashlib.sha256(s.encode()).hexdigest()
def throttle(key):
    now=time.monotonic()
    with lock:
        if len(attempts)>5000:
            for k,v in list(attempts.items()):
                if now-v[0]>600: attempts.pop(k,None)
            if len(attempts)>5000: return False
        start,n=attempts.get(key,(now,0))
        if now-start>300: start,n=now,0
        if n>=8: return False
        attempts[key]=(start,n+1); return True

def clear_attempts(key):
    with lock: attempts.pop(key,None)

def safe_name(v):
    v=re.sub(r'[^\w-]+','-',v,flags=re.UNICODE).strip('-_')[:80]
    return v or 'Ohne-Name'

class HTTPError(Exception):
    def __init__(self,status,msg): self.status=status; self.msg=msg

class Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    server_version='Sternsinger/10'
    def log_message(self,fmt,*args):
        # Do not log request URLs (may contain document IDs) or user data.
        pass
    def reply(self,status,data=b'',ctype='text/plain; charset=utf-8',headers=()):
        self.send_response(status);self.send_header('Content-Type',ctype);self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('X-Frame-Options','DENY');self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self'; font-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        for k,v in headers:self.send_header(k,v)
        self.end_headers();self.wfile.write(data)
    def j(self,obj,status=200,headers=()):self.reply(status,json.dumps(obj,ensure_ascii=False).encode(),'application/json; charset=utf-8',headers)
    def redirect(self,path):self.reply(303,headers=(('Location',path),))
    def session(self,c):
        try:
            cookies=SimpleCookie(self.headers.get('Cookie','')); raw=cookies['stern_session'].value
            if not re.fullmatch(r'[A-Za-z0-9_-]{40,100}',raw): return None
            return c.execute('SELECT * FROM sessions WHERE token=? AND expires>?',(digest_token(raw),int(time.time()))).fetchone()
        except (KeyError,ValueError):return None
    def require(self,c,role=None,write=False):
        s=self.session(c)
        if not s:raise HTTPError(401,'Bitte melde dich erneut an.')
        if role and s['role']!=role:raise HTTPError(403,'Kein Zugriff.')
        if write and not hmac.compare_digest(self.headers.get('X-CSRF-Token',''),s['csrf']):raise HTTPError(403,'Ungültige Sitzung. Bitte lade die Seite neu.')
        return s
    def cookie(self,value,maxage):return f'stern_session={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={maxage}'+('; Secure' if SECURE else '')
    def body(self):
        if self.headers.get('X-App-Request')!='1' or self.headers.get('Sec-Fetch-Site')=='cross-site':raise HTTPError(403,'Anfrage nicht erlaubt.')
        if self.headers.get('Content-Type','').split(';')[0]!='application/json':raise HTTPError(415,'JSON erwartet.')
        try:n=int(self.headers.get('Content-Length','0'))
        except ValueError:raise HTTPError(400,'Ungültige Anfrage.')
        limit=MAX_BODY if self.get_path()=='/api/documents' else 8192
        if not 0<n<=limit:
            self.close_connection=True;raise HTTPError(413,'Datei zu groß oder Anfrage leer.')
        try:
            d=json.loads(self.rfile.read(n));assert isinstance(d,dict);return d
        except (ValueError,AssertionError):raise HTTPError(400,'Ungültige Anfrage.')
    def serve_page(self,name):self.reply(200,(ROOT/name).read_bytes(),'text/html; charset=utf-8')
    def get_path(self):return urlsplit(self.path).path
    def do_GET(self):
        try:self.get()
        except HTTPError as e:self.j({'error':e.msg},e.status)
        except (BrokenPipeError,ConnectionResetError):pass
        except Exception as e:print('GET-Fehler:',type(e).__name__,flush=True);self.j({'error':'Serverfehler.'},500)
    def get(self):
        path=self.get_path()
        with conn() as c:
            s=self.session(c)
            if path in ('/','/login'):
                if s:self.redirect('/admin' if s['role']=='admin' else '/generator')
                else:self.serve_page('login.html')
            elif path=='/admin-login':
                if s and s['role']=='admin':self.redirect('/admin')
                else:self.serve_page('login.html')
            elif path=='/generator':
                if not s or s['role']!='participant':self.redirect('/')
                else:self.serve_page('index.html')
            elif path=='/admin':
                if not s or s['role']!='admin':self.redirect('/admin-login')
                else:self.serve_page('admin.html')
            elif path=='/api/session':
                s=self.require(c);self.j({'role':s['role'],'csrf':s['csrf']})
            elif path=='/api/admin/documents':
                self.require(c,'admin');rows=c.execute('SELECT id,created,name,age,role,filename FROM documents ORDER BY created DESC,id DESC').fetchall();self.j({'documents':[dict(r) for r in rows],'pinSet':bool(setting(c,'pin'))})
            elif path=='/api/admin/zip':
                self.require(c,'admin')
                with tempfile.TemporaryFile() as f:
                    with zipfile.ZipFile(f,'w',zipfile.ZIP_STORED) as z:
                        for r in c.execute('SELECT id,filename,pdf,png FROM documents ORDER BY created DESC'):
                            for ext in ('pdf','png'):z.writestr(r['id'][:12]+'/'+r['filename']+'.'+ext,r[ext])
                    f.seek(0,2);size=f.tell();f.seek(0)
                    self.send_response(200);self.send_header('Content-Type','application/zip');self.send_header('Content-Length',str(size));self.send_header('Content-Disposition','attachment; filename="Sternsinger-Steckbriefe.zip"');self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.end_headers();shutil.copyfileobj(f,self.wfile)
            elif (m:=re.fullmatch(r'/api/admin/documents/([a-f0-9]{32})/(pdf|png|preview)',path)):
                self.require(c,'admin');id_,ext=m.groups();col='png' if ext=='preview' else ext
                r=c.execute(f'SELECT filename,{col} FROM documents WHERE id=?',(id_,)).fetchone()
                if not r:raise HTTPError(404,'Steckbrief nicht gefunden.')
                disposition='inline' if ext=='preview' else 'attachment'
                self.reply(200,r[col],'image/png' if col=='png' else 'application/pdf',(('Content-Disposition',f"{disposition}; filename*=UTF-8''{quote(r['filename']+'.'+col)}"),))
            else:raise HTTPError(404,'Nicht gefunden.')
    def do_POST(self):
        try:self.post()
        except HTTPError as e:self.close_connection=True;self.j({'error':e.msg},e.status)
        except (BrokenPipeError,ConnectionResetError):pass
        except Exception as e:print('POST-Fehler:',type(e).__name__,flush=True);self.close_connection=True;self.j({'error':'Serverfehler. Bitte versuche es erneut.'},500)
    def post(self):
        path=self.get_path()
        with conn() as c:
            if path!='/api/login':
                self.require(c,role='participant' if path=='/api/documents' else ('admin' if path.startswith('/api/admin/') else None),write=True)
            d=self.body()
            if path=='/api/login':
                role=d.get('role'); secret=d.get('secret')
                if role not in ('admin','participant') or not isinstance(secret,str) or len(secret)>256:raise HTTPError(400,'Ungültige Anmeldung.')
                key=(self.client_address[0],role)
                if not throttle(key):raise HTTPError(429,'Zu viele Anmeldeversuche. Bitte warte fünf Minuten.')
                stored=setting(c,'admin' if role=='admin' else 'pin')
                if not stored and role=='participant':raise HTTPError(403,'Der Administrator hat noch keinen PIN vergeben.')
                if not pw_check(secret,stored):raise HTTPError(401,'PIN oder Passwort stimmt nicht.')
                clear_attempts(key);old=self.session(c)
                if old:c.execute('DELETE FROM sessions WHERE token=?',(old['token'],))
                raw=secrets.token_urlsafe(32);csrf=secrets.token_urlsafe(32);ttl=7200 if role=='admin' else 43200
                c.execute('DELETE FROM sessions WHERE expires<=?',(int(time.time()),));c.execute('INSERT INTO sessions VALUES (?,?,?,?)',(digest_token(raw),role,csrf,int(time.time())+ttl));c.commit()
                self.j({'ok':True,'next':'/admin' if role=='admin' else '/generator'},headers=(('Set-Cookie',self.cookie(raw,ttl)),));return
            s=self.require(c,write=True)
            if path=='/api/logout':
                c.execute('DELETE FROM sessions WHERE token=?',(s['token'],));c.commit();self.j({'ok':True},headers=(('Set-Cookie',self.cookie('',0)),));return
            if path=='/api/documents':
                if s['role']!='participant':raise HTTPError(403,'Kein Zugriff.')
                name=d.get('name','');age=d.get('age','');role=d.get('role','')
                if not all(isinstance(v,str) for v in (name,age,role)) or len(name)>36 or role not in ROLES or (age and (not age.isdigit() or not 1<=int(age)<=120)):raise HTTPError(400,'Ungültige Angaben.')
                name=name.strip();
                if not name or not role:raise HTTPError(400,'Bitte gib deinen Namen und deine Aufgabe an.')
                try:
                    pdf=base64.b64decode(d['pdf'],validate=True);png=base64.b64decode(d['png'],validate=True)
                except (KeyError,TypeError,ValueError,binascii.Error):raise HTTPError(400,'Datei konnte nicht gelesen werden.')
                if not (10<len(pdf)<=10*1024*1024 and 24<len(png)<=10*1024*1024 and pdf.startswith(b'%PDF-') and png.startswith(b'\x89PNG\r\n\x1a\n') and png[12:16]==b'IHDR' and struct.unpack('>II',png[16:24])==(2480,3508)):raise HTTPError(400,'PDF oder PNG hat ein ungültiges Format oder ist zu groß.')
                digest=hashlib.sha256(pdf+png+json.dumps([name,age,role]).encode()).hexdigest();id_=secrets.token_hex(16);fn='Sternsinger-Steckbrief-'+safe_name(name)+'-'+(age+'-Jahre' if age else 'Alter-offen')
                c.execute('INSERT OR IGNORE INTO documents VALUES (?,?,?,?,?,?,?,?,?,?)',(id_,datetime.now(timezone.utc).isoformat(),name,age,role,fn,pdf,png,s['token'],digest));r=c.execute('SELECT id FROM documents WHERE owner=? AND digest=?',(s['token'],digest)).fetchone();c.commit();self.j({'ok':True,'id':r['id']});return
            if s['role']!='admin':raise HTTPError(403,'Kein Zugriff.')
            if path=='/api/admin/pin':
                pin=d.get('pin','')
                if not isinstance(pin,str) or not re.fullmatch('[0-9]{6,12}',pin):raise HTTPError(400,'Der PIN muss 6 bis 12 Ziffern haben.')
                c.execute("INSERT OR REPLACE INTO settings VALUES ('pin',?)",(pw_hash(pin),));c.execute("DELETE FROM sessions WHERE role='participant'");c.commit();self.j({'ok':True});return
            if path=='/api/admin/password':
                current=d.get('current','');new=d.get('new','')
                if not isinstance(current,str) or not isinstance(new,str) or len(current)>256 or not 12<=len(new)<=256:raise HTTPError(400,'Das neue Passwort benötigt mindestens 12 Zeichen.')
                key=(self.client_address[0],'password-change')
                if not throttle(key):raise HTTPError(429,'Zu viele Versuche. Bitte warte fünf Minuten.')
                if not pw_check(current,setting(c,'admin')):raise HTTPError(401,'Das aktuelle Passwort stimmt nicht.')
                clear_attempts(key);c.execute("UPDATE settings SET value=? WHERE key='admin'",(pw_hash(new),));c.execute("DELETE FROM sessions WHERE role='admin' AND token<>?",(s['token'],));c.commit();self.j({'ok':True});return
            if (m:=re.fullmatch(r'/api/admin/documents/([a-f0-9]{32})/delete',path)):
                c.execute('DELETE FROM documents WHERE id=?',(m.group(1),));c.commit();self.j({'ok':True});return
            raise HTTPError(404,'Nicht gefunden.')

if __name__=='__main__':
    init();port=int(os.environ.get('PORT','8080'));server=ThreadingHTTPServer(('0.0.0.0',port),Handler);print(f'Sternsinger-App gestartet auf Port {port}',flush=True)
    server.serve_forever()
