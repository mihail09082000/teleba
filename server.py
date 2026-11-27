import os, sqlite3, hashlib, secrets, json, time, threading, urllib.request, re, base64, binascii
from collections import defaultdict, deque
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie
from urllib.parse import urlparse, parse_qs
DB='teleba.db'
# Process-local limits: replace with shared storage for multiple instances.
limits=defaultdict(deque)
limit_lock=threading.Lock()
def db():
 c=sqlite3.connect(DB,timeout=10); c.row_factory=sqlite3.Row; return c
with db() as c:
 c.executescript('CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE COLLATE NOCASE, salt TEXT, password TEXT); CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER, created INTEGER); CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, sender INTEGER, recipient INTEGER, body TEXT, created INTEGER);')
with db() as c:
 c.execute("CREATE TABLE IF NOT EXISTS profiles(user_id INTEGER PRIMARY KEY, avatar TEXT NOT NULL DEFAULT '', wallpaper TEXT NOT NULL DEFAULT '', font_size INTEGER NOT NULL DEFAULT 15)")
 c.execute('CREATE TABLE IF NOT EXISTS call_signals(id INTEGER PRIMARY KEY, sender INTEGER NOT NULL, recipient INTEGER NOT NULL, call_id TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL, created INTEGER NOT NULL)')
 c.execute('CREATE TABLE IF NOT EXISTS login_events(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, created INTEGER NOT NULL, event TEXT NOT NULL)')
 c.execute('CREATE TABLE IF NOT EXISTS folders(id INTEGER PRIMARY KEY, owner INTEGER NOT NULL, name TEXT NOT NULL)')
 c.execute('CREATE TABLE IF NOT EXISTS folder_items(folder_id INTEGER NOT NULL, kind TEXT NOT NULL, item_id INTEGER NOT NULL, UNIQUE(folder_id,kind,item_id))')
 c.execute('CREATE TABLE IF NOT EXISTS contacts(owner INTEGER NOT NULL, contact INTEGER NOT NULL, UNIQUE(owner,contact))')
 c.executescript('CREATE TABLE IF NOT EXISTS groups_chat(id INTEGER PRIMARY KEY, name TEXT NOT NULL, owner INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS group_members(group_id INTEGER NOT NULL, user_id INTEGER NOT NULL, UNIQUE(group_id,user_id)); CREATE TABLE IF NOT EXISTS group_messages(id INTEGER PRIMARY KEY, group_id INTEGER NOT NULL, sender INTEGER NOT NULL, body TEXT NOT NULL, created INTEGER NOT NULL);')
try: os.chmod(DB, 0o600)
except OSError: pass
def digest(p,s): return hashlib.pbkdf2_hmac('sha256',p.encode(),bytes.fromhex(s),200000).hex()
class Handler(BaseHTTPRequestHandler):
 def security_headers(self):
  self.send_header('X-Content-Type-Options','nosniff')
  self.send_header('Referrer-Policy','no-referrer')
  self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; base-uri 'none'; form-action 'self'")
 def rate_limit(self, key, count, period):
  now=time.time()
  with limit_lock:
   # Cap memory growth from stale clients.
   if len(limits)>10000:
    for k in list(limits):
     if not limits[k] or limits[k][-1]<now-3600: del limits[k]
   q=limits[key]
   while q and q[0]<now-period: q.popleft()
   if len(q)>=count: return False
   q.append(now); return True
 def reply(self,obj,status=200,cookie=None):
  data=json.dumps(obj,ensure_ascii=False).encode(); self.send_response(status); self.send_header('Content-Type','application/json; charset=utf-8'); self.send_header('Content-Length',str(len(data))); self.send_header('Cache-Control','no-store'); self.security_headers();
  if cookie: self.send_header('Set-Cookie',cookie)
  self.end_headers(); self.wfile.write(data)
 def user(self,c):
  cookie=SimpleCookie(); cookie.load(self.headers.get('Cookie','')); token=cookie.get('session');
  return c.execute('SELECT users.id,username FROM users JOIN sessions ON users.id=sessions.user_id WHERE token=? AND sessions.created>?',(token.value if token else '',int(time.time())-30*86400)).fetchone()
 def do_GET(self):
  p=urlparse(self.path)
  if p.path=='/':
   data=open('index.html','rb').read(); self.send_response(200); self.send_header('Content-Type','text/html; charset=utf-8'); self.send_header('Content-Length',str(len(data))); self.security_headers(); self.end_headers(); self.wfile.write(data); return
  with db() as c:
   u=self.user(c)
   if not u: return self.reply({'error':'Войдите в аккаунт'},401)
   if p.path=='/api/me': return self.reply(dict(u))
   if p.path=='/api/profile':
    row=c.execute('SELECT avatar,wallpaper,font_size FROM profiles WHERE user_id=?',(u['id'],)).fetchone(); return self.reply(dict(row) if row else {'avatar':'','wallpaper':'','font_size':15})
   if p.path=='/api/users':
    rows=c.execute("SELECT u.id,u.username,COALESCE(p.avatar,'') AS avatar FROM users u LEFT JOIN profiles p ON p.user_id=u.id WHERE u.id!=? ORDER BY u.username",(u['id'],)).fetchall(); return self.reply([dict(x) for x in rows])
   if p.path=='/api/turn':
    token=os.environ.get('TURNIX_API_TOKEN','')
    if not token: return self.reply({'error':'Защищённые звонки ещё не настроены: необходим TURN-сервер.'},503)
    if not self.rate_limit(('turn-user',u['id']),12,3600): return self.reply({'error':'Слишком много запросов на звонок. Попробуйте позже.'},429)
    try:
     request=urllib.request.Request('https://turnix.io/api/v1/credentials/ice',data=json.dumps({'ttl':3600}).encode(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'},method='POST')
     with urllib.request.urlopen(request,timeout=8) as response: result=json.load(response)
     servers=result.get('iceServers',[])
     if not isinstance(servers,list) or not any(any(str(url).startswith(('turn:','turns:')) for url in (server.get('urls') if isinstance(server.get('urls'),list) else [server.get('urls','')])) for server in servers if isinstance(server,dict)): raise ValueError('missing TURN')
     return self.reply({'iceServers':servers})
    except Exception: return self.reply({'error':'Не удалось подключить защищённые звонки. Попробуйте позже.'},503)
   if p.path=='/api/call_signals':
    c.execute('DELETE FROM call_signals WHERE created<?',(int(time.time())-120,))
    rows=c.execute('SELECT id,sender,call_id,kind,payload,created FROM call_signals WHERE recipient=? ORDER BY id LIMIT 100',(u['id'],)).fetchall()
    if rows: c.executemany('DELETE FROM call_signals WHERE id=? AND recipient=?',[(r['id'],u['id']) for r in rows])
    return self.reply([dict(r) for r in rows])
   if p.path=='/api/security':
    cookie=SimpleCookie(); cookie.load(self.headers.get('Cookie','')); current=cookie.get('session'); current=current.value if current else ''
    sessions=c.execute('SELECT token,created FROM sessions WHERE user_id=? AND created>? ORDER BY created DESC',(u['id'],int(time.time())-30*86400)).fetchall()
    events=c.execute('SELECT created,event FROM login_events WHERE user_id=? ORDER BY id DESC LIMIT 30',(u['id'],)).fetchall()
    return self.reply({'sessions':[{'id':hashlib.sha256(x['token'].encode()).hexdigest(),'created':x['created'],'current':secrets.compare_digest(x['token'],current)} for x in sessions], 'events':[dict(x) for x in events]})
   if p.path=='/api/folders':
    fs=c.execute('SELECT id,name FROM folders WHERE owner=? ORDER BY id',(u['id'],)).fetchall()
    return self.reply([{'id':f['id'],'name':f['name'],'items':[dict(x) for x in c.execute('SELECT kind,item_id FROM folder_items WHERE folder_id=?',(f['id'],)).fetchall()]} for f in fs])
   if p.path=='/api/contacts':
    rows=c.execute("SELECT u.id,u.username,COALESCE(p.avatar, '') AS avatar FROM contacts ct JOIN users u ON u.id=ct.contact LEFT JOIN profiles p ON p.user_id=u.id WHERE ct.owner=? ORDER BY u.username",(u['id'],)).fetchall(); return self.reply([dict(x) for x in rows])
   if p.path=='/api/groups':
    rows=c.execute('SELECT g.id,g.name FROM groups_chat g JOIN group_members m ON m.group_id=g.id WHERE m.user_id=? ORDER BY g.name',(u['id'],)).fetchall(); return self.reply([dict(x) for x in rows])
   if p.path=='/api/group_messages':
    try: group=int(parse_qs(p.query).get('group',['0'])[0])
    except ValueError: return self.reply({'error':'Неверная группа'},400)
    if not c.execute('SELECT 1 FROM group_members WHERE group_id=? AND user_id=?',(group,u['id'])).fetchone(): return self.reply({'error':'Нет доступа'},403)
    rows=c.execute('SELECT gm.id,gm.sender,gm.body,gm.created,u.username FROM group_messages gm JOIN users u ON u.id=gm.sender WHERE gm.group_id=? ORDER BY gm.id DESC LIMIT 1000',(group,)).fetchall(); return self.reply([dict(x) for x in reversed(rows)])
   if p.path=='/api/inbox':
    direct=c.execute('SELECT MAX(id) AS id FROM messages WHERE recipient=?',(u['id'],)).fetchone()['id'] or 0
    group=c.execute('SELECT MAX(gm.id) AS id FROM group_messages gm JOIN group_members m ON m.group_id=gm.group_id WHERE m.user_id=? AND gm.sender!=?',(u['id'],u['id'])).fetchone()['id'] or 0
    return self.reply({'direct':direct,'group':group})
   if p.path=='/api/messages':
    try: peer=int(parse_qs(p.query).get('peer',['0'])[0])
    except ValueError: return self.reply({'error':'Неверный пользователь'},400)
    rows=c.execute('SELECT id,sender,recipient,body,created FROM messages WHERE (sender=? AND recipient=?) OR (sender=? AND recipient=?) ORDER BY id LIMIT 1000',(u['id'],peer,peer,u['id'])).fetchall(); return self.reply([dict(x) for x in rows])
  self.reply({'error':'Не найдено'},404)
 def do_POST(self):
  origin=self.headers.get('Origin')
  host=self.headers.get('Host','')
  if origin and urlparse(origin).netloc.lower()!=host.lower(): return self.reply({'error':'Запрос с чужого сайта запрещён'},403)
  if self.headers.get('Content-Type','').split(';')[0].strip().lower()!='application/json': return self.reply({'error':'Требуется JSON'},415)
  ip=self.client_address[0]
  if not self.rate_limit(('post',ip),120,60): return self.reply({'error':'Слишком много запросов. Попробуйте позже.'},429)
  if self.path in ('/api/register','/api/login','/api/change_password') and not self.rate_limit(('auth',ip),10,300): return self.reply({'error':'Слишком много попыток. Подождите несколько минут.'},429)
  try:
   n=int(self.headers.get('Content-Length','0'))
   if n>(500000 if self.path=='/api/profile_save' else 10000): return self.reply({'error':'Слишком большой запрос'},413)
   data=json.loads(self.rfile.read(n)); assert isinstance(data,dict)
  except Exception: return self.reply({'error':'Неверный запрос'},400)
  with db() as c:
   if self.path in ('/api/register','/api/login'):
    name=data.get('username',''); pw=data.get('password','')
    if not isinstance(name,str) or not isinstance(pw,str): return self.reply({'error':'Неверный формат данных'},400)
    name=name.strip()
    if not isinstance(name,str) or not isinstance(pw,str) or not 3<=len(name)<=24 or not all(x.isalnum() or x=='_' for x in name) or not 8<=len(pw)<=128: return self.reply({'error':'Имя: 3–24 буквы, цифры или _. Пароль: от 8 до 128 символов.'},400)
    if self.path=='/api/register':
     try:
      salt=secrets.token_hex(16); cur=c.execute('INSERT INTO users(username,salt,password) VALUES(?,?,?)',(name,salt,digest(pw,salt))); uid=cur.lastrowid
     except sqlite3.IntegrityError: return self.reply({'error':'Это имя уже занято'},409)
    else:
     row=c.execute('SELECT * FROM users WHERE username=?',(name,)).fetchone()
     if not row or not secrets.compare_digest(row['password'],digest(pw,row['salt'])): return self.reply({'error':'Неверное имя или пароль'},401)
     uid=row['id']
    c.execute('INSERT INTO login_events(user_id,created,event) VALUES(?,?,?)',(uid,int(time.time()),'register' if self.path=='/api/register' else 'login')); token=secrets.token_urlsafe(32); c.execute('DELETE FROM sessions WHERE created<?',(int(time.time())-30*86400,)); c.execute('INSERT INTO sessions VALUES(?,?,?)',(token,uid,int(time.time()))); secure='; Secure' if self.headers.get('X-Forwarded-Proto','').split(',')[0].strip()=='https' else ''; return self.reply({'ok':True},cookie=f'session={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000{secure}')
   u=self.user(c)
   if not u: return self.reply({'error':'Войдите в аккаунт'},401)
   if self.path=='/api/logout':
    cookie=SimpleCookie(); cookie.load(self.headers.get('Cookie','')); token=cookie.get('session'); c.execute('DELETE FROM sessions WHERE token=?',(token.value if token else '',)); return self.reply({'ok':True},cookie='session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0')
   if self.path=='/api/profile_save':
    avatar=data.get('avatar',''); wallpaper=data.get('wallpaper',''); font=data.get('font_size',15)
    def valid_image(value,limit):
     if value=='': return True
     if not isinstance(value,str) or len(value)>limit or not value.startswith('data:image/jpeg;base64,'): return False
     try:
      raw=base64.b64decode(value.split(',',1)[1],validate=True)
      return raw.startswith(b'\xff\xd8\xff') and raw.endswith(b'\xff\xd9')
     except (ValueError,binascii.Error): return False
    if not isinstance(font,int) or isinstance(font,bool) or not 12<=font<=22 or not valid_image(avatar,120000) or not valid_image(wallpaper,320000): return self.reply({'error':'Некорректные настройки или изображение слишком большое'},400)
    c.execute('INSERT INTO profiles(user_id,avatar,wallpaper,font_size) VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET avatar=excluded.avatar,wallpaper=excluded.wallpaper,font_size=excluded.font_size',(u['id'],avatar,wallpaper,font)); return self.reply({'ok':True})
   if self.path=='/api/call_signal':
    peer=data.get('peer'); call_id=data.get('call_id'); kind=data.get('kind'); payload=data.get('payload','{}')
    if not isinstance(peer,int) or isinstance(peer,bool) or peer==u['id'] or not isinstance(call_id,str) or len(call_id)>80 or not call_id or kind not in ('offer','answer','ice','hangup','decline','busy') or not isinstance(payload,str) or len(payload)>8000 or not c.execute('SELECT 1 FROM users WHERE id=?',(peer,)).fetchone(): return self.reply({'error':'Неверные данные звонка'},400)
    c.execute('INSERT INTO call_signals(sender,recipient,call_id,kind,payload,created) VALUES(?,?,?,?,?,?)',(u['id'],peer,call_id,kind,payload,int(time.time()))); return self.reply({'ok':True})
   if self.path=='/api/revoke_session':
    sid=data.get('id')
    if not isinstance(sid,str) or len(sid)!=64: return self.reply({'error':'Неверный сеанс'},400)
    cookie=SimpleCookie(); cookie.load(self.headers.get('Cookie','')); current=cookie.get('session'); current=current.value if current else ''
    for row in c.execute('SELECT token FROM sessions WHERE user_id=?',(u['id'],)).fetchall():
     if secrets.compare_digest(hashlib.sha256(row['token'].encode()).hexdigest(),sid):
      if secrets.compare_digest(row['token'],current): return self.reply({'error':'Текущий сеанс завершите кнопкой «Выйти»'},400)
      c.execute('DELETE FROM sessions WHERE token=?',(row['token'],)); return self.reply({'ok':True})
    return self.reply({'error':'Сеанс не найден'},404)
   if self.path=='/api/folder_create':
    name=data.get('name')
    if not isinstance(name,str) or not 1<=len(name.strip())<=40: return self.reply({'error':'Название: от 1 до 40 символов'},400)
    if c.execute('SELECT COUNT(*) FROM folders WHERE owner=?',(u['id'],)).fetchone()[0]>=30: return self.reply({'error':'Не более 30 папок'},400)
    fid=c.execute('INSERT INTO folders(owner,name) VALUES(?,?)',(u['id'],name.strip())).lastrowid; return self.reply({'id':fid,'name':name.strip()})
   if self.path in ('/api/folder_add','/api/folder_remove'):
    fid=data.get('folder'); kind=data.get('kind'); item=data.get('item')
    if not isinstance(fid,int) or isinstance(fid,bool) or not isinstance(item,int) or isinstance(item,bool) or kind not in ('user','group'): return self.reply({'error':'Неверные данные'},400)
    if not c.execute('SELECT 1 FROM folders WHERE id=? AND owner=?',(fid,u['id'])).fetchone(): return self.reply({'error':'Папка не найдена'},404)
    if kind=='user': allowed=item!=u['id'] and c.execute('SELECT 1 FROM users WHERE id=?',(item,)).fetchone()
    else: allowed=c.execute('SELECT 1 FROM group_members WHERE group_id=? AND user_id=?',(item,u['id'])).fetchone()
    if not allowed: return self.reply({'error':'Чат не найден'},404)
    if self.path.endswith('folder_add'): c.execute('INSERT OR IGNORE INTO folder_items VALUES(?,?,?)',(fid,kind,item))
    else: c.execute('DELETE FROM folder_items WHERE folder_id=? AND kind=? AND item_id=?',(fid,kind,item))
    return self.reply({'ok':True})
   if self.path=='/api/folder_delete':
    fid=data.get('folder')
    if not isinstance(fid,int) or isinstance(fid,bool) or not c.execute('SELECT 1 FROM folders WHERE id=? AND owner=?',(fid,u['id'])).fetchone(): return self.reply({'error':'Папка не найдена'},404)
    c.execute('DELETE FROM folder_items WHERE folder_id=?',(fid,)); c.execute('DELETE FROM folders WHERE id=? AND owner=?',(fid,u['id'])); return self.reply({'ok':True})
   if self.path=='/api/contact_add':
    name=data.get('username')
    if not isinstance(name,str) or not name.strip(): return self.reply({'error':'Введите имя пользователя'},400)
    contact=c.execute('SELECT id FROM users WHERE username=?',(name.strip(),)).fetchone()
    if not contact: return self.reply({'error':'Пользователь не найден'},404)
    if contact['id']==u['id']: return self.reply({'error':'Нельзя добавить себя'},400)
    c.execute('INSERT OR IGNORE INTO contacts(owner,contact) VALUES(?,?)',(u['id'],contact['id'])); return self.reply({'ok':True})
   if self.path=='/api/contact_remove':
    contact=data.get('id')
    if not isinstance(contact,int) or isinstance(contact,bool): return self.reply({'error':'Неверный контакт'},400)
    c.execute('DELETE FROM contacts WHERE owner=? AND contact=?',(u['id'],contact)); return self.reply({'ok':True})
   if self.path=='/api/change_password':
    old=data.get('old'); new=data.get('new')
    if not isinstance(old,str) or not isinstance(new,str) or not 8<=len(new)<=128: return self.reply({'error':'Новый пароль должен содержать от 8 до 128 символов'},400)
    row=c.execute('SELECT salt,password FROM users WHERE id=?',(u['id'],)).fetchone()
    if not secrets.compare_digest(row['password'],digest(old,row['salt'])): return self.reply({'error':'Неверный текущий пароль'},403)
    salt=secrets.token_hex(16); c.execute('UPDATE users SET salt=?,password=? WHERE id=?',(salt,digest(new,salt),u['id']))
    cookie=SimpleCookie(); cookie.load(self.headers.get('Cookie','')); token=cookie.get('session')
    c.execute('DELETE FROM sessions WHERE user_id=? AND token!=?',(u['id'],token.value if token else '')); return self.reply({'ok':True})
   if self.path=='/api/group_create':
    name=data.get('name'); members=data.get('members')
    if not isinstance(name,str) or not 1<=len(name.strip())<=60 or not isinstance(members,list) or len(members)>50 or any(not isinstance(x,int) or isinstance(x,bool) for x in members): return self.reply({'error':'Неверные данные группы'},400)
    members=set(members); members.add(u['id'])
    if any(not c.execute('SELECT 1 FROM users WHERE id=?',(i,)).fetchone() for i in members): return self.reply({'error':'Участник не найден'},400)
    gid=c.execute('INSERT INTO groups_chat(name,owner) VALUES(?,?)',(name.strip(),u['id'])).lastrowid
    c.executemany('INSERT INTO group_members(group_id,user_id) VALUES(?,?)',[(gid,i) for i in members]); return self.reply({'id':gid,'name':name.strip()})
   if self.path=='/api/group_send':
    group=data.get('group'); body=data.get('body')
    if not isinstance(group,int) or not isinstance(body,str) or not 1<=len(body.strip())<=4000: return self.reply({'error':'Неверное сообщение'},400)
    if not c.execute('SELECT 1 FROM group_members WHERE group_id=? AND user_id=?',(group,u['id'])).fetchone(): return self.reply({'error':'Нет доступа'},403)
    c.execute('INSERT INTO group_messages(group_id,sender,body,created) VALUES(?,?,?,?)',(group,u['id'],body.strip(),int(time.time()))); return self.reply({'ok':True})
   if self.path=='/api/send':
    try: peer=int(data.get('peer')); body=data.get('body','').strip()
    except Exception: return self.reply({'error':'Неверный запрос'},400)
    if not body or len(body)>4000 or peer==u['id'] or not c.execute('SELECT id FROM users WHERE id=?',(peer,)).fetchone(): return self.reply({'error':'Не удалось отправить сообщение'},400)
    c.execute('INSERT INTO messages(sender,recipient,body,created) VALUES(?,?,?,?)',(u['id'],peer,body,int(time.time()))); return self.reply({'ok':True})
   return self.reply({'error':'Не найдено'},404)
if __name__=='__main__': ThreadingHTTPServer(('0.0.0.0',int(os.environ.get('PORT','8000'))),Handler).serve_forever()
