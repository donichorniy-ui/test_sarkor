'use strict';
// Sarkor Business Platform: Node >= 22, ноль внешних зависимостей. Запуск: node server.js
const http=require('node:http'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {DatabaseSync}=require('node:sqlite');
const PORT=+process.env.PORT||8080,HOST=process.env.HOST||'0.0.0.0',SECURE=process.env.HTTPS==='1';
const DATA=path.join(__dirname,'data');fs.mkdirSync(DATA,{recursive:true});
const kf=path.join(DATA,'secret.key');
if(!fs.existsSync(kf))fs.writeFileSync(kf,crypto.randomBytes(32).toString('hex'),{mode:0o600});
const SECRET=fs.readFileSync(kf,'utf8');
const db=new DatabaseSync(path.join(DATA,'app.db'));
db.exec(`PRAGMA journal_mode=WAL;PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,login TEXT UNIQUE NOT NULL,name TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN('admin','manager')),salt TEXT NOT NULL,hash TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS objects(id INTEGER PRIMARY KEY,kind TEXT NOT NULL CHECK(kind IN('БЦ','ТРЦ','ОКН')),name TEXT NOT NULL,status TEXT NOT NULL DEFAULT '',UNIQUE(kind,name));
CREATE TABLE IF NOT EXISTS clients(id INTEGER PRIMARY KEY,object_id INTEGER NOT NULL REFERENCES objects(id),name TEXT NOT NULL,service TEXT NOT NULL DEFAULT '',tariff TEXT NOT NULL DEFAULT '',monthly REAL NOT NULL DEFAULT 0,once REAL NOT NULL DEFAULT 0,UNIQUE(object_id,name,service));
CREATE TABLE IF NOT EXISTS sales(id INTEGER PRIMARY KEY,manager_id INTEGER NOT NULL REFERENCES users(id),object_id INTEGER NOT NULL REFERENCES objects(id),client TEXT NOT NULL,service TEXT NOT NULL,tariff TEXT NOT NULL DEFAULT '',qty INTEGER NOT NULL DEFAULT 1,monthly REAL NOT NULL DEFAULT 0,once REAL NOT NULL DEFAULT 0,created TEXT NOT NULL DEFAULT (datetime('now')));
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,ts TEXT NOT NULL DEFAULT (datetime('now')),user TEXT,action TEXT);`);
const q=(s,...a)=>db.prepare(s).all(...a),one=(s,...a)=>db.prepare(s).get(...a),run=(s,...a)=>db.prepare(s).run(...a);
const log=(u,a)=>run('INSERT INTO audit(user,action) VALUES(?,?)',u?u.login:'-',a);
const hp=(p,s)=>crypto.scryptSync(p,s,64).toString('hex');
function mkUser(login,name,role,pass){const s=crypto.randomBytes(16).toString('hex');run('INSERT INTO users(login,name,role,salt,hash) VALUES(?,?,?,?,?)',login,name,role,s,hp(pass,s))}
if(!one('SELECT 1 x FROM users')){const pw=process.env.ADMIN_PASS||crypto.randomBytes(9).toString('base64url');mkUser('admin','Администратор','admin',pw);console.log('Первый запуск. Логин: admin  Пароль: '+pw+'  (смените после входа)')}
const sign=v=>crypto.createHmac('sha256',SECRET).update(v).digest('base64url');
const mkTok=id=>{const b=Buffer.from(JSON.stringify({u:id,e:Date.now()+12*36e5})).toString('base64url');return b+'.'+sign(b)};
function auth(req){const c=(req.headers.cookie||'').split(/;\s*/).find(x=>x.startsWith('sk='));if(!c)return null;const [b,s]=c.slice(3).split('.');if(!b||!s)return null;const e=sign(b);if(s.length!==e.length||!crypto.timingSafeEqual(Buffer.from(s),Buffer.from(e)))return null;try{const p=JSON.parse(Buffer.from(b,'base64url'));if(p.e<Date.now())return null;return one('SELECT id,login,name,role FROM users WHERE id=? AND active=1',p.u)||null}catch(e){return null}}
const H={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"};
const J=(res,c,o,h)=>{res.writeHead(c,{'Content-Type':'application/json; charset=utf-8',...H,...h});res.end(JSON.stringify(o))};
const body=req=>new Promise((ok,no)=>{let n=0,b=[];req.on('data',c=>{n+=c.length;if(n>5e6){no(new Error('big'));req.destroy()}else b.push(c)});req.on('end',()=>ok(Buffer.concat(b).toString('utf8')));req.on('error',no)});
const num=v=>{v=parseFloat(String(v).replace(/\s/g,'').replace(',','.'));return isFinite(v)&&v>=0&&v<1e12?v:0};
const str=(v,n=200)=>String(v==null?'':v).trim().slice(0,n);
const KINDS=['БЦ','ТРЦ','ОКН'];
function csv(t){t=t.replace(/^\uFEFF/,'');const first=t.split('\n')[0],d=[';','\t',','].sort((a,b)=>first.split(b).length-first.split(a).length)[0];
 const rows=[];let r=[],f='',qt=false;for(let i=0;i<t.length;i++){const c=t[i];
  if(qt){if(c==='"'){if(t[i+1]==='"'){f+='"';i++}else qt=false}else f+=c}
  else if(c==='"')qt=true;else if(c===d){r.push(f);f=''}else if(c==='\n'||c==='\r'){if(c==='\r'&&t[i+1]==='\n')i++;r.push(f);f='';if(r.some(x=>x.trim()))rows.push(r);r=[]}else f+=c}
 r.push(f);if(r.some(x=>x.trim()))rows.push(r);if(!rows.length)return[];
 const h=rows[0].map(x=>x.trim().toLowerCase());return rows.slice(1).map(x=>Object.fromEntries(h.map((k,i)=>[k,x[i]||''])))}
const pick=(r,ks)=>{for(const k of ks)if(r[k]!==undefined&&String(r[k]).trim()!=='')return String(r[k]).trim();return''};
function importRows(type,rows){let ok=0,skip=0;db.exec('BEGIN');try{
 for(const r of rows){const kind=pick(r,['kind','тип']).toUpperCase(),name=str(pick(r,type==='objects'?['name','название','объект']:['object','объект','бц','название объекта']));
  if(!KINDS.includes(kind)||!name){skip++;continue}
  if(type==='objects'){run("INSERT INTO objects(kind,name,status) VALUES(?,?,?) ON CONFLICT(kind,name) DO UPDATE SET status=CASE WHEN excluded.status<>'' THEN excluded.status ELSE status END",kind,name,str(pick(r,['status','статус']),60));ok++;continue}
  run("INSERT OR IGNORE INTO objects(kind,name) VALUES(?,?)",kind,name);const o=one('SELECT id FROM objects WHERE kind=? AND name=?',kind,name);
  const cl=str(pick(r,['client','клиент'])),sv=str(pick(r,['service','услуга']),80);if(!cl){skip++;continue}
  run('INSERT INTO clients(object_id,name,service,tariff,monthly,once) VALUES(?,?,?,?,?,?) ON CONFLICT(object_id,name,service) DO UPDATE SET tariff=excluded.tariff,monthly=excluded.monthly,once=excluded.once',o.id,cl,sv,str(pick(r,['tariff','тариф']),80),num(pick(r,['monthly','абонплата','сумма'])),num(pick(r,['once','разово'])));ok++}
 db.exec('COMMIT')}catch(e){db.exec('ROLLBACK');throw e}return{ok,skip}}
const fails=new Map();
const FILES={'/':'index.html','/index.html':'index.html','/present.html':'present.html'};
http.createServer(async(req,res)=>{try{
 const u=new URL(req.url,'http://x'),p=u.pathname,m=req.method,me=auth(req),adm=me&&me.role==='admin';
 if(!p.startsWith('/api/')){const f=FILES[p];if(!f||m!=='GET'){res.writeHead(404,H);return res.end('Not found')}
  if(f==='present.html'&&!me){res.writeHead(302,{Location:'/'});return res.end()}
  res.writeHead(200,{'Content-Type':'text/html; charset=utf-8',...H});return res.end(fs.readFileSync(path.join(__dirname,'public',f)))}
 if(m!=='GET'&&req.headers['x-requested-with']!=='fetch')return J(res,403,{error:'csrf'});
 if(p==='/api/login'&&m==='POST'){const ip=req.socket.remoteAddress,f=fails.get(ip)||{n:0,t:Date.now()};if(Date.now()-f.t>6e5){f.n=0;f.t=Date.now()}
  if(f.n>=5)return J(res,429,{error:'Слишком много попыток. Подождите 10 минут.'});
  const b=JSON.parse(await body(req)),us=one('SELECT * FROM users WHERE login=? AND active=1',str(b.login,60));
  const ok=us&&crypto.timingSafeEqual(Buffer.from(hp(String(b.pass||''),us.salt),'hex'),Buffer.from(us.hash,'hex'));
  if(!ok){f.n++;fails.set(ip,f);log(null,'login fail '+str(b.login,30));return J(res,401,{error:'Неверный логин или пароль'})}
  fails.delete(ip);log(us,'login');return J(res,200,{ok:1},{'Set-Cookie':'sk='+mkTok(us.id)+'; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200'+(SECURE?'; Secure':'')})}
 if(p==='/api/logout'&&m==='POST')return J(res,200,{ok:1},{'Set-Cookie':'sk=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'});
 if(!me)return J(res,401,{error:'auth'});
 if(p==='/api/me')return J(res,200,me);
 if(p==='/api/objects')return J(res,200,q('SELECT id,kind,name,status FROM objects ORDER BY kind,name'));
 if(p==='/api/sales'&&m==='GET')return J(res,200,q('SELECT s.id,s.created,u.name manager,o.kind,o.name object,s.client,s.service,s.tariff,s.qty,s.monthly,s.once FROM sales s JOIN users u ON u.id=s.manager_id JOIN objects o ON o.id=s.object_id '+(adm?'':'WHERE s.manager_id='+me.id)+' ORDER BY s.id DESC LIMIT 500'));
 if(p==='/api/sales'&&m==='POST'){const b=JSON.parse(await body(req));const o=one('SELECT id FROM objects WHERE id=?',+b.object_id);const cl=str(b.client),sv=str(b.service,80);
  if(!o||!cl||!sv)return J(res,400,{error:'Заполните объект, клиента и услугу'});
  run('INSERT INTO sales(manager_id,object_id,client,service,tariff,qty,monthly,once) VALUES(?,?,?,?,?,?,?,?)',me.id,o.id,cl,sv,str(b.tariff,80),Math.min(99999,Math.max(1,Math.round(num(b.qty))||1)),num(b.monthly),num(b.once));log(me,'sale '+cl);return J(res,200,{ok:1})}
 const dm=p.match(/^\/api\/sales\/(\d+)$/);if(dm&&m==='DELETE'){if(!adm)return J(res,403,{error:'forbidden'});run('DELETE FROM sales WHERE id=?',+dm[1]);log(me,'sale delete '+dm[1]);return J(res,200,{ok:1})}
 if(!adm)return J(res,403,{error:'forbidden'});
 if(p==='/api/dash')return J(res,200,{
  objects:q('SELECT kind,status,COUNT(*) n FROM objects GROUP BY kind,status'),
  clients:q('SELECT o.kind,COUNT(*) n,COALESCE(SUM(c.monthly),0) m FROM clients c JOIN objects o ON o.id=c.object_id GROUP BY o.kind'),
  salesKind:q('SELECT o.kind,COUNT(*) n,COALESCE(SUM(s.qty*s.monthly),0) m,COALESCE(SUM(s.qty*s.once),0) o FROM sales s JOIN objects o ON o.id=s.object_id GROUP BY o.kind'),
  salesMgr:q('SELECT u.name,COUNT(*) n,COALESCE(SUM(s.qty*s.monthly),0) m,COALESCE(SUM(s.qty*s.once),0) o FROM sales s JOIN users u ON u.id=s.manager_id GROUP BY u.id ORDER BY m DESC'),
  topObjects:q('SELECT o.kind,o.name,COUNT(*) n,COALESCE(SUM(s.qty*s.monthly),0) m FROM sales s JOIN objects o ON o.id=s.object_id GROUP BY o.id ORDER BY m DESC LIMIT 10')});
 if(p==='/api/users'&&m==='GET')return J(res,200,q('SELECT id,login,name,role,active FROM users ORDER BY id'));
 if(p==='/api/users'&&m==='POST'){const b=JSON.parse(await body(req)),login=str(b.login,40).toLowerCase();
  if(!/^[a-z0-9._-]{3,40}$/.test(login)||String(b.pass||'').length<8||!['admin','manager'].includes(b.role))return J(res,400,{error:'Логин: латиница/цифры, пароль от 8 символов'});
  try{mkUser(login,str(b.name,80)||login,b.role,String(b.pass))}catch(e){return J(res,409,{error:'Такой логин уже есть'})}log(me,'user add '+login);return J(res,200,{ok:1})}
 const um=p.match(/^\/api\/users\/(\d+)\/(reset|active)$/);if(um&&m==='POST'){const b=JSON.parse(await body(req)),id=+um[1];
  if(um[2]==='reset'){if(String(b.pass||'').length<8)return J(res,400,{error:'Пароль от 8 символов'});const s=crypto.randomBytes(16).toString('hex');run('UPDATE users SET salt=?,hash=? WHERE id=?',s,hp(String(b.pass),s),id)}
  else{if(id===me.id)return J(res,400,{error:'Нельзя отключить себя'});run('UPDATE users SET active=? WHERE id=?',b.active?1:0,id)}log(me,'user '+um[2]+' '+id);return J(res,200,{ok:1})}
 if(p==='/api/import/csv'&&m==='POST'){const t=u.searchParams.get('type');if(!['objects','clients'].includes(t))return J(res,400,{error:'type'});const r=importRows(t,csv(await body(req)));log(me,'import '+t+' '+r.ok);return J(res,200,r)}
 if(p==='/api/import/gsheet'&&m==='POST'){const b=JSON.parse(await body(req));if(!['objects','clients'].includes(b.type)||!/^https:\/\/docs\.google\.com\/spreadsheets\//.test(b.url||''))return J(res,400,{error:'Нужна ссылка docs.google.com/spreadsheets (публикация в CSV)'});
  const r=await fetch(b.url,{signal:AbortSignal.timeout(20000)});if(!r.ok)return J(res,502,{error:'Google ответил '+r.status});const x=importRows(b.type,csv(await r.text()));log(me,'gsheet '+b.type+' '+x.ok);return J(res,200,x)}
 J(res,404,{error:'not found'})}catch(e){console.error(e);J(res,500,{error:'Ошибка сервера'})}}).listen(PORT,HOST,()=>console.log('http://'+HOST+':'+PORT));
