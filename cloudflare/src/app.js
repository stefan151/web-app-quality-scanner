import {DAY,SCAN_LIMIT,normalizeHost,token,digest,approved} from './core.js';
import {normalizeUsername,validatePassword,passwordHash,equalHash} from './auth.js';
import {page,headers,home,show,authPage} from './ui.js';
import {scanPage} from './scan.js';

const cookie=(value,max=604800)=>`__Host-lexbench-account=${value}; Path=/; Max-Age=${max}; Secure; HttpOnly; SameSite=Strict`;
const session=req=>(req.headers.get('cookie')||'').match(/(?:^|;\s*)__Host-lexbench-account=([0-9a-f]{64})(?:;|$)/)?.[1]||null;
const redirect=(value)=>new Response(null,{status:303,headers:{...headers,location:'/',...(value===undefined?{}:{'set-cookie':cookie(value,value?604800:0)})}});
async function loadForm(req){
  if(!req.headers.get('content-type')?.startsWith('application/x-www-form-urlencoded')||!req.body)throw Error('Invalid form');
  const reader=req.body.getReader(),dec=new TextDecoder();let size=0,s='';
  while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>4096){await reader.cancel();throw Error('Form too large');}s+=dec.decode(value,{stream:true});}
  return new URLSearchParams(s+dec.decode());
}

export class AuditStore {
  constructor(ctx,env,launch){
    this.env=env;this.launch=launch;this.sql=ctx.storage.sql;
    this.sql.exec('CREATE TABLE IF NOT EXISTS audits (id TEXT PRIMARY KEY,host TEXT NOT NULL,challenge TEXT NOT NULL,status TEXT NOT NULL,created INTEGER NOT NULL,report TEXT)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS counters (day INTEGER PRIMARY KEY,created INTEGER NOT NULL DEFAULT 0,scans INTEGER NOT NULL DEFAULT 0,last_scan INTEGER NOT NULL DEFAULT 0)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS scan_hosts (day INTEGER,host TEXT,PRIMARY KEY(day,host))');
    this.sql.exec('CREATE TABLE IF NOT EXISTS scan_accounts (day INTEGER,account TEXT,PRIMARY KEY(day,account))');
    this.sql.exec('CREATE TABLE IF NOT EXISTS accounts (username TEXT PRIMARY KEY,salt TEXT NOT NULL,hash TEXT NOT NULL,created INTEGER NOT NULL)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS account_sessions (id TEXT PRIMARY KEY,username TEXT NOT NULL,expires INTEGER NOT NULL)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS auth_limits (bucket INTEGER,actor TEXT,count INTEGER NOT NULL,PRIMARY KEY(bucket,actor))');
  }
  one(q,...args){return this.sql.exec(q,...args).toArray()[0];}
  async newSession(username,now){const secret=token();this.sql.exec('INSERT INTO account_sessions VALUES (?,?,?)',await digest(secret),username,now+7*DAY);return redirect(secret);}
  async authAttempt(req,now){
    const bucket=Math.floor(now/900000),actor=await digest(`${bucket}:${req.headers.get('cf-connecting-ip')||'unknown'}`);
    this.sql.exec('DELETE FROM auth_limits WHERE bucket < ?',bucket-1);
    for(const [key,max] of [[actor,12],['global',200]]){const n=this.one('SELECT count FROM auth_limits WHERE bucket=? AND actor=?',bucket,key)?.count||0;if(n>=max)return false;}
    for(const key of [actor,'global'])this.sql.exec('INSERT INTO auth_limits VALUES (?,?,1) ON CONFLICT(bucket,actor) DO UPDATE SET count=count+1',bucket,key);
    return true;
  }
  async fetch(req){
    const path=new URL(req.url).pathname,now=Date.now(),day=Math.floor(now/DAY);
    this.sql.exec('DELETE FROM audits WHERE created < ?',now-7*DAY);this.sql.exec('DELETE FROM counters WHERE day < ?',day-1);this.sql.exec('DELETE FROM scan_hosts WHERE day < ?',day-1);this.sql.exec('DELETE FROM scan_accounts WHERE day < ?',day-1);this.sql.exec('DELETE FROM account_sessions WHERE expires < ?',now);
    const raw=session(req),sid=raw?await digest(raw):null,user=sid?this.one('SELECT username FROM account_sessions WHERE id=? AND expires>?',sid,now)?.username:null;
    const id=user?await digest(`account:${user}`):null;
    let row=id?this.one('SELECT * FROM audits WHERE id=?',id):null;
    if(req.method==='GET'){
      if(path==='/signup'||path==='/login')return user?redirect():authPage(path.slice(1));
      if(path==='/report'){if(!row?.report)return page('<h1>Report unavailable</h1>',{status:404,user});return new Response(row.report,{headers:{...headers,'content-type':'application/json; charset=utf-8','content-disposition':'attachment; filename="lexbench-audit.json"'}});}
      if(path!=='/')return redirect();return row?show(row,this.env,user):home(user);
    }
    if(path==='/signup'||path==='/login'){
      if(user)return redirect();const mode=path.slice(1);let username,password;
      try{if(!await this.authAttempt(req,now))return authPage(mode,'Too many attempts. Please try again later.');const f=await loadForm(req);username=normalizeUsername(f.get('username'));password=validatePassword(f.get('password'));}catch(err){return authPage(mode,err.message);}
      const account=this.one('SELECT * FROM accounts WHERE username=?',username);
      if(mode==='signup'){
        if(account)return authPage(mode,'That username is unavailable.',username);
        const salt=token(),hash=await passwordHash(password,salt);
        if(this.one('SELECT username FROM accounts WHERE username=?',username))return authPage(mode,'That username is unavailable.',username);
        this.sql.exec('INSERT INTO accounts VALUES (?,?,?,?)',username,salt,hash,now);return this.newSession(username,now);
      }
      const actual=await passwordHash(password,account?.salt||'0'.repeat(64));
      if(!account||!equalHash(actual,account.hash))return authPage(mode,'Incorrect username or password.',username);
      return this.newSession(username,now);
    }
    if(path==='/logout'){if(sid)this.sql.exec('DELETE FROM account_sessions WHERE id=?',sid);return redirect('');}
    if(!user)return authPage('login','Log in to access your audit.');
    if(path==='/request'){
      if(row)return show(row,this.env,user,'Delete your current audit before creating another.');
      let host;try{const f=await loadForm(req);if(f.get('authorized')!=='yes')throw Error('Confirm that you are authorized to test this website.');host=normalizeHost(f.get('host'));}catch(err){return home(user,err.message,true);}
      this.sql.exec('INSERT OR IGNORE INTO counters(day) VALUES (?)',day);const count=this.one('SELECT created FROM counters WHERE day=?',day);if(count.created>=100)return home(user,'Daily request capacity reached. Try again tomorrow.',true);
      this.sql.exec('UPDATE counters SET created=created+1 WHERE day=?',day);this.sql.exec('INSERT INTO audits VALUES (?,?,?,?,?,NULL)',id,host,'','ready',now);return redirect();
    }
    if(!row)return home(user,'Start a new audit.');
    if(path==='/forget'){if(row.status==='running')return show(row,this.env,user,'Wait for the current audit to finish.');this.sql.exec('DELETE FROM audits WHERE id=?',id);return redirect();}
    if(path==='/scan'){
      if(!approved(row.host,this.env.APPROVED_HOSTS)||!['ready','failed'].includes(row.status))return show(row,this.env,user,'This audit is not available to run.',true);
      if(this.one('SELECT account FROM scan_accounts WHERE day=? AND account=?',day,id))return show(row,this.env,user,'You have used your free audit today. Your allowance resets at midnight UTC.',true);
      this.sql.exec('INSERT OR IGNORE INTO counters(day) VALUES (?)',day);const count=this.one('SELECT * FROM counters WHERE day=?',day);
      if(count.scans>=SCAN_LIMIT||now-count.last_scan<90000||this.one('SELECT host FROM scan_hosts WHERE day=? AND host=?',day,row.host))return show(row,this.env,user,'Daily or reserved scan capacity reached. Try later.',true);
      this.sql.exec('UPDATE counters SET scans=scans+1,last_scan=? WHERE day=?',now,day);this.sql.exec('INSERT INTO scan_hosts VALUES (?,?)',day,row.host);this.sql.exec('INSERT INTO scan_accounts VALUES (?,?)',day,id);this.sql.exec("UPDATE audits SET status='running' WHERE id=?",id);
      try{const result=await scanPage(this.env,row.host,this.launch);this.sql.exec("UPDATE audits SET status='complete',report=? WHERE id=?",JSON.stringify(result),id);}catch{this.sql.exec("UPDATE audits SET status='failed' WHERE id=?",id);}
      return show(this.one('SELECT * FROM audits WHERE id=?',id),this.env,user);
    }
    return page('<h1>Not found</h1>',{status:404,user});
  }
}
export default {async fetch(req,env){const u=new URL(req.url);if(u.pathname==='/health'&&req.method==='GET')return new Response('ok',{headers:{'content-type':'text/plain','cache-control':'no-store'}});if(!['GET','POST'].includes(req.method)||!['/','/signup','/login','/logout','/request','/scan','/forget','/report'].includes(u.pathname))return page('<h1>Not found</h1>',{status:404});if(req.method==='POST'&&req.headers.get('origin')!==u.origin)return page('<h1>Request rejected</h1>',{status:403});try{return await env.AUDITS.get(env.AUDITS.idFromName('global-v1')).fetch(req);}catch{return page('<h1>Service temporarily unavailable</h1><p>Please try again later.</p>',{status:503});}}};
