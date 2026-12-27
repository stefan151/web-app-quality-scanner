import {DAY,SCAN_LIMIT,normalizeHost,token,digest,approved} from './core.js';
import {page,headers,home,show} from './ui.js';
import {scanPage} from './scan.js';
import {clientScript} from './client.js';

const cookie=(value,max=604800)=>`__Host-lexbench-guest=${value}; Path=/; Max-Age=${max}; Secure; HttpOnly; SameSite=Strict`;
const session=req=>(req.headers.get('cookie')||'').match(/(?:^|;\s*)__Host-lexbench-guest=([0-9a-f]{64})(?:;|$)/)?.[1]||null;
const redirect=(value)=>new Response(null,{status:303,headers:{...headers,location:'/',...(value?{'set-cookie':cookie(value)}:{})}});
function withCookie(response,value){const h=new Headers(response.headers);if(value)h.set('set-cookie',cookie(value));return new Response(response.body,{status:response.status,headers:h});}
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
    this.sql.exec('CREATE TABLE IF NOT EXISTS guest_usage (day INTEGER,actor TEXT,PRIMARY KEY(day,actor))');
    this.sql.exec('CREATE TABLE IF NOT EXISTS guest_salts (day INTEGER PRIMARY KEY,salt TEXT NOT NULL)');
  }
  one(q,...args){return this.sql.exec(q,...args).toArray()[0];}
  async actors(req,day,id){
    this.sql.exec('INSERT OR IGNORE INTO guest_salts VALUES (?,?)',day,token());
    const salt=this.one('SELECT salt FROM guest_salts WHERE day=?',day).salt;
    return [id&&`browser:${id}`,`network:${await digest(salt+':'+(req.headers.get('cf-connecting-ip')||'unknown'))}`].filter(Boolean);
  }
  availability(day,now,actors){
    const c=this.one('SELECT scans,last_scan FROM counters WHERE day=?',day);
    if((c?.scans||0)>=SCAN_LIMIT)return 'Daily limit has been reached. Try again tomorrow.';
    if(actors.some(actor=>this.one('SELECT actor FROM guest_usage WHERE day=? AND actor=?',day,actor)))return 'Your free audit is used for today. Try again after midnight UTC.';
    if(this.one("SELECT id FROM audits WHERE status='running' AND challenge=? LIMIT 1",'guest-v2'))return 'Another audit is running. Please try again shortly.';
    const wait=Math.ceil((25000-(now-(c?.last_scan||0)))/1000);
    if(wait>0)return `The browser is cooling down. Try again in ${wait} seconds.`;
    return '';
  }
  async run(row,id,actors,day,now){
    if(!approved(row.host,this.env.APPROVED_HOSTS)||!['ready','failed'].includes(row.status))return show(row,this.env,'This audit is not available to run.',true);
    const blocked=this.availability(day,now,actors);if(blocked)return show(row,this.env,blocked,true);
    this.sql.exec('INSERT OR IGNORE INTO counters(day) VALUES (?)',day);
    this.sql.exec('UPDATE counters SET scans=scans+1,last_scan=? WHERE day=?',now,day);
    this.sql.exec("UPDATE audits SET status='running',created=?,report=NULL WHERE id=?",now,id);
    let error='';
    try{const result=await scanPage(this.env,row.host,this.launch);for(const actor of actors)this.sql.exec('INSERT OR IGNORE INTO guest_usage VALUES (?,?)',day,actor);this.sql.exec("UPDATE audits SET status='complete',report=? WHERE id=?",JSON.stringify(result),id);}catch(err){
      const code=['BROWSER_CAPACITY','TIME_LIMIT','SCAN_FAILED'].includes(err?.auditCode)?err.auditCode:'SCAN_FAILED';
      error=code==='BROWSER_CAPACITY'?'Cloudflare browser capacity is temporarily unavailable. Try again later.':code==='TIME_LIMIT'?'The audit exceeded its time budget. Please try again later. Your personal daily allowance was not used.':'The browser could not complete this audit. Please try again later. Your personal daily allowance was not used.';
      // Keep a small sanitized failure record in the private row without a schema migration.
      const failure={failure:true,diagnostics:[...(Array.isArray(err?.auditDiagnostics)?err.auditDiagnostics.slice(0,24):[]),{stage:err?.auditStage||'Report processing',state:'error',detail:`${code}: ${error}`}]};
      this.sql.exec("UPDATE audits SET status='failed',report=? WHERE id=?",JSON.stringify(failure),id);
    }
    return show(this.one('SELECT * FROM audits WHERE id=?',id),this.env,error,!!error);
  }
  async fetch(req){
    const path=new URL(req.url).pathname,now=Date.now(),day=Math.floor(now/DAY);
    this.sql.exec('DELETE FROM audits WHERE created < ?',now-7*DAY);
    this.sql.exec('DELETE FROM counters WHERE day < ?',day-1);
    this.sql.exec('DELETE FROM guest_usage WHERE day < ?',day-1);
    this.sql.exec('DELETE FROM guest_salts WHERE day < ?',day-1);
    // Recover interrupted scans without treating a stale request as an active browser forever.
    this.sql.exec("UPDATE audits SET status='failed' WHERE status='running' AND challenge='guest-v2' AND created < ?",now-120000);
    const raw=session(req),id=raw?await digest('guest-v2:'+raw):null;
    const actors=await this.actors(req,day,id);
    let row=id?this.one('SELECT * FROM audits WHERE id=?',id):null;
    if(req.method==='GET'){
      if(path==='/report'){if(row?.status!=='complete'||!row.report)return page('<h1>Report unavailable</h1>',{status:404});return new Response(row.report,{headers:{...headers,'content-type':'application/json; charset=utf-8','content-disposition':'attachment; filename="lexbench-audit.json"'}});}
      if(path!=='/')return redirect();const result=row?show(row,this.env,row.status==='complete'?'':this.availability(day,now,actors)):home(this.availability(day,now,actors));return raw?result:withCookie(result,token());
    }
    if(path==='/request'){
      if(row)return show(row,this.env,'Delete your current audit before creating another.',true);
      const unavailable=this.availability(day,now,actors);if(unavailable)return home(unavailable,true);
      let host;try{const f=await loadForm(req);if(f.get('authorized')!=='yes')throw Error('Confirm that you are authorized to test this website.');host=normalizeHost(f.get('host'));}catch(err){return home(err.message,true);}
      if(!approved(host,this.env.APPROVED_HOSTS))return home('This website is not approved for the free scanner. You can request a full audit below.',true);
      this.sql.exec('INSERT OR IGNORE INTO counters(day) VALUES (?)',day);const count=this.one('SELECT created FROM counters WHERE day=?',day);if(count.created>=100)return home('Daily request capacity reached. Try again tomorrow.',true);
      const fresh=raw||token(),key=id||await digest('guest-v2:'+fresh);
      if(this.one('SELECT id FROM audits WHERE id=?',key))return show(this.one('SELECT * FROM audits WHERE id=?',key),this.env,'An audit already exists.');
      const current=Date.now();const currentDay=Math.floor(current/DAY);if(currentDay!==day)return home('The daily allowance just reset. Please submit again.',true);
      const requestActors=[...new Set([...actors,`browser:${key}`])];
      const blocked=this.availability(day,current,requestActors);if(blocked)return home(blocked,true);
      this.sql.exec('UPDATE counters SET created=created+1 WHERE day=?',day);this.sql.exec('INSERT INTO audits VALUES (?,?,?,?,?,NULL)',key,host,'guest-v2','ready',current);
      return withCookie(await this.run(this.one('SELECT * FROM audits WHERE id=?',key),key,requestActors,day,current),fresh);
    }
    if(!row)return home('Start a new audit.');
    if(path==='/forget'){if(row.status==='running')return show(row,this.env,'Wait for the current audit to finish.');this.sql.exec('DELETE FROM audits WHERE id=?',id);return redirect();}
    if(path==='/scan'){
      return this.run(row,id,actors,day,now);
    }
    return page('<h1>Not found</h1>',{status:404});
  }
}
export default {async fetch(req,env){const u=new URL(req.url);if(u.pathname==='/health'&&req.method==='GET')return new Response('ok',{headers:{'content-type':'text/plain','cache-control':'no-store'}});if(u.pathname==='/audit-client.js'&&req.method==='GET')return new Response(clientScript,{headers:{'content-type':'text/javascript; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff'}});if(!['GET','POST'].includes(req.method)||!['/','/signup','/login','/logout','/request','/scan','/forget','/report'].includes(u.pathname))return page('<h1>Not found</h1>',{status:404});if(req.method==='POST'&&req.headers.get('origin')!==u.origin)return page('<h1>Request rejected</h1>',{status:403});if(['/signup','/login','/logout'].includes(u.pathname))return redirect();try{return await env.AUDITS.get(env.AUDITS.idFromName('global-v1')).fetch(req);}catch{return page('<h1>Service temporarily unavailable</h1><p role="alert">SERVICE_UNAVAILABLE: The audit service could not process this request. Please try again later.</p>',{status:503});}}};
