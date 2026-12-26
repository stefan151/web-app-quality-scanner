export const DAY=86400000;
export const SCAN_LIMIT=10;
export const HOUR=3600000;
export function normalizeHost(value){
  const host=String(value||'').trim().toLowerCase().replace(/^https:\/\//,'').replace(/\/$/,'');
  if(host.length>253 || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(host) || !/[a-z]{2,}$/.test(host) || /\.(local|internal|localhost|test|invalid|example|onion)$/.test(host)) throw new Error('Enter a public website hostname, without a path or port.');
  return host;
}
export function requestAllowed(raw,method,host){
  try{const u=new URL(raw);return u.protocol==='https:' && u.hostname===host && !u.port && !u.username && !u.password && ['GET','HEAD'].includes(method) && !/(?:logout|signout|delete|remove|unsubscribe|checkout|cart|purchase|reset|activate)(?:[\/_.-]|$)/i.test(u.pathname);}catch{return false;}
}
export function token(){return [...crypto.getRandomValues(new Uint8Array(32))].map(x=>x.toString(16).padStart(2,'0')).join('');}
export async function digest(s){return [...new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s)))].map(x=>x.toString(16).padStart(2,'0')).join('');}
export function escape(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
export function txtMatches(payload,challenge,host){return payload.Status===0 && Array.isArray(payload.Answer) && payload.Answer.some(a=>a.type===16 && a.name?.toLowerCase().replace(/\.$/,'')===`_lexbench-audit.${host}` && String(a.data).replace(/^"|"$/g,'')===`lexbench-audit=${challenge}`);}
export function approved(host,list){return String(list||'').split(',').map(s=>s.trim().toLowerCase()).includes(host);}
