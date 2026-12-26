export function normalizeUsername(value) {
  const name=String(value||'').trim().toLowerCase();
  if(!/^[a-z0-9][a-z0-9_.-]{2,31}$/.test(name))throw Error('Choose a username with 3–32 letters, numbers, dots, dashes or underscores.');
  return name;
}
export function validatePassword(value){
  if(typeof value!=='string'||value.length<12||value.length>128)throw Error('Use a password with 12–128 characters.');
  return value;
}
export async function passwordHash(password,salt){
  const encoder=new TextEncoder();
  const key=await crypto.subtle.importKey('raw',encoder.encode(password),'PBKDF2',false,['deriveBits']);
  const bits=await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:encoder.encode(salt),iterations:100000},key,256);
  return Array.from(new Uint8Array(bits),b=>b.toString(16).padStart(2,'0')).join('');
}
export function equalHash(a,b){
  if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;
  let diff=0;for(let i=0;i<a.length;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i);return diff===0;
}
