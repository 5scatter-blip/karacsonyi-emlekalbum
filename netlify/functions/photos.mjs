import { getStore } from '@netlify/blobs';
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
const store=getStore('karacsonyi-emlekalbum');
const secret=()=>process.env.SESSION_SECRET||'';
const password=()=>process.env.SITE_PASSWORD||'red';
const sign=x=>createHmac('sha256',secret()).update(x).digest('hex');
const json=(statusCode,obj)=>({statusCode,headers:{'Content-Type':'application/json','Cache-Control':'no-store'},body:JSON.stringify(obj)});
function tokenFrom(event){const q=event.queryStringParameters||{};const auth=event.headers.authorization||'';return auth.startsWith('Bearer ')?auth.slice(7):(q.token||'')}
function authorized(event){const t=tokenFrom(event),[id,sig]=t.split('.');if(!id||!sig||!secret())return false;try{return timingSafeEqual(Buffer.from(sig),Buffer.from(sign(id)))}catch{return false}}
export const handler = async event=>{const q=event.queryStringParameters||{};
if(event.httpMethod==='POST'&&q.action==='login'){if(!secret())return json(503,{error:'A Netlify SESSION_SECRET beállítása hiányzik.'});let b={};try{b=JSON.parse(event.body||'{}')}catch{}if(b.password!==password())return json(401,{error:'Hibás jelszó.'});const id=randomBytes(24).toString('hex');return json(200,{token:id+'.'+sign(id)})}
if(!authorized(event))return json(401,{error:'Belépés szükséges.'});
if(event.httpMethod==='GET'&&q.id){const data=await store.get(q.id,{type:'arrayBuffer'});if(!data)return{statusCode:404,body:'Not found'};const meta=await store.getMetadata(q.id);return{statusCode:200,headers:{'Content-Type':meta?.metadata?.contentType||'application/octet-stream','Cache-Control':'private, max-age=300'},body:Buffer.from(data).toString('base64'),isBase64Encoded:true}}
if(event.httpMethod==='GET'&&q.action==='list'){const r=await store.list();return json(200,{photos:r.blobs.map(x=>({key:x.key}))})}
if(event.httpMethod==='POST'&&q.action==='upload'){const ct=event.headers['content-type']||'',m=ct.match(/boundary=(?:"([^"]+)"|([^;]+))/i),boundary=m?.[1]||m?.[2];if(!boundary)return json(400,{error:'Hiányzó fájl.'});const raw=Buffer.from(event.body||'',event.isBase64Encoded?'base64':'utf8');const part=raw.toString('binary').split('--'+boundary).find(x=>x.includes('name="file"'));if(!part)return json(400,{error:'Nem található fájl.'});const h=part.indexOf('\r\n\r\n'),head=part.slice(0,h),type=(head.match(/content-type:\s*([^\r\n]+)/i)||[])[1]?.trim()||'';if(!['image/jpeg','image/png','image/webp','image/gif'].includes(type))return json(415,{error:'Csak JPG, PNG, WEBP vagy GIF tölthető fel.'});const bytes=Buffer.from(part.slice(h+4,part.lastIndexOf('\r\n')),'binary');if(bytes.length>8*1024*1024)return json(413,{error:'Egy kép legfeljebb 8 MB lehet.'});const key=Date.now()+'-'+randomBytes(5).toString('hex');await store.set(key,bytes,{metadata:{contentType:type}});return json(200,{ok:true})}
return json(405,{error:'Nem támogatott kérés.'})};
