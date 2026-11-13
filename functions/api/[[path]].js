const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff',...headers}});
const encoder=new TextEncoder();
const hex=async value=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',encoder.encode(value)))).map(x=>x.toString(16).padStart(2,'0')).join('');
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,'');
const mac=async(secret,msg)=>{const k=await crypto.subtle.importKey('raw',encoder.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return b64(await crypto.subtle.sign('HMAC',k,encoder.encode(msg)))};
const safeEqual=(a,b)=>{if(typeof a!=='string'||typeof b!=='string')return false;let diff=a.length^b.length;for(let i=0;i<Math.max(a.length,b.length);i++)diff|=(a.charCodeAt(i)||0)^(b.charCodeAt(i)||0);return diff===0};
const parseCookie=req=>Object.fromEntries((req.headers.get('Cookie')||'').split(';').map(s=>s.trim().split('=').map(decodeURIComponent)).filter(x=>x.length===2));
async function authorized(req,env){const token=parseCookie(req).rk_host||'';const [exp,sig]=token.split('.');if(!/^\d+$/.test(exp)||Number(exp)<Date.now()||!sig)return false;return safeEqual(sig,await mac(env.SESSION_SECRET,exp))}
const limit=(s,n)=>typeof s==='string'?s.trim().slice(0,n):'';
async function body(req){if(Number(req.headers.get('content-length')||0)>10000)throw Error('Too large');return await req.json()}
const fields=['kimName','kimInterac','richardName','richardZelle','richardPaypal','richardBank','richardRouting','richardAccount','richardAccountType'];
const defaults={kimName:'Kim',kimInterac:'',richardName:'Richard',richardZelle:'',richardPaypal:'',richardBank:'',richardRouting:'',richardAccount:'',richardAccountType:'Checking'};
export async function onRequest({request,env,params}){
 try{
  if(!env.DB||!env.SESSION_SECRET||!env.HOST_PASSCODE_1||!env.HOST_PASSCODE_2)return json({error:'Server not configured. Set D1 and three secrets.'},503);
  const url=new URL(request.url), path='/'+(Array.isArray(params.path)?params.path.join('/'):params.path||'');const method=request.method;
  if(method!=='GET'&&method!=='HEAD'){const origin=request.headers.get('Origin');if(origin!==url.origin)return json({error:'Invalid request origin'},403);if(path!=='/admin/gallery/upload'&&!['application/json'].some(t=>(request.headers.get('Content-Type')||'').startsWith(t)))return json({error:'JSON required'},415)}
  if(path==='/login'&&method==='POST'){
   const ip=request.headers.get('CF-Connecting-IP')||'unknown';const key=await hex(ip+env.SESSION_SECRET);const now=Date.now();const prev=await env.DB.prepare('SELECT count,reset_at FROM login_attempts WHERE ip_hash=?').bind(key).first();if(prev&&prev.reset_at>now&&prev.count>=5)return json({error:'Too many attempts. Try again in 15 minutes.'},429);
   const data=await body(request);const code=limit(data.code,128);const good=safeEqual(code,env.HOST_PASSCODE_1)||safeEqual(code,env.HOST_PASSCODE_2);
   if(!good){const count=prev&&prev.reset_at>now?prev.count+1:1;await env.DB.prepare('INSERT INTO login_attempts (ip_hash,count,reset_at) VALUES (?,?,?) ON CONFLICT(ip_hash) DO UPDATE SET count=excluded.count,reset_at=excluded.reset_at').bind(key,count,now+900000).run();return json({error:'Invalid passcode'},401)}
   await env.DB.prepare('DELETE FROM login_attempts WHERE ip_hash=?').bind(key).run();const exp=String(now+8*3600000);const sig=await mac(env.SESSION_SECRET,exp);return json({ok:true},200,{'Set-Cookie':`rk_host=${exp}.${sig}; HttpOnly; Secure; SameSite=Strict; Path=/api; Max-Age=28800`});
  }
  if(path==='/logout'&&method==='POST')return json({ok:true},200,{'Set-Cookie':'rk_host=; HttpOnly; Secure; SameSite=Strict; Path=/api; Max-Age=0'});
  if(path==='/gallery'&&method==='GET'){
   const photos=await env.DB.prepare('SELECT id,caption AS title,is_featured AS featured,created_at FROM gallery_photos ORDER BY is_featured DESC,created_at DESC').all();
   return json(photos.results.map(p=>({id:p.id,title:p.title,featured:!!p.featured,url:'/api/gallery/photo/'+p.id})));
  }
  if(path.startsWith('/gallery/photo/')&&method==='GET'){
   if(!env.GALLERY_BUCKET)return json({error:'Gallery storage not configured'},503);
   const id=path.slice('/gallery/photo/'.length);if(!/^[0-9a-f-]{36}$/.test(id))return json({error:'Invalid photo'},400);
   const record=await env.DB.prepare('SELECT content_type FROM gallery_photos WHERE id=?').bind(id).first();if(!record)return json({error:'Photo not found'},404);
   const obj=await env.GALLERY_BUCKET.get('gallery/'+id);if(!obj)return json({error:'Photo unavailable'},404);
   return new Response(obj.body,{headers:{'Content-Type':record.content_type,'Cache-Control':'public, max-age=3600','X-Content-Type-Options':'nosniff'}});
  }
  if(path==='/payments'&&method==='GET'){const row=await env.DB.prepare("SELECT value FROM settings WHERE key='payments'").first();return json(row?JSON.parse(row.value):defaults)}
  if(path==='/guestbook'&&method==='GET'){const rows=await env.DB.prepare('SELECT id,name,relation,message,date FROM guestbook WHERE approved=1 ORDER BY date DESC LIMIT 100').all();return json(rows.results)}
  // Guest RSVP passcode is separate from both Host Portal passcodes.
  // Use a dedicated secret and rate-limit incorrect guest code attempts by IP.
  if(path==='/rsvp/verify'&&method==='POST' || path==='/rsvp'&&method==='POST'){
   if(!env.RSVP_GUEST_PASSCODE)return json({error:'Guest RSVP access is not configured yet.'},503);
   const ip=request.headers.get('CF-Connecting-IP')||'unknown';
   const key=await hex('guest-rsvp:'+ip+env.SESSION_SECRET);
   const now=Date.now();
   const prev=await env.DB.prepare('SELECT count,reset_at FROM login_attempts WHERE ip_hash=?').bind(key).first();
   if(prev&&prev.reset_at>now&&prev.count>=8)return json({error:'Too many attempts. Please try again in 15 minutes.'},429);
   const d=await body(request);
   const valid=safeEqual(limit(d.passcode,128),env.RSVP_GUEST_PASSCODE);
   if(!valid){
    const count=prev&&prev.reset_at>now?prev.count+1:1;
    await env.DB.prepare('INSERT INTO login_attempts (ip_hash,count,reset_at) VALUES (?,?,?) ON CONFLICT(ip_hash) DO UPDATE SET count=excluded.count,reset_at=excluded.reset_at').bind(key,count,now+900000).run();
    return json({error:'Incorrect invitation passcode. Please check the code Richard & Kim shared with you.'},403);
   }
   await env.DB.prepare('DELETE FROM login_attempts WHERE ip_hash=?').bind(key).run();
   if(path==='/rsvp/verify')return json({ok:true});
   if(d.website)return json({ok:true});
   const name=limit(d.name,120),email=limit(d.email,180),attendance=d.attendance,guests=Number(d.guests),note=limit(d.note,1000);
   if(!name||!/^\S+@\S+\.\S+$/.test(email)||!['accept','decline'].includes(attendance)||!Number.isInteger(guests)||guests<1||guests>5)return json({error:'Please check your RSVP fields'},400);
   await env.DB.prepare('INSERT INTO rsvps(id,name,email,attendance,guests,note,date) VALUES(?,?,?,?,?,?,?)').bind(crypto.randomUUID(),name,email,attendance,guests,note,new Date().toISOString()).run();
   return json({ok:true},201);
  }
  if(path==='/guestbook'&&method==='POST'){
   const d=await body(request);if(d.website)return json({ok:true});const name=limit(d.name,120),relation=limit(d.relation,120);if(typeof d.message!=='string'||d.message.trim().length>5000)return json({error:'Guestbook message must be 5,000 characters or fewer'},400);const message=d.message.trim();if(!name||!message)return json({error:'Name and message are required'},400);
   await env.DB.prepare('INSERT INTO guestbook(id,name,relation,message,date,approved) VALUES(?,?,?,?,?,0)').bind(crypto.randomUUID(),name,relation,message,new Date().toISOString()).run();return json({ok:true,notice:'Submitted for host approval'},201)
  }
  if(!await authorized(request,env))return json({error:'Host login required'},401);
  if(path==='/admin/gallery/upload'&&method==='POST'){
   if(!env.GALLERY_BUCKET)return json({error:'Configure GALLERY_BUCKET R2 binding first'},503);
   const type=(request.headers.get('Content-Type')||'').split(';')[0].toLowerCase();
   if(!['image/jpeg','image/png','image/webp','image/avif'].includes(type))return json({error:'Use JPEG, PNG, WebP or AVIF'},415);
   const size=Number(request.headers.get('Content-Length')||0);if(size>8*1024*1024)return json({error:'Photo must be 8 MB or smaller'},413);
   const bytes=await request.arrayBuffer();if(!bytes.byteLength||bytes.byteLength>8*1024*1024)return json({error:'Photo must be 8 MB or smaller'},413);
   const data=new Uint8Array(bytes);const jpeg=data[0]===255&&data[1]===216&&data[2]===255;
   const png=data[0]===137&&data[1]===80&&data[2]===78&&data[3]===71;
   const webp=String.fromCharCode(...data.slice(0,4))==='RIFF'&&String.fromCharCode(...data.slice(8,12))==='WEBP';
   const avif=String.fromCharCode(...data.slice(4,12)).includes('ftypavif')||String.fromCharCode(...data.slice(4,12)).includes('ftypavis');
   if(!({'image/jpeg':jpeg,'image/png':png,'image/webp':webp,'image/avif':avif})[type])return json({error:'File content does not match image type'},400);
   const id=crypto.randomUUID();const title=limit(request.headers.get('X-Photo-Title')||'Our wedding memory',100)||'Our wedding memory';
   await env.GALLERY_BUCKET.put('gallery/'+id,bytes,{httpMetadata:{contentType:type}});
   try{await env.DB.prepare('INSERT INTO gallery_photos(id,object_key,filename,content_type,caption,is_featured,created_at) VALUES(?,?,?,?,?,0,?)').bind(id,'gallery/'+id,'wedding-photo-'+id,type,title,new Date().toISOString()).run()}
   catch(e){await env.GALLERY_BUCKET.delete('gallery/'+id);throw e}
   return json({ok:true,id},201);
  }
  if(path==='/admin/gallery/featured'&&method==='POST'){
   const d=await body(request);if(typeof d.id!=='string'||typeof d.featured!=='boolean')return json({error:'Invalid selection'},400);
   const photo=await env.DB.prepare('SELECT id,is_featured AS featured FROM gallery_photos WHERE id=?').bind(d.id).first();if(!photo)return json({error:'Photo not found'},404);
   if(d.featured&&!photo.featured){const count=await env.DB.prepare('SELECT COUNT(*) AS n FROM gallery_photos WHERE is_featured=1').first();if(count.n>=3)return json({error:'Maximum 3 featured photos. Unselect one first.'},409)}
   await env.DB.prepare('UPDATE gallery_photos SET is_featured=? WHERE id=?').bind(d.featured?1:0,d.id).run();return json({ok:true});
  }
  if(path==='/admin/gallery/delete'&&method==='POST'){
   if(!env.GALLERY_BUCKET)return json({error:'Gallery storage not configured'},503);
   const d=await body(request);if(typeof d.id!=='string')return json({error:'Invalid photo'},400);
   const photo=await env.DB.prepare('SELECT id FROM gallery_photos WHERE id=?').bind(d.id).first();if(!photo)return json({error:'Photo not found'},404);
   await env.GALLERY_BUCKET.delete('gallery/'+d.id);await env.DB.prepare('DELETE FROM gallery_photos WHERE id=?').bind(d.id).run();return json({ok:true});
  }
  if(path==='/admin/data'&&method==='GET'){const [r,g]=await Promise.all([env.DB.prepare('SELECT * FROM rsvps ORDER BY date DESC').all(),env.DB.prepare('SELECT * FROM guestbook ORDER BY date DESC').all()]);return json({rsvps:r.results,guestbook:g.results})}
  if(path==='/payments'&&method==='PUT'){
   const d=await body(request),clean={};for(const k of fields)clean[k]=limit(d[k],200);
   if(clean.richardRouting&&!/^\d{9}$/.test(clean.richardRouting))return json({error:'Routing number must be 9 digits'},400);
   if(clean.richardPaypal&&!(/^https:\/\//i.test(clean.richardPaypal)||/^\S+@\S+\.\S+$/.test(clean.richardPaypal)))return json({error:'Invalid PayPal email/link'},400);
   await env.DB.prepare("INSERT INTO settings(key,value) VALUES('payments',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").bind(JSON.stringify(clean)).run();return json({ok:true});
  }
  // Host-only editing. IDs and original timestamps are preserved.
  if(path==='/admin/update'&&method==='POST'){
   const d=await body(request);
   if(!['rsvps','guestbook'].includes(d.table)||typeof d.id!=='string'||!d.id||d.id.length>100)return json({error:'Invalid record'},400);
   const existing=await env.DB.prepare(`SELECT id FROM ${d.table} WHERE id=?`).bind(d.id).first();
   if(!existing)return json({error:'Record not found'},404);
   if(d.table==='rsvps'){
    const name=limit(d.name,120),email=limit(d.email,180),attendance=d.attendance,guests=Number(d.guests),note=limit(d.note,1000);
    if(!name||!/^\S+@\S+\.\S+$/.test(email)||!['accept','decline'].includes(attendance)||!Number.isInteger(guests)||guests<1||guests>5)return json({error:'Check name, email, attendance and party size (1–5).'},400);
    await env.DB.prepare('UPDATE rsvps SET name=?,email=?,attendance=?,guests=?,note=? WHERE id=?').bind(name,email,attendance,guests,note,d.id).run();
   }else{
    const name=limit(d.name,120),relation=limit(d.relation,120);
    if(typeof d.message!=='string'||d.message.trim().length>5000)return json({error:'Guestbook message must be 5,000 characters or fewer'},400);
    const message=d.message.trim();if(!name||!message)return json({error:'Name and message are required'},400);
    const approved=(d.approved===true||d.approved===1)?1:0;
    await env.DB.prepare('UPDATE guestbook SET name=?,relation=?,message=?,approved=? WHERE id=?').bind(name,relation,message,approved,d.id).run();
   }
   return json({ok:true});
  }
  if(path==='/admin/delete'&&method==='POST'){const d=await body(request);if(!['rsvps','guestbook'].includes(d.table)||typeof d.id!=='string')return json({error:'Invalid request'},400);await env.DB.prepare(`DELETE FROM ${d.table} WHERE id=?`).bind(d.id).run();return json({ok:true})}
  if(path==='/admin/approve'&&method==='POST'){const d=await body(request);if(typeof d.id!=='string')return json({error:'Invalid ID'},400);await env.DB.prepare('UPDATE guestbook SET approved=1 WHERE id=?').bind(d.id).run();return json({ok:true})}
  return json({error:'Not found'},404)
 }catch(e){console.error(e);return json({error:'Request failed; check server configuration.'},500)}
}
