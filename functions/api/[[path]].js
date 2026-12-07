const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff',...headers}});
const encoder=new TextEncoder();
const hex=async value=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',encoder.encode(value)))).map(x=>x.toString(16).padStart(2,'0')).join('');
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,'');
const mac=async(secret,msg)=>{const k=await crypto.subtle.importKey('raw',encoder.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return b64(await crypto.subtle.sign('HMAC',k,encoder.encode(msg)))};
const safeEqual=(a,b)=>{if(typeof a!=='string'||typeof b!=='string')return false;let diff=a.length^b.length;for(let i=0;i<Math.max(a.length,b.length);i++)diff|=(a.charCodeAt(i)||0)^(b.charCodeAt(i)||0);return diff===0};
const parseCookie=req=>Object.fromEntries((req.headers.get('Cookie')||'').split(';').map(s=>s.trim().split('=').map(decodeURIComponent)).filter(x=>x.length===2));
async function authorized(req,env){const token=parseCookie(req).rk_host||'';const [exp,sig]=token.split('.');if(!/^\d+$/.test(exp)||Number(exp)<Date.now()||!sig)return false;return safeEqual(sig,await mac(env.SESSION_SECRET,exp))}
const limit=(s,n)=>typeof s==='string'?s.trim().slice(0,n):'';
const partyNames=(value,guests)=>JSON.stringify(Array.from({length:guests-1},(_,i)=>limit(Array.isArray(value)?value[i]:undefined,120)));
async function body(req){if(Number(req.headers.get('content-length')||0)>10000)throw Error('Too large');return await req.json()}
const fields=['kimName','kimInterac','richardName','richardZelle','richardPaypal','richardBank','richardRouting','richardAccount','richardAccountType'];
const defaults={kimName:'Kim',kimInterac:'',richardName:'Richard',richardZelle:'',richardPaypal:'',richardBank:'',richardRouting:'',richardAccount:'',richardAccountType:'Checking'};
export async function onRequest({request,env,params}){
 try{
  if(!env.DB||!env.SESSION_SECRET||!env.HOST_PASSCODE_1||!env.HOST_PASSCODE_2)return json({error:'Server not configured. Set D1 and three secrets.'},503);
  const url=new URL(request.url), path='/'+(Array.isArray(params.path)?params.path.join('/'):params.path||'');const method=request.method;
  if(method!=='GET'&&method!=='HEAD'){const origin=request.headers.get('Origin');if(origin!==url.origin)return json({error:'Invalid request origin'},403);if(!['/admin/gallery/upload','/gallery/submit'].includes(path)&&!['application/json'].some(t=>(request.headers.get('Content-Type')||'').startsWith(t)))return json({error:'JSON required'},415)}
  if(path==='/login'&&method==='POST'){
   const ip=request.headers.get('CF-Connecting-IP')||'unknown';const key=await hex(ip+env.SESSION_SECRET);const now=Date.now();const prev=await env.DB.prepare('SELECT count,reset_at FROM login_attempts WHERE ip_hash=?').bind(key).first();if(prev&&prev.reset_at>now&&prev.count>=5)return json({error:'Too many attempts. Try again in 15 minutes.'},429);
   const data=await body(request);const code=limit(data.code,128);const good=safeEqual(code,env.HOST_PASSCODE_1)||safeEqual(code,env.HOST_PASSCODE_2);
   if(!good){const count=prev&&prev.reset_at>now?prev.count+1:1;await env.DB.prepare('INSERT INTO login_attempts (ip_hash,count,reset_at) VALUES (?,?,?) ON CONFLICT(ip_hash) DO UPDATE SET count=excluded.count,reset_at=excluded.reset_at').bind(key,count,now+900000).run();return json({error:'Invalid passcode'},401)}
   await env.DB.prepare('DELETE FROM login_attempts WHERE ip_hash=?').bind(key).run();const exp=String(now+8*3600000);const sig=await mac(env.SESSION_SECRET,exp);return json({ok:true},200,{'Set-Cookie':`rk_host=${exp}.${sig}; HttpOnly; Secure; SameSite=Strict; Path=/api; Max-Age=28800`});
  }
  if(path==='/logout'&&method==='POST')return json({ok:true},200,{'Set-Cookie':'rk_host=; HttpOnly; Secure; SameSite=Strict; Path=/api; Max-Age=0'});
  if(path==='/gallery'&&method==='GET'){
   const photos=await env.DB.prepare("SELECT id,caption AS title,is_featured AS featured,created_at FROM gallery_photos WHERE status='approved' ORDER BY is_featured DESC,created_at DESC").all();
   return json(photos.results.map(p=>({id:p.id,title:p.title,featured:!!p.featured,url:'/api/gallery/photo/'+p.id})));
  }
  if(path.startsWith('/gallery/photo/')&&method==='GET'){
   if(!env.GALLERY_BUCKET)return json({error:'Gallery storage not configured'},503);
   const id=path.slice('/gallery/photo/'.length);if(!/^[0-9a-f-]{36}$/.test(id))return json({error:'Invalid photo'},400);
   const record=await env.DB.prepare('SELECT content_type,status FROM gallery_photos WHERE id=?').bind(id).first();if(!record||(record.status!=='approved'&&!await authorized(request,env)))return json({error:'Photo not found'},404);
   const obj=await env.GALLERY_BUCKET.get('gallery/'+id);if(!obj)return json({error:'Photo unavailable'},404);
   return new Response(obj.body,{headers:{'Content-Type':record.content_type,'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff'}});
  }
  if(path==='/payments'&&method==='GET'){const row=await env.DB.prepare("SELECT value FROM settings WHERE key='payments'").first();return json(row?JSON.parse(row.value):defaults)}
  if(path==='/guestbook'&&method==='GET'){const rows=await env.DB.prepare('SELECT id,name,relation,message,date FROM guestbook WHERE approved=1 ORDER BY date DESC, id DESC').all();return json(rows.results)}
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
   await env.DB.prepare('INSERT INTO rsvps(id,name,email,attendance,guests,note,date,member_names) VALUES(?,?,?,?,?,?,?,?)').bind(crypto.randomUUID(),name,email,attendance,guests,note,new Date().toISOString(),partyNames(d.member_names,guests)).run();
   return json({ok:true},201);
  }
  if(path==='/guestbook'&&method==='POST'){
   const d=await body(request);if(d.website)return json({ok:true});const name=limit(d.name,120),relation=limit(d.relation,120);if(typeof d.message!=='string'||d.message.trim().length>5000)return json({error:'Guestbook message must be 5,000 characters or fewer'},400);const message=d.message.trim();if(!name||!message)return json({error:'Name and message are required'},400);
   await env.DB.prepare('INSERT INTO guestbook(id,name,relation,message,date,approved) VALUES(?,?,?,?,?,0)').bind(crypto.randomUUID(),name,relation,message,new Date().toISOString()).run();return json({ok:true,notice:'Submitted for host approval'},201)
  }
  if(['/admin/gallery/upload','/gallery/submit'].includes(path)&&method==='POST'){
   if(!env.GALLERY_BUCKET)return json({error:'Configure GALLERY_BUCKET R2 binding first'},503);
   const guest=path==='/gallery/submit';
   let name='Richard & Kim';
   if(guest){
    if(!env.RSVP_GUEST_PASSCODE)return json({error:'Guest uploads not configured'},503);
    const key=await hex('photo-v2:'+ (request.headers.get('CF-Connecting-IP')||'unknown')+env.SESSION_SECRET),now=Date.now();
    await env.DB.prepare('INSERT INTO login_attempts(ip_hash,count,reset_at) VALUES(?,1,?) ON CONFLICT(ip_hash) DO UPDATE SET count=CASE WHEN reset_at<=? THEN 1 ELSE count+1 END,reset_at=CASE WHEN reset_at<=? THEN excluded.reset_at ELSE reset_at END').bind(key,now+3600000,now,now).run();
    const rate=await env.DB.prepare('SELECT count FROM login_attempts WHERE ip_hash=?').bind(key).first();
    if(rate.count>300)return json({error:'Upload limit reached; try again in an hour'},429);
    if(!safeEqual(request.headers.get('X-Guest-Code'),env.RSVP_GUEST_PASSCODE))return json({error:'Incorrect guest passcode'},403);
    try{name=limit(decodeURIComponent(request.headers.get('X-Guest-Name')||''),120)}catch{return json({error:'Invalid name'},400)}
    if(!name)return json({error:'Name required'},400);
   }else if(!await authorized(request,env))return json({error:'Host login required'},401);
   const type=(request.headers.get('Content-Type')||'').split(';')[0].toLowerCase();
   if(!['image/jpeg','image/png','image/webp','image/avif'].includes(type))return json({error:'Use JPEG, PNG, WebP or AVIF'},415);
   const size=Number(request.headers.get('Content-Length')||0);if(size>10*1024*1024)return json({error:'Photo must be 10 MB or smaller'},413);
   const bytes=await request.arrayBuffer();if(!bytes.byteLength||bytes.byteLength>10*1024*1024)return json({error:'Photo must be 10 MB or smaller'},413);
   const data=new Uint8Array(bytes);const jpeg=data[0]===255&&data[1]===216&&data[2]===255;
   const png=data[0]===137&&data[1]===80&&data[2]===78&&data[3]===71;
   const webp=String.fromCharCode(...data.slice(0,4))==='RIFF'&&String.fromCharCode(...data.slice(8,12))==='WEBP';
   const avif=String.fromCharCode(...data.slice(4,12)).includes('ftypavif')||String.fromCharCode(...data.slice(4,12)).includes('ftypavis');
   if(!({'image/jpeg':jpeg,'image/png':png,'image/webp':webp,'image/avif':avif})[type])return json({error:'File content does not match image type'},400);
   const id=crypto.randomUUID();const title=limit(guest?decodeURIComponent(request.headers.get('X-Photo-Title')||''):request.headers.get('X-Photo-Title')||'Our wedding memory',100)||'Our wedding memory';
   await env.GALLERY_BUCKET.put('gallery/'+id,bytes,{httpMetadata:{contentType:type}});
   try{await env.DB.prepare('INSERT INTO gallery_photos(id,object_key,filename,content_type,caption,is_featured,created_at,status,submitter) VALUES(?,?,?,?,?,0,?,?,?)').bind(id,'gallery/'+id,'wedding-photo-'+id,type,title,new Date().toISOString(),guest?'pending':'approved',name).run()}
   catch(e){await env.GALLERY_BUCKET.delete('gallery/'+id);throw e}
   return json({ok:true,id},201);
  }
  if(!await authorized(request,env))return json({error:'Host login required'},401);
  if(path==='/admin/photo-invitation'&&method==='POST'){
   if(!env.RESEND_API_KEY||!env.WEDDING_EMAIL_FROM||!env.RSVP_GUEST_PASSCODE)return json({error:'Configure email and guest passcode secrets first.'},503);
   const d=await body(request);if(typeof d.id!=='string'||d.id.length>100)return json({error:'Invalid RSVP'},400);
   const r=await env.DB.prepare('SELECT id,name,email,attendance FROM rsvps WHERE id=?').bind(d.id).first();
   if(!r||r.attendance!=='accept'||!/^\S+@[^\s@,;<>]+\.[^\s@,;<>]+$/.test(r.email)||/[ ,;<>]/.test(r.email))return json({error:'Confirmed RSVP with valid email required'},400);
   const address=r.email.trim().toLowerCase();
   const previous=await env.DB.prepare('SELECT * FROM photo_invitation_history WHERE email=? ORDER BY created_at DESC LIMIT 1').bind(address).first();
   if(previous?.status==='accepted'&&!d.resend)return json({ok:true,emailId:previous.email_id,skipped:true});
   if(previous?.status==='sending')return json({error:'Previous attempt is unresolved. Check Resend before retrying.'},409);
   const attempt=crypto.randomUUID(), created=new Date().toISOString();
   const lock=await env.DB.prepare("INSERT OR IGNORE INTO photo_invitation_history(id,email,status,created_at) VALUES(?,?,'sending',?)").bind(attempt,address,created).run();
   if(!lock.meta.changes)return json({error:'An invitation is already in progress.'},409);
   const finish=async(status,emailId=null)=>env.DB.prepare('UPDATE photo_invitation_history SET status=?,email_id=? WHERE id=?').bind(status,emailId,attempt).run();
   const esc=v=>String(v).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
   const link='https://rkpetritz.com/share-photos',pass=env.RSVP_GUEST_PASSCODE;
   const text=`Dear ${r.name},\nThank you for celebrating our wedding on December 4, 2026! Please share the photos you captured: ${link}\nGuest passcode: ${pass}\nSelect up to 20 photos per submission (10 MB each). We will review them before publishing.\nWith love, Richard & Kim`;
   const html=`<div style="font:16px Arial,sans-serif;line-height:1.6"><p>Dear ${esc(r.name)},</p><p>Thank you for celebrating our wedding with us! If you took any photos, we would love to see them.</p><p>Share your photos here: <a href="${link}">${link}</a></p><p>Guest passcode: <strong>${esc(pass)}</strong></p><p>You can also scan this QR code:</p><img src="cid:wedding-photo-qr" width="160" height="160" alt="Photo upload QR code"><p>Upload up to 20 photos at a time (10 MB each). We will review them before publishing.</p><p>With love,<br>Richard &amp; Kim</p></div>`;
   const key='photo-invitation-v2:'+attempt;
   let response;try{response=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:'Bearer '+env.RESEND_API_KEY,'Content-Type':'application/json','Idempotency-Key':key},body:JSON.stringify({from:env.WEDDING_EMAIL_FROM,to:[r.email],subject:'A little request from Richard & Kim',html,text,attachments:[{filename:'wedding-photo-qr.png',content:'iVBORw0KGgoAAAANSUhEUgAAAXIAAAFyAQAAAADAX2ykAAACW0lEQVR4nO2bQW6kMBBFXw1IvXTfIEcxV5sj5QbmKLmBWUYC/VlgN3RnRploCNOWygvUwFuU9FV21S/axFfW+ONLODjvvPPOO++883/irayeejEDFrNhqu+GE+Nx/mA+SpIyQHg3CJINdFKikyTpnv/ueJw/mJ9KhkpvPUXpqccGWHP65Hic/x7eBjrZMJnp58u7Kf3neJz/N75/uBfTYmLqZot5weLrufE4fyxf9Q0CJoAw97YewnXtLZBni9/5v+JHMzO7gg3TRcS3i2C6CFisltMnxuP8QTy6XxBmiJqBoA8rPVv8zn+yVlVjBiVAyl0RGTpJuZPSqrnr2x6/q68sCgwwjUOPmK5GfF2MmJGdE4/zx/Lst+bNywjlohSK8eH7c5M8e3MqzBBzJ0nl17pxr1u469sgfzt/qxeZwlz9qzDXrK2J7fq2xtf9OUMpmDMQc327Spvx+qpNfpeh623aHb237Trj+rbJ787feszOpUkqPVNXn7m+DfJV3/DQBG+dcPE8XN+G+XUqmKqWNgC1nF5MafL5YKP83r9SLvm7vdg8Lc/fhvmiaqiuc6JTmSps6XxiPM4fxdc0DaUJrq1RV56V5fnbKP9hfhTv7Erizd3y/qhF/s6frE3wmsm7X14/N87HzcQCGK+LbSYlm/DPGr/zn/Db95OZVW7GF4nRzIhv/v1Go/yuPyr1lbSf76daU/v52yT/+P0k4zUjposspsUggJj6+aR4nD+W3w93dRv9chsSrlnr9VXj/P33k7tKCxb7Df/d8Th/EG/+/27nnXfeeeedP53/BdMHLd34kdXJAAAAAElFTkSuQmCC',content_id:'wedding-photo-qr'}]}),signal:AbortSignal.timeout(15000)});}catch{return json({error:'Email service did not respond. Retry within the same hour.'},502);}
   let result;try{result=await response.json()}catch{return json({error:'Resend returned a non-JSON response (HTTP '+response.status+').'},502);}
   if(!response.ok){await finish('failed');const reason=typeof result?.name==='string'&&/^[a-zA-Z0-9_]+$/.test(result.name)?result.name:'unknown_error';return json({error:'Resend rejected request (HTTP '+response.status+', '+reason+'). Check provider logs.'},502);}
   if(typeof result?.id!=='string'||!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(result.id))return json({error:'Resend returned no valid email ID. Delivery not confirmed.'},502);
   await finish('accepted',result.id);
   return json({ok:true,emailId:result.id});
  }
  if(path==='/admin/reminder'&&method==='POST'){
   if(!env.RESEND_API_KEY||!env.WEDDING_EMAIL_FROM)return json({error:'Configure RESEND_API_KEY and WEDDING_EMAIL_FROM first.'},503);
   const d=await body(request); if(typeof d.id!=='string'||d.id.length>100)return json({error:'Invalid RSVP'},400);
   const r=await env.DB.prepare('SELECT id,name,email,attendance,guests FROM rsvps WHERE id=?').bind(d.id).first();
   if(!r||r.attendance!=='accept')return json({error:'Only confirmed attendees can receive reminders.'},400);
   if(!/^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+$/.test(r.email))return json({error:'Invalid RSVP email.'},400);
   if(Date.now()>=Date.parse('2026-12-04T11:30:00-08:00'))return json({error:'The wedding ceremony has already started.'},400);
   const esc=v=>String(v).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
   const name=esc(r.name), guests=esc(r.guests), site=esc(url.origin);
   const text=`Dear ${r.name},\nOur big day is almost here! Your RSVP is confirmed for Richard & Kim’s wedding (party size: ${r.guests}).\nFriday, December 4, 2026 (Pacific time)\n11:00 AM arrival; 11:30 AM ceremony — Vancouver City Hall, 453 West 12th Avenue, Vancouver, BC V5Y 1V4, Canada.\n1:00 PM wedding luncheon — Cactus Club Cafe, 1085 Canada Pl, Vancouver, BC V6C 0C3, Canada.\nAttire: Semi-formal / elegant.\nWe look forward to celebrating with you!\nRichard & Kim\n${url.origin}`;
   const html=`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head><body style="margin:0;background:#f4f1eb;font-family:Arial,sans-serif;color:#28352e"><table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f4f1eb"><tr><td align="center" style="padding:20px 10px"><table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:600px;background:#fff;border:1px solid #e3d9c7;border-radius:18px;overflow:hidden"><tr><td align="center" style="background:#263d32;color:#fff;padding:38px 20px"><div style="font-size:11px;letter-spacing:3px;color:#e5d0a6">THE WEDDING OF</div><h1 style="font:normal 40px Georgia,serif;margin:15px 0">Richard &amp; Kim</h1><div style="font-size:14px;letter-spacing:2px">DECEMBER 4, 2026</div></td></tr><tr><td style="padding:28px 22px"><div style="font-size:12px;color:#486b52;font-weight:bold;letter-spacing:1px">RSVP CONFIRMED</div><h2 style="font:normal 29px Georgia,serif;margin:12px 0">Our big day is almost here!</h2><p style="font-size:16px;line-height:1.6">Dear ${name},</p><p style="font-size:16px;line-height:1.6">We are delighted to welcome you to our wedding celebration in Vancouver, Canada. Thank you for confirming your attendance. We look forward to sharing this special day with you.</p><div style="background:#f5f3ed;padding:16px;border-radius:10px;line-height:1.6"><strong>Guest:</strong> ${name}<br><strong>Party size:</strong> ${guests}<br><strong>Date:</strong> Friday, December 4, 2026<br><strong>Attire:</strong> Semi-formal / elegant</div><h3 style="font:normal 23px Georgia,serif;margin:26px 0 8px">Wedding ceremony</h3><p style="line-height:1.6;margin:0"><strong>11:30 AM Pacific time</strong> (arrive by 11:00 AM)<br>Vancouver City Hall<br>453 West 12th Avenue<br>Vancouver, BC V5Y 1V4, Canada</p><hr style="border:0;border-top:1px solid #e3d9c7;margin:22px 0"><h3 style="font:normal 23px Georgia,serif;margin:0 0 8px">Wedding luncheon</h3><p style="line-height:1.6;margin:0"><strong>1:00 PM Pacific time</strong><br>Cactus Club Cafe<br>1085 Canada Pl<br>Vancouver, BC V6C 0C3, Canada</p><p style="text-align:center;margin:30px 0"><a href="${site}" style="display:inline-block;background:#263d32;color:white;text-decoration:none;padding:14px 24px;border-radius:8px;font-weight:bold">Visit our wedding website</a></p><p style="line-height:1.6">With love,<br><span style="font:normal 25px Georgia,serif">Richard &amp; Kim</span></p></td></tr><tr><td align="center" style="background:#f5f3ed;padding:18px;font-size:12px;line-height:1.6;color:#526158">Sent to the email provided in your wedding RSVP.<br>This message confirms your RSVP to our private celebration.</td></tr></table></td></tr></table></body></html>`;
   const key='wedding-reminder:'+r.id+':'+await hex(r.email.toLowerCase())+':'+Math.floor(Date.now()/3600000);
   let response;try{response=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:'Bearer '+env.RESEND_API_KEY,'Content-Type':'application/json','Idempotency-Key':key},body:JSON.stringify({from:env.WEDDING_EMAIL_FROM,to:[r.email],subject:'Richard & Kim | Wedding reminder & RSVP confirmation',html,text}),signal:AbortSignal.timeout(15000)});}catch{return json({error:'Email service did not respond. Retry within the same hour to avoid duplicate sends.'},502);}
   if(!response.ok)return json({error:'Email provider rejected the request. Check Resend sender verification, API key and logs.'},502);
   return json({ok:true});
  }
  if(path==='/admin/gallery'&&method==='GET'){
   const rows=await env.DB.prepare('SELECT id,caption AS title,is_featured AS featured,status,submitter,created_at FROM gallery_photos ORDER BY created_at DESC').all();return json(rows.results.map(p=>({...p,featured:!!p.featured,url:'/api/gallery/photo/'+p.id})));
  }
  if(path==='/admin/gallery/bulk-selected'&&method==='POST'){
   const d=await body(request);if(!['approve','reject','delete'].includes(d.action)||!Array.isArray(d.ids)||!d.ids.length||d.ids.length>80||d.ids.some(id=>typeof id!=='string'||!/^[0-9a-f-]{36}$/.test(id)))return json({error:'Invalid selection'},400);
   const ids=[...new Set(d.ids)], marks=ids.map(()=>'?').join(',');
   if(d.action==='delete'){
    let changed=0;for(const id of ids){const result=await env.DB.prepare("DELETE FROM gallery_photos WHERE id=? AND status='pending'").bind(id).run();if(result.meta.changes){changed++;await env.GALLERY_BUCKET.delete('gallery/'+id);}}return json({ok:true,changed});
   }
   const result=await env.DB.prepare("UPDATE gallery_photos SET status=?,is_featured=0 WHERE status='pending' AND id IN ("+marks+")").bind(d.action==='approve'?'approved':'rejected',...ids).run();return json({ok:true,changed:result.meta.changes});
  }
  if(path==='/admin/gallery/moderate'&&method==='POST'){
   const d=await body(request);if(typeof d.id!=='string'||!['approved','pending','rejected'].includes(d.status))return json({error:'Invalid selection'},400);
   await env.DB.prepare("UPDATE gallery_photos SET status=?,is_featured=CASE WHEN ?='approved' THEN is_featured ELSE 0 END WHERE id=?").bind(d.status,d.status,d.id).run();return json({ok:true});
  }
  if(path==='/admin/gallery/edit'&&method==='POST'){
   const d=await body(request);await env.DB.prepare('UPDATE gallery_photos SET caption=?,submitter=? WHERE id=?').bind(limit(d.title,100),limit(d.submitter,120),d.id).run();return json({ok:true});
  }
  if(path==='/admin/gallery/featured'&&method==='POST'){
   const d=await body(request);if(typeof d.id!=='string'||typeof d.featured!=='boolean')return json({error:'Invalid selection'},400);
   const photo=await env.DB.prepare('SELECT id,is_featured AS featured,status FROM gallery_photos WHERE id=?').bind(d.id).first();if(!photo)return json({error:'Photo not found'},404);
   if(d.featured&&photo.status!=='approved')return json({error:'Approve photo first'},409);if(d.featured&&!photo.featured){const count=await env.DB.prepare('SELECT COUNT(*) AS n FROM gallery_photos WHERE is_featured=1').first();if(count.n>=3)return json({error:'Maximum 3 featured photos. Unselect one first.'},409)}
   const result=await env.DB.prepare("UPDATE gallery_photos SET is_featured=? WHERE id=? AND (?=0 OR (status='approved' AND (is_featured=1 OR (SELECT COUNT(*) FROM gallery_photos WHERE is_featured=1)<3)))").bind(d.featured?1:0,d.id,d.featured?1:0).run();if(!result.meta.changes)return json({error:'Approve photo first or remove a featured photo'},409);return json({ok:true});
  }
  if(path==='/admin/gallery/delete'&&method==='POST'){
   if(!env.GALLERY_BUCKET)return json({error:'Gallery storage not configured'},503);
   const d=await body(request);if(typeof d.id!=='string')return json({error:'Invalid photo'},400);
   const photo=await env.DB.prepare('SELECT id FROM gallery_photos WHERE id=?').bind(d.id).first();if(!photo)return json({error:'Photo not found'},404);
   await env.GALLERY_BUCKET.delete('gallery/'+d.id);await env.DB.prepare('DELETE FROM gallery_photos WHERE id=?').bind(d.id).run();return json({ok:true});
  }
  if(path==='/admin/photo-history'&&method==='GET'){const rows=await env.DB.prepare('SELECT email,status,email_id,created_at FROM photo_invitation_history ORDER BY created_at DESC,id DESC').all();return json(rows.results)}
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
    await env.DB.prepare('UPDATE rsvps SET name=?,email=?,attendance=?,guests=?,note=?,member_names=? WHERE id=?').bind(name,email,attendance,guests,note,partyNames(d.member_names,guests),d.id).run();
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
