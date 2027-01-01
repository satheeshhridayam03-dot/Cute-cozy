const categories=['Floral','Jar','Sculptural'];
const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff',...headers}});
const enc=new TextEncoder(), hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
const hash=async s=>hex(await crypto.subtle.digest('SHA-256',enc.encode(s)));
const eq=(a,b)=>{if(a.length!==b.length)return false;let v=0;for(let i=0;i<a.length;i++)v|=a.charCodeAt(i)^b.charCodeAt(i);return v===0};
const sign=async(secret,value)=>hex(await crypto.subtle.sign('HMAC',await crypto.subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']),enc.encode(value)));
const cookie=(val,max)=>'cozy_session='+val+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age='+max;
async function authorized(req,env){const t=(req.headers.get('Cookie')||'').match(/(?:^|; )cozy_session=([^;]+)/)?.[1]||'';const [expiry,nonce,sig]=t.split('.');return !!(sig&&nonce&&Number(expiry)>Date.now()&&Number(expiry)<Date.now()+28801000&&eq(sig,await sign(env.ADMIN_PASSWORD,expiry+'.'+nonce)))}
async function init(db){await db.batch([db.prepare('CREATE TABLE IF NOT EXISTS products (id TEXT PRIMARY KEY, data TEXT NOT NULL)'),db.prepare('CREATE TABLE IF NOT EXISTS attempts (ip TEXT PRIMARY KEY, window INTEGER NOT NULL, count INTEGER NOT NULL)')]);}
async function list(db){return (await db.prepare('SELECT data FROM products ORDER BY id').all()).results.map(r=>JSON.parse(r.data))}
const DEFAULT_TAGLINE='Light up your space with love and fragrance.';
async function heroSettings(db){
 const table=await db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='site_settings'").first();
 if(!table)return {photo:'',tagline:DEFAULT_TAGLINE};
 const row=await db.prepare("SELECT data FROM site_settings WHERE key='hero'").first();
 return row?JSON.parse(row.data):{photo:'',tagline:DEFAULT_TAGLINE};
}
const idOk=s=>/^(CC-\d{4}|new-[a-f0-9-]{36})$/.test(s);
const mediaOk=s=>/^\/media\/[a-f0-9-]{36}\.(jpg|png|webp|mp4)$/.test(s);
async function upload(file,kind,env){
 if(!file||typeof file.arrayBuffer!=='function'||!file.size)return null;
 const limit=kind==='photo'?4*1024*1024:20*1024*1024;
 if(file.size>limit)throw Error(kind==='photo'?'Photo must be under 4 MB.':'Video must be under 20 MB.');
 const buf=await file.arrayBuffer(),x=new Uint8Array(buf),str=(i,n)=>String.fromCharCode(...x.slice(i,i+n));
 let ext,type;
 if(kind==='photo'&&x[0]===255&&x[1]===216&&x[2]===255){ext='jpg';type='image/jpeg'}
 else if(kind==='photo'&&x[0]===137&&str(1,3)==='PNG'){ext='png';type='image/png'}
 else if(kind==='photo'&&str(0,4)==='RIFF'&&str(8,4)==='WEBP'){ext='webp';type='image/webp'}
 else if(kind==='video'&&str(4,4)==='ftyp'){ext='mp4';type='video/mp4'}
 else throw Error(kind==='photo'?'Use a JPG, PNG or WebP photo.':'Use an MP4 video.');
 const key=crypto.randomUUID()+'.'+ext;
 await env.MEDIA.put(key,buf,{metadata:{type}});
 return '/media/'+key;
}
async function serveMedia(req,env,path){
 if(!mediaOk(path)||!env.MEDIA)return new Response('Not found',{status:404});
 const {value,metadata}=await env.MEDIA.getWithMetadata(path.slice(7),{type:'arrayBuffer'});
 if(!value)return new Response('Not found',{status:404});
 const n=value.byteLength,h={'Content-Type':metadata?.type||'application/octet-stream','Cache-Control':'public, max-age=3600','Accept-Ranges':'bytes','X-Content-Type-Options':'nosniff'};
 let start=0,end=n-1,status=200;
 const range=req.headers.get('Range');
 if(range){const m=range.match(/^bytes=(\d*)-(\d*)$/);if(!m||(!m[1]&&!m[2]))return new Response(null,{status:416,headers:{'Content-Range':'bytes */'+n}});
 if(!m[1])start=Math.max(0,n-Number(m[2]));else{start=Number(m[1]);if(m[2])end=Math.min(end,Number(m[2]))}
 if(start>end||start>=n)return new Response(null,{status:416,headers:{'Content-Range':'bytes */'+n}});
 status=206;h['Content-Range']='bytes '+start+'-'+end+'/'+n;}
 h['Content-Length']=String(end-start+1);
 return new Response(req.method==='HEAD'?null:value.slice(start,end+1),{status,headers:h});
}
export default {async fetch(req,env){
 const u=new URL(req.url),p=u.pathname;
 if(p.startsWith('/media/')){if(!['GET','HEAD'].includes(req.method))return new Response('Not allowed',{status:405});try{return await serveMedia(req,env,p)}catch{return new Response('Media temporarily unavailable',{status:503})}}
 if(!p.startsWith('/api/'))return env.ASSETS.fetch(req);
 if(p==='/api/catalog'&&req.method==='GET'){try{return json({products:await list(env.DB)})}catch{return json({products:[],unavailable:true},503)}}
 if(p==='/api/hero'&&req.method==='GET'){try{return json(await heroSettings(env.DB))}catch{return json({error:'Hero settings temporarily unavailable.'},503)}}
 if(!env.DB||!env.MEDIA||!env.ADMIN_PASSWORD||env.ADMIN_PASSWORD.length<16)return json({error:'Setup required: connect DB and MEDIA bindings and set ADMIN_PASSWORD (16+ characters).'},503);
 if(req.method!=='GET'&&req.headers.get('Origin')!==u.origin)return json({error:'Invalid origin.'},403);
 try{
 if(p==='/api/login'&&req.method==='POST'){
  if(Number(req.headers.get('Content-Length')||0)>4096)return json({error:'Invalid request.'},413);
  await init(env.DB);
  const ip=await hash(req.headers.get('CF-Connecting-IP')||'unknown'),win=Math.floor(Date.now()/900000);
  const row=await env.DB.prepare('INSERT INTO attempts VALUES (?,?,1) ON CONFLICT(ip) DO UPDATE SET count=CASE WHEN window=excluded.window THEN count+1 ELSE 1 END,window=excluded.window RETURNING count').bind(ip,win).first();
  if(row.count>8)return json({error:'Too many attempts. Try again in 15 minutes.'},429);
  const body=await req.json();
  if(typeof body.password!=='string'||body.password.length>1000||!eq(await hash(body.password),await hash(env.ADMIN_PASSWORD)))return json({error:'Incorrect password.'},401);
  await env.DB.prepare('DELETE FROM attempts WHERE ip=? OR window<?').bind(ip,win-2).run();
  const value=(Date.now()+28800000)+'.'+crypto.randomUUID();return json({ok:true},200,{'Set-Cookie':cookie(value+'.'+await sign(env.ADMIN_PASSWORD,value),28800)});
 }
 if(p==='/api/logout'&&req.method==='POST')return json({ok:true},200,{'Set-Cookie':cookie('',0)});
 if(!await authorized(req,env))return json({error:'Please sign in.'},401);
 if(p==='/api/admin'&&req.method==='GET')return json({products:await list(env.DB)});
 if(p==='/api/hero'&&req.method==='POST'){
  if(Number(req.headers.get('Content-Length')||0)>5*1024*1024)return json({error:'Upload is too large.'},413);
  const f=await req.formData(),tagline=String(f.get('tagline')||'').trim();
  if(!tagline||tagline.length>180)return json({error:'Enter a tagline of 1–180 characters.'},400);
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS site_settings (key TEXT PRIMARY KEY, data TEXT NOT NULL)').run();
  const old=await heroSettings(env.DB);
  let created=null;
  try{
   created=await upload(f.get('photo'),'photo',env);
   const data={photo:created||old.photo||'',tagline};
   await env.DB.prepare("INSERT INTO site_settings VALUES ('hero',?) ON CONFLICT(key) DO UPDATE SET data=excluded.data").bind(JSON.stringify(data)).run();
   return json({ok:true,...data});
  }catch(e){
   if(created)await env.MEDIA.delete(created.slice(7)).catch(()=>{});
   return json({error:e.message?.startsWith('Use ')||e.message?.includes('must be under')?e.message:'Unable to save hero settings. Try again.'},400);
  }
 }
 if(p==='/api/product'&&req.method==='POST'){
  if(Number(req.headers.get('Content-Length')||0)>26*1024*1024)return json({error:'Upload is too large.'},413);
  const f=await req.formData(),id=String(f.get('id')||'');
  if(!idOk(id))return json({error:'Invalid product ID.'},400);
  const oldRow=await env.DB.prepare('SELECT data FROM products WHERE id=?').bind(id).first(),old=oldRow?JSON.parse(oldRow.data):{};
  if(f.get('action')==='delete'){
   await env.DB.prepare('INSERT INTO products VALUES (?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data').bind(id,JSON.stringify({id,deleted:true})).run();
   for(const path of [old.photo,old.video])if(path&&mediaOk(path))await env.MEDIA.delete(path.slice(7)).catch(()=>{});
   return json({ok:true});
  }
  const name=String(f.get('name')||'').trim(),category=String(f.get('category')||''),price=String(f.get('price')||'').trim(),stock=String(f.get('stock')||'');
  if(!name||name.length>100||!categories.includes(category)||!['In stock','Out of stock','Ask availability'].includes(stock)||!/^\d{0,6}(\.\d{1,2})?$/.test(price))return json({error:'Check the product name, category, price and availability.'},400);
  let photo=old.photo||'',video=f.get('removeVideo')==='yes'?'':old.video||'',created=[];
  try{
   const newPhoto=await upload(f.get('photo'),'photo',env);if(newPhoto){photo=newPhoto;created.push(newPhoto)}
   const newVideo=await upload(f.get('video'),'video',env);if(newVideo){video=newVideo;created.push(newVideo)}
   if(id.startsWith('new-')&&!photo)throw Error('Choose a product photo.');
   const data={id,name,category,price,stock,photo,video};
   await env.DB.prepare('INSERT INTO products VALUES (?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data').bind(id,JSON.stringify(data)).run();
   for(const path of [old.photo,old.video])if(path&&mediaOk(path)&&path!==photo&&path!==video)await env.MEDIA.delete(path.slice(7)).catch(()=>{});
   return json({ok:true,product:data});
  }catch(e){for(const path of created)await env.MEDIA.delete(path.slice(7)).catch(()=>{});return json({error:e.message?.startsWith('Use ')||e.message?.includes('must be under')||e.message?.startsWith('Choose ')?e.message:'Unable to save. Check storage and try again.'},400)}
 }
 return json({error:'Not found.'},404);
 }catch(e){console.error(e);return json({error:'Temporary server error. Check Cloudflare setup or try again.'},503)}
}};
