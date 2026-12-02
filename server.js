// Mes vlogs : serveur sans aucune dépendance (Node 18+)
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const PORT=process.env.PORT||3000,PASS=process.env.ADMIN_PASSWORD,CODE=process.env.ACCESS_CODE||'';
const MAX=(+process.env.MAX_UPLOAD_MB||2000)*1048576;
const DATA=process.env.DATA_DIR||path.join(__dirname,'data'),VID=path.join(DATA,'videos'),PUB=__dirname;
if(!PASS){console.error('Définis la variable ADMIN_PASSWORD');process.exit(1)}
fs.mkdirSync(VID,{recursive:true});
const DBF=path.join(DATA,'db.json');let db={episodes:[],viewers:{},requests:[]};
try{db=JSON.parse(fs.readFileSync(DBF,'utf8'))}catch{}
const save=()=>{fs.writeFileSync(DBF+'.tmp',JSON.stringify(db));fs.renameSync(DBF+'.tmp',DBF)};
const ADM=crypto.createHmac('sha256',PASS).update('admin').digest('hex');
const eq=(a,b)=>{a=Buffer.from(a);b=Buffer.from(b);return a.length===b.length&&crypto.timingSafeEqual(a,b)};
const MIME={mp4:'video/mp4',m4v:'video/mp4',mov:'video/quicktime',webm:'video/webm'};
const STATIC={'/':'index.html','/admin':'admin.html','/style.css':'style.css'},TYPES={html:'text/html;charset=utf-8',css:'text/css'};
const tokens=new Map();
const cookies=r=>Object.fromEntries((r.headers.cookie||'').split(/;\s*/).filter(Boolean).map(c=>{const i=c.indexOf('=');return[c.slice(0,i),decodeURIComponent(c.slice(i+1))]}));
const setCk=(req,res,k,v)=>res.setHeader('Set-Cookie',`${k}=${v}; HttpOnly; SameSite=Lax; Path=/; Max-Age=31536000${req.headers['x-forwarded-proto']==='https'?'; Secure':''}`);
const send=(res,code,obj)=>{res.writeHead(code,{'Content-Type':'application/json','Cache-Control':'no-store'});res.end(JSON.stringify(obj))};
const body=req=>new Promise((ok,ko)=>{let s='';req.on('data',c=>{s+=c;if(s.length>1e5){ko();req.destroy()}});req.on('end',()=>{try{ok(JSON.parse(s||'{}'))}catch{ok({})}})});
function stream(req,res,file,mime){
  const st=fs.statSync(file);let s=0,e=st.size-1,code=200;const m=/bytes=(\d*)-(\d*)/.exec(req.headers.range||'');
  if(m){code=206;if(m[1]===''&&m[2])s=Math.max(0,st.size-+m[2]);else{if(m[1])s=+m[1];if(m[2])e=Math.min(+m[2],e)}}
  if(s>e){res.writeHead(416);return res.end()}
  const h={'Content-Type':mime,'Accept-Ranges':'bytes','Content-Length':e-s+1,'Cache-Control':'private, no-store'};
  if(code===206)h['Content-Range']=`bytes ${s}-${e}/${st.size}`;
  res.writeHead(code,h);fs.createReadStream(file,{start:s,end:e}).pipe(res);
}
const ep=id=>db.episodes.find(e=>e.id===id);
http.createServer(async(req,res)=>{
 try{
  const u=new URL(req.url,'http://x'),p=u.pathname,m=req.method,ck=cookies(req);
  const V=db.viewers[ck.vid],admin=ck.adm&&eq(ck.adm,ADM);
  if(m==='GET'&&STATIC[p]){res.writeHead(200,{'Content-Type':TYPES[STATIC[p].split('.')[1]]});return res.end(fs.readFileSync(path.join(PUB,STATIC[p])))}
  // ---- spectateur
  if(p==='/api/me')return send(res,200,{name:V?V.name:null,codeRequired:!!CODE});
  if(p==='/api/join'&&m==='POST'){
    const b=await body(req),name=String(b.name||'').trim().slice(0,40);
    if(!name)return send(res,400,{error:'Écris ton nom.'});
    if(CODE&&!eq(String(b.code||''),CODE))return send(res,403,{error:'Code incorrect.'});
    const id=crypto.randomBytes(16).toString('hex');
    db.viewers[id]={name,at:Date.now(),watches:{},grants:{}};save();setCk(req,res,'vid',id);return send(res,200,{ok:1});
  }
  if(p.startsWith('/video/')){
    const t=tokens.get(u.searchParams.get('t')),e=ep(p.slice(7));
    if(!t||!e||t.ep!==e.id||t.exp<Date.now())return send(res,403,{error:'Lien expiré'});
    return stream(req,res,path.join(VID,e.file),MIME[e.file.split('.').pop()]);
  }
  if(p.startsWith('/api/episodes')&&!p.startsWith('/api/admin')&&V){
    if(p==='/api/episodes'){
      const pend=new Set(db.requests.filter(r=>r.viewerId===ck.vid).map(r=>r.epId));
      return send(res,200,db.episodes.map(e=>({id:e.id,title:e.title,
        state:(V.watches[e.id]||0)<1+(V.grants[e.id]||0)?'available':pend.has(e.id)?'requested':'used'})));
    }
    const [,,,id,act]=p.split('/'),e=ep(id);if(!e||m!=='POST')return send(res,404,{});
    if(act==='watch'){
      if((V.watches[id]||0)>=1+(V.grants[id]||0))return send(res,403,{error:'Déjà vu.'});
      V.watches[id]=(V.watches[id]||0)+1;save();
      const t=crypto.randomBytes(24).toString('hex');tokens.set(t,{ep:id,exp:Date.now()+6*3600e3});
      return send(res,200,{url:`/video/${id}?t=${t}`});
    }
    if(act==='request'){
      if(!db.requests.some(r=>r.viewerId===ck.vid&&r.epId===id)){db.requests.push({viewerId:ck.vid,epId:id,at:Date.now()});save()}
      return send(res,200,{ok:1});
    }
  }
  // ---- admin
  if(p==='/api/admin/login'&&m==='POST'){
    const b=await body(req);
    if(!eq(String(b.password||''),PASS)){await new Promise(r=>setTimeout(r,1000));return send(res,403,{error:'Mot de passe incorrect.'})}
    setCk(req,res,'adm',ADM);return send(res,200,{ok:1});
  }
  if(p.startsWith('/api/admin')){
    if(!admin)return send(res,401,{error:'Non connecté'});
    if(p==='/api/admin/state')return send(res,200,{
      episodes:db.episodes.map(({id,title,at})=>({id,title,at})),
      viewers:Object.entries(db.viewers).map(([id,v])=>({id,name:v.name,watches:v.watches,grants:v.grants})),
      requests:db.requests.map(r=>({...r,name:(db.viewers[r.viewerId]||{}).name,title:(ep(r.epId)||{}).title}))});
    if(p==='/api/admin/episodes'&&m==='POST'){
      const ext=(u.searchParams.get('ext')||'mp4').toLowerCase(),title=(u.searchParams.get('title')||'Sans titre').slice(0,100);
      if(!MIME[ext])return send(res,400,{error:'Format non supporté'});
      const id=crypto.randomBytes(6).toString('hex'),file=id+'.'+ext,out=fs.createWriteStream(path.join(VID,file));let n=0,bad=false;
      req.on('data',c=>{n+=c.length;if(n>MAX&&!bad){bad=true;out.destroy();req.destroy()}});
      req.pipe(out);
      out.on('finish',()=>{if(bad)return;db.episodes.push({id,title,file,at:Date.now()});save();send(res,200,{id})});
      out.on('error',()=>send(res,500,{error:'Échec'}));return;
    }
    if(p==='/api/admin/grant'&&m==='POST'){
      const b=await body(req),v=db.viewers[b.viewerId];if(!v||!ep(b.epId))return send(res,404,{});
      v.grants[b.epId]=(v.grants[b.epId]||0)+1;
      db.requests=db.requests.filter(r=>!(r.viewerId===b.viewerId&&r.epId===b.epId));save();return send(res,200,{ok:1});
    }
    if(p.startsWith('/api/admin/episodes/')&&m==='DELETE'){
      const e=ep(p.split('/')[4]);if(!e)return send(res,404,{});
      try{fs.unlinkSync(path.join(VID,e.file))}catch{}
      db.episodes=db.episodes.filter(x=>x!==e);db.requests=db.requests.filter(r=>r.epId!==e.id);save();return send(res,200,{ok:1});
    }
  }
  send(res,404,{error:'Introuvable'});
 }catch(err){console.error(err);if(!res.headersSent)send(res,500,{error:'Erreur'})}
}).listen(PORT,()=>console.log('Mes vlogs sur http://localhost:'+PORT+'  (admin : /admin)'));
