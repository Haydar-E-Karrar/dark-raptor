/* ================= transforms registry (per entity) ================= */
function transformsFor(e){const c=cur();const A=[];
  const add=(label,run)=>A.push({label,run});
  if(e.type==='domain'){
    add('DNS + mail security',()=>runDomain(e));
    add('Subdomains (crt.sh)',()=>runCerts(e));
    add('Archive history',()=>runWayback(e,'http://'+e.value));
    add('Dork pack →',()=>{nav('dork');setTimeout(()=>{$('#dork-input')&&($('#dork-input').value=e.value);$('#dork-run')&&$('#dork-run').click()},40)});
    add('Open site',()=>openURL('https://'+e.value));
  }
  if(e.type==='subdomain'){add('Resolve (A/AAAA)',()=>runResolve(e));add('Archive history',()=>runWayback(e,'http://'+e.value));add('Open',()=>openURL('https://'+e.value))}
  if(e.type==='host'){add('IP / network info',()=>runHost(e))}
  if(e.type==='email'){add('Avatar + domain',()=>runEmail(e));add('Breach-check password…',()=>nav('breach'));const dm=e.value.split('@')[1];if(dm)add('Pivot to domain',()=>{const d=addEntity('domain',dm,{from:e.id,rel:'mail'});delete c.view._laid;toast('Domain added');render()})}
  if(e.type==='url'){add('Archive history',()=>runWayback(e,e.value));add('Open',()=>openURL(e.value))}
  if(e.type==='image'){add('Open forensics',()=>{nav('forensic');toast('Pick the image in Forensics')})}
  if(e.type==='place'&&e.data&&e.data.lat!=null)add('Open map',()=>openURL(`https://www.openstreetmap.org/?mlat=${e.data.lat}&mlon=${e.data.lon}#map=16/${e.data.lat}/${e.data.lon}`));
  add('Copy value',()=>copy(e.value));
  add('Note / tag',async()=>{const r=await modal({title:'Annotate',body:`<label class="lb">Note</label><textarea class="in" name="n">${esc(e.notes||'')}</textarea><label class="lb">Tags (comma)</label><input class="in" name="t" value="${esc((e.tags||[]).join(', '))}">`,buttons:[{t:'Cancel',v:false},{t:'Save',v:true,cls:'pri'}]});if(r.v){e.notes=r.data.n.trim();e.tags=r.data.t.split(',').map(x=>x.trim()).filter(Boolean);save();toast('Saved')}});
  return A}

/* ---------- transform runners (write into the graph) ---------- */
async function withProg(title,fn){const bk=document.createElement('div');bk.className='mback';bk.innerHTML=`<div class="modal"><h3>${esc(title)}</h3><div class="mbody"><p class="small" id="pg"><span class="spin"></span> working…</p></div></div>`;document.body.appendChild(bk);
  const set=t=>{const p=$('#pg',bk);if(p)p.innerHTML='<span class="spin"></span> '+esc(t)};
  try{return await fn(set)}catch(e){toast(errMsg(e),'bad')}finally{setTimeout(()=>bk.remove(),250)}}
async function runDomain(e){const c=cur();await withProg('DNS + mail security: '+e.value,async set=>{const d=await domainIntel(e.value,k=>set('querying '+k.toUpperCase()));
    e.data=Object.assign(e.data||{},{posture:d.postureLabel,postureScore:d.postureScore,mail:d.mailProvider,dnsHost:d.dnsHost,spf:!!d.spf,dmarc:d.dmarcPolicy||'none',dkim:d.dkim.length,rdap:d.rdap,full:d});
    (d.a||[]).concat(d.aaaa||[]).forEach(ip=>addEntity('host',ip,{from:e.id,rel:'A',source:'DNS'}));
    if(d.rdap&&d.rdap.created)addEvent(d.rdap.created,'Domain registered: '+e.value,d.rdap.registrar||'',' DNS',e.id);
    d.saas.forEach(s=>addEntity('finding',s+' (verified via DNS)',{from:e.id,rel:'uses',source:'TXT',tags:['saas']}));
    log(c,`DNS swept ${e.value}: ${d.mailProvider}, posture ${d.postureLabel}`,'transform');save();toast('Posture: '+d.postureLabel)});
  render()}
async function runCerts(e){const c=cur();await withProg('Certificate transparency: '+e.value,async set=>{set('querying crt.sh (can take ~20s)');const r=await certSubs(e.value);
    if(r.errors.length&&!r.subs.length)throw new Error(r.errors[0]);let n=0;r.subs.slice(0,120).forEach(s=>{if(s!==e.value){const x=addEntity('subdomain',s,{from:e.id,rel:'sub',source:'crt.sh'});if(x&&!x._existing)n++}});
    e.data=Object.assign(e.data||{},{subCount:r.subs.length});log(c,`crt.sh: ${r.subs.length} names, +${n} new`,'transform');delete c.view._laid;save();toast(`${r.subs.length} subdomains (${n} new)`)});render()}
async function runResolve(e){await withProg('Resolve '+e.value,async()=>{const a=await doh(e.value,'A').catch(()=>[]);const aaaa=await doh(e.value,'AAAA').catch(()=>[]);let n=0;[...a,...aaaa].forEach(x=>{if(addEntity('host',x.data,{from:e.id,rel:'A',source:'DNS'}))n++});if(!a.length&&!aaaa.length)toast('No A/AAAA (may be CNAME/parked)','bad');else toast(n+' host(s)')});render()}
async function runHost(e){await withProg('Network info '+e.value,async()=>{const h=await hostIntel(e.value);e.data=Object.assign(e.data||{},{net:h.net,ptr:h.ptr});if(h.ptr&&h.ptr.length)h.ptr.forEach(p=>addEntity('subdomain',p,{from:e.id,rel:'PTR',source:'rDNS'}));save();toast(h.net?(h.net.org||h.net.name||'resolved'):'done')});render()}
async function runEmail(e){await withProg('Email footprint '+e.value,async()=>{const f=await emailFootprint(e.value);e.data=Object.assign(e.data||{},{gravatar:f.gravatar});if(f.domain)addEntity('domain',f.domain,{from:e.id,rel:'mail',source:'email'});toast(f.gravatar?'Gravatar found':'No Gravatar')});render()}
async function runWayback(e,url){const c=cur();await withProg('Archive history',async set=>{set('querying web.archive.org');const w=await wayback(url);if(w.closest)e.data=Object.assign(e.data||{},{firstSeen:w.closest.timestamp});
    if(w.caps&&w.caps.length){const first=w.caps[0],last=w.caps[w.caps.length-1];addEvent(tsISO(first.ts),'First archived: '+e.value,first.url,'Wayback',e.id);if(last!==first)addEvent(tsISO(last.ts),'Last archived: '+e.value,'','Wayback',e.id);e.data.caps=w.caps.length;log(c,`Wayback ${e.value}: ${w.caps.length} snapshots`,'transform');toast(w.caps.length+' snapshots')}else toast('No archive captures','bad')});render()}

/* ================= views ================= */
let VIEW='graph';
function nav(v){VIEW=v;$$('#nav button').forEach(b=>b.classList.toggle('on',b.dataset.v===v));render()}
function render(){const c=cur();const host=$('#view');if(!host)return;host.scrollTop;
  if(!c){host.innerHTML=emptyCase();return}
  ({graph:vGraph,recon:vRecon,forensic:vForensic,dork:vDork,timeline:vTimeline,more:vMore})[VIEW](host);
  $('#casebadge')&&($('#casebadge').textContent=c.name)}

function statBar(c){const by={};c.entities.forEach(e=>by[e.type]=(by[e.type]||0)+1);
  return`<div class="stats"><div class="stat"><b>${c.entities.length}</b><span>ENTITIES</span></div><div class="stat"><b>${c.links.length}</b><span>LINKS</span></div><div class="stat"><b>${(by.subdomain||0)+(by.host||0)}</b><span>INFRA</span></div><div class="stat"><b>${c.events.length}</b><span>EVENTS</span></div></div>`}

function vGraph(host){const c=cur();host.innerHTML=`<div class="h1">Link Graph</div>${statBar(c)}<div id="graphmount"></div>`;
  if(!c.entities.length){$('#graphmount',host).innerHTML=`<div class="empty"><b>EMPTY CANVAS</b>Add a domain, email, IP or image from the <span class="red">Recon</span> and <span class="red">Forensics</span> tabs, or tap + NODE.<div class="mt"><button class="btn pri" id="seed">+ ADD FIRST ENTITY</button></div></div>`;
    $('#seed',host).onclick=async()=>{const v=await ask('Add entity','Domain, email, IP, phone or URL','', 'text','example.com');if(v){const t=detectAdd(v);if(t)toast(TYPES[t].l+' added');render()}};return}
  GraphView($('#graphmount',host))}
function detectAdd(v){v=v.trim();let t='note';
  if(/^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i.test(v))t='email';
  else if(/^https?:\/\//i.test(v))t='url';
  else if(/^(?:\d{1,3}\.){3}\d{1,3}$/.test(v))t='host';
  else if(/^\+?[\d\s\-().]{7,20}$/.test(v)&&v.replace(/\D/g,'').length>=7)t='phone';
  else if(/^([a-z0-9-]+\.)+[a-z]{2,}$/i.test(v))t='domain';
  const e=addEntity(t,v,{source:'manual'});if(e){const c=cur();delete c.view._laid}return e?t:null}

/* ---------- Recon (infrastructure) ---------- */
function vRecon(host){const c=cur();host.innerHTML=`<div class="h1">Infrastructure Recon</div>
  <div class="card hot"><div class="corner"></div>
   <label class="lb">Domain / email / IP</label>
   <div class="row"><input class="in grow" id="rc-in" placeholder="example.com · user@example.com · 1.2.3.4" autocomplete="off" spellcheck="false" autocapitalize="off"><button class="btn pri" id="rc-go">RUN</button></div>
   <p class="tiny muted mt">Runs DNS, mail-spoofing posture, certificate-log subdomains, WHOIS dates and network info — straight from your device, no keys.</p>
  </div>
  <div id="rc-out"></div>
  <div class="h2">Breach exposure</div>
  <div class="card"><label class="lb">Password to check (k-anonymity — never sent in clear)</label>
   <div class="row"><input class="in grow" id="bp-in" type="password" placeholder="check a password you own" autocomplete="off"><button class="btn" id="bp-go">CHECK</button></div>
   <div id="bp-out" class="mt tiny muted">Only a 5-character SHA-1 prefix leaves the phone. Use it on your own passwords.</div>
  </div>`;
  const run=async()=>{const v=$('#rc-in',host).value.trim();if(!v)return;const out=$('#rc-out',host);
    if(/@/.test(v)){const e=addEntity('email',v,{source:'recon'});out.innerHTML='<div class="card"><span class="spin"></span> email footprint…</div>';const f=await emailFootprint(v).catch(()=>null);
      out.innerHTML=`<div class="card hot"><div class="h2" style="margin-top:0">EMAIL · ${esc(v)}</div><dl class="kv"><dt>Domain</dt><dd>${esc(f&&f.domain||'')}</dd><dt>Gravatar</dt><dd>${f&&f.gravatar?'<span class="red">present</span>':'none'}</dd></dl>${f&&f.gravatar?`<img class="thumb mt" src="${f.gravatarImg}" referrerpolicy="no-referrer">`:''}<div class="mt"><button class="btn sm" id="rc-pivot">+ Pivot domain to graph</button></div></div>`;
      $('#rc-pivot',out)&&($('#rc-pivot',out).onclick=()=>{if(f&&f.domain){addEntity('domain',f.domain,{from:e.id,rel:'mail',source:'email'});const c2=cur();delete c2.view._laid;toast('Added — see Graph')}});return}
    if(/^(?:\d{1,3}\.){3}\d{1,3}$/.test(v)){const e=addEntity('host',v,{source:'recon'});out.innerHTML='<div class="card"><span class="spin"></span> network…</div>';const h=await hostIntel(v);
      out.innerHTML=`<div class="card hot"><div class="h2" style="margin-top:0">HOST · ${esc(v)}</div>${h.net?`<dl class="kv"><dt>Org</dt><dd>${esc(h.net.org||h.net.name||'')}</dd><dt>Country</dt><dd>${esc(h.net.country||'')}</dd><dt>Type</dt><dd>${esc(h.net.type||'')}</dd><dt>Range</dt><dd>${esc(h.net.range||h.net.cidr||'')}</dd></dl>`:'<p class="small muted">No RDAP data.</p>'}${h.ptr&&h.ptr.length?`<p class="small mt">Reverse DNS: ${h.ptr.map(esc).join(', ')}</p>`:''}</div>`;if(h.net)e.data.net=h.net;save();return}
    const dom=norm('domain',v);const e=addEntity('domain',dom,{source:'recon'});const c2=cur();delete c2.view._laid;
    out.innerHTML='<div class="card"><span class="spin" id="rcs"></span> <span id="rcmsg">resolving…</span></div>';
    const d=await domainIntel(dom,k=>{const m=$('#rcmsg',out);if(m)m.textContent='querying '+k.toUpperCase()}).catch(er=>({error:errMsg(er)}));
    if(d.error){out.innerHTML=`<div class="card err">Error: ${esc(d.error)}</div>`;return}
    e.data=Object.assign(e.data||{},{posture:d.postureLabel,postureScore:d.postureScore,mail:d.mailProvider,dnsHost:d.dnsHost,full:d});(d.a||[]).forEach(ip=>addEntity('host',ip,{from:e.id,rel:'A',source:'DNS'}));d.saas.forEach(s=>addEntity('finding',s+' (DNS-verified)',{from:e.id,source:'TXT',tags:['saas']}));if(d.rdap&&d.rdap.created)addEvent(d.rdap.created,'Registered: '+dom,d.rdap.registrar||'','DNS',e.id);
    out.innerHTML=reconCard(dom,d);$('#rc-subs',out)&&($('#rc-subs',out).onclick=async b=>{b.target.disabled=true;b.target.textContent='querying crt.sh…';const r=await certSubs(dom);let n=0;r.subs.slice(0,120).forEach(s=>{if(s!==dom&&addEntity('subdomain',s,{from:e.id,rel:'sub',source:'crt.sh'}))n++});e.data.subCount=r.subs.length;const c3=cur();delete c3.view._laid;save();b.target.textContent=`${r.subs.length} found · ${n} new → Graph`;renderSubList(out,r.subs)})};
  $('#rc-go',host).onclick=run;$('#rc-in',host).addEventListener('keydown',e=>{if(e.key==='Enter')run()});
  $('#bp-go',host).onclick=async()=>{const pw=$('#bp-in',host).value;if(!pw)return;const o=$('#bp-out',host);o.innerHTML='<span class="spin"></span> checking…';try{const n=await pwnedPassword(pw);o.innerHTML=n?`<span class="red">⚠ Seen ${n.toLocaleString()} times in breaches — do not use this password.</span>`:'<span style="color:#7CFC9A">✓ Not found in known breach corpora.</span>'}catch(e){o.innerHTML='<span class="amb">'+esc(errMsg(e))+'</span>'}}}
function reconCard(dom,d){const sc=['#7CFC9A','#9cff57','#ffd23f','#ffb020','#ffb020','#ff2233'][d.postureScore];
  return`<div class="card hot"><div class="row between"><div class="h2" style="margin:0">DOMAIN · ${esc(dom)}</div><span class="tag" style="border-color:${sc};color:${sc}">${d.postureLabel}</span></div>
   <dl class="kv mt"><dt>Mail</dt><dd>${esc(d.mailProvider)}</dd><dt>DNS host</dt><dd>${esc(d.dnsHost)}</dd>
   <dt>SPF</dt><dd>${d.spf?esc(d.spf.slice(0,70)):'<span class="red">missing</span>'}</dd>
   <dt>DMARC</dt><dd>${d.dmarcRec?esc('p='+(d.dmarcPolicy||'?')):'<span class="red">missing</span>'}</dd>
   <dt>DKIM</dt><dd>${d.dkim.length?esc(d.dkim.join(', ')):'none on common selectors'}</dd>
   ${d.rdap?`<dt>Registrar</dt><dd>${esc(d.rdap.registrar||'')}</dd><dt>Created</dt><dd>${esc(fmtD(d.rdap.created))}</dd><dt>Expires</dt><dd>${esc(fmtD(d.rdap.expires))}</dd>`:''}
   ${d.a&&d.a.length?`<dt>A</dt><dd>${d.a.map(esc).join(', ')}</dd>`:''}${d.mx&&d.mx.length?`<dt>MX</dt><dd>${d.mx.map(esc).join('<br>')}</dd>`:''}</dl>
   ${d.saas.length?`<p class="small mt">SaaS in use: ${d.saas.map(s=>`<span class="tag">${esc(s)}</span>`).join(' ')}</p>`:''}
   ${d.postureWhy.length?`<details class="mt"><summary>Spoofing posture — ${d.postureWhy.length} issue(s)</summary><ul class="small" style="margin:6px 0;padding-left:18px">${d.postureWhy.map(w=>`<li class="amb">${esc(w)}</li>`).join('')}${d.postureGood.map(w=>`<li style="color:#7CFC9A">${esc(w)}</li>`).join('')}</ul></details>`:''}
   <div class="mt"><button class="btn sm" id="rc-subs">▸ Enumerate subdomains (crt.sh)</button></div><div id="rc-sublist"></div>
   ${d.errors.length?`<details class="mt"><summary>${d.errors.length} lookup note(s)</summary><p class="tiny muted">${d.errors.map(esc).join('<br>')}</p></details>`:''}</div>`}
function renderSubList(out,subs){const el=$('#rc-sublist',out);if(!el)return;el.innerHTML=`<div class="mt tiny muted">${subs.length} unique names (added up to 120 to graph):</div><div class="mono-break tiny" style="max-height:200px;overflow:auto;margin-top:4px">${subs.slice(0,400).map(esc).join('<br>')}</div>`}

/* ---------- Forensics ---------- */
function vForensic(host){const c=cur();const imgs=ents('image');
  host.innerHTML=`<div class="h1">Image Forensics</div>
   <div class="card hot"><div class="corner"></div><label class="lb">Load image (stays on device)</label>
    <input type="file" accept="image/*" id="fx-file" class="in"><p class="tiny muted mt">EXIF + GPS, device, timestamps, edit history, error-level analysis and a perceptual hash for spotting reused copies. HEIC must be converted to JPEG first.</p></div>
   <div id="fx-out"></div>
   ${imgs.length?`<div class="h2">Saved images (${imgs.length})</div><div class="gallery" id="fx-gal">${imgs.map(e=>`<img src="${e.data&&e.data.thumb||''}" data-id="${e.id}" title="${esc(e.value)}">`).join('')}</div>`:''}`;
  $('#fx-file',host).onchange=e=>{const f=e.target.files[0];if(f)analyzeImage(f,host)};
  $('#fx-gal',host)&&$$('#fx-gal img',host).forEach(im=>im.onclick=async()=>{const e=c.entities.find(x=>x.id===im.dataset.id);if(e&&e.data.fileId){const buf=await RX.getFile(e.data.fileId);if(buf){const blob=new Blob([buf]);analyzeImage(new File([blob],e.value,{type:'image/*'}),host,e)}}})}
async function analyzeImage(file,host,existing){const out=$('#fx-out',host);out.innerHTML='<div class="card"><span class="spin"></span> reading…</div>';
  try{const buf=await file.arrayBuffer();const meta=parseImageMeta(buf);const url=URL.createObjectURL(new Blob([buf],{type:file.type||'image/jpeg'}));
    let img,dims=null;try{img=await loadImg(url);dims={w:img.naturalWidth,h:img.naturalHeight}}catch(e){out.innerHTML=`<div class="card err">${esc(e.message)}</div>`;return}
    const fn=filenameIntel(file.name),xf=xmpFacts(meta.xmp),man=manipulationSignals(meta,file,dims);
    const t=meta.tags;const gps=meta.gps;const thumb=await thumbData(img);const dh=dHash(img),ah=aHash(img);
    const kv=[];const push=(k,v)=>{if(v!=null&&v!=='')kv.push([k,v])};
    push('File',file.name);push('Format',meta.format);push('Size',dims?dims.w+' × '+dims.h:'');push('Bytes',file.size.toLocaleString());
    push('Make',t.Make);push('Model',t.Model);push('Lens',t.LensModel||xf.Lens);push('Software',t.Software||xf.CreatorTool);push('Artist',t.Artist||xf.Creator);push('Copyright',t.Copyright||xf.Rights);
    push('Taken',t.DateTimeOriginal);push('Digitized',t.DateTimeDigitized);push('Modified',t.DateTime||meta.png['Modified (tIME)']);push('TZ offset',t.OffsetTimeOriginal||t.OffsetTime);
    if(t.FNumber)push('Exposure',[t.FNumber&&'f/'+t.FNumber,t.ExposureTime&&(t.ExposureTime<1?'1/'+Math.round(1/t.ExposureTime):t.ExposureTime+'s'),t.ISO&&'ISO '+t.ISO,t.FocalLength&&t.FocalLength+'mm'].filter(Boolean).join(' · '));
    push('JPEG quality',meta.quality!=null?meta.quality+'%':'');push('Serial',t.BodySerialNumber||xf.Serial);push('Unique ID',t.ImageUniqueID||xf.DocumentID);push('Owner',t.CameraOwnerName);
    if(xf.City||xf.Country)push('XMP place',[xf.City,xf.Country].filter(Boolean).join(', '));if(xf.EditHistory)push('Edit history',xf.EditHistory);if(xf.MotionPhoto)push('Motion photo',xf.MotionPhoto);
    for(const k in meta.png)push('PNG:'+k,meta.png[k]);
    out.innerHTML=`<div class="card hot"><div class="imgbox"><img src="${url}"></div>
      ${fn?`<p class="small mt">Filename pattern: <span class="red">${esc(fn.src)}</span>${fn.date?' · '+esc(fn.date):''}</p>`:''}
      ${gps?`<div class="card mt" style="background:#1a0306;border-color:#ff2233"><b class="red">◉ GPS LOCATION</b><dl class="kv mt"><dt>Lat, Lon</dt><dd>${gps.lat}, ${gps.lon}</dd>${gps.alt!=null?`<dt>Altitude</dt><dd>${gps.alt} m</dd>`:''}${gps.dir!=null?`<dt>Heading</dt><dd>${gps.dir}°</dd>`:''}${gps.date?`<dt>GPS time</dt><dd>${esc(gps.date)} ${esc(gps.time)}</dd>`:''}</dl><div class="row mt"><button class="btn sm" id="fx-map">Open map</button><button class="btn sm" id="fx-place">+ Place to graph</button></div></div>`:'<p class="small mt muted">No GPS in metadata.</p>'}
      <div class="h2">Manipulation signals (score ${man.score})</div>${man.signals.map(([k,s])=>`<div class="mit"><b class="${k==='r'?'red':k==='a'?'amb':'muted'}">${k==='r'?'●':k==='a'?'▲':'○'}</b><span>${esc(s)}</span></div>`).join('')}
      <div class="row mt"><button class="btn sm" id="fx-ela">Run ELA</button><button class="btn sm" id="fx-save">${existing?'Re-saved':'+ Save to case'}</button></div>
      <div id="fx-ela-out"></div>
      <div class="h2">Perceptual hash</div><p class="mono tiny mono-break">dHash ${dh}<br>aHash ${ah}</p>
      ${existing?matchList(existing,dh):dupNote(dh)}
      <details class="mt"><summary>All metadata (${kv.length})</summary><dl class="kv mt">${kv.map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(String(v).slice(0,160))}</dd>`).join('')}</dl>${meta.segments?`<p class="tiny muted mt">JPEG segments: ${meta.segments.join(' ')}</p>`:''}</details></div>`;
    $('#fx-map',out)&&($('#fx-map',out).onclick=()=>openURL(`https://www.openstreetmap.org/?mlat=${gps.lat}&mlon=${gps.lon}#map=16/${gps.lat}/${gps.lon}`));
    $('#fx-ela',out)&&($('#fx-ela',out).onclick=async ev=>{ev.target.disabled=true;ev.target.innerHTML='<span class="spin"></span>';const r=await elaCanvas(img);$('#fx-ela-out',out).innerHTML=`<div class="imgbox mt"></div><p class="tiny muted mt">Bright red = areas at a different compression level (possible edits). mean ${r.mean.toFixed(1)} · peak ${r.max}. ELA is a hint, not proof.</p>`;$('#fx-ela-out .imgbox',out).appendChild(r.canvas);ev.target.textContent='ELA done'});
    const saveImg=async()=>{const fid=existing&&existing.data.fileId||uid();await RX.putFile(fid,new Uint8Array(buf));const data={fileId:fid,thumb,dhash:dh,ahash:ah,w:dims.w,h:dims.h,bytes:file.size,make:t.Make,model:t.Model,sw:t.Software||xf.CreatorTool,taken:t.DateTimeOriginal,manScore:man.score};
      if(gps){data.gps=gps}const e=existing||addEntity('image',file.name,{source:'forensics',data});if(existing){Object.assign(existing.data,data);save()}
      if(gps){const pl=addEntity('place',`${gps.lat}, ${gps.lon}`,{from:e.id,rel:'GPS',source:'EXIF',data:{lat:gps.lat,lon:gps.lon}});}
      if(t.DateTimeOriginal){const iso=String(t.DateTimeOriginal).replace(/^(\d{4}):(\d{2}):(\d{2})/,'$1-$2-$3').replace(' ','T');addEvent(iso,'Photo taken: '+file.name,[t.Make,t.Model].filter(Boolean).join(' '),'EXIF',e.id)}
      const c3=cur();delete c3.view._laid;toast('Saved to case');render()};
    $('#fx-save',out)&&($('#fx-save',out).onclick=saveImg);$('#fx-place',out)&&($('#fx-place',out).onclick=saveImg);
  }catch(e){out.innerHTML=`<div class="card err">Error: ${esc(e.message)}</div>`}}
function dupNote(dh){const c=cur();const m=ents('image').map(e=>({e,d:hamming(dh,e.data&&e.data.dhash)})).filter(x=>x.d<=10&&x.e.data).sort((a,b)=>a.d-b.d);
  if(!m.length)return'<p class="tiny muted">No near-duplicate among saved images.</p>';return`<p class="small red mt">⚠ Looks like saved image(s):</p>${m.slice(0,4).map(x=>`<p class="tiny">${esc(x.e.value)} — distance ${x.d} ${x.d<=4?'(near-identical)':'(similar)'}</p>`).join('')}`}
function matchList(ex,dh){return dupNote(dh)}

/* ---------- Dork pack ---------- */
function vDork(host){const c=cur();host.innerHTML=`<div class="h1">Domain Dork Pack</div>
  <div class="card hot"><div class="corner"></div><label class="lb">Domain</label>
   <div class="row"><input class="in grow" id="dork-input" placeholder="example.com" autocomplete="off" spellcheck="false"><button class="btn pri" id="dork-run">BUILD</button></div>
   <label class="lb">Engine</label><div class="chips" id="dork-eng">${Object.keys(ENGINES).map(k=>`<span class="chip ${S.settings.engine===k?'on':''}" data-eng="${k}">${ENGINES[k].n}</span>`).join('')}</div>
   <p class="tiny muted mt">Attack-surface dorks for a domain you're authorised to assess. Tap one to run it in your browser, then mark hit or miss.</p></div>
  <div id="dork-out"></div>`;
  $('#dork-eng',host).onclick=e=>{const ch=e.target.closest('[data-eng]');if(ch){S.settings.engine=ch.dataset.eng;save();$$('#dork-eng .chip',host).forEach(x=>x.classList.toggle('on',x.dataset.eng===S.settings.engine))}};
  const build=()=>{const d=norm('domain',$('#dork-input',host).value);if(!d)return;addEntity('domain',d,{source:'dork'});const c2=cur();delete c2.view._laid;
    const eng=ENGINES[S.settings.engine];const list=domainDorks(d);
    $('#dork-out',host).innerHTML=list.map((row,i)=>`<div class="dork" data-i="${i}"><div class="meta"><span>${esc(row[0])}</span></div><code>${esc(row[1])}</code><div class="row"><button class="btn xs" data-run="${i}">RUN ▸</button><button class="btn xs" data-copy="${i}">COPY</button><button class="btn xs" data-hit="${i}">✓ HIT</button><button class="btn xs" data-miss="${i}">✗</button></div></div>`).join('');
    const o=$('#dork-out',host);o.onclick=ev=>{const b=ev.target.closest('button');if(!b)return;const run=b.dataset.run,cp=b.dataset.copy,hit=b.dataset.hit,miss=b.dataset.miss;
      if(run!=null)openURL(eng.u+E(list[run][1]));if(cp!=null)copy(list[cp][1]);
      if(hit!=null){const card=o.children[hit];card.className='dork st-hit';addEntity('finding',`Dork hit [${list[hit][0]}]: ${d}`,{source:'dork',notes:list[hit][1],tags:['dork',list[hit][0]]})}
      if(miss!=null)o.children[miss].className='dork st-miss'}};
  $('#dork-run',host).onclick=build;$('#dork-input',host).addEventListener('keydown',e=>{if(e.key==='Enter')build()})}

/* ---------- Timeline ---------- */
function vTimeline(host){const c=cur();const ev=[...c.events].sort((a,b)=>String(a.date).localeCompare(String(b.date)));
  host.innerHTML=`<div class="h1">Timeline</div>${ev.length?`<div class="tl">${ev.map(e=>`<div class="tli"><div class="d">${esc(fmtD(e.date))} · ${esc(e.src)}</div><div class="t">${esc(e.title)}</div>${e.detail?`<div class="x">${esc(e.detail)}</div>`:''}</div>`).join('')}</div>`:'<div class="empty"><b>NO EVENTS</b>Run domain WHOIS, archive history or load a dated photo and events land here.</div>'}
   <div class="mt"><button class="btn sm" id="tl-add">+ Manual event</button></div>`;
  $('#tl-add',host).onclick=async()=>{const r=await modal({title:'Add event',body:`<label class="lb">Date</label><input class="in" name="d" type="date"><label class="lb">Title</label><input class="in" name="t"><label class="lb">Detail</label><input class="in" name="x">`,buttons:[{t:'Cancel',v:false},{t:'Add',v:true,cls:'pri'}]});if(r.v&&r.data.d&&r.data.t){addEvent(r.data.d,r.data.t,r.data.x,'manual');render()}}}

/* ---------- More / report / settings ---------- */
function vMore(host){const c=cur();host.innerHTML=`<div class="h1">Case & Tools</div>
  <div class="card"><div class="row between"><div><b class="wht">${esc(c.name)}</b><div class="tiny muted">created ${esc(fmtD(c.created))}</div></div><button class="btn xs" id="m-rename">RENAME</button></div></div>
  <div class="grid2">
    <div class="tool" id="m-report"><i>▦</i><b>Report (PDF)</b><span>Full dossier → print to PDF</span></div>
    <div class="tool" id="m-extract"><i>⛃</i><b>IOC Extractor</b><span>Pull indicators from pasted text</span></div>
    <div class="tool" id="m-phone"><i>☏</i><b>Phone Analyzer</b><span>Country · carrier · format</span></div>
    <div class="tool" id="m-export"><i>⤓</i><b>Backup / Export</b><span>Encrypted vault export</span></div>
    <div class="tool" id="m-cases"><i>▤</i><b>Switch case</b><span>${S.cases.length} case(s)</span></div>
    <div class="tool" id="m-set"><i>⚙</i><b>Settings</b><span>Lock · wipe · engine</span></div>
  </div>
  <div id="m-panel"></div>
  <p class="tiny muted mt" style="line-height:1.5">Dark Raptor runs entirely on your device. Transforms query only open, keyless public sources (DNS-over-HTTPS, certificate logs, RDAP, archive.org, k-anonymity breach ranges). Use it only on assets and people you are authorised to assess.</p>`;
  const P=$('#m-panel',host);
  $('#m-rename',host).onclick=async()=>{const n=await ask('Rename case','Name',c.name);if(n){c.name=n;save();render()}};
  $('#m-report',host).onclick=()=>buildReport(c);
  $('#m-phone',host).onclick=()=>phonePanel(P);
  $('#m-extract',host).onclick=()=>extractPanel(P);
  $('#m-export',host).onclick=()=>exportPanel(P);
  $('#m-cases',host).onclick=()=>casesPanel(P);
  $('#m-set',host).onclick=()=>settingsPanel(P);}
function phonePanel(P){P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">Phone Analyzer</div><div class="row"><input class="in grow" id="ph-in" placeholder="03XX XXXXXXX or +CC..." inputmode="tel"><button class="btn pri" id="ph-go">PARSE</button></div><div id="ph-out" class="mt"></div></div>`;
  const run=()=>{const r=parsePhone($('#ph-in',P).value,S.settings.defaultCC);const o=$('#ph-out',P);if(!r){o.innerHTML='';return}
    o.innerHTML=`<dl class="kv"><dt>Valid</dt><dd>${r.valid?'<span style="color:#7CFC9A">yes</span>':'<span class="red">no'+(r.reason?' — '+esc(r.reason):'')+'</span>'}</dd><dt>Country</dt><dd>${esc(r.country)} (+${r.cc})</dd><dt>Type</dt><dd>${esc(r.type)}</dd>${r.carrier?`<dt>Carrier</dt><dd>${esc(r.carrier)}</dd>`:''}${r.region?`<dt>Region</dt><dd>${esc(r.region)}</dd>`:''}<dt>E.164</dt><dd>${esc(r.e164)}</dd><dt>National</dt><dd>${esc(r.national||'')}</dd></dl>
    ${r.variants&&r.variants.length?`<details class="mt"><summary>${r.variants.length} search variants</summary><p class="mono tiny mono-break mt">${r.variants.map(esc).join('<br>')}</p></details>`:''}
    <div class="mt"><button class="btn sm" id="ph-add">+ Add to case</button></div>`;
    $('#ph-add',P).onclick=()=>{const e=addEntity('phone',r.e164,{source:'phone',data:{country:r.country,carrier:r.carrier,type:r.type,region:r.region}});const c=cur();delete c.view._laid;toast('Added')}};
  $('#ph-go',P).onclick=run;$('#ph-in',P).addEventListener('keydown',e=>{if(e.key==='Enter')run()})}
function extractPanel(P){P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">IOC Extractor</div><textarea class="in" id="ex-in" placeholder="Paste any text, page, log or message. Indicators are pulled out on-device."></textarea><div class="row mt"><button class="btn pri" id="ex-go">EXTRACT</button></div><div id="ex-out" class="mt"></div></div>`;
  $('#ex-go',P).onclick=()=>{const io=extractIOCs($('#ex-in',P).value);const map={email:'email',url:'url',domain:'domain',ip:'host',phone:'phone'};const o=$('#ex-out',P);
    const groups=Object.entries(io).filter(([k,v])=>v.length);if(!groups.length){o.innerHTML='<p class="small muted">No indicators found.</p>';return}
    o.innerHTML=groups.map(([k,v])=>`<div class="mt"><div class="tag">${k.toUpperCase()} · ${v.length}</div><div class="mono-break tiny mt">${v.map(x=>`<label style="display:block;margin:2px 0"><input type="checkbox" class="exck" data-k="${k}" value="${esc(x)}" checked> ${esc(x)}</label>`).join('')}</div></div>`).join('')+`<button class="btn pri full mt" id="ex-add">+ ADD SELECTED TO GRAPH</button>`;
    $('#ex-add',P).onclick=()=>{let n=0;$$('.exck:checked',P).forEach(ck=>{const t=map[ck.dataset.k];if(t&&addEntity(t,ck.value,{source:'extractor'}))n++});const c=cur();delete c.view._laid;toast(n+' added to graph')}}}
function exportPanel(P){P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">Backup</div><p class="small muted">Export the whole encrypted vault (all cases + images). The file stays encrypted with your key — it is useless without your password.</p><div class="row mt"><button class="btn pri" id="ex-bk">EXPORT VAULT</button><button class="btn" id="ex-rs">RESTORE</button></div><input type="file" id="ex-rsf" accept=".drvault,application/json" hidden><div class="mt"><button class="btn sm" id="ex-json">Export this case (readable JSON)</button></div></div>`;
  $('#ex-bk',P).onclick=async()=>{const b=await RX.exportBackup();download(`dark-raptor-${new Date().toISOString().slice(0,10)}.drvault`,JSON.stringify(b),'application/json');toast('Encrypted backup saved')};
  $('#ex-rs',P).onclick=()=>$('#ex-rsf',P).click();
  $('#ex-rsf',P).onchange=async e=>{const f=e.target.files[0];if(!f)return;if(!await confirmBox('Restore vault','This replaces ALL current cases with the backup. Continue?',true))return;try{const o=JSON.parse(await f.text());await RX.importBackup(o);toast('Restored — reloading');setTimeout(()=>location.reload(),900)}catch(err){toast('Restore failed: '+err.message,'bad')}};
  $('#ex-json',P).onclick=()=>{const c=cur();const clean=JSON.parse(JSON.stringify(c));clean.entities.forEach(e=>{if(e.data){delete e.data.thumb;delete e.data.fileId}});download(`case_${c.name.replace(/\W+/g,'_')}.json`,JSON.stringify(clean,null,2),'application/json')}}
function casesPanel(P){P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">Cases</div>${S.cases.map(c=>`<div class="ent" data-cid="${c.id}"><span class="dot" style="color:${c.id===S.active?'#ff2233':'#4a3030'}"></span><div class="v">${esc(c.name)}<div class="s">${c.entities.length} entities · ${fmtD(c.created)}</div></div>${c.id===S.active?'<span class="tag r">ACTIVE</span>':''}</div>`).join('')}<div class="row mt"><button class="btn pri" id="c-new">+ NEW CASE</button><button class="btn bad" id="c-del">DELETE ACTIVE</button></div></div>`;
  $$('[data-cid]',P).forEach(el=>el.onclick=()=>{S.active=el.dataset.cid;save();nav('graph')});
  $('#c-new',P).onclick=async()=>{const n=await ask('New case','Name','Case '+(S.cases.length+1));if(n!=null){newCase(n||'Untitled');nav('graph')}};
  $('#c-del',P).onclick=async()=>{if(S.cases.length<=1){toast('Keep at least one case','bad');return}if(await confirmBox('Delete case','Delete "'+cur().name+'" and all its data?',true)){const imgs=ents('image');for(const i of imgs)if(i.data&&i.data.fileId)await RX.delFile(i.data.fileId).catch(()=>{});S.cases=S.cases.filter(x=>x.id!==S.active);S.active=S.cases[0].id;save();nav('graph')}}}
function settingsPanel(P){P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">Settings</div>
  <label class="lb">Default country code (phone)</label><input class="in" id="st-cc" value="${esc(S.settings.defaultCC)}">
  <label class="lb">Auto-lock after background (minutes, 0 = instant)</label><input class="in" id="st-al" type="number" min="0" value="${S.settings.autolock}">
  <label class="lb" style="display:flex;align-items:center;gap:8px"><input type="checkbox" id="st-sd" ${S.settings.sd?'checked':''}> Self-destruct vault after 10 wrong keys</label>
  <div class="row mt"><button class="btn pri" id="st-save">SAVE</button><button class="btn" id="st-lock">LOCK NOW</button><button class="btn bad" id="st-wipe">WIPE VAULT</button></div></div>`;
  $('#st-save',P).onclick=async()=>{S.settings.defaultCC=$('#st-cc',P).value.replace(/\D/g,'')||'92';S.settings.autolock=Math.max(0,+$('#st-al',P).value||0);S.settings.sd=$('#st-sd',P).checked;await flush();await RX.kvSet('sd',S.settings.sd);toast('Saved')};
  $('#st-lock',P).onclick=async()=>{await flush();RX.lock()};
  $('#st-wipe',P).onclick=async()=>{if(await confirmBox('WIPE EVERYTHING','This permanently erases the entire encrypted vault — every case and image. There is no undo.',true)){await RX.wipe();location.reload()}}}
