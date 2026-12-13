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
  (({graph:vGraph,recon:vRecon,forensic:vForensic,dork:vDork,timeline:vTimeline,tools:vTools,shield:vShield,toolkit:vToolkit,more:vTools})[VIEW]||vGraph)(host);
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
   <div class="row mt"><button class="btn sm" id="rc-dork">▸ Dork builder</button></div>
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
    if(/^(?:\d{1,3}\.){3}\d{1,3}$/.test(v)){const e=addEntity('host',v,{source:'recon'});out.innerHTML='<div class="card"><span class="spin"></span> network + ASN + geo…</div>';
      const[h,ag]=await Promise.all([hostIntel(v),asnGeo(v)]);const asn=ag.asn||{};const geo=ag.geo||{};
      out.innerHTML=`<div class="card hot"><div class="h2" style="margin-top:0">HOST · ${esc(v)}</div>
        <dl class="kv">${h.net?`<dt>Org</dt><dd>${esc(h.net.org||h.net.name||'')}</dd><dt>RIR</dt><dd>${esc(h.net.type||ag.rir||'')}</dd><dt>Range</dt><dd>${esc(ag.prefix||h.net.range||h.net.cidr||'')}</dd>`:''}
        ${asn.asn?`<dt>ASN</dt><dd>AS${esc(asn.asn)} ${esc(asn.name||asn.description||'')}</dd>`:''}
        ${geo.city||geo.country?`<dt>Location</dt><dd>${esc([geo.city,geo.region,geo.country].filter(Boolean).join(', '))}</dd>`:''}
        ${geo.isp||geo.org?`<dt>ISP</dt><dd>${esc(geo.isp||geo.org)}</dd>`:''}
        ${h.ptr&&h.ptr.length?`<dt>Reverse DNS</dt><dd>${h.ptr.map(esc).join('<br>')}</dd>`:''}</dl>
        ${geo.lat?`<div class="mt"><button class="btn sm" id="rc-geomap">Open on map</button></div>`:''}</div>`;
      e.data.net=h.net;e.data.asn=asn;e.data.geo=geo;save();
      $('#rc-geomap',out)&&($('#rc-geomap',out).onclick=()=>openURL(`https://www.openstreetmap.org/?mlat=${geo.lat}&mlon=${geo.lon}#map=10/${geo.lat}/${geo.lon}`));return}
    const dom=norm('domain',v);const e=addEntity('domain',dom,{source:'recon'});const c2=cur();delete c2.view._laid;
    out.innerHTML='<div class="card"><span class="spin" id="rcs"></span> <span id="rcmsg">resolving…</span></div>';
    const d=await domainIntel(dom,k=>{const m=$('#rcmsg',out);if(m)m.textContent='querying '+k.toUpperCase()}).catch(er=>({error:errMsg(er)}));
    if(d.error){out.innerHTML=`<div class="card err">Error: ${esc(d.error)}</div>`;return}
    e.data=Object.assign(e.data||{},{posture:d.postureLabel,postureScore:d.postureScore,mail:d.mailProvider,dnsHost:d.dnsHost,full:d});(d.a||[]).forEach(ip=>addEntity('host',ip,{from:e.id,rel:'A',source:'DNS'}));d.saas.forEach(s=>addEntity('finding',s+' (DNS-verified)',{from:e.id,source:'TXT',tags:['saas']}));if(d.rdap&&d.rdap.created)addEvent(d.rdap.created,'Registered: '+dom,d.rdap.registrar||'','DNS',e.id);
    out.innerHTML=reconCard(dom,d);
    let foundSubs=[];
    $('#rc-subs',out)&&($('#rc-subs',out).onclick=async b=>{b.target.disabled=true;b.target.textContent='querying crt.sh…';const r=await certSubs(dom);let n=0;r.subs.slice(0,120).forEach(s=>{if(s!==dom&&addEntity('subdomain',s,{from:e.id,rel:'sub',source:'crt.sh'}))n++});e.data.subCount=r.subs.length;foundSubs=r.subs.filter(s=>s!==dom);const c3=cur();delete c3.view._laid;save();b.target.disabled=false;b.target.textContent=`${r.subs.length} found · ${n} new · scan takeover`;b.target.onclick=()=>takeoverUI(out,foundSubs);renderSubList(out,r.subs)});
    $('#rc-dnssec',out)&&($('#rc-dnssec',out).onclick=async b=>{b.target.disabled=true;b.target.textContent='checking…';const r=await dnssecCheck(dom);b.target.disabled=false;b.target.textContent='DNSSEC';$('#rc-extra',out).innerHTML=`<div class="card mt"><b>DNSSEC</b> — ${r.error?'<span class="amb">'+esc(r.error)+'</span>':(r.enabled?'<span style="color:#7CFC9A">enabled</span> ('+r.keys+' DNSKEY'+(r.ad?', validated':'')+')':'<span class="amb">not enabled — DNS answers can be spoofed</span>')}</div>`});
    $('#rc-typo',out)&&($('#rc-typo',out).onclick=async b=>{b.target.disabled=true;const ex=$('#rc-extra',out);ex.innerHTML='<div class="card mt"><span class="spin"></span> <span id="typm">generating lookalikes…</span></div>';const r=await typoScan(dom,(i,t)=>{const m=$('#typm',out);if(m)m.textContent=`resolving ${i}/${t}`});b.target.disabled=false;
      ex.innerHTML=`<div class="card mt"><b>Typosquat scan</b> — ${r.checked} lookalikes checked, <span class="red">${r.live.length} resolve</span>${r.live.length?':<div class="mono tiny mono-break mt">'+r.live.map(x=>esc(x.domain)+' → '+esc(x.ip)).join('<br>')+'</div><button class="btn xs mt" id="typadd">+ Add live ones to graph</button>':' (none active)'}</div>`;
      $('#typadd',ex)&&($('#typadd',ex).onclick=()=>{r.live.forEach(x=>addEntity('domain',x.domain,{from:e.id,rel:'typosquat',source:'typoscan',tags:['typosquat']}));const c4=cur();delete c4.view._laid;toast(r.live.length+' added')})})};
    function takeoverUI(out,subs){const ex=$('#rc-extra',out);if(!subs.length){ex.innerHTML='<div class="card mt tiny muted">Run subdomains first.</div>';return}ex.innerHTML='<div class="card mt"><span class="spin"></span> <span id="tkm">scanning CNAMEs…</span></div>';
      takeoverScan(subs.slice(0,80),(i,t)=>{const m=$('#tkm',out);if(m)m.textContent=`checking ${i}/${t}`}).then(res=>{ex.innerHTML=`<div class="card mt"><b>Takeover scan</b> — ${res.length?res.length+' service CNAME(s) found':'no claimable services found'}${res.map(r=>`<div class="mit mt"><b class="${r.resolves?'amb':'red'}">${r.resolves?'▲':'●'}</b><span>${esc(r.sub)} → ${esc(r.service)}<br><span class="tiny ${r.resolves?'muted':'red'}">${esc(r.risk)}</span></span></div>`).join('')}</div>`})};
  $('#rc-go',host).onclick=run;$('#rc-in',host).addEventListener('keydown',e=>{if(e.key==='Enter')run()});
  $('#rc-dork',host)&&($('#rc-dork',host).onclick=()=>{VIEW='dork';render()});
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
   <div class="row wrap mt"><button class="btn sm" id="rc-subs">▸ Subdomains (crt.sh)</button><button class="btn sm" id="rc-dnssec">DNSSEC</button><button class="btn sm" id="rc-typo">Typosquats</button></div>
   <div id="rc-sublist"></div><div id="rc-extra"></div>
   ${d.errors.length?`<details class="mt"><summary>${d.errors.length} lookup note(s)</summary><p class="tiny muted">${d.errors.map(esc).join('<br>')}</p></details>`:''}</div>`}
function renderSubList(out,subs){const el=$('#rc-sublist',out);if(!el)return;el.innerHTML=`<div class="mt tiny muted">${subs.length} unique names (added up to 120 to graph):</div><div class="mono-break tiny" style="max-height:200px;overflow:auto;margin-top:4px">${subs.slice(0,400).map(esc).join('<br>')}</div>`}

/* ---------- Forensics ---------- */
function vForensic(host){const c=cur();const imgs=ents('image');
  host.innerHTML=`<div class="h1">File Forensics</div>
   <div class="card hot"><div class="corner"></div><label class="lb">Load file (stays on device)</label>
    <input type="file" accept="image/*,.pdf,.docx,.xlsx,.pptx,application/pdf" id="fx-file" class="in"><p class="tiny muted mt">Images: EXIF, GPS, device, edit history, ELA, perceptual hash. PDF & Office: author, software, dates, revisions. Any file: hashes + strings. HEIC must be JPEG first.</p></div>
   <div id="fx-out"></div>
   ${imgs.length?`<div class="h2">Saved images (${imgs.length})</div><div class="gallery" id="fx-gal">${imgs.map(e=>`<img src="${e.data&&e.data.thumb||''}" data-id="${e.id}" title="${esc(e.value)}">`).join('')}</div>`:''}`;
  $('#fx-file',host).onchange=e=>{const f=e.target.files[0];if(!f)return;const n=f.name.toLowerCase();
    if(/^image\//.test(f.type)||/\.(jpe?g|png|webp|gif|tiff?|bmp)$/.test(n))analyzeImage(f,host);
    else if(/\.pdf$/.test(n)||f.type==='application/pdf')analyzeDoc(f,host,'pdf');
    else if(/\.(docx|xlsx|pptx|dotx)$/.test(n))analyzeDoc(f,host,'office');
    else analyzeDoc(f,host,'raw')};
  $('#fx-gal',host)&&$$('#fx-gal img',host).forEach(im=>im.onclick=async()=>{const e=c.entities.find(x=>x.id===im.dataset.id);if(e&&e.data.fileId){const buf=await RX.getFile(e.data.fileId);if(buf){const blob=new Blob([buf]);analyzeImage(new File([blob],e.value,{type:'image/*'}),host,e)}}})}
async function analyzeImage(file,host,existing){const out=$('#fx-out',host);out.innerHTML='<div class="card"><span class="spin"></span> reading…</div>';
  try{const buf=await file.arrayBuffer();const meta=parseImageMeta(buf);const url=URL.createObjectURL(new Blob([buf],{type:file.type||'image/jpeg'}));
    let img,dims=null;try{img=await loadImg(url);dims={w:img.naturalWidth,h:img.naturalHeight}}catch(e){out.innerHTML=`<div class="card err">${esc(e.message)}</div>`;return}
    const fn=filenameIntel(file.name),xf=xmpFacts(meta.xmp),man=manipulationSignals(meta,file,dims);
    const app=scanAppended(buf);if(app.trailing>24){man.signals.unshift(['r',`${app.trailing.toLocaleString()} bytes hidden AFTER the image ends — possible concealed data`]);man.score+=3}
    app.embeds.forEach(em=>{man.signals.unshift(['r',`Embedded ${em.name} signature at offset ${em.offset} — polyglot / hidden archive`]);man.score+=2});
    let embThumb=null;if(meta._thumb){try{embThumb=URL.createObjectURL(new Blob([new Uint8Array(buf,meta._thumb.pos,meta._thumb.len)],{type:'image/jpeg'}))}catch(e){}}
    const t=meta.tags;const gps=meta.gps;const thumb=await thumbData(img);const dh=dHash(img),ah=aHash(img);
    const prov=aiProvenance(meta,buf);
    if(t.PixelXDimension&&dims&&Math.abs(+t.PixelXDimension-dims.w)>2){man.signals.push(['a',`EXIF records ${t.PixelXDimension}×${t.PixelYDimension} but the file decodes to ${dims.w}×${dims.h} — resized or re-saved after capture`]);man.score+=1}
    if(gps&&gps.date&&t.DateTimeOriginal){const gd=gps.date.replace(/:/g,'-').slice(0,10),ed=String(t.DateTimeOriginal).replace(/:/g,'-').slice(0,10);if(gd&&ed&&gd!==ed){man.signals.push(['a',`GPS date (${gd}) differs from capture date (${ed})`]);man.score+=1}}
    if((t.Software||'')&&/photoshop|gimp|lightroom|snapseed|picsart/i.test(t.Software||'')&&t.Make)man.signals.push(['a',`Camera photo (${t.Make}) last written by ${t.Software}`]);
    const kv=[];const push=(k,v)=>{if(v!=null&&v!=='')kv.push([k,v])};
    push('File',file.name);push('Format',meta.format);push('Size',dims?dims.w+' × '+dims.h:'');push('Bytes',file.size.toLocaleString());
    push('Make',t.Make);push('Model',t.Model);push('Lens',t.LensModel||xf.Lens);push('Software',t.Software||xf.CreatorTool);push('Artist',t.Artist||xf.Creator);push('Copyright',t.Copyright||xf.Rights);
    push('Taken',t.DateTimeOriginal);push('Digitized',t.DateTimeDigitized);push('Modified',t.DateTime||meta.png['Modified (tIME)']);push('TZ offset',t.OffsetTimeOriginal||t.OffsetTime);
    if(t.FNumber)push('Exposure',[t.FNumber&&'f/'+t.FNumber,t.ExposureTime&&(t.ExposureTime<1?'1/'+Math.round(1/t.ExposureTime):t.ExposureTime+'s'),t.ISO&&'ISO '+t.ISO,t.FocalLength&&t.FocalLength+'mm'].filter(Boolean).join(' · '));
    push('JPEG quality',meta.quality!=null?meta.quality+'%':'');push('JPEG mode',meta.sof);push('Chroma',meta.subsampling);push('Serial',t.BodySerialNumber||xf.Serial);push('Unique ID',t.ImageUniqueID||xf.DocumentID);push('Owner',t.CameraOwnerName);
    if(xf.City||xf.Country)push('XMP place',[xf.City,xf.Country].filter(Boolean).join(', '));if(xf.EditHistory)push('Edit history',xf.EditHistory);if(xf.MotionPhoto)push('Motion photo',xf.MotionPhoto);
    for(const k in meta.png)push('PNG:'+k,meta.png[k]);
    out.innerHTML=`<div class="card hot"><div class="imgbox"><img src="${url}"></div>
      ${prov.ai.length?`<div class="card mt" style="background:#1a0306;border-color:#ff2233"><b class="red">⚠ AI-GENERATED / AI-EDITED</b><div class="small mt">Signatures: ${prov.ai.map(esc).join(', ')}</div>${prov.prompt?`<details class="mt"><summary>Embedded prompt / parameters</summary><div class="mono tiny mono-break mt">${esc(prov.prompt)}</div></details>`:''}</div>`:''}
      ${prov.c2pa?`<p class="small mt amb">◆ C2PA / Content Credentials manifest present — this file carries signed provenance.</p>`:''}
      ${fn?`<p class="small mt">Filename pattern: <span class="red">${esc(fn.src)}</span>${fn.date?' · '+esc(fn.date):''}</p>`:''}
      ${gps?`<div class="card mt" style="background:#1a0306;border-color:#ff2233"><b class="red">◉ GPS LOCATION</b><dl class="kv mt"><dt>Lat, Lon</dt><dd>${gps.lat}, ${gps.lon}</dd>${gps.alt!=null?`<dt>Altitude</dt><dd>${gps.alt} m</dd>`:''}${gps.dir!=null?`<dt>Heading</dt><dd>${gps.dir}°</dd>`:''}${gps.date?`<dt>GPS time</dt><dd>${esc(gps.date)} ${esc(gps.time)}</dd>`:''}</dl><div class="row wrap mt"><button class="btn sm" id="fx-map">Open map</button><button class="btn sm" id="fx-place">+ Place to graph</button>${(gps.date||t.DateTimeOriginal)?`<button class="btn sm" id="fx-chrono">☀ Sun position</button>`:''}</div></div>`:'<p class="small mt muted">No GPS in metadata.</p>'}
      <div class="h2">Reverse image search</div><p class="tiny muted">Copy the image, then open an engine and paste or drop it in.</p>
      <div class="row wrap"><button class="btn sm" id="fx-copy">Copy image</button><button class="btn sm" id="ris-g">Google Lens</button><button class="btn sm" id="ris-y">Yandex</button><button class="btn sm" id="ris-b">Bing</button><button class="btn sm" id="ris-t">TinEye</button></div>
      <div class="h2">Manipulation signals (score ${man.score})</div>${man.signals.map(([k,s])=>`<div class="mit"><b class="${k==='r'?'red':k==='a'?'amb':'muted'}">${k==='r'?'●':k==='a'?'▲':'○'}</b><span>${esc(s)}</span></div>`).join('')}
      <div class="h2">Tamper analysis</div>
      <p class="tiny muted">Each runs on-device. These are hints, not proof — read them together, not alone.</p>
      <div class="row wrap mt"><button class="btn sm" id="fx-ela">ELA</button><button class="btn sm" id="fx-noise">Noise map</button><button class="btn sm" id="fx-lsb">LSB plane</button><button class="btn sm" id="fx-clone">Clone detect</button><button class="btn sm" id="fx-hist">Histogram</button></div>
      <div id="fx-ela-out"></div>
      ${embThumb?`<div class="h2">Embedded camera thumbnail</div><div class="imgbox" style="max-width:220px"><img src="${embThumb}"></div><p class="tiny muted mt" id="fx-thumbv">The camera's own preview, stored in EXIF.</p>`:''}
      <div class="h2">Perceptual hash</div><p class="mono tiny mono-break">dHash ${dh}<br>aHash ${ah}</p>
      ${existing?matchList(existing,dh):dupNote(dh)}
      <div class="row mt"><button class="btn sm" id="fx-save">${existing?'Re-saved':'+ Save to case'}</button></div>
      <details class="mt"><summary>All metadata (${kv.length})</summary><dl class="kv mt">${kv.map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(String(v).slice(0,160))}</dd>`).join('')}</dl>
        ${meta.rawTags?`<div class="h2">Raw EXIF tags (${Object.keys(meta.rawTags).length})</div><dl class="kv">${Object.entries(meta.rawTags).map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>`:''}
        ${meta.xmp?`<details class="mt"><summary>Raw XMP</summary><pre class="mono tiny mono-break" style="white-space:pre-wrap">${esc(meta.xmp.slice(0,4000))}</pre></details>`:''}
        ${meta.segments?`<p class="tiny muted mt">JPEG segments: ${meta.segments.join(' ')}</p>`:''}</details></div>`;
    $('#fx-map',out)&&($('#fx-map',out).onclick=()=>openURL(`https://www.openstreetmap.org/?mlat=${gps.lat}&mlon=${gps.lon}#map=16/${gps.lat}/${gps.lon}`));
    const mount=(title,canvas,note)=>{const o=$('#fx-ela-out',out);o.innerHTML=`<div class="h2">${esc(title)}</div><div class="imgbox mt"></div><p class="tiny muted mt">${esc(note)}</p>`;$('#fx-ela-out .imgbox',out).appendChild(canvas)};
    const runBtn=(id,fn,heavy)=>{const btn=$('#'+id,out);if(!btn)return;btn.onclick=ev=>{const lbl=ev.target.textContent;ev.target.disabled=true;ev.target.innerHTML='<span class="spin"></span>';setTimeout(async()=>{try{await fn(mount)}catch(e){toast(e.message,'bad')}ev.target.disabled=false;ev.target.textContent=lbl},heavy?30:0)}};
    runBtn('fx-ela',async m=>{const r=await elaCanvas(img);m('Error-level analysis',r.canvas,`Bright red = different compression level (possible edits). mean ${r.mean.toFixed(1)} · peak ${r.max}.`)});
    runBtn('fx-noise',async m=>{const r=noiseResidual(img);m('Noise residual',r.canvas,r.verdict+` (variation ${r.uniformity.toFixed(2)})`)},true);
    runBtn('fx-lsb',async m=>{const r=lsbPlane(img);m('LSB bit-plane',r.canvas,r.verdict)},true);
    runBtn('fx-clone',async m=>{const r=cloneDetect(img);m('Copy-move / clone detection',r.canvas,`${r.count} duplicated block pair(s) — ${r.verdict}`)},true);
    runBtn('fx-hist',async m=>{const r=histogram(img);m('Histogram (RGB)',r.canvas,`Clipping: ${r.clipLow}% pure black, ${r.clipHigh}% pure white.`)});
    if(embThumb)thumbCompare(img,embThumb).then(v=>{const el=$('#fx-thumbv',out);if(v&&el)el.innerHTML=(v.dist>22?'<span class="red">':'<span>')+esc(v.verdict)+` (hash distance ${v.dist})</span>`});
    const imgBlob=new Blob([buf],{type:file.type||'image/jpeg'});
    $('#fx-copy',out)&&($('#fx-copy',out).onclick=async ev=>{try{await navigator.clipboard.write([new ClipboardItem({[imgBlob.type]:imgBlob})]);toast('Image copied — paste it into the search engine')}catch(e){toast('Copy not supported here — long-press the image to copy','bad')}});
    const ris={'ris-g':'https://lens.google.com/','ris-y':'https://yandex.com/images/','ris-b':'https://www.bing.com/visualsearch','ris-t':'https://tineye.com/'};
    Object.keys(ris).forEach(id=>{const btn=$('#'+id,out);if(btn)btn.onclick=()=>openURL(ris[id])});
    $('#fx-chrono',out)&&($('#fx-chrono',out).onclick=()=>{let d;if(gps&&gps.date&&gps.time){const dm=gps.date.replace(/:/g,'-');d=new Date(dm+'T'+gps.time+'Z')}else if(t.DateTimeOriginal){const s=String(t.DateTimeOriginal).replace(/^(\d{4}):(\d{2}):(\d{2})/,'$1-$2-$3').replace(' ','T');d=new Date(s+(t.OffsetTimeOriginal||'Z'))}
      if(!d||isNaN(d)){toast('No usable timestamp','bad');return}const sp=solarPosition(gps.lat,gps.lon,d);const dir=['N','NE','E','SE','S','SW','W','NW'][Math.round(sp.azimuth/45)%8];
      modal({title:'Sun position at capture',body:`<p class="small">${gps.date&&gps.time?'Using GPS time (UTC).':'Using EXIF time (treat as approximate).'}</p><dl class="kv"><dt>Time (UTC)</dt><dd>${esc(d.toISOString().slice(0,16).replace('T',' '))}</dd><dt>Elevation</dt><dd>${sp.elevation}° ${sp.elevation<=0?'(sun below horizon)':sp.elevation<10?'(low — long shadows)':sp.elevation>60?'(high — short shadows)':''}</dd><dt>Azimuth</dt><dd>${sp.azimuth}° (from ${dir})</dd><dt>Shadows point</dt><dd>toward ${['S','SW','W','NW','N','NE','E','SE'][Math.round(sp.azimuth/45)%8]}</dd></dl><p class="tiny muted">If the photo's light and shadows don't match, the time or place is off.</p>`,buttons:[{t:'Close',v:null}]})});
    const saveImg=async()=>{const fid=existing&&existing.data.fileId||uid();await RX.putFile(fid,new Uint8Array(buf));const data={fileId:fid,thumb,dhash:dh,ahash:ah,w:dims.w,h:dims.h,bytes:file.size,make:t.Make,model:t.Model,sw:t.Software||xf.CreatorTool,taken:t.DateTimeOriginal,manScore:man.score};
      if(gps){data.gps=gps}const e=existing||addEntity('image',file.name,{source:'forensics',data});if(existing){Object.assign(existing.data,data);save()}
      if(gps){const pl=addEntity('place',`${gps.lat}, ${gps.lon}`,{from:e.id,rel:'GPS',source:'EXIF',data:{lat:gps.lat,lon:gps.lon}});}
      if(t.DateTimeOriginal){const iso=String(t.DateTimeOriginal).replace(/^(\d{4}):(\d{2}):(\d{2})/,'$1-$2-$3').replace(' ','T');addEvent(iso,'Photo taken: '+file.name,[t.Make,t.Model].filter(Boolean).join(' '),'EXIF',e.id)}
      const c3=cur();delete c3.view._laid;toast('Saved to case');render()};
    $('#fx-save',out)&&($('#fx-save',out).onclick=saveImg);$('#fx-place',out)&&($('#fx-place',out).onclick=saveImg);
  }catch(e){out.innerHTML=`<div class="card err">Error: ${esc(e.message)}</div>`}}
async function analyzeDoc(file,host,kind){const out=$('#fx-out',host);out.innerHTML='<div class="card"><span class="spin"></span> parsing…</div>';
  try{const buf=await file.arrayBuffer();const h=await hashFile(buf);const kv=[['File',file.name],['Size',file.size.toLocaleString()+' bytes']];
    let title='Document',findings=[];
    if(kind==='pdf'){const m=pdfMeta(buf);title='PDF';kv.push(['PDF version',m.version],['Pages',m.pages]);
      ['Title','Author','Subject','Keywords','Creator','Producer','CreationDate','ModDate'].forEach(k=>{if(m[k])kv.push([k,m[k]])});
      if(m.xmp)for(const k in m.xmp)kv.push(['XMP:'+k,m.xmp[k]]);
      if(m.encrypted)findings.push(['a','Encrypted']);if(m.hasJS)findings.push(['r','Contains JavaScript / auto-action — treat with caution']);if(m.hasForm)findings.push(['w','Has form fields']);if(m.hasEmbedded)findings.push(['a','Has embedded files']);
      if(m.Author)addEntity('finding',`PDF author: ${m.Author}`,{source:'doc forensics',tags:['pdf']});}
    else if(kind==='office'){const m=await officeMeta(buf);title=m.kind;
      [['Creator',m.creator],['Last modified by',m.lastModifiedBy],['Created',m.created],['Modified',m.modified],['Revision',m.revision],['Title',m.title],['Subject',m.subject],['Keywords',m.keywords],['Application',m.application],['App version',m.appVersion],['Company',m.company],['Manager',m.manager],['Template',m.template],['Edit time (min)',m.totalTime],['Pages/Slides',m.pages],['Words',m.words]].forEach(([k,v])=>{if(v)kv.push([k,v])});
      (m.custom||[]).forEach(cp=>kv.push(['Custom',cp]));
      if(m.creator)addEntity('finding',`Doc creator: ${m.creator}`,{source:'doc forensics',tags:['office']});
      if(m.lastModifiedBy&&m.lastModifiedBy!==m.creator)findings.push(['a',`Last edited by a different person: ${m.lastModifiedBy}`]);
      if(m.company)findings.push(['w','Company metadata: '+m.company]);}
    else{title='Raw file';}
    const strs=extractStrings(buf,6,400);const secrets=scanSecrets(strs.join('\n'));
    out.innerHTML=`<div class="card hot"><div class="h2" style="margin-top:0">${esc(title)} · ${esc(file.name)}</div>
      ${secrets.length?`<div class="card" style="background:#1a0306;border-color:#ff2233"><b class="red">⚠ ${secrets.length} possible secret(s)</b>${secrets.map(s=>`<div class="tiny mt"><span class="tag r">${esc(s.name)}</span> <span class="mono mono-break">${esc(s.value)}</span></div>`).join('')}</div>`:''}
      ${findings.length?findings.map(([k,s])=>`<div class="mit"><b class="${k==='r'?'red':k==='a'?'amb':'muted'}">${k==='r'?'●':k==='a'?'▲':'○'}</b><span>${esc(s)}</span></div>`).join(''):''}
      <dl class="kv mt">${kv.filter(x=>x[1]!=null&&x[1]!=='').map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(String(v).slice(0,200))}</dd>`).join('')}</dl>
      <div class="h2">Hashes</div><p class="mono tiny mono-break">MD5 ${h.md5}<br>SHA1 ${h.sha1}<br>SHA256 ${h.sha256}</p>
      <details class="mt"><summary>Strings (${strs.length})</summary><div class="mono tiny mono-break" style="max-height:220px;overflow:auto;margin-top:6px">${strs.map(esc).join('<br>')}</div></details>
      <div class="mt"><button class="btn sm" id="fx-iocs">Extract IOCs from strings</button></div><div id="fx-ioc-out"></div></div>`;
    $('#fx-iocs',out).onclick=()=>{const io=extractIOCs(strs.join('\n'));const g=Object.entries(io).filter(([k,v])=>v.length);$('#fx-ioc-out',out).innerHTML=g.length?g.map(([k,v])=>`<div class="mt tiny"><span class="tag">${k} ${v.length}</span> ${v.slice(0,20).map(esc).join(', ')}</div>`).join(''):'<p class="tiny muted mt">No indicators in strings.</p>'};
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
function hubGrid(host,title,sub,tiles){host.innerHTML=`<div class="h1">${esc(title)}</div>${sub?`<p class="tiny muted" style="margin:-4px 0 10px">${esc(sub)}</p>`:''}
  <div class="tools">${tiles.map(t=>`<div class="tool" data-fn="${t[0]}"><i>${t[1]}</i><b>${esc(t[2])}</b><span>${esc(t[3])}</span></div>`).join('')}</div>
  <div id="m-panel"></div>`;
  const P=$('#m-panel',host);$('.tools',host).addEventListener('click',ev=>{const t=ev.target.closest('[data-fn]');if(t&&HUBFN[t.dataset.fn])HUBFN[t.dataset.fn](P)});return P}
const HUBFN={};
function vTools(host){HUBFN.phone=phonePanel;HUBFN.extract=extractPanel;HUBFN.hash=hashPanel;HUBFN.decode=decodePanel;HUBFN.strip=stripPanel;HUBFN.pass=passPanel;HUBFN.search=searchPanel;HUBFN.iocexp=iocExportPanel;HUBFN.wallet=walletPanel;HUBFN.macip=macipPanel;HUBFN.chrono=chronoPanel;HUBFN.qr=qrPanel;HUBFN.email=emailPanel;HUBFN.timeline=P=>{VIEW='timeline';render()};HUBFN.report=P=>buildReport(cur());HUBFN.manual=P=>openManual();
  hubGrid(host,'Tools','On-device utilities — nothing leaves your phone unless a lookup needs it.',[
    ['qr','▦','QR Generator','Link · WiFi · contact · more'],
    ['email','✉','Email Headers','Hops · origin IP · spoof flags'],
    ['hash','#','Hash Toolkit','MD5 · SHA1 · SHA256 · identify'],
    ['decode','⟷','Decoder Bench','Base64 · hex · JWT · time'],
    ['extract','⛃','IOC Extractor','Pull indicators from text'],
    ['iocexp','⇪','Export IOCs','CSV · MISP · STIX'],
    ['phone','☏','Phone Analyzer','Country · carrier · format'],
    ['macip','⚇','MAC / IP Finder','Vendor · your IP · resolve'],
    ['wallet','⬡','Wallet Check','Validate BTC · ETH · more'],
    ['chrono','☀','Chronolocation','Sun angle from time + place'],
    ['strip','⌫','Metadata Stripper','Clean your own photos'],
    ['pass','⚿','Passphrase Gen','Strong keys · strength meter'],
    ['search','⌕','Search Cases','Find any entity fast'],
    ['timeline','◷','Timeline','Dated findings in order'],
    ['report','▦','Report (PDF)','Full dossier → print'],
    ['manual','❓','User Manual','How to use every tool']])}
function vShield(host){HUBFN.foot=footprintPanel;HUBFN.social=socialPanel;HUBFN.accounts=accountsPanel;HUBFN.threat=vThreatMap;HUBFN.pattern=vPatternMap;HUBFN.breach=P=>{VIEW='recon';render()};
  hubGrid(host,'Shield','Audit and defend your own exposure.',[
    ['foot','⦿','My Footprint','Find & remove your exposure'],
    ['accounts','◍','My Accounts','Where your handle/email appears'],
    ['social','▣','Social Self-Check','Your bio · posting pattern'],
    ['threat','◎','Threat Map','Exposure & posture + fixes'],
    ['pattern','⊞','Pattern Map','Shared infra · clusters'],
    ['breach','⚑','Breach Check','Email & password exposure']])}
const ACCT_PLATFORMS=[['Instagram','https://www.instagram.com/{h}/'],['X','https://x.com/{h}'],['Facebook','https://www.facebook.com/{h}'],['TikTok','https://www.tiktok.com/@{h}'],['Threads','https://www.threads.net/@{h}'],['Snapchat','https://www.snapchat.com/add/{h}'],['YouTube','https://www.youtube.com/@{h}'],['LinkedIn','https://www.linkedin.com/in/{h}'],['Reddit','https://www.reddit.com/user/{h}'],['Pinterest','https://www.pinterest.com/{h}/'],['Tumblr','https://{h}.tumblr.com'],['Telegram','https://t.me/{h}'],['Twitch','https://www.twitch.tv/{h}'],['Medium','https://medium.com/@{h}'],['Substack','https://{h}.substack.com'],['GitHub','https://github.com/{h}'],['GitLab','https://gitlab.com/{h}'],['Steam','https://steamcommunity.com/id/{h}'],['Spotify','https://open.spotify.com/user/{h}'],['SoundCloud','https://soundcloud.com/{h}'],['Flickr','https://www.flickr.com/people/{h}'],['Mastodon','https://mastodon.social/@{h}'],['Bluesky','https://bsky.app/profile/{h}'],['Pastebin','https://pastebin.com/u/{h}'],['Gravatar','https://gravatar.com/{h}'],['Keybase','https://keybase.io/{h}'],['Patreon','https://www.patreon.com/{h}'],['Linktree','https://linktr.ee/{h}']];
function accountsPanel(P){const eng=ENGINES[S.settings.engine]||ENGINES.google;const SL=q=>eng.u+E(q);
  P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">My Accounts</div>
   <p class="small muted">Find where <b>your own</b> handle and email show up — to secure, delete or report old or fake accounts. You tap each link and check; the app just lays out where to look.</p>
   <label class="lb">Your username / handle</label><input class="in" id="ac-h" placeholder="yourname (no @)" autocomplete="off" spellcheck="false">
   <label class="lb">Your email (optional)</label><input class="in" id="ac-e" placeholder="you@example.com" autocomplete="off" spellcheck="false">
   <div class="row mt"><button class="btn pri" id="ac-go">BUILD CHECKLIST</button></div></div>
   <div id="ac-out"></div>`;scrollP(P);
  $('#ac-go',P).onclick=()=>{const h=$('#ac-h',P).value.trim().replace(/^@/,'');const em=$('#ac-e',P).value.trim();const o=$('#ac-out',P);if(!h&&!em){o.innerHTML='<p class="small muted">Enter your handle or email.</p>';return}
    let html='';
    if(h){html+=`<div class="h2">Your handle: @${esc(h)}</div><p class="tiny muted">Tap each to see if an account exists there — yours, forgotten, or someone impersonating you.</p>
      <div class="chips">${ACCT_PLATFORMS.map(p=>`<span class="chip on" data-open="${esc(p[1].replace('{h}',encodeURIComponent(h)))}">${esc(p[0])}</span>`).join('')}</div>
      <div class="row wrap mt"><button class="btn sm" data-open="${esc(SL(`"${h}" (site:instagram.com OR site:x.com OR site:facebook.com OR site:tiktok.com OR site:linkedin.com OR site:reddit.com OR site:youtube.com)`))}">Search handle on social</button><button class="btn sm" data-open="${esc(SL(`"${h}" -site:instagram.com -site:x.com`))}">Handle elsewhere</button></div>`;}
    if(em){html+=`<div class="h2">Your email: ${esc(em)}</div>
      <div class="row wrap"><button class="btn sm" data-open="https://haveibeenpwned.com/">Breaches (HIBP)</button><button class="btn sm" data-open="https://monitor.mozilla.org/">Firefox Monitor</button><button class="btn sm" data-open="${esc(SL(`"${em}"`))}">Search your email</button><button class="btn sm" data-open="${esc(SL(`"${em}" (site:pastebin.com OR site:rentry.co OR site:justpaste.it)`))}">On paste sites</button></div>
      <p class="tiny muted mt">To find which services your email is <i>registered</i> with, use each site's "forgot password" page — if it says an account exists, that's a sign-up you can review. The app can't ping sites for this (they block it), and doing it in bulk is the kind of enumeration I keep out.</p>`;}
    o.innerHTML=html+`<div class="h2">After you find them</div><div class="small" style="color:#d8c8c8;line-height:1.6">▸ Log in and tighten privacy, or delete old accounts you don't use<br>▸ Report impersonators to the platform<br>▸ Change the password anywhere you reused one — check reuse in Tools → Hash / your password manager<br>▸ Turn on app-based 2FA</div>
      <div class="mt"><button class="btn sm" id="ac-save">Save handle to case</button></div>`;
    o.addEventListener('click',ev=>{const b=ev.target.closest('[data-open]');if(b){ev.preventDefault();openURL(b.dataset.open)}});
    $('#ac-save',o)&&($('#ac-save',o).onclick=()=>{if(h)addEntity('finding','@'+h,{source:'my-accounts',tags:['handle','self']});if(em)addEntity('email',em,{source:'my-accounts',tags:['self']});const c=cur();delete c.view._laid;toast('Saved to case')})}}
function vToolkit(host){host.innerHTML=`<div class="h1">Toolkit</div><div id="m-panel"></div>`;resourcesPanel($('#m-panel',host))}
function caseMenu(){const c=cur();modal({title:'Case & settings',body:`<p class="small">Active: <b class="wht">${esc(c?c.name:'none')}</b></p>
   <div class="chips mt"><span class="chip on" data-cm="rename">Rename</span><span class="chip on" data-cm="cases">Switch / new case</span><span class="chip on" data-cm="backup">Backup / restore</span><span class="chip on" data-cm="settings">Settings</span><span class="chip on" data-cm="manual">User manual</span></div>`,
   buttons:[{t:'Close',v:null}],onOpen:(bk,close)=>{bk.addEventListener('click',ev=>{const ch=ev.target.closest('[data-cm]');if(!ch)return;const a=ch.dataset.cm;close(null);
     if(a==='rename')ask('Rename case','Name',c.name).then(n=>{if(n){c.name=n;save();render()}});
     else if(a==='manual')openManual();
     else{VIEW='tools';render();const P=$('#m-panel');if(P){({cases:casesPanel,backup:exportPanel,settings:settingsPanel})[a](P)}}})}})}
function scrollP(P){setTimeout(()=>{P.scrollIntoView({behavior:'smooth',block:'start'})},60)}
function emailPanel(P){P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">Email Header Analyzer</div><textarea class="in" id="em-in" placeholder="Paste the full raw email headers (or the whole .eml). In most apps: Show original / View source."></textarea><div class="row mt"><button class="btn pri" id="em-go">ANALYZE</button></div><div id="em-out" class="mt"></div></div>`;scrollP(P);
  $('#em-go',P).onclick=()=>{const r=enrichEmail($('#em-in',P).value);const o=$('#em-out',P);
    if(r.urlMismatch)r.flags.unshift(['r','Links point to a domain different from the sender']);
    if(r.riskyAttach.length)r.flags.unshift(['r','Risky attachment type: '+r.riskyAttach.join(', ')]);
    if(r.slowHops.length)r.flags.push(['a',r.slowHops.length+' slow relay hop(s) (>60s) — possible staging']);
    o.innerHTML=`${r.flags.map(([k,s])=>`<div class="mit"><b class="${k==='r'?'red':k==='a'?'amb':'muted'}">${k==='r'?'●':k==='a'?'▲':'○'}</b><span>${esc(s)}</span></div>`).join('')}
    <dl class="kv mt"><dt>From</dt><dd>${esc(r.from)}</dd>${r.returnPath?`<dt>Return-Path</dt><dd>${esc(r.returnPath)}</dd>`:''}${r.replyTo?`<dt>Reply-To</dt><dd>${esc(r.replyTo)}</dd>`:''}<dt>Subject</dt><dd>${esc(r.subject)}</dd><dt>Date</dt><dd>${esc(r.date)}</dd>${r.originIP?`<dt>Origin IP</dt><dd>${esc(r.originIP)}</dd>`:''}${r.mailer?`<dt>Mailer</dt><dd>${esc(r.mailer)}</dd>`:''}<dt>Auth</dt><dd>SPF ${esc(r.spf||'—')} · DKIM ${esc(r.dkim||'—')} · DMARC ${esc(r.dmarc||'—')}</dd></dl>
    ${r.hops.length?`<details class="mt"><summary>Relay chain (${r.hopCount} hops)</summary>${r.hops.map((h,i)=>`<div class="tiny mt">${i+1}. ${esc(h.from||'?')} → ${esc(h.by||'?')} ${h.ip?'<span class="red">['+esc(h.ip)+']</span>':''}${r.delays[i-1]?' <span class="muted">+'+r.delays[i-1].sec+'s</span>':''}<br><span class="muted">${esc(h.date)}</span></div>`).join('')}</details>`:''}
    ${r.urlHosts.length?`<details class="mt"><summary>Links in body (${r.urls.length})</summary><div class="tiny mt">Hosts: ${r.urlHosts.map(esc).join(', ')}</div><div class="mono tiny mono-break mt">${r.urls.map(esc).join('<br>')}</div></details>`:''}
    ${r.attachments.length?`<details class="mt"><summary>Attachments (${r.attachments.length})</summary><div class="tiny mt">${r.attachments.map(a=>r.riskyAttach.includes(a)?'<span class="red">'+esc(a)+'</span>':esc(a)).join('<br>')}</div></details>`:''}
    <div class="row wrap mt">${r.originIP?`<button class="btn sm" id="em-ip">+ Origin IP</button>`:''}${r.urlHosts.length?`<button class="btn sm" id="em-urls">+ Link hosts</button>`:''}</div>`;
    $('#em-ip',o)&&($('#em-ip',o).onclick=()=>{addEntity('host',r.originIP,{source:'email header'});if(r.fromDom)addEntity('domain',r.fromDom,{source:'email'});const c=cur();delete c.view._laid;toast('Added')});
    $('#em-urls',o)&&($('#em-urls',o).onclick=()=>{r.urlHosts.forEach(h=>addEntity('domain',h,{source:'email body'}));const c=cur();delete c.view._laid;toast(r.urlHosts.length+' host(s) added')})}}
function hashPanel(P){P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">Hash Toolkit</div><label class="lb">Hash a file</label><input type="file" id="hs-f" class="in"><label class="lb">or hash text</label><input class="in" id="hs-t" placeholder="type or paste text"><div class="row mt"><button class="btn" id="hs-tg">HASH TEXT</button></div><div id="hs-out" class="mt tiny muted">MD5, SHA-1, SHA-256 computed on-device.</div>
  <div class="h2">Identify a hash</div><input class="in" id="hs-id" placeholder="paste an unknown hash"><div id="hs-idout" class="mt tiny muted">Guesses the algorithm from length and format.</div></div>`;scrollP(P);
  const show=h=>{$('#hs-out',P).innerHTML=`<p class="mono tiny mono-break">MD5&nbsp;&nbsp;&nbsp;&nbsp;${h.md5}<br>SHA1&nbsp;&nbsp;&nbsp;${h.sha1}<br>SHA256&nbsp;${h.sha256}${h.size!=null?'<br><span class="muted">'+h.size.toLocaleString()+' bytes</span>':''}</p>`};
  $('#hs-f',P).onchange=async e=>{const f=e.target.files[0];if(!f)return;$('#hs-out',P).innerHTML='<span class="spin"></span>';show(await hashFile(await f.arrayBuffer()))};
  $('#hs-tg',P).onclick=async()=>{const t=$('#hs-t',P).value;if(!t)return;show(await hashFile(enc.encode(t)))};
  $('#hs-id',P).oninput=e=>{const v=e.target.value.trim();$('#hs-idout',P).innerHTML=v?('Likely: <span class="red">'+esc(hashIdentify(v).join(', '))+'</span>'):'Guesses the algorithm from length and format.'}}
function decodePanel(P){const ops=[['b64d','Base64 decode'],['b64e','Base64 encode'],['urld','URL decode'],['urle','URL encode'],['hexd','Hex → text'],['hexe','Text → hex'],['rot13','ROT13'],['jwt','JWT decode'],['ts','Unix time → date']];
  P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">Decoder Bench</div><textarea class="in" id="dc-in" placeholder="paste input"></textarea><label class="lb">Operation</label><select class="in" id="dc-op">${ops.map(o=>`<option value="${o[0]}">${o[1]}</option>`).join('')}</select><div class="row mt"><button class="btn pri" id="dc-go">RUN</button><button class="btn" id="dc-cp">COPY OUT</button></div><pre class="mono tiny mono-break mt" id="dc-out" style="white-space:pre-wrap;background:#000;border:1px solid var(--line2);border-radius:3px;padding:8px;min-height:40px"></pre></div>`;scrollP(P);
  const run=()=>{$('#dc-out',P).textContent=tryDecode($('#dc-op',P).value,$('#dc-in',P).value)};
  $('#dc-go',P).onclick=run;$('#dc-op',P).onchange=run;$('#dc-cp',P).onclick=()=>copy($('#dc-out',P).textContent)}
function stripPanel(P){P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">Metadata Stripper</div><p class="small muted">Removes EXIF, GPS and all metadata from your own photo by re-encoding it. Downloads a clean copy. The original is untouched.</p><input type="file" accept="image/*" id="sp-f" class="in mt"><div id="sp-out" class="mt"></div></div>`;scrollP(P);
  $('#sp-f',P).onchange=async e=>{const f=e.target.files[0];if(!f)return;const o=$('#sp-out',P);o.innerHTML='<span class="spin"></span> stripping…';try{const before=parseImageMeta(await f.arrayBuffer());const blob=await stripImage(f);const had=Object.keys(before.tags).length+(before.gps?1:0);
    o.innerHTML=`<p class="small">${had?'<span class="red">Removed metadata'+(before.gps?' incl. GPS':'')+'.</span>':'No metadata was present.'} Clean copy ready.</p><button class="btn pri mt" id="sp-dl">DOWNLOAD CLEAN COPY</button>`;
    $('#sp-dl',o).onclick=()=>download('clean_'+f.name.replace(/\.[^.]+$/,'')+(/.png$/i.test(f.name)?'.png':'.jpg'),blob)}catch(err){o.innerHTML='<span class="amb">'+esc(err.message)+'</span>'}}}
function passPanel(P){P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">Passphrase Generator</div><label class="lb">Words: <span id="pp-n">5</span></label><input type="range" id="pp-r" min="3" max="8" value="5" style="width:100%;accent-color:var(--red)"><div class="row mt"><button class="btn pri" id="pp-go">GENERATE</button><button class="btn" id="pp-cp">COPY</button></div><p class="mono mt" id="pp-out" style="word-break:break-all;color:#fff"></p>
  <div class="h2">Strength meter</div><input class="in" id="pp-test" placeholder="type a password to rate it"><div id="pp-str" class="mt tiny muted">—</div></div>`;scrollP(P);
  const gen=()=>{const r=genPassphrase(+$('#pp-r',P).value);$('#pp-out',P).textContent=r.phrase;$('#pp-out',P).dataset.v=r.phrase;$('#pp-str',P).innerHTML=`≈ ${r.bits} bits entropy`};
  $('#pp-r',P).oninput=e=>$('#pp-n',P).textContent=e.target.value;$('#pp-go',P).onclick=gen;$('#pp-cp',P).onclick=()=>copy($('#pp-out',P).dataset.v||'');
  $('#pp-test',P).oninput=e=>{const s=pwStrength(e.target.value);const col=s.bits<40?'#ff2233':s.bits<60?'#ffb020':'#7CFC9A';$('#pp-str',P).innerHTML=`<span style="color:${col}">${s.label}</span> — ≈ ${s.bits} bits`};gen()}
function searchPanel(P){P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">Search All Cases</div><input class="in" id="sr-in" placeholder="domain, email, name, tag…" autocomplete="off"><div id="sr-out" class="mt"></div></div>`;scrollP(P);
  $('#sr-in',P).oninput=e=>{const hits=searchAll(e.target.value);const o=$('#sr-out',P);if(!e.target.value.trim()){o.innerHTML='';return}
    o.innerHTML=hits.length?hits.map(h=>`<div class="ent" data-cid="${h.case.id}"><span class="dot" style="color:${h.type==='entity'?TYPES[h.e.type].c:'#ff8a3c'}"></span><div class="v">${esc(h.type==='entity'?h.e.value:h.ev.title)}<div class="s">${esc(h.case.name)} · ${h.type==='entity'?TYPES[h.e.type].l:'event'}</div></div></div>`).join(''):'<p class="small muted">No matches.</p>';
    $$('[data-cid]',o).forEach(el=>el.onclick=()=>{S.active=el.dataset.cid;save();nav('graph')})}}
function walletPanel(P){P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">Crypto Wallet Check</div><input class="in" id="wl-in" placeholder="paste a wallet address" autocomplete="off" spellcheck="false"><div class="row mt"><button class="btn pri" id="wl-go">VALIDATE</button></div><div id="wl-out" class="mt tiny muted">Checks the address format and checksum offline. Supports BTC, ETH/EVM, TRON, Litecoin, Dogecoin, XRP, Solana.</div></div>`;scrollP(P);
  const run=async()=>{const v=$('#wl-in',P).value.trim();if(!v)return;const o=$('#wl-out',P);o.innerHTML='<span class="spin"></span>';const r=await validateWallet(v);
    o.innerHTML=`<dl class="kv"><dt>Status</dt><dd>${r.valid?'<span style="color:#7CFC9A">✓ valid</span>':'<span class="red">✗ not valid</span>'}</dd><dt>Chain</dt><dd>${esc(r.chain)}</dd><dt>Type</dt><dd>${esc(r.type)}</dd><dt>Note</dt><dd>${esc(r.note)}</dd></dl>${r.valid?`<div class="row wrap mt"><button class="btn sm" id="wl-add">+ Add to case</button><button class="btn sm" id="wl-exp">Explorer</button></div>`:''}`;
    $('#wl-add',o)&&($('#wl-add',o).onclick=()=>{addEntity('finding',v,{source:'wallet',tags:['wallet',r.chain.split(' ')[0]],notes:r.chain+' · '+r.type});const c=cur();delete c.view._laid;toast('Added')});
    $('#wl-exp',o)&&($('#wl-exp',o).onclick=()=>{const ch=r.chain.toLowerCase();const u=ch.includes('ethereum')?'https://etherscan.io/address/'+v:ch.includes('bitcoin')?'https://mempool.space/address/'+v:ch.includes('tron')?'https://tronscan.org/#/address/'+v:ch.includes('solana')?'https://solscan.io/account/'+v:ch.includes('xrp')?'https://xrpscan.com/account/'+v:ch.includes('doge')?'https://dogechain.info/address/'+v:ch.includes('litecoin')?'https://blockchair.com/litecoin/address/'+v:'https://blockchair.com/search?q='+v;openURL(u)})};
  $('#wl-go',P).onclick=run;$('#wl-in',P).addEventListener('keydown',e=>{if(e.key==='Enter')run()})}
function macipPanel(P){P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">MAC / IP Finder</div>
  <label class="lb">MAC address → vendor</label><div class="row"><input class="in grow" id="mc-in" placeholder="AA:BB:CC:DD:EE:FF" autocomplete="off"><button class="btn" id="mc-go">LOOK UP</button></div><div id="mc-out" class="mt tiny muted">Identifies the hardware maker from the first 3 bytes (common-vendor set, offline).</div>
  <div class="h2">Your public IP</div><button class="btn" id="ip-me">FIND MY IP</button><div id="ip-me-out" class="mt tiny muted"></div>
  <div class="h2">Resolve a host</div><div class="row"><input class="in grow" id="ip-host" placeholder="example.com" autocomplete="off"><button class="btn" id="ip-go">RESOLVE</button></div><div id="ip-host-out" class="mt tiny muted"></div></div>`;scrollP(P);
  $('#mc-go',P).onclick=()=>{const r=macInfo($('#mc-in',P).value);$('#mc-out',P).innerHTML=r.hex?`<dl class="kv"><dt>Valid</dt><dd>${r.valid?'yes':'partial ('+r.hex.length+' hex)'}</dd><dt>OUI</dt><dd>${esc(r.oui)}</dd><dt>Vendor</dt><dd class="red">${esc(r.vendor)}</dd><dt>Scope</dt><dd>${r.local?'locally administered (often randomised privacy MAC)':'globally unique'} · ${r.multicast?'multicast':'unicast'}</dd></dl>`:'<span class="amb">Enter at least 6 hex digits.</span>'};
  $('#mc-in',P).addEventListener('keydown',e=>{if(e.key==='Enter')$('#mc-go',P).click()});
  $('#ip-me',P).onclick=async()=>{const o=$('#ip-me-out',P);o.innerHTML='<span class="spin"></span>';try{const r=await fetchX('https://ipwho.is/',{},9000);const j=await r.json();if(j.success===false)throw new Error(j.message||'lookup failed');
    o.innerHTML=`<dl class="kv"><dt>IP</dt><dd class="red mono">${esc(j.ip)}</dd><dt>Location</dt><dd>${esc([j.city,j.region,j.country].filter(Boolean).join(', '))}</dd><dt>ISP</dt><dd>${esc(j.connection&&j.connection.isp||'')}</dd><dt>ASN</dt><dd>AS${esc(j.connection&&j.connection.asn||'')} ${esc(j.connection&&j.connection.org||'')}</dd></dl><button class="btn xs mt" id="ip-add">+ Add IP to case</button>`;
    $('#ip-add',o)&&($('#ip-add',o).onclick=()=>{addEntity('host',j.ip,{source:'my-ip',data:{geo:{country:j.country,city:j.city,isp:j.connection&&j.connection.isp}}});const c=cur();delete c.view._laid;toast('Added')})}catch(e){o.innerHTML='<span class="amb">'+esc(errMsg(e))+'</span>'}};
  $('#ip-go',P).onclick=async()=>{const h=$('#ip-host',P).value.trim().replace(/^https?:\/\//,'').replace(/\/.*$/,'');if(!h)return;const o=$('#ip-host-out',P);o.innerHTML='<span class="spin"></span>';
    try{const[a,aaaa]=await Promise.all([doh(h,'A').catch(()=>[]),doh(h,'AAAA').catch(()=>[])]);const ips=[...a,...aaaa].map(x=>x.data);
    o.innerHTML=ips.length?`<div class="mono tiny">${ips.map(esc).join('<br>')}</div><button class="btn xs mt" id="ip-hadd">+ Add to case</button>`:'<span class="amb">No A/AAAA records (may be CNAME or parked).</span>';
    $('#ip-hadd',o)&&($('#ip-hadd',o).onclick=()=>{const dm=addEntity('domain',h,{source:'resolve'});ips.forEach(ip=>addEntity('host',ip,{from:dm&&dm.id,rel:'A',source:'resolve'}));const c=cur();delete c.view._laid;toast('Added')})}catch(e){o.innerHTML='<span class="amb">'+esc(errMsg(e))+'</span>'}};
  $('#ip-host',P).addEventListener('keydown',e=>{if(e.key==='Enter')$('#ip-go',P).click()})}
function chronoPanel(P,pre){P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">Chronolocation</div><p class="small muted">Work out where the sun was for a given place and time. Compare it to shadows and lighting in a photo to sanity-check a claimed time or location.</p>
  <label class="lb">Latitude</label><input class="in" id="ch-lat" placeholder="33.6844" value="${pre&&pre.lat!=null?pre.lat:''}">
  <label class="lb">Longitude</label><input class="in" id="ch-lon" placeholder="73.0479" value="${pre&&pre.lon!=null?pre.lon:''}">
  <label class="lb">Date & time (UTC)</label><input class="in" id="ch-dt" type="datetime-local" value="${pre&&pre.dt||''}">
  <div class="row mt"><button class="btn pri" id="ch-go">COMPUTE SUN</button></div><div id="ch-out" class="mt"></div></div>`;scrollP(P);
  $('#ch-go',P).onclick=()=>{const lat=parseFloat($('#ch-lat',P).value),lon=parseFloat($('#ch-lon',P).value),dtv=$('#ch-dt',P).value;
    if(isNaN(lat)||isNaN(lon)||!dtv){$('#ch-out',P).innerHTML='<span class="amb">Enter latitude, longitude and a time.</span>';return}
    const d=new Date(dtv+'Z');const s=solarPosition(lat,lon,d);const dir=['N','NE','E','SE','S','SW','W','NW'][Math.round(s.azimuth/45)%8];
    $('#ch-out',P).innerHTML=`<dl class="kv"><dt>Sun elevation</dt><dd>${s.elevation}° ${s.elevation<=0?'<span class="red">(below horizon — night/twilight)</span>':s.elevation<10?'(low — long shadows, near sunrise/sunset)':s.elevation>60?'(high — short shadows, midday)':'(mid)'}</dd><dt>Sun azimuth</dt><dd>${s.azimuth}° (from ${dir})</dd><dt>Shadows point</dt><dd>toward ${['S','SW','W','NW','N','NE','E','SE'][Math.round(s.azimuth/45)%8]}</dd></dl>
    <p class="tiny muted mt">If the photo's shadows or sun position don't match this, the stated time or place is wrong. Daylight here means the sun is above the horizon.</p>`}}
const BROKERS=[
  ['Spokeo','https://www.spokeo.com/optout'],['Whitepages','https://www.whitepages.com/suppression-requests'],
  ['BeenVerified','https://www.beenverified.com/app/optout/search'],['Intelius','https://www.intelius.com/opt-out/'],
  ['TruePeopleSearch','https://www.truepeoplesearch.com/removal'],['FastPeopleSearch','https://www.fastpeoplesearch.com/removal'],
  ['PeopleFinders','https://www.peoplefinders.com/opt-out'],['MyLife','https://www.mylife.com/ccpa/index.pubview'],
  ['Radaris','https://radaris.com/control/privacy'],['PeekYou','https://www.peekyou.com/about/contact/optout/'],
  ['Nuwber','https://nuwber.com/removal/link'],['USPhoneBook','https://www.usphonebook.com/opt-out'],
  ['InstantCheckmate','https://www.instantcheckmate.com/opt-out/'],['Pipl','https://pipl.com/personal-information-removal-request']];
const TOOLKIT=[
  ['Your exposure','Audit what is public about you',[
    ['Have I Been Pwned','Is your email in a breach','https://haveibeenpwned.com/'],
    ['HIBP Passwords','Check a password (also in Recon)','https://haveibeenpwned.com/Passwords'],
    ['Firefox Monitor','Ongoing breach alerts for your email','https://monitor.mozilla.org/'],
    ['Have I Been Ransomed','Your email/domain in ransomware leaks','https://haveibeenransom.com/'],
    ['Google: Results about you','Find & request removal from Google','https://myactivity.google.com/results-about-you'],
    ['Patriot Protect','Data-removal / identity protection (verify before relying on it)','https://patriot-protect.com/']]],
  ['Device & browser privacy','See what your own device leaks',[
    ['What is my IP','Your public IP and what it shows','https://whatismyipaddress.com/'],
    ['BrowserLeaks','Everything your browser exposes','https://browserleaks.com/'],
    ['EFF Cover Your Tracks','Browser fingerprint / tracker test','https://coveryourtracks.eff.org/'],
    ['Google Security Checkup','Devices, sessions and 2FA on your account','https://myaccount.google.com/security-checkup']]],
  ['Set traps','Catch intruders',[
    ['Canary Tokens','Free tripwire tokens that alert you if opened','https://canarytokens.org/']]],
  ['Email & phishing','Check mail and headers',[
    ['Mail-Tester','Score your own email deliverability','https://www.mail-tester.com/'],
    ['Google Messageheader','Parse raw email headers (also built in)','https://toolbox.googleapps.com/apps/messageheader/']]],
  ['Monitoring & alerts','Watch for changes',[
    ['Visualping','Alert when a page changes','https://visualping.io/'],
    ['Distill','Monitor pages for changes','https://distill.io/']]],
  ['Domain & infrastructure','For assets you own or are authorised to test',[
    ['crt.sh','Certificate transparency / subdomains','https://crt.sh/'],
    ['DNSDumpster','DNS + subdomain map','https://dnsdumpster.com/'],
    ['ViewDNS','DNS, WHOIS, reverse IP tools','https://viewdns.info/'],
    ['SecurityTrails','DNS history & infrastructure','https://securitytrails.com/'],
    ['Robtex','DNS & network relationships','https://www.robtex.com/'],
    ['HackerTarget','Hosted recon tools (free quota)','https://hackertarget.com/'],
    ['BuiltWith','Tech stack of a site','https://builtwith.com/'],
    ['MXToolbox','Mail, SPF, DMARC, blacklist checks','https://mxtoolbox.com/'],
    ['SSL Labs','Deep TLS/SSL test of a site','https://www.ssllabs.com/ssltest/'],
    ['SecurityHeaders','Grade a site’s security headers','https://securityheaders.com/'],
    ['Hardenize','Full web security posture','https://www.hardenize.com/'],
    ['Shodan','Internet-exposed devices & services','https://www.shodan.io/'],
    ['Censys','Hosts, certs and exposure search','https://search.censys.io/'],
    ['GreyNoise','Is this IP just internet scan noise','https://viz.greynoise.io/'],
    ['ZoomEye','Cyberspace asset search','https://www.zoomeye.org/'],
    ['ONYPHE','Internet data & exposure search','https://www.onyphe.io/']]],
  ['Code & source search','Find exposed code and tech',[
    ['grep.app','Search code across public repos','https://grep.app/'],
    ['PublicWWW','Search the web’s HTML/JS source','https://publicwww.com/'],
    ['Wappalyzer','Tech stack lookup','https://www.wappalyzer.com/lookup/']]],
  ['Threat & malware','Check if something is malicious',[
    ['VirusTotal','Scan a file, URL, domain or IP','https://www.virustotal.com/'],
    ['URLScan','Safely inspect what a URL loads','https://urlscan.io/'],
    ['AbuseIPDB','Is an IP a known abuser','https://www.abuseipdb.com/'],
    ['Cisco Talos','Domain / IP reputation','https://talosintelligence.com/reputation_center'],
    ['ANY.RUN','Interactive malware sandbox','https://any.run/'],
    ['Hybrid Analysis','Automated file sandbox','https://www.hybrid-analysis.com/'],
    ['MalwareBazaar','Malware sample database','https://bazaar.abuse.ch/'],
    ['URLhaus','Malicious URL feed','https://urlhaus.abuse.ch/'],
    ['ThreatFox','IOC feed','https://threatfox.abuse.ch/'],
    ['AlienVault OTX','Open threat intel','https://otx.alienvault.com/'],
    ['Pulsedive','Threat intel search','https://pulsedive.com/']]],
  ['Business & records','Companies and sanctions',[
    ['OpenCorporates','Company registries worldwide','https://opencorporates.com/'],
    ['SEC EDGAR','US company filings','https://www.sec.gov/edgar/search/'],
    ['UK Companies House','UK company data','https://find-and-update.company-information.service.gov.uk/'],
    ['OpenSanctions','Sanctions & watchlist checks','https://www.opensanctions.org/'],
    ['OFAC SDN','US sanctions list search','https://sanctionssearch.ofac.treas.gov/']]],
  ['Blockchain explorers','Public ledgers (pairs with Wallet Check)',[
    ['Etherscan','Ethereum / EVM','https://etherscan.io/'],
    ['Blockchair','Multi-chain explorer','https://blockchair.com/'],
    ['mempool.space','Bitcoin explorer','https://mempool.space/'],
    ['Tronscan','TRON','https://tronscan.org/'],
    ['Solscan','Solana','https://solscan.io/'],
    ['Blockstream','Bitcoin / Liquid','https://blockstream.info/']]],
  ['Media verification','Confirm a photo or video',[
    ['FotoForensics','ELA and metadata on an image','https://fotoforensics.com/'],
    ['Forensically','Clone, noise and level analysis','https://29a.ch/photo-forensics/'],
    ["Jeffrey's EXIF Viewer",'Full EXIF/GPS of an image by URL or upload','http://exif.regex.info/exif.cgi'],
    ['WeVerify / InVID','Video keyframe & reverse search','https://weverify.eu/tools/'],
    ['Google Lens','Reverse image search','https://lens.google.com/'],
    ['Yandex Images','Reverse image (strong on faces/places)','https://yandex.com/images/'],
    ['TinEye','Reverse image search (also in Forensics)','https://tineye.com/']]],
  ['Maps & satellite','Find and study places',[
    ['Google Earth','3D globe & historical imagery','https://earth.google.com/web/'],
    ['Google Maps','Maps, satellite, Street View','https://maps.google.com/'],
    ['Bing Maps','Maps with birds-eye imagery','https://www.bing.com/maps'],
    ['Yandex Maps','Maps & panoramas','https://yandex.com/maps'],
    ['OpenStreetMap','Open map data','https://www.openstreetmap.org/'],
    ['Nominatim','Search/geocode OSM places','https://nominatim.openstreetmap.org/'],
    ['Sentinel EO Browser','Free recent satellite imagery','https://apps.sentinel-hub.com/eo-browser/'],
    ['Copernicus Browser','EU open satellite data','https://browser.dataspace.copernicus.eu/'],
    ['USGS EarthExplorer','Free satellite/aerial archive','https://earthexplorer.usgs.gov/'],
    ['NASA Worldview','Daily global satellite layers','https://worldview.earthdata.nasa.gov/'],
    ['Zoom Earth','Live satellite & weather','https://zoom.earth/'],
    ['Mapillary','Crowd street-level photos','https://www.mapillary.com/app/'],
    ['KartaView','Street-level imagery','https://kartaview.org/'],
    ['ShadeMap','Simulate shadows by time (geolocation)','https://shademap.app/'],
    ['PeakVisor','Identify mountains on the horizon','https://peakvisor.com/'],
    ['Overpass Turbo','Query OSM features','https://overpass-turbo.eu/'],
    ['Wikimapia','Crowd place labels','https://wikimapia.org/'],
    ['what3words','3-word location codes','https://what3words.com/']]],
  ['Transport tracking','Public aircraft & ships',[
    ['Flightradar24','Live flight tracking','https://www.flightradar24.com/'],
    ['ADS-B Exchange','Unfiltered flight tracking','https://globe.adsbexchange.com/'],
    ['MarineTraffic','Live ship positions','https://www.marinetraffic.com/'],
    ['VesselFinder','Vessel tracking','https://www.vesselfinder.com/']]],
  ['Archives & deleted pages','Recover what was removed',[
    ['Wayback Machine','Internet Archive history (also in Recon)','https://web.archive.org/'],
    ['archive.today','On-demand page snapshots','https://archive.ph/'],
    ['Memento Time Travel','Find snapshots across archives','http://timetravel.mementoweb.org/'],
    ['CachedView','Cached copies of a page','https://cachedview.nl/']]],
  ['Geolocation & time','Corroborate when and where',[
    ['SunCalc','Sun position by place & time (also Chronolocation)','https://www.suncalc.org/'],
    ['Time and Date','Time zones, sun & moon times','https://www.timeanddate.com/'],
    ['Weather history','Past weather to match a scene','https://www.timeanddate.com/weather/']]],
  ['Pakistan & personal','Official services and personal utilities',[
    ['Punjab MTMIS','Verify YOUR vehicle registration (official)','https://mtmis.excise.punjab.gov.pk/'],
    ['ePay Punjab','Vehicle token tax & verification (official)','https://epay.punjab.gov.pk/'],
    ['Status Saver (app)','Save statuses you can already view','https://play.google.com/store/search?q=whatsapp%20status%20saver&c=apps'],
    ['WAMR (app)','Recover messages deleted from your chats','https://play.google.com/store/apps/details?id=com.drilens.wamr']]],
  ['Learning & reference','Sharpen the tradecraft',[
    ['MITRE ATT&CK','Adversary technique catalogue','https://attack.mitre.org/'],
    ['OWASP','Web security knowledge base','https://owasp.org/'],
    ['Pentester','Security testing resources','https://pentester.com/'],
    ['Bellingcat Toolkit','The full investigator toolkit','https://bellingcat.gitbook.io/toolkit'],
    ['IntelTechniques','Michael Bazzell tools & books','https://inteltechniques.com/tools/']]]];
function resourcesPanel(P){const cl=S.customLinks;
  P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">Toolkit</div>
   <p class="small muted">Vetted, publicly available tools for auditing <b>your own</b> exposure, infrastructure you're authorised to test, and files or media. Each opens in your browser.</p>
   <details class="mt" open><summary>⭐ My links <span class="tiny muted">— tools you saved</span></summary>
     ${cl.length?cl.map((l,i)=>`<div class="mit" style="align-items:flex-start"><b class="red" style="width:auto">▸</b><div class="grow"><div class="wht small">${esc(l.name)}</div>${l.note?`<div class="tiny muted">${esc(l.note)}</div>`:''}<div class="tiny mono-break" style="color:#5e4b4b">${esc(l.url)}</div></div><button class="btn xs" data-open="${esc(l.url)}">OPEN</button><button class="btn xs bad" data-del="${i}">✕</button></div>`).join(''):'<p class="tiny muted">Nothing saved yet. Found a useful site? Add it below and it stays here.</p>'}
     <div class="mt"><button class="btn sm pri" id="cl-add">+ ADD A LINK</button></div></details>
   ${TOOLKIT.map(cat=>`<details class="mt" open><summary>${esc(cat[0])} <span class="tiny muted">— ${esc(cat[1])}</span></summary>
     ${cat[2].map(t=>`<div class="mit" style="align-items:flex-start"><b class="red" style="width:auto">▸</b><div class="grow"><div class="wht small">${esc(t[0])}</div><div class="tiny muted">${esc(t[1])}</div></div><button class="btn xs" data-open="${esc(t[2])}">OPEN</button></div>`).join('')}</details>`).join('')}
   <p class="tiny muted mt">Built into the app already: metadata/EXIF forensics, reverse-image launchers, domain dorking, breach-password check, phone and IP lookup. Left out on purpose: people-search, facial recognition, photo-geolocation of people and the leaked CNIC/SIM services — those target others or use stolen data.</p></div>`;scrollP(P);
  P.onclick=async ev=>{const o=ev.target.closest('[data-open]');if(o){ev.preventDefault();openURL(o.dataset.open);return}
    const d=ev.target.closest('[data-del]');if(d){if(await confirmBox('Remove link','Delete "'+esc(S.customLinks[+d.dataset.del].name)+'" from your links?',true)){S.customLinks.splice(+d.dataset.del,1);await flush();resourcesPanel(P)}return}
    if(ev.target.closest('#cl-add')){const r=await modal({title:'Add a link',body:`<label class="lb">Name</label><input class="in" name="name" placeholder="e.g. My favourite breach checker" autocomplete="off"><label class="lb">URL</label><input class="in" name="url" placeholder="example.com" autocomplete="off" spellcheck="false"><label class="lb">Note (optional)</label><input class="in" name="note" placeholder="what it's good for" autocomplete="off">`,buttons:[{t:'Cancel',v:false},{t:'Save',v:true,cls:'pri'}]});
      if(r.v&&r.data.url.trim()){let u=r.data.url.trim();if(!/^https?:\/\//i.test(u))u='https://'+u;S.customLinks.push({name:r.data.name.trim()||u,url:u,note:r.data.note.trim()});await flush();toast('Saved to My links');resourcesPanel(P)}}};}
function socialPanel(P){const c=cur();
  P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">Social Self-Check</div>
   <p class="small muted">See what <b>your own</b> profile exposes, so you can lock it down. Paste what you have — the app can't read Instagram directly (login + CORS), so it works from what you give it or your IG data export.</p>
   <label class="lb">Your profile URL or handle</label><input class="in" id="so-url" placeholder="instagram.com/yourname or @yourname" autocomplete="off">
   <label class="lb">Your bio / about text</label><textarea class="in" id="so-bio" placeholder="paste your bio, name, links — anything visible on your profile"></textarea>
   <label class="lb">Your post times (one per line — or paste your IG data export timestamps)</label><textarea class="in" id="so-times" placeholder="2026-12-01 21:30&#10;2026-12-02 22:10&#10;or 9:30pm per line"></textarea>
   <div class="row mt"><button class="btn pri" id="so-go">RUN SELF-CHECK</button></div></div>
   <div id="so-out"></div>`;scrollP(P);
  $('#so-go',P).onclick=()=>{const url=$('#so-url',P).value.trim(),bio=$('#so-bio',P).value,times=$('#so-times',P).value;
    const h=extractHandle(url);const handle=h?h.handle:'';const net=h&&h.net?h.net:'';
    const eng=ENGINES[S.settings.engine]||ENGINES.google;const SL=q=>eng.u+E(q);
    // bio exposure scan
    const io=extractIOCs(bio);const exposure=[];
    if(io.email.length)exposure.push(['r','Email in bio: '+io.email.join(', ')+' — scrapers harvest this']);
    if(io.phone.length)exposure.push(['r','Phone in bio: '+io.phone.join(', ')]);
    if(io.url.length)exposure.push(['a','Links out: '+io.url.join(', ')+' — these connect your identities']);
    const loc=(bio.match(/\b(lahore|karachi|islamabad|rawalpindi|faisalabad|peshawar|quetta|multan|sialkot|gujranwala|new york|london|dubai|toronto|[A-Z][a-z]+,\s?[A-Z]{2})\b/gi)||[]);
    if(loc.length)exposure.push(['a','Location clue: '+[...new Set(loc)].join(', ')]);
    const work=(bio.match(/\b(ceo|founder|engineer|student at|works at|@[A-Za-z]+|university|college|intern|developer|designer|manager)\b/gi)||[]);
    if(work.length)exposure.push(['a','Work/role clue: '+[...new Set(work)].slice(0,5).join(', ')]);
    const bday=(bio.match(/\b(\d{1,2}[\/.]\d{1,2}([\/.]\d{2,4})?|est\.?\s?\d{4}|born\s?\d{4}|\d{1,2}(st|nd|rd|th)?\s(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec))/gi)||[]);
    if(bday.length)exposure.push(['a','Possible date/birthday: '+bday.join(', ')]);
    if(/\b(wife|husband|son|daughter|mom|dad|brother|sister|fiance|girlfriend|boyfriend)\b/i.test(bio))exposure.push(['a','Family/relationship mentioned — maps your close contacts']);
    if(!exposure.length&&bio.trim())exposure.push(['w','No obvious contact or location leaks in the bio text.']);
    // posting pattern
    const pat=postingPattern(times);
    const out=$('#so-out',P);
    let patHTML='';
    if(pat){const mx=Math.max(...pat.hours,1);
      patHTML=`<div class="h2">Posting pattern (what your timing reveals)</div>
      <div class="mono tiny" style="line-height:1.5">${pat.hours.map((n,hh)=>`${pat.fmtH(hh)} ${'█'.repeat(Math.round(n/mx*18))}${n?' '+n:''}`).join('<br>')}</div>
      <dl class="kv mt"><dt>Most active</dt><dd>${pat.peak.map(pat.fmtH).join(', ')||'—'}</dd><dt>Usually quiet</dt><dd>${pat.fmtH(pat.quiet.start)}–${pat.fmtH(pat.quiet.end)} (likely asleep/away)</dd>${pat.topDay?`<dt>Busiest day</dt><dd>${pat.topDay}</dd>`:''}<dt>Samples</dt><dd>${pat.ok}${pat.bad?' ('+pat.bad+' unreadable)':''}</dd></dl>
      <p class="tiny amb mt">A regular rhythm like this broadcasts your daily routine. To blur it: vary your posting times, schedule posts instead of posting live, and never post your location in real time.</p>`;
    }else if(times.trim())patHTML='<p class="small muted mt">Couldn\'t read any times. Use one per line like 2026-12-01 21:30 or 9:30pm.</p>';
    out.innerHTML=`
    ${handle?`<div class="h2">Your handle: @${esc(handle)}${net?' ('+esc(net)+')':''}</div>
      <p class="tiny muted">Check for impersonators and where your handle appears:</p>
      <div class="row wrap"><button class="btn xs" data-open="${esc(SL(`"${handle}" (site:instagram.com OR site:x.com OR site:facebook.com OR site:tiktok.com OR site:threads.net)`))}">Find clones</button><button class="btn xs" data-open="${esc(SL(`"${handle}" -site:instagram.com`))}">Handle elsewhere</button><button class="btn xs" data-open="https://www.instagram.com/${encodeURIComponent(handle)}/">Open profile</button></div>`:''}
    <div class="h2">What your profile exposes</div>
    ${exposure.length?exposure.map(([k,s])=>`<div class="mit"><b class="${k==='r'?'red':k==='a'?'amb':'muted'}">${k==='r'?'●':k==='a'?'▲':'○'}</b><span>${esc(s)}</span></div>`).join(''):'<p class="small muted">Paste your bio to scan it.</p>'}
    ${patHTML}
    <div class="h2">Lock down your account</div>
    <div class="small" style="color:#d8c8c8;line-height:1.6">
      ▸ Switch to a private account; review who follows you<br>
      ▸ Remove email, phone and address from your bio<br>
      ▸ Turn off Activity Status (so people can't see when you're online)<br>
      ▸ Strip location tags from posts and stories; don't post live from home<br>
      ▸ Hide your following/followers where possible; prune unknown accounts<br>
      ▸ Use a DP that isn't reused on other accounts (reverse-image search it in Forensics)<br>
      ▸ Turn on two-factor with an authenticator app
    </div>
    <div class="mt"><button class="btn sm" id="so-save">Save summary to case</button></div>`;
    out.addEventListener('click',ev=>{const o=ev.target.closest('[data-open]');if(o){ev.preventDefault();openURL(o.dataset.open)}});
    $('#so-save',out)&&($('#so-save',out).onclick=()=>{if(handle)addEntity('finding','@'+handle+(net?' ('+net+')':''),{source:'self-check',tags:['handle','self']});addEntity('finding',`Social self-check: ${exposure.filter(e=>e[0]!=='w').length} exposure point(s)${pat?', active '+pat.peak.map(pat.fmtH).join('/'):''}`,{source:'social self-check',tags:['footprint']});const c2=cur();delete c2.view._laid;toast('Saved to case')})}}
function footprintPanel(P){const c=cur();const fp=c._footprint||(c._footprint={name:'',handles:'',email:'',phone:'',city:'',status:{}});
  const eng=ENGINES[S.settings.engine]||ENGINES.google;
  P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">My Footprint — find & remove</div>
   <p class="small muted">Audit what's exposed about <b>you</b> and get the links to take it down. Enter your own details.</p>
   <label class="lb">Your full name</label><input class="in" id="fp-name" value="${esc(fp.name)}" placeholder="First Last" autocomplete="off">
   <label class="lb">Usernames / handles (comma separated)</label><input class="in" id="fp-handles" value="${esc(fp.handles)}" autocomplete="off">
   <label class="lb">Email</label><input class="in" id="fp-email" value="${esc(fp.email)}" autocomplete="off">
   <label class="lb">Phone</label><input class="in" id="fp-phone" value="${esc(fp.phone)}" autocomplete="off">
   <label class="lb">City / country (optional)</label><input class="in" id="fp-city" value="${esc(fp.city)}" autocomplete="off">
   <div class="row mt"><button class="btn pri" id="fp-go">BUILD MY AUDIT</button></div></div>
   <div id="fp-out"></div>`;scrollP(P);
  const save2=()=>{Object.assign(fp,{name:$('#fp-name',P).value.trim(),handles:$('#fp-handles',P).value.trim(),email:$('#fp-email',P).value.trim(),phone:$('#fp-phone',P).value.trim(),city:$('#fp-city',P).value.trim()});save()};
  $('#fp-go',P).onclick=()=>{save2();const name=fp.name,q=E('"'+name+'"'),handles=fp.handles.split(',').map(x=>x.trim().replace(/^@/,'')).filter(Boolean);
    const S2=u=>eng.u+E(u);
    const discovery=[];
    if(name){discovery.push(['Your name',S2(`"${name}"`)]);if(fp.city)discovery.push(['Name + city',S2(`"${name}" "${fp.city}"`)]);discovery.push(['Name in documents',S2(`"${name}" (filetype:pdf OR filetype:docx OR filetype:xlsx)`)]);discovery.push(['Name on people-search',S2(`"${name}" (site:spokeo.com OR site:whitepages.com OR site:mylife.com OR site:radaris.com OR site:beenverified.com)`)])}
    if(fp.email){discovery.push(['Your email',S2(`"${fp.email}"`)]);discovery.push(['Email on pastes',S2(`"${fp.email}" (site:pastebin.com OR site:rentry.co OR site:justpaste.it)`)])}
    if(fp.phone){const p=parsePhone(fp.phone,S.settings.defaultCC);const vs=p&&p.variants?p.variants.slice(0,4):[fp.phone];discovery.push(['Your phone',S2(vs.map(v=>`"${v}"`).join(' OR '))])}
    handles.forEach(h=>discovery.push(['@'+h+' across social',S2(`"${h}" (site:instagram.com OR site:x.com OR site:facebook.com OR site:tiktok.com OR site:linkedin.com OR site:reddit.com)`)]));
    const platforms=[['Instagram','https://www.instagram.com/{h}/'],['Facebook','https://www.facebook.com/{h}'],['X','https://x.com/{h}'],['TikTok','https://www.tiktok.com/@{h}'],['LinkedIn','https://www.linkedin.com/in/{h}'],['GitHub','https://github.com/{h}']];
    const out=$('#fp-out',P);
    out.innerHTML=`
    <div class="h2">1 · Find where you appear</div>
    <p class="tiny muted">Tap each to search. Note what shows up, then use the removal links below.</p>
    ${discovery.map(d=>`<div class="dork"><div class="meta"><span>${esc(d[0])}</span></div><div class="row"><button class="btn xs" data-open="${esc(d[1])}">SEARCH ▸</button></div></div>`).join('')||'<p class="small muted">Enter at least your name.</p>'}
    ${handles.length?`<div class="h2">2 · Check your own profiles</div><p class="tiny muted">Open to confirm they're yours, spot impersonators, and tighten privacy.</p>
      ${handles.map(h=>`<div class="tiny mt mono-break">@${esc(h)}: ${platforms.map(p=>`<a href="#" data-open="${esc(p[1].replace('{h}',encodeURIComponent(h)))}">${esc(p[0])}</a>`).join(' · ')}</div>`).join('')}`:''}
    <div class="h2">3 · Remove yourself from data brokers</div>
    <p class="tiny muted">Each has an opt-out page. Request removal, then mark it here. Removals can take days to weeks.</p>
    ${BROKERS.map((b,i)=>{const st=fp.status[b[0]]||'';return`<div class="mit" style="align-items:center"><b style="width:auto"><input type="checkbox" data-brk="${esc(b[0])}" ${st==='done'?'checked':''}></b><span class="grow">${esc(b[0])} ${st==='done'?'<span class="tiny" style="color:#7CFC9A">removed</span>':''}</span><button class="btn xs" data-open="${esc(b[1])}">OPT OUT ▸</button></div>`}).join('')}
    <div class="h2">4 · Takedown & breach tools</div>
    <div class="row wrap">
      <button class="btn sm" data-open="https://haveibeenpwned.com/">Breach check (email)</button>
      <button class="btn sm" data-open="https://myactivity.google.com/results-about-you">Google: Results about you</button>
      <button class="btn sm" data-open="https://search.google.com/search-console/remove-outdated-content">Google: remove outdated</button>
      <button class="btn sm" data-open="https://www.bing.com/webmasters/tools/contentremoval">Bing content removal</button>
    </div>
    <div class="h2">5 · Lock down checklist</div>
    <div class="small" style="color:#d8c8c8;line-height:1.6">
      ▸ Set social profiles to private, hide friend/follower lists<br>
      ▸ Delete old accounts you no longer use<br>
      ▸ Turn on app-based MFA everywhere; add a carrier SIM PIN<br>
      ▸ Rotate any password found in a breach<br>
      ▸ Strip EXIF/GPS from photos before posting — use the Metadata Stripper in this app<br>
      ▸ Remove your home, car plate and routine from public posts
    </div>
    <div class="mt"><button class="btn sm" id="fp-report">Add footprint summary to report</button></div>`;
    out.addEventListener('click',ev=>{const o=ev.target.closest('[data-open]');if(o){ev.preventDefault();openURL(o.dataset.open)}});
    $$('[data-brk]',out).forEach(ck=>ck.onchange=()=>{fp.status[ck.dataset.brk]=ck.checked?'done':'';flush();const done=Object.values(fp.status).filter(x=>x==='done').length;toast(done+' of '+BROKERS.length+' marked removed')});
    $('#fp-report',out)&&($('#fp-report',out).onclick=()=>{const done=BROKERS.filter(b=>fp.status[b[0]]==='done').map(b=>b[0]);addEntity('finding',`Footprint audit: ${done.length}/${BROKERS.length} brokers cleared`,{source:'footprint',notes:done.join(', '),tags:['footprint']});toast('Added to case')})}}
function qrPanel(P){const kinds=[['url','Website / link'],['text','Plain text'],['wifi','WiFi network'],['vcard','Contact card'],['email','Email'],['tel','Phone call'],['sms','SMS message'],['geo','Map location'],['app','App / deep link']];
  const fields={url:[['url','URL','example.com']],text:[['text','Text','']],wifi:[['ssid','Network name',''],['pass','Password',''],['enc','Security (WPA/WEP/nopass)','WPA']],vcard:[['first','First name',''],['last','Last name',''],['org','Organisation',''],['tel','Phone',''],['email','Email',''],['url','Website','']],email:[['email','To',''],['subject','Subject','']],tel:[['tel','Number','']],sms:[['tel','Number',''],['text','Message','']],geo:[['lat','Latitude',''],['lon','Longitude','']],app:[['scheme','URL scheme','myapp://open or https://…']]};
  P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">QR Generator</div>
   <label class="lb">Type</label><select class="in" id="qr-kind">${kinds.map(k=>`<option value="${k[0]}">${k[1]}</option>`).join('')}</select>
   <div id="qr-fields"></div>
   <div class="row mt"><button class="btn pri" id="qr-go">GENERATE</button></div>
   <div id="qr-out" class="mt" style="text-align:center"></div></div>`;scrollP(P);
  const drawFields=()=>{const k=$('#qr-kind',P).value;$('#qr-fields',P).innerHTML=fields[k].map(f=>`<label class="lb">${esc(f[1])}</label><input class="in" data-f="${f[0]}" placeholder="${esc(f[2])}" value="${f[0]==='enc'?'WPA':''}" autocomplete="off">`).join('')};
  drawFields();$('#qr-kind',P).onchange=()=>{drawFields();$('#qr-out',P).innerHTML=''};
  $('#qr-go',P).onclick=()=>{const k=$('#qr-kind',P).value;const f={};$$('#qr-fields [data-f]',P).forEach(el=>f[el.dataset.f]=el.value.trim());
    const payload=qrPayload(k,f);if(!payload){toast('Fill in the fields','bad');return}
    try{const r=renderQR(payload,560,'#000000','#ffffff');r.canvas.style.width='100%';r.canvas.style.maxWidth='320px';r.canvas.style.imageRendering='pixelated';
      const o=$('#qr-out',P);o.innerHTML=`<div style="position:relative;z-index:1001;background:#fff;display:inline-block;padding:16px;border-radius:6px"></div><p class="tiny muted mt">version ${r.version} · EC ${r.level} · ${esc(payload.length>48?payload.slice(0,48)+'…':payload)}</p><p class="tiny amb">Scanning off the screen can be unreliable — for a clean scan, tap Download PNG and scan that image.</p><div class="row mt" style="justify-content:center"><button class="btn sm" id="qr-dl">DOWNLOAD PNG</button><button class="btn sm" id="qr-cp">COPY TEXT</button></div>`;
      o.querySelector('div').appendChild(r.canvas);
      $('#qr-dl',o).onclick=()=>r.canvas.toBlob(b=>download('qr.png',b,'image/png'),'image/png');
      $('#qr-cp',o).onclick=()=>copy(payload)}
    catch(e){$('#qr-out',P).innerHTML='<span class="amb">'+esc(e.message)+'</span>'}}}
function iocExportPanel(P){P.innerHTML=`<div class="card hot mt"><div class="h2" style="margin-top:0">Export IOCs</div><p class="small muted">Export this case's indicators (emails, domains, IPs, URLs) for other tools.</p><div class="row wrap mt"><button class="btn" data-f="csv">CSV</button><button class="btn" data-f="misp">MISP JSON</button><button class="btn" data-f="stix">STIX 2.1</button></div></div>`;scrollP(P);
  $$('[data-f]',P).forEach(b=>b.onclick=()=>{const r=exportIOCs(b.dataset.f);if(!r){toast('Nothing to export','bad');return}download(cur().name.replace(/\W+/g,'_')+'_'+r.name,r.data,r.mime);toast('Exported '+r.name)})}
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
