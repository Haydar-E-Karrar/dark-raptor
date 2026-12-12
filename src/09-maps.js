/* ================= threat (exposure) map + pattern map =================
   Infrastructure / asset posture and correlation over gathered data.
   Mitigation-oriented. No per-person attack paths or behavioral profiling. */
function exposureMap(c){const T=t=>c.entities.filter(e=>e.type===t);
  const domains=T('domain'),subs=T('subdomain'),hosts=T('host'),emails=T('email'),imgs=T('image'),places=T('place'),phones=T('phone');
  const find=tag=>c.entities.filter(e=>e.type==='finding'&&(e.tags||[]).includes(tag));
  const dorkCat=cat=>c.entities.filter(e=>e.type==='finding'&&(e.tags||[]).includes(cat));
  const weakMail=domains.filter(d=>d.data&&d.data.postureScore>=3);
  const fairMail=domains.filter(d=>d.data&&d.data.postureScore===2);
  const saas=find('saas');
  const typos=T('domain').filter(d=>(d.tags||[]).includes('typosquat'));
  const breaches=c.entities.filter(e=>(e.tags||[]).includes('breach'));
  const leaks=[...dorkCat('Leaks & Pastes'),...dorkCat('Code'),...dorkCat('Config / backups'),...dorkCat('Open directories')];
  const logins=dorkCat('Login / admin');
  const gpsImgs=imgs.filter(i=>i.data&&i.data.gps);
  const cats=[];
  const sev=n=>n<=0?0:n<=1?2:n<=3?3:n<=6?4:5;
  const L=['NONE','LOW','LOW','MEDIUM','HIGH','CRITICAL'];
  const push=(name,score,items,fix,note)=>{if(score>0||items.length)cats.push({name,score,level:L[score],items,fix,note})};
  push('Email spoofing',weakMail.length?sev(weakMail.length+2):fairMail.length?3:0,
    [...weakMail.map(d=>d.value+' — '+(d.data.posture||'weak')),...fairMail.map(d=>d.value+' — DMARC monitor-only')],
    'Set DMARC to p=reject with SPF -all and DKIM on every sending domain. Add BIMI once enforced.',
    weakMail.length?'Mail from these domains can be forged in phishing.':'');
  push('Sensitive data exposure',sev(leaks.length*2+breaches.length*2),
    [...leaks.map(f=>f.value),...breaches.map(b=>'breach: '+b.value)],
    'Rotate every exposed credential, pull leaked pastes/files offline, scrub secrets from public code and enable breach monitoring.','');
  push('Attack surface',sev(subs.length>20?5:Math.ceil(subs.length/6)+logins.length+saas.length),
    [subs.length+' subdomains',hosts.length+' hosts',...saas.map(s=>s.value),...logins.map(l=>l.value)],
    'Retire unused subdomains and dangling DNS, put admin panels behind VPN/SSO, and keep an asset inventory.','');
  push('Location & privacy leakage',sev(gpsImgs.length*2+places.length),
    [...gpsImgs.map(i=>i.value+' (GPS)'),...places.map(p=>p.value)],
    'Strip EXIF/GPS before sharing photos, disable camera geotagging, avoid posting locations in real time.','');
  push('Impersonation / lookalikes',sev(typos.length*2),
    typos.map(t=>t.value+' (resolves)'),
    'Monitor or defensively register active lookalike domains and report phishing clones.','');
  const total=cats.reduce((a,x)=>a+x.score,0),max=cats.length*5||1;
  const overall=Math.round(100*total/max);const level=overall>=70?'CRITICAL':overall>=50?'HIGH':overall>=30?'ELEVATED':overall>=12?'GUARDED':'LOW';
  cats.sort((a,b)=>b.score-a.score);
  return{cats,overall,level,empty:!cats.length}}

function patternMap(c){const groupBy=(arr,fn)=>{const m={};arr.forEach(x=>{const k=fn(x);if(!k)return;(m[k]=m[k]||[]).push(x)});return Object.entries(m).filter(([k,v])=>v.length>1)};
  const domains=c.entities.filter(e=>e.type==='domain');const hosts=c.entities.filter(e=>e.type==='host');
  const out={clusters:[]};
  const mail=groupBy(domains,d=>d.data&&d.data.mail);mail.forEach(([k,v])=>out.clusters.push({kind:'Shared mail provider',key:k,members:v.map(x=>x.value)}));
  const dns=groupBy(domains,d=>d.data&&d.data.dnsHost);dns.forEach(([k,v])=>out.clusters.push({kind:'Shared DNS host',key:k,members:v.map(x=>x.value)}));
  const reg=groupBy(domains,d=>d.data&&d.data.full&&d.data.full.rdap&&d.data.full.rdap.registrar);reg.forEach(([k,v])=>out.clusters.push({kind:'Same registrar',key:k,members:v.map(x=>x.value)}));
  const asn=groupBy(hosts,h=>h.data&&h.data.asn&&h.data.asn.asn&&('AS'+h.data.asn.asn+' '+(h.data.asn.name||'')));asn.forEach(([k,v])=>out.clusters.push({kind:'Same ASN',key:k,members:v.map(x=>x.value)}));
  const subnet=groupBy(hosts,h=>h.value.split('.').slice(0,3).join('.')+'.0/24');subnet.forEach(([k,v])=>out.clusters.push({kind:'Same /24 subnet',key:k,members:v.map(x=>x.value)}));
  const country=groupBy(hosts,h=>h.data&&h.data.geo&&h.data.geo.country);country.forEach(([k,v])=>out.clusters.push({kind:'Same country',key:k,members:v.map(x=>x.value)}));
  /* timeline density */
  const months={};c.events.forEach(e=>{const m=String(e.date).slice(0,7);if(/^\d{4}-\d{2}$/.test(m))months[m]=(months[m]||0)+1});
  out.timeline=Object.entries(months).sort();
  /* graph structure */
  const ids=c.entities.map(e=>e.id),idset=new Set(ids),adj={};ids.forEach(i=>adj[i]=[]);
  c.links.forEach(l=>{if(idset.has(l.a)&&idset.has(l.b)){adj[l.a].push(l.b);adj[l.b].push(l.a)}});
  const seen={},comps=[];ids.forEach(i=>{if(seen[i])return;const st=[i],comp=[];seen[i]=1;while(st.length){const n=st.pop();comp.push(n);adj[n].forEach(m=>{if(!seen[m]){seen[m]=1;st.push(m)}})}comps.push(comp)});
  out.components=comps.length;out.largest=Math.max(0,...comps.map(x=>x.length));
  const deg=ids.map(i=>({id:i,d:adj[i].length})).sort((a,b)=>b.d-a.d).slice(0,5);
  out.hubs=deg.filter(x=>x.d>1).map(x=>{const e=c.entities.find(y=>y.id===x.id);return e?{v:e.value,t:e.type,d:x.d}:null}).filter(Boolean);
  out.empty=!out.clusters.length&&!out.timeline.length&&!out.hubs.length;
  return out}

function vThreatMap(P){const c=cur();const m=exposureMap(c);P.innerHTML='';const el=document.createElement('div');el.className='card hot mt';
  if(m.empty){el.innerHTML='<div class="h2" style="margin-top:0">Exposure Map</div><p class="small muted">Run some recon and forensics first — the map scores what you have gathered: email spoofing posture, exposed assets, leaks, location leakage and lookalikes, with fixes for each.</p>';P.appendChild(el);scrollP(P);return}
  const col=['#5a4b4b','#7CFC9A','#9cff57','#ffb020','#ff6b3c','#ff2233'];
  el.innerHTML=`<div class="row between"><div class="h2" style="margin:0">Exposure Map</div><span class="tag" style="border-color:${m.overall>=50?'#ff2233':'#ffb020'};color:${m.overall>=50?'#ff2233':'#ffb020'}">${m.level} · ${m.overall}</span></div>
   <p class="tiny muted mt">Defensive posture of the assets in this case. Each item is something to harden, not a way in.</p>
   ${m.cats.map(cat=>`<div class="cat"><div class="row between"><b class="wht">${esc(cat.name)}</b><span class="tag" style="border-color:${col[cat.score]};color:${col[cat.score]}">${cat.level}</span></div>
     <div class="bar mt"><i style="width:${cat.score*20}%"></i></div>
     ${cat.items.length?`<div class="tiny mt" style="color:#d8c8c8">${cat.items.slice(0,8).map(esc).join('<br>')}${cat.items.length>8?`<br><span class="muted">+${cat.items.length-8} more</span>`:''}</div>`:''}
     <div class="tiny mt" style="color:#8fd0a0">▸ Fix: ${esc(cat.fix)}</div></div>`).join('')}
   <div class="mt"><button class="btn sm" id="tm-report">Add to PDF report</button></div>`;
  P.appendChild(el);scrollP(P);
  $('#tm-report',P)&&($('#tm-report',P).onclick=()=>{c._exposure=m;save();buildReport(c)})}

function vPatternMap(P){const c=cur();const m=patternMap(c);P.innerHTML='';const el=document.createElement('div');el.className='card hot mt';
  if(m.empty){el.innerHTML='<div class="h2" style="margin-top:0">Pattern Map</div><p class="small muted">Add a few domains and IPs, run recon, and this finds what they share — same hosting, ASN, subnet, registrar or mail provider — plus timeline peaks and the most-connected nodes.</p>';P.appendChild(el);scrollP(P);return}
  el.innerHTML=`<div class="h2" style="margin-top:0">Pattern Map</div>
   ${m.clusters.length?`<div class="tiny muted">Shared-infrastructure correlations:</div>${m.clusters.map(cl=>`<div class="cat"><b class="red tiny">${esc(cl.kind)}</b><div class="tiny" style="color:#cfc">${esc(cl.key)}</div><div class="tiny mt" style="color:#d8c8c8">${cl.members.map(esc).join(' · ')}</div></div>`).join('')}`:'<p class="tiny muted">No shared infrastructure found yet.</p>'}
   ${m.hubs.length?`<div class="h2">Most-connected nodes</div>${m.hubs.map(h=>`<div class="tiny">${esc(h.v)} <span class="muted">(${h.t}, ${h.d} links)</span></div>`).join('')}`:''}
   <div class="h2">Graph structure</div><p class="tiny muted">${m.components} cluster(s), largest has ${m.largest} nodes.</p>
   ${m.timeline.length?`<div class="h2">Activity by month</div><div class="tiny mono">${m.timeline.map(([mo,n])=>esc(mo)+'  '+'█'.repeat(Math.min(24,n))+' '+n).join('<br>')}</div>`:''}`;
  P.appendChild(el);scrollP(P)}
