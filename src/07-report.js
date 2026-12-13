/* ================= report ================= */
function buildReport(c){const S2=S;const by={};c.entities.forEach(e=>by[e.type]=(by[e.type]||0)+[e].length);
  const domains=ents('domain'),hosts=ents('host'),subs=ents('subdomain'),emails=ents('email'),phones=ents('phone'),imgs=ents('image'),places=ents('place'),findings=ents('finding'),urls=ents('url');
  const ev=[...c.events].sort((a,b)=>String(a.date).localeCompare(String(b.date)));
  const weak=domains.filter(d=>d.data&&d.data.postureScore>=3);
  const gpsImgs=imgs.filter(i=>i.data&&i.data.gps);
  const analyst=S2.settings.analyst||'Dark Raptor';const date=fmtDT(now());
  const row=(a,b)=>`<tr><td class="mono">${esc(a)}</td><td>${esc(b)}</td></tr>`;
  const sec=(t,inner)=>inner?`<h2>${t}</h2>${inner}`:'';
  const postureColor=s=>['#1a7f37','#5a9e00','#b58900','#d08700','#d08700','#c4001a'][s]||'#666';
  let html=`<div class="pg cover"><span class="cls">CONFIDENTIAL</span><h1>${esc(c.name)}</h1><div class="sub">OSINT & INFRASTRUCTURE ASSESSMENT · DARK RAPTOR</div>
    <table style="margin-top:28px;color:#eee"><tr><td style="border-color:#333;width:40%">Analyst</td><td style="border-color:#333">${esc(analyst)}</td></tr><tr><td style="border-color:#333">Generated</td><td style="border-color:#333">${esc(date)}</td></tr><tr><td style="border-color:#333">Case opened</td><td style="border-color:#333">${esc(fmtD(c.created))}</td></tr><tr><td style="border-color:#333">Entities / links</td><td style="border-color:#333">${c.entities.length} / ${c.links.length}</td></tr></table>
    <p class="small" style="color:#aaa;margin-top:30px">Compiled from open, keyless public sources (DNS, certificate transparency, RDAP, web archive) and on-device file metadata analysis. For authorised assessment only.</p></div>`;

  /* summary */
  const bullets=[];
  if(domains.length)bullets.push(`${domains.length} domain(s) assessed; ${weak.length} with weak email-spoofing posture.`);
  if(subs.length)bullets.push(`${subs.length} subdomain(s) discovered via certificate transparency.`);
  if(gpsImgs.length)bullets.push(`${gpsImgs.length} image(s) carry GPS coordinates.`);
  if(emails.length)bullets.push(`${emails.length} email address(es) recorded.`);
  if(findings.length)bullets.push(`${findings.length} finding(s) logged.`);
  html+=`<div class="pg">${sec('Executive Summary',`<ul>${bullets.map(b=>`<li>${esc(b)}</li>`).join('')||'<li>No findings recorded yet.</li>'}</ul>`)}`;

  /* email security table */
  if(domains.length){const rows=domains.map(d=>{const f=d.data&&d.data.full;const p=d.data&&d.data.postureScore;return`<tr><td class="mono">${esc(d.value)}</td><td>${esc((d.data&&d.data.mail)||'—')}</td><td>${f?(f.spf?'yes':'<b style="color:#c4001a">no</b>'):'?'}</td><td>${f?(f.dmarcPolicy?'p='+f.dmarcPolicy:'<b style="color:#c4001a">none</b>'):'?'}</td><td>${f?(f.dkim.length?'yes':'no'):'?'}</td><td><span class="pill" style="background:${postureColor(p)}">${esc((d.data&&d.data.posture)||'—')}</span></td></tr>`}).join('');
    html+=sec('Domain & Email-Spoofing Posture',`<table><tr><th>Domain</th><th>Mail</th><th>SPF</th><th>DMARC</th><th>DKIM</th><th>Posture</th></tr>${rows}</table>`);
    weak.forEach(d=>{const w=d.data.full&&d.data.full.postureWhy||[];if(w.length)html+=`<h3>${esc(d.value)} — recommended hardening</h3><ul>${w.map(x=>`<li>${esc(x)}</li>`).join('')}</ul>`})}

  if(subs.length)html+=sec(`Subdomains (${subs.length})`,`<p class="mono small">${subs.map(s=>esc(s.value)).join(' · ')}</p>`);
  if(hosts.length)html+=sec('Hosts / IPs',`<table><tr><th>IP</th><th>Org / network</th><th>Country</th></tr>${hosts.map(h=>`<tr><td class="mono">${esc(h.value)}</td><td>${esc((h.data&&h.data.net&&(h.data.net.org||h.data.net.name))||'')}</td><td>${esc((h.data&&h.data.net&&h.data.net.country)||'')}</td></tr>`).join('')}</table>`);
  html+=`</div>`;

  /* identifiers */
  if(emails.length||phones.length||urls.length){html+=`<div class="pg">`;
    if(emails.length)html+=sec('Email Addresses',`<table><tr><th>Email</th><th>Source</th><th>Gravatar</th></tr>${emails.map(e=>`<tr><td class="mono">${esc(e.value)}</td><td>${esc(e.source)}</td><td>${e.data&&e.data.gravatar?'yes':'—'}</td></tr>`).join('')}</table>`);
    if(phones.length)html+=sec('Phone Numbers',`<table><tr><th>Number</th><th>Country</th><th>Carrier / type</th></tr>${phones.map(p=>`<tr><td class="mono">${esc(p.value)}</td><td>${esc((p.data&&p.data.country)||'')}</td><td>${esc([(p.data&&p.data.carrier),(p.data&&p.data.type),(p.data&&p.data.region)].filter(Boolean).join(' · '))}</td></tr>`).join('')}</table>`);
    if(urls.length)html+=sec('URLs / Pages',`<p class="mono small">${urls.map(u=>esc(u.value)).join('<br>')}</p>`);
    html+=`</div>`}

  /* images */
  if(imgs.length){html+=`<div class="pg">${sec('Image Forensics',`<table><tr><th>File</th><th>Device</th><th>Taken</th><th>GPS</th><th>Manip.</th></tr>${imgs.map(i=>{const d=i.data||{};return`<tr><td>${esc(i.value)}</td><td>${esc([d.make,d.model].filter(Boolean).join(' ')||'—')}</td><td>${esc(d.taken||'—')}</td><td>${d.gps?esc(d.gps.lat+', '+d.gps.lon):'—'}</td><td>${d.manScore!=null?d.manScore:'—'}</td></tr>`}).join('')}</table>`)}`;
    const gi=imgs.filter(i=>i.data&&i.data.thumb).slice(0,8);if(gi.length)html+=`<div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:8px">${gi.map(i=>`<img src="${i.data.thumb}" style="width:120px;border:1px solid #ccc">`).join('')}</div>`;
    html+=`</div>`}

  /* timeline + findings + graph */
  html+=`<div class="pg">`;
  if(ev.length)html+=sec('Timeline',`<table><tr><th>Date</th><th>Event</th><th>Source</th></tr>${ev.map(e=>`<tr><td class="mono">${esc(fmtD(e.date))}</td><td>${esc(e.title)}${e.detail?' — '+esc(e.detail):''}</td><td>${esc(e.src)}</td></tr>`).join('')}</table>`);
  if(findings.length)html+=sec('Findings & Notes',`<ul>${findings.map(f=>`<li>${esc(f.value)}${f.notes?` <span class="mono small">(${esc(f.notes)})</span>`:''}</li>`).join('')}</ul>`);
  const exp=c._exposure||(typeof exposureMap==='function'?exposureMap(c):null);
  if(exp&&!exp.empty)html+=sec('Exposure Map',`<p class="small">Overall exposure: <span class="pill" style="background:${exp.overall>=50?'#c4001a':'#b58900'}">${esc(exp.level)} (${exp.overall})</span></p><table><tr><th>Category</th><th>Level</th><th>Recommended fix</th></tr>${exp.cats.map(cat=>`<tr><td>${esc(cat.name)}</td><td>${esc(cat.level)}</td><td>${esc(cat.fix)}</td></tr>`).join('')}</table>`);
  const graphImg=window._graphPNG&&window._graphPNG();if(graphImg)html+=sec('Link Graph',`<img src="${graphImg}" style="width:100%;border:1px solid #ccc">`);
  html+=`<h2>Methodology & Sources</h2><p class="small">Data gathered on-device via DNS-over-HTTPS (Cloudflare/Google), certificate transparency (crt.sh), RDAP (rdap.org), the Wayback Machine (archive.org) and HaveIBeenPwned k-anonymity password ranges. Image metadata parsed locally; no file left the device. Absence of evidence is not evidence of absence — metadata can be stripped or forged.</p>`;
  html+=`<p class="small" style="margin-top:14px;color:#888">Generated by Dark Raptor · ${esc(date)} · Authorised assessment use only.</p></div>`;

  let pr=$('#print');if(!pr){pr=document.createElement('div');pr.id='print';document.body.appendChild(pr)}pr.innerHTML=`<div class="rp">${html}</div>`;
  const back=document.createElement('div');back.className='rp-wrap';back.innerHTML=`<div class="rp">${html}</div>`;
  const bar=document.createElement('div');bar.className='rp-bar';bar.innerHTML=`<button class="btn" id="rp-close">CLOSE</button><button class="btn" id="rp-manual">MANUAL</button><button class="btn pri grow" id="rp-print">SAVE AS PDF / PRINT</button>`;
  document.body.appendChild(back);document.body.appendChild(bar);document.body.style.overflow='hidden';
  const close=()=>{back.remove();bar.remove();document.body.style.overflow=''};
  $('#rp-close',bar).onclick=close;$('#rp-print',bar).onclick=()=>{window.print()};$('#rp-manual',bar).onclick=()=>{close();openManual()}}

/* ================= in-app user manual ================= */
const MANUAL=[
 ['What Dark Raptor is','<p>A private OSINT and personal-security app that runs entirely on your device, behind a password, with no server and no account. Your work stays encrypted on your phone.</p><p>It investigates infrastructure and files you are allowed to assess, audits and cleans up your own exposure, and keeps findings in encrypted cases with a one-tap PDF report. It does not profile other people.</p>'],
 ['Install & update','<p>It installs to your home screen. On Android/Pixel: open in Chrome, menu, Add to Home screen. On iPhone: Safari, Share, Add to Home Screen. On desktop: the install icon in the address bar.</p><p><b>Updating:</b> never reinstall. Open the app, close it fully, open once more. The second open loads the update; your data is untouched. After the first load it works offline.</p>'],
 ['Your vault & security','<p>On first run you set a password. It becomes an AES-256-GCM key (PBKDF2, 600k rounds) that encrypts everything on-device. Without it, your data is unreadable bytes.</p><p>The password protects your data, not entry to the app: a new device just starts an empty vault. There is no recovery, so choose a strong passphrase. Settings adds auto-lock, self-destruct after 10 wrong tries, and wipe. Keep your phone lock on too.</p>'],
 ['The six tabs','<ul><li><b>Graph</b> — your findings as a connected map.</li><li><b>Recon</b> — domain, IP and email infrastructure.</li><li><b>Forensics</b> — photo and document analysis.</li><li><b>Tools</b> — on-device utilities.</li><li><b>Shield</b> — audit your own exposure.</li><li><b>Toolkit</b> — vetted external tools plus your own saved links.</li></ul><p>Case switching, backup and Settings sit behind the case name at the top; the lock icon locks the app.</p>'],
 ['Graph','<p>Add entities as nodes; related ones join by lines. Tap a node to run a transform, set it as subject, tag or delete it. Transforms spider out new nodes (a domain pulls subdomains and hosts). Drag, pinch to zoom, FIT or RE-LAYOUT to tidy, PNG to export.</p>'],
 ['Recon','<p>Enter a domain, email or IP and RUN. Domains return DNS, mail-spoofing posture (SPF/DKIM/DMARC/MTA-STS), certificate-log subdomains, WHOIS dates, DNSSEC, takeover and typosquat checks. IPs return network, ASN and location. The breach check tests a password via k-anonymity. The dork builder makes attack-surface searches. Use it only on assets you are authorised to test.</p>'],
 ['Forensics','<p>Load a photo or document; it stays on-device. Images: EXIF/GPS with a map, AI-generation and C2PA detection, ELA, noise, LSB and clone detection, embedded-thumbnail comparison, appended-data detection, perceptual hash and reverse-image launchers. PDF/Office: author, editor, software, dates, a secret scan, hashes and strings. Read the signals together; each is a hint, not proof. Convert HEIC to JPEG first.</p>'],
 ['Tools','<p>QR Generator, Email Headers, Hash Toolkit, Decoder Bench, IOC Extractor and Export, Phone Analyzer, MAC/IP Finder, Wallet Check, Chronolocation, Metadata Stripper, Passphrase Generator, Search, Timeline and Report. All run on your phone. For QR, download the PNG for the cleanest scan.</p>'],
 ['Shield','<p>Your self-audit. My Footprint builds discovery searches, data-broker opt-outs with a tracker, and a lock-down checklist. My Accounts checks your handle across platforms and your email exposure. Social Self-Check reads your bio and posting pattern. Threat Map and Pattern Map summarise your gathered assets. All of it works on your own identity.</p>'],
 ['Toolkit','<p>A directory of vetted public tools by job: exposure, privacy, infrastructure, malware, business, blockchain, verification, maps, transport, archives. Your own saved links sit at the top via Add a link, stored in the vault. People-search, facial recognition, photo-geolocation and leaked ID/SIM services are left out on purpose.</p>'],
 ['Cases, backup & report','<p>Keep a case per job, each encrypted in the same vault. Back up the whole vault as an encrypted .drvault file and restore it anywhere. Export IOCs as CSV, MISP or STIX. The Report builds a PDF dossier; use your browser Save as PDF to keep it.</p>'],
 ['Limits & responsible use','<p>A browser has no raw network access (no port scanning) and cannot read other sites directly (CORS), so lookups use open, keyless sources only. That is the trade for a private, serverless app. Dark Raptor is for assets you own or are authorised to assess and for auditing your own exposure. Do not point it at anyone without consent or a lawful mandate. How you use it is your responsibility.</p>']
];
function openManual(){const html=`<div class="rp"><div class="pg cover"><span class="cls">MANUAL</span><h1>Dark Raptor</h1><div class="sub">USER MANUAL</div></div><div class="pg">${MANUAL.map(s=>`<h2>${s[0]}</h2>${s[1]}`).join('')}<p class="small" style="margin-top:14px;color:#888">Dark Raptor · on-device OSINT & privacy · authorised and self-audit use only.</p></div></div>`;
  let pr=$('#print');if(!pr){pr=document.createElement('div');pr.id='print';document.body.appendChild(pr)}pr.innerHTML=html;
  const back=document.createElement('div');back.className='rp-wrap';back.innerHTML=html;
  const bar=document.createElement('div');bar.className='rp-bar';bar.innerHTML=`<button class="btn grow" id="mn-close">CLOSE</button><button class="btn pri grow" id="mn-print">SAVE AS PDF / PRINT</button>`;
  document.body.appendChild(back);document.body.appendChild(bar);document.body.style.overflow='hidden';
  const close=()=>{back.remove();bar.remove();document.body.style.overflow=''};
  $('#mn-close',bar).onclick=close;$('#mn-print',bar).onclick=()=>window.print();}

/* graph snapshot for report (if graph was opened) */
window._graphPNG=function(){const c=cur();if(!c||!c.view||!c.view.pos||!c.entities.length)return null;
  try{const pos=c.view.pos;const N=c.entities.filter(e=>pos[e.id]);if(!N.length)return null;
    let x0=1e9,y0=1e9,x1=-1e9,y1=-1e9;N.forEach(e=>{const p=pos[e.id];x0=Math.min(x0,p.x);y0=Math.min(y0,p.y);x1=Math.max(x1,p.x);y1=Math.max(y1,p.y)});
    const pad=40,W=900,H=560;const bw=(x1-x0)||1,bh=(y1-y0)||1;const z=Math.min((W-pad*2)/bw,(H-pad*2)/bh);const ox=pad-x0*z+(W-pad*2-bw*z)/2,oy=pad-y0*z+(H-pad*2-bh*z)/2;
    const cv=document.createElement('canvas');cv.width=W;cv.height=H;const x=cv.getContext('2d');x.fillStyle='#0a0505';x.fillRect(0,0,W,H);
    const S=e=>({x:pos[e.id].x*z+ox,y:pos[e.id].y*z+oy});const set=new Set(N.map(e=>e.id));
    x.strokeStyle='rgba(255,40,60,.35)';c.links.forEach(l=>{if(!set.has(l.a)||!set.has(l.b))return;const a=S({id:l.a}),b=S({id:l.b});x.beginPath();x.moveTo(a.x,a.y);x.lineTo(b.x,b.y);x.stroke()});
    N.forEach(e=>{const p=S(e),t=TYPES[e.type];x.beginPath();x.arc(p.x,p.y,8,0,7);x.fillStyle=t.c;x.fill();x.fillStyle='#000';x.font='9px monospace';x.textAlign='center';x.fillText(t.i,p.x,p.y+3);x.fillStyle='#eee';x.font='9px monospace';x.fillText((e.value||'').slice(0,20),p.x,p.y+18)});
    return cv.toDataURL('image/png')}catch(e){return null}};

/* ================= boot / shell ================= */
function shell(){document.getElementById('app').innerHTML=`
  <div id="hdr"><div class="brand glitch"><svg viewBox="0 0 120 120"><path d="M30 86 C46 66 58 44 62 22 L67 24 C64 48 52 72 36 90 Z" fill="#ff2233"/><path d="M46 92 C62 72 72 50 76 28 L81 30 C78 54 68 78 52 96 Z" fill="#ff2233" opacity=".8"/></svg>RAPTOR</div>
    <button class="casebtn" id="casebtn"><span class="tiny">CASE</span><b id="casebadge"></b></button>
    <button class="ibtn" id="locknow" title="Lock"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="10" width="16" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg></button></div>
  <div id="view"></div>
  <div id="nav">
    <button data-v="graph" class="on"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="5" cy="6" r="2.5"/><circle cx="19" cy="7" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M7 7l3 9M17 8l-4 8"/></svg>GRAPH</button>
    <button data-v="recon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4-4"/></svg>RECON</button>
    <button data-v="forensic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="9" cy="11" r="2.5"/><path d="M3 17l5-4 4 3 3-2 6 4"/></svg>FORENSICS</button>
    <button data-v="tools"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M14 7a3 3 0 0 1-4 4L5 16l3 3 5-5a3 3 0 0 1 4-4l2-2-3-3z"/></svg>TOOLS</button>
    <button data-v="shield"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 3l8 3v5c0 5-3.5 8-8 10-4.5-2-8-5-8-10V6z"/></svg>SHIELD</button>
    <button data-v="toolkit"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="7" width="18" height="13" rx="2"/><path d="M8 7V5a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>TOOLKIT</button>
  </div>`;
  $('#nav').addEventListener('click',e=>{const b=e.target.closest('button[data-v]');if(b)nav(b.dataset.v)});
  $('#casebtn').onclick=()=>caseMenu();
  $('#locknow').onclick=async()=>{await flush();RX.lock()};
  /* auto-lock */
  let bgAt=0;document.addEventListener('visibilitychange',()=>{const mins=S.settings.autolock;if(document.hidden){bgAt=Date.now();flush()}else if(bgAt&&mins>=0){if(Date.now()-bgAt>=mins*60000){RX.lock()}bgAt=0}});
}
function emptyCase(){return`<div class="empty"><b>NO ACTIVE CASE</b><button class="btn pri mt" onclick="window._newCase()">+ CREATE CASE</button></div>`}
window._newCase=async()=>{const n=await ask('New case','Name','Case 1');newCase(n||'Case 1');render()};

/* go */
if(!S.cases.length)newCase('Case 1');
if(!S.active||!cur())S.active=S.cases[0].id;
shell();nav('graph');
addEventListener('resize',()=>{if(VIEW==='graph'&&window._graphRefresh)window._graphRefresh()});
console.log('[Dark Raptor] online ·',S.cases.length,'case(s)');
})();
