(()=>{'use strict';
/* ================= DARK RAPTOR :: core =================
   Scope: infrastructure + file/metadata link analysis.
   No automated person-pivot transforms. Everything on-device.      */
const RX=window.RX;
let S=(window.RAPTOR_BOOT||{}).state; delete window.RAPTOR_BOOT;
if(!S||!RX){document.body.innerHTML='<p style="padding:30px;color:#f2e6e6;font-family:monospace">Boot error. Reload the app.</p>';return}
S.settings=Object.assign({autolock:30,idle:10,sd:false,defaultCC:'92',engine:'google',analyst:''},S.settings||{});
S.cases=S.cases||[];S.active=S.active||null;S.customLinks=S.customLinks||[];
for(const c of S.cases){c.entities=c.entities||[];c.links=c.links||[];c.events=c.events||[];c.log=c.log||[];c.view=c.view||{}}

const $=(s,r=document)=>r.querySelector(s), $$=(s,r=document)=>[...r.querySelectorAll(s)];
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const uid=()=>Date.now().toString(36)+Math.random().toString(36).slice(2,8);
const now=()=>new Date().toISOString();
const clamp=(v,a,b)=>Math.max(a,Math.min(b,v));
const hashStr=s=>{let h=5381;for(let i=0;i<s.length;i++)h=((h<<5)+h+s.charCodeAt(i))|0;return(h>>>0).toString(36)};
const enc=new TextEncoder();
const hex=buf=>[...new Uint8Array(buf)].map(b=>b.toString(16).padStart(2,'0')).join('');
const sha=async(alg,data)=>hex(await crypto.subtle.digest(alg,typeof data==='string'?enc.encode(data):data));
const E=encodeURIComponent;
const fmtDT=iso=>{if(!iso)return'';const d=new Date(iso);if(isNaN(d))return String(iso);const p=n=>String(n).padStart(2,'0');return`${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`};
const fmtD=iso=>fmtDT(iso).slice(0,10);
const openURL=u=>{const w=window.open(u,'_blank','noopener,noreferrer');if(!w)location.href=u};
const copy=async t=>{try{await navigator.clipboard.writeText(t);toast('Copied')}catch(e){const ta=document.createElement('textarea');ta.value=t;ta.style.position='fixed';ta.style.opacity='0';document.body.appendChild(ta);ta.select();try{document.execCommand('copy');toast('Copied')}catch(_){toast('Copy failed','bad')}ta.remove()}};
const download=(name,data,type='application/octet-stream')=>{const b=data instanceof Blob?data:new Blob([data],{type});const a=document.createElement('a');a.href=URL.createObjectURL(b);a.download=name;document.body.appendChild(a);a.click();setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove()},5000)};
function fetchX(url,opt={},ms=14000){const ac=new AbortController();const t=setTimeout(()=>ac.abort(),ms);
  return fetch(url,Object.assign({signal:ac.signal,referrerPolicy:'no-referrer',credentials:'omit',cache:'no-store'},opt)).finally(()=>clearTimeout(t))}
const errMsg=e=>e&&e.name==='AbortError'?'timed out':(e&&/Failed to fetch|NetworkError|load failed/i.test(e.message||''))?'blocked by site (CORS) or offline':String(e&&e.message||e);
const sleep=ms=>new Promise(r=>setTimeout(r,ms));

/* ---------- persistence ---------- */
let saveT=0;
const save=()=>{clearTimeout(saveT);saveT=setTimeout(()=>RX.saveState(S).catch(e=>toast('Save failed: '+e.message,'bad')),300)};
const flush=async()=>{clearTimeout(saveT);try{await RX.saveState(S)}catch(e){}};
addEventListener('pagehide',()=>{RX.saveState(S).catch(()=>{})});
addEventListener('visibilitychange',()=>{if(document.hidden)flush()});

/* ---------- toast / modal ---------- */
function toast(m,kind='',ms=2800){let w=$('#toasts');if(!w){w=document.createElement('div');w.id='toasts';document.body.appendChild(w)}
  const t=document.createElement('div');t.className='toast '+kind;t.textContent=m;w.appendChild(t);setTimeout(()=>{t.style.opacity='0';setTimeout(()=>t.remove(),250)},ms)}
function modal({title='',body='',buttons=[{t:'Close',v:null}],onOpen}={}){return new Promise(res=>{
  const bk=document.createElement('div');bk.className='mback';
  bk.innerHTML=`<div class="modal" role="dialog" aria-modal="true"><h3>${esc(title)}</h3><div class="mbody">${body}</div><div class="mbtns">${buttons.map((b,i)=>`<button class="btn ${b.cls||''}" data-i="${i}">${esc(b.t)}</button>`).join('')}</div></div>`;
  const close=v=>{const data={};$$('[name]',bk).forEach(el=>{data[el.name]=el.type==='checkbox'?el.checked:el.value});bk.remove();res({v,data})};
  bk.addEventListener('click',e=>{if(e.target===bk)close(null);const b=e.target.closest('.mbtns [data-i]');if(b)close(buttons[+b.dataset.i].v)});
  bk.addEventListener('keydown',e=>{if(e.key==='Enter'&&e.target.tagName==='INPUT'){e.preventDefault();const i=buttons.findIndex(b=>/pri/.test(b.cls||''));if(i>=0)close(buttons[i].v)}if(e.key==='Escape')close(null)});
  document.body.appendChild(bk);const f=$('input,select,textarea',bk);if(f)setTimeout(()=>f.focus(),60);if(onOpen)onOpen(bk,close)})}
async function ask(title,label,def='',type='text',ph=''){const r=await modal({title,body:`<label class="lb">${esc(label)}</label><input class="in" name="x" type="${type}" value="${esc(def)}" placeholder="${esc(ph)}" autocomplete="off" spellcheck="false" autocapitalize="off">`,buttons:[{t:'Cancel',v:false},{t:'OK',v:true,cls:'pri'}]});return r.v?r.data.x.trim():null}
async function confirmBox(title,msg,danger){const r=await modal({title,body:`<p class="small">${msg}</p>`,buttons:[{t:'Cancel',v:false},{t:danger?'Confirm':'OK',v:true,cls:danger?'pri bad':'pri'}]});return!!r.v}

/* ---------- entities ---------- */
const TYPES={
  domain:{c:'#9d8cff',l:'Domain',i:'◈'},host:{c:'#4dd0e1',l:'Host / IP',i:'▣'},subdomain:{c:'#7c6cff',l:'Subdomain',i:'◇'},
  url:{c:'#ff4fd8',l:'URL / Page',i:'∞'},email:{c:'#ffd23f',l:'Email',i:'@'},phone:{c:'#22e3ff',l:'Phone',i:'☏'},
  image:{c:'#9cff57',l:'Image',i:'▤'},place:{c:'#f5f5f5',l:'Place',i:'⌖'},finding:{c:'#ff8a3c',l:'Finding',i:'!'},
  dns:{c:'#8aa0ff',l:'DNS Record',i:'↳'},cert:{c:'#c0a060',l:'Certificate',i:'✶'},note:{c:'#a89494',l:'Note',i:'•'}};
function norm(type,v){v=String(v==null?'':v).trim();
  if(type==='email')v=v.toLowerCase();
  if(type==='domain'||type==='subdomain')v=v.toLowerCase().replace(/^https?:\/\//,'').replace(/[\/?#].*$/,'').replace(/^www\./,'').replace(/\.$/,'');
  if(type==='phone')v=v.replace(/[^\d+]/g,'');
  if(type==='url')v=v.replace(/\/+$/,'');
  if(type==='host')v=v.trim();
  return v}
function log(c,m,s){c.log.unshift({t:now(),m,s:s||''});if(c.log.length>800)c.log.length=800}
function addEntity(type,value,o={}){const c=cur();if(!c||!TYPES[type])return null;const v=norm(type,value);if(!v)return null;
  let e=c.entities.find(x=>x.type===type&&norm(type,x.value)===v);const isNew=!e;
  if(!e){e={id:uid(),type,value:['phone','email','domain','subdomain','url'].includes(type)?v:String(value).trim(),label:o.label||'',source:o.source||'manual',tags:o.tags||[],data:o.data||{},notes:o.notes||'',created:now()};
    c.entities.push(e);log(c,`+ ${TYPES[type].l}: ${e.value}`,o.source)}
  else{if(o.data)e.data=Object.assign(e.data||{},o.data);if(o.tags)e.tags=[...new Set([...(e.tags||[]),...o.tags])];if(o.label&&!e.label)e.label=o.label;if(o.notes&&!e.notes)e.notes=o.notes}
  if(o.from&&o.from!==e.id)link(o.from,e.id,o.rel||'');
  save();return isNew?e:(e._existing=true,e)}
function link(a,b,label=''){const c=cur();if(!c||a===b)return;if(c.links.some(l=>(l.a===a&&l.b===b)||(l.a===b&&l.b===a)))return;c.links.push({id:uid(),a,b,label});save()}
async function removeEntity(id){const c=cur();if(!c)return;const e=c.entities.find(x=>x.id===id);if(!e)return;
  if(e.type==='image'&&e.data&&e.data.fileId)await RX.delFile(e.data.fileId).catch(()=>{});
  c.entities=c.entities.filter(x=>x.id!==id);c.links=c.links.filter(l=>l.a!==id&&l.b!==id);delete(c.view||{})[id];log(c,`- ${TYPES[e.type].l}: ${e.value}`);save()}
function addEvent(date,title,detail='',src='manual',entity=null){const c=cur();if(!c||!date)return;const key=hashStr(date+title+(entity||''));if(c.events.some(x=>x.key===key))return;c.events.push({id:uid(),key,date,title,detail,src,entity});save()}
const cur=()=>S.cases.find(c=>c.id===S.active)||null;
const ents=(t,c=cur())=>c?c.entities.filter(e=>e.type===t):[];
function newCase(name){const c={id:uid(),name:name||'Untitled case',created:now(),entities:[],links:[],events:[],log:[],view:{}};S.cases.push(c);S.active=c.id;log(c,'Case created');save();return c}
/* ================= transforms (infrastructure + files) ================= */

/* ---------- DNS over HTTPS ---------- */
async function doh(name,type){
  let r;try{r=await fetchX(`https://cloudflare-dns.com/dns-query?name=${E(name)}&type=${type}`,{headers:{accept:'application/dns-json'}},10000)}
  catch(e){r=await fetchX(`https://dns.google/resolve?name=${E(name)}&type=${type}`,{headers:{accept:'application/dns-json'}},10000)}
  if(!r.ok)throw new Error('DNS HTTP '+r.status);const j=await r.json();
  return(j.Answer||[]).map(a=>({type:a.type,data:String(a.data).replace(/^"|"$/g,'').replace(/" "/g,'')}))}
const RRTYPE={1:'A',28:'AAAA',5:'CNAME',15:'MX',2:'NS',16:'TXT',6:'SOA',257:'CAA',33:'SRV',99:'SPF'};

const MXP=[[/google(mail)?\.com|googlemail|aspmx/i,'Google Workspace'],[/outlook\.com|protection\.outlook|office365|microsoft/i,'Microsoft 365'],[/zoho/i,'Zoho Mail'],[/protonmail|proton\.ch|protonmail\.ch/i,'Proton Mail'],[/yandex/i,'Yandex 360'],[/secureserver\.net/i,'GoDaddy'],[/mimecast/i,'Mimecast gateway'],[/pphosted|proofpoint/i,'Proofpoint gateway'],[/barracuda/i,'Barracuda'],[/mailgun/i,'Mailgun'],[/sendgrid/i,'SendGrid'],[/icloud|me\.com|mail\.me/i,'iCloud+'],[/titan\.email/i,'Titan Mail'],[/hostinger/i,'Hostinger'],[/messagelabs|symantec/i,'Broadcom/Symantec'],[/emailsrvr|rackspace/i,'Rackspace'],[/yahoodns|yahoo/i,'Yahoo'],[/cpanel|hostgator|bluehost|namecheap|privateemail/i,'Shared cPanel host']];
const NSP=[[/cloudflare/i,'Cloudflare'],[/awsdns/i,'AWS Route 53'],[/domaincontrol/i,'GoDaddy'],[/azure-dns/i,'Azure DNS'],[/googledomains|ns-cloud|google\.com/i,'Google Cloud DNS'],[/registrar-servers|namecheap/i,'Namecheap'],[/hostinger|dns-parking/i,'Hostinger'],[/nsone|ns1/i,'NS1'],[/digitalocean/i,'DigitalOcean'],[/vercel/i,'Vercel'],[/netlify/i,'Netlify'],[/wixdns/i,'Wix'],[/squarespace/i,'Squarespace'],[/bluehost/i,'Bluehost'],[/hostgator/i,'HostGator'],[/pknic/i,'PKNIC'],[/name\.com/i,'Name.com'],[/dnsmadeeasy/i,'DNS Made Easy']];
const TXTV=[[/^google-site-verification/i,'Google'],[/^MS=/i,'Microsoft 365'],[/^facebook-domain-verification/i,'Meta / Facebook'],[/^atlassian-domain-verification/i,'Atlassian'],[/^apple-domain-verification/i,'Apple'],[/^docusign/i,'DocuSign'],[/^adobe-idp-site-verification|^adobe-sign/i,'Adobe'],[/^stripe-verification/i,'Stripe'],[/^zoom/i,'Zoom'],[/^hubspot/i,'HubSpot'],[/^slack-domain-verification/i,'Slack'],[/^amazonses/i,'Amazon SES'],[/^mailchimp|^mc-/i,'Mailchimp'],[/^sendinblue|^brevo/i,'Brevo'],[/^dropbox-domain-verification/i,'Dropbox'],[/^zoho-verification/i,'Zoho'],[/^yandex-verification/i,'Yandex'],[/^cisco-ci-domain-verification/i,'Cisco Webex'],[/^notion/i,'Notion'],[/^openai-domain-verification/i,'OpenAI'],[/^canva-site-verification/i,'Canva'],[/^shopify/i,'Shopify'],[/^github-verification|_github-challenge/i,'GitHub'],[/^onetrust/i,'OneTrust'],[/^knowbe4/i,'KnowBe4 (phishing training)'],[/^klaviyo/i,'Klaviyo'],[/^ahrefs-site-verification/i,'Ahrefs'],[/^detectify/i,'Detectify'],[/^loaderio/i,'Loader.io'],[/^status-page-domain-verification/i,'Statuspage']];

async function domainIntel(d,onStep){
  const out={domain:d,errors:[],records:{}};
  const step=async(k,ty,fn)=>{try{out.records[ty]=await fn()}catch(e){out.errors.push(ty+': '+errMsg(e))}onStep&&onStep(k)};
  await Promise.all([
    step('a','A',()=>doh(d,'A')),step('aaaa','AAAA',()=>doh(d,'AAAA')),step('mx','MX',()=>doh(d,'MX')),
    step('ns','NS',()=>doh(d,'NS')),step('txt','TXT',()=>doh(d,'TXT')),step('soa','SOA',()=>doh(d,'SOA')),
    step('caa','CAA',()=>doh(d,'CAA')),step('dmarc','DMARC',()=>doh('_dmarc.'+d,'TXT'))
  ]);
  const get=t=>(out.records[t]||[]).map(x=>x.data);
  out.a=get('A');out.aaaa=get('AAAA');out.mx=get('MX').map(x=>x.replace(/^\d+\s+/,'').replace(/\.$/,''));out.ns=get('NS').map(x=>x.replace(/\.$/,''));
  out.txt=get('TXT');out.caa=get('CAA');out.soa=get('SOA')[0]||'';
  /* DKIM common selectors */
  out.dkim=[];const sels=['google','default','selector1','selector2','k1','k2','s1','s2','mail','dkim','zoho','mxvault','smtp','key1','dkim'];
  await Promise.all(sels.map(async s=>{try{const r=await doh(s+'._domainkey.'+d,'TXT');if(r.some(x=>/(^|;)\s*(v=DKIM1|k=|p=[A-Za-z0-9+/])/i.test(x.data)))out.dkim.push(s)}catch(_){}}));
  onStep&&onStep('dkim');
  const mxs=out.mx.join(' ');out.mailProvider=(MXP.find(p=>p[0].test(mxs))||[])[1]||(out.mx.length?'Self-hosted / other':'No MX — cannot receive mail');
  const nss=out.ns.join(' ');out.dnsHost=(NSP.find(p=>p[0].test(nss))||[])[1]||(out.ns.length?'Other / registrar DNS':'Unknown');
  out.spf=out.txt.find(t=>/^v=spf1/i.test(t))||'';
  out.saas=[...new Set(out.txt.map(t=>(TXTV.find(p=>p[0].test(t))||[])[1]).filter(Boolean))];
  out.dmarcRec=get('DMARC').find(t=>/^v=DMARC1/i.test(t))||'';
  out.dmarcPolicy=((out.dmarcRec.match(/[;\s]p=(\w+)/i)||[])[1]||'').toLowerCase();
  /* posture scoring (infrastructure hardening, not attack planning) */
  let risk=0;const why=[],good=[];
  if(!out.spf){risk+=2;why.push('No SPF record — mail can be forged')}
  else if(/\+all/.test(out.spf)){risk+=3;why.push('SPF +all — anyone may send as this domain')}
  else if(/\?all/.test(out.spf)){risk+=1;why.push('SPF ?all (neutral)')}
  else{good.push(/-all/.test(out.spf)?'SPF hardfail (-all)':'SPF present (~all)')}
  if(!out.dmarcRec){risk+=3;why.push('No DMARC — no spoofing enforcement')}
  else if(out.dmarcPolicy==='none'){risk+=2;why.push('DMARC p=none (monitor only)')}
  else if(out.dmarcPolicy==='quarantine'){good.push('DMARC quarantine')}
  else if(out.dmarcPolicy==='reject'){good.push('DMARC reject (strong)')}
  if(!out.dkim.length)why.push('No DKIM on common selectors (may use a custom one)');else good.push('DKIM selector(s): '+out.dkim.join(', '));
  if(!out.caa.length)why.push('No CAA — any CA may issue certificates');else good.push('CAA set');
  try{const ex=await mailSecExtra(d);out.mtasts=!!ex.mtasts;out.tlsrpt=!!ex.tlsrpt;out.bimi=!!ex.bimi;
    if(ex.mtasts)good.push('MTA-STS present');else why.push('No MTA-STS — SMTP can be downgraded to cleartext');
    if(ex.bimi)good.push('BIMI present');}catch(e){}
  onStep&&onStep('mailsec');
  out.postureScore=clamp(risk,0,5);out.postureLabel=['HARDENED','GOOD','FAIR','WEAK','WEAK','EXPOSED'][out.postureScore];out.postureWhy=why;out.postureGood=good;
  /* RDAP */
  try{const r=await fetchX(`https://rdap.org/domain/${E(d)}`,{},13000);if(r.ok){const j=await r.json();const ev={};(j.events||[]).forEach(e=>ev[e.eventAction]=e.eventDate);
    let regName='';try{const reg=(j.entities||[]).find(e=>(e.roles||[]).includes('registrar'));regName=reg.vcardArray[1].find(v=>v[0]==='fn')[3]}catch(_){}
    out.rdap={created:ev.registration,updated:ev['last changed'],expires:ev.expiration,registrar:regName,status:(j.status||[]).join(', ')}}else out.errors.push('rdap: HTTP '+r.status)}
  catch(e){out.errors.push('rdap: '+errMsg(e))}onStep&&onStep('rdap');
  return out}

/* ---------- certificate transparency -> subdomains ---------- */
async function certSubs(d,onStep){const out={domain:d,subs:[],certs:[],errors:[]};
  try{const r=await fetchX(`https://crt.sh/?q=${E('%.'+d)}&output=json`,{},28000);
    if(r.ok){const j=await r.json();const set=new Set();const certs=[];
      j.forEach(x=>{String(x.name_value||'').split('\n').forEach(n=>{n=n.trim().toLowerCase().replace(/^\*\./,'');if(n.endsWith(d)&&/^[a-z0-9.-]+$/.test(n))set.add(n)});
        certs.push({issuer:(x.issuer_name||'').replace(/.*O=/,'').split(',')[0],from:x.not_before,to:x.not_after,name:x.common_name})});
      out.subs=[...set].sort();out.certs=certs.slice(0,40)}
    else out.errors.push('crt.sh HTTP '+r.status)}
  catch(e){out.errors.push('crt.sh: '+errMsg(e))}onStep&&onStep();return out}

/* ---------- host / IP ---------- */
async function hostIntel(ip){const out={ip,errors:[]};
  try{const r=await fetchX(`https://rdap.org/ip/${E(ip)}`,{},12000);if(r.ok){const j=await r.json();out.net={name:j.name,handle:j.handle,country:j.country,type:j.type,
    range:(j.startAddress&&j.endAddress)?j.startAddress+' – '+j.endAddress:'',cidr:(j.cidr0_cidrs||[]).map(c=>c.v4prefix?c.v4prefix+'/'+c.length:c.v6prefix+'/'+c.length).join(', ')};
    const org=(j.entities||[]).find(e=>(e.roles||[]).includes('registrant')||(e.roles||[]).includes('administrative'));try{out.net.org=org.vcardArray[1].find(v=>v[0]==='fn')[3]}catch(_){}}else out.errors.push('rdap HTTP '+r.status)}
  catch(e){out.errors.push('rdap: '+errMsg(e))}
  try{const r=await fetchX(`https://dns.google/resolve?name=${E(ip.split('.').reverse().join('.')+'.in-addr.arpa')}&type=PTR`,{headers:{accept:'application/dns-json'}},9000);if(r.ok){const j=await r.json();out.ptr=(j.Answer||[]).map(a=>a.data.replace(/\.$/,''))}}catch(e){}
  return out}

/* ---------- breach check (k-anonymity, offline-safe) ---------- */
async function pwnedPassword(pw){const h=(await sha('SHA-1',pw)).toUpperCase();const r=await fetchX(`https://api.pwnedpasswords.com/range/${h.slice(0,5)}`,{headers:{'Add-Padding':'true'}});if(!r.ok)throw new Error('HTTP '+r.status);const t=await r.text();const suf=h.slice(5);const line=t.split('\n').find(l=>l.slice(0,35)===suf);return line?parseInt(line.split(':')[1],10):0}

/* ---------- gravatar (avatar presence for an email) ---------- */
function probeImage(url,ms=9000){return new Promise(res=>{const im=new Image();im.referrerPolicy='no-referrer';const t=setTimeout(()=>{res(false)},ms);im.onload=()=>{clearTimeout(t);res(im.naturalWidth>1)};im.onerror=()=>{clearTimeout(t);res(false)};im.src=url})}
async function emailFootprint(email){const out={email};const mdHex=await sha('SHA-256',email.trim().toLowerCase());
  const url=`https://gravatar.com/avatar/${mdHex}?d=404&s=256`;out.gravatar=await probeImage(url);out.gravatarImg=url;out.gravatarProfile=`https://gravatar.com/${mdHex}`;
  out.domain=email.split('@')[1]||'';return out}

/* ---------- Wayback / archive (a page or domain's history) ---------- */
async function wayback(url){const out={url,errors:[],caps:[]};
  try{const r=await fetchX(`https://archive.org/wayback/available?url=${E(url)}`,{},10000);const j=await r.json();out.closest=j.archived_snapshots&&j.archived_snapshots.closest}catch(e){out.errors.push('available: '+errMsg(e))}
  try{const r=await fetchX(`https://web.archive.org/cdx/search/cdx?url=${E(url)}&output=json&fl=timestamp,statuscode,original&collapse=timestamp:6&limit=400`,{},22000);
    if(r.ok){const j=await r.json();out.caps=j.slice(1).map(x=>({ts:x[0],st:x[1],url:x[2]}))}else out.errors.push('cdx: HTTP '+r.status)}
  catch(e){out.errors.push('cdx: '+errMsg(e))}return out}
const tsISO=ts=>ts?`${ts.slice(0,4)}-${ts.slice(4,6)}-${ts.slice(6,8)}`:'';

/* ---------- phone metadata (offline) ---------- */
const CC={1:['United States / Canada',[10]],7:['Russia / Kazakhstan',[10]],20:['Egypt',[10]],27:['South Africa',[9]],30:['Greece',[10]],31:['Netherlands',[9]],32:['Belgium',[8,9]],33:['France',[9]],34:['Spain',[9]],39:['Italy',[9,10]],40:['Romania',[9]],41:['Switzerland',[9]],43:['Austria',[10,11,12,13]],44:['United Kingdom',[10]],45:['Denmark',[8]],46:['Sweden',[7,8,9]],47:['Norway',[8]],48:['Poland',[9]],49:['Germany',[10,11]],52:['Mexico',[10]],55:['Brazil',[10,11]],60:['Malaysia',[9,10]],61:['Australia',[9]],62:['Indonesia',[9,10,11,12]],63:['Philippines',[10]],64:['New Zealand',[8,9,10]],65:['Singapore',[8]],66:['Thailand',[9]],81:['Japan',[10]],82:['South Korea',[9,10]],84:['Vietnam',[9,10]],86:['China',[11]],90:['Turkey',[10]],91:['India',[10]],92:['Pakistan',[10]],93:['Afghanistan',[9]],94:['Sri Lanka',[9]],95:['Myanmar',[8,9,10]],98:['Iran',[10]],212:['Morocco',[9]],213:['Algeria',[9]],234:['Nigeria',[10]],251:['Ethiopia',[9]],254:['Kenya',[9]],255:['Tanzania',[9]],351:['Portugal',[9]],352:['Luxembourg',[9]],353:['Ireland',[9]],358:['Finland',[9,10]],380:['Ukraine',[9]],420:['Czechia',[9]],421:['Slovakia',[9]],852:['Hong Kong',[8]],853:['Macau',[8]],855:['Cambodia',[8,9]],856:['Laos',[8,9,10]],880:['Bangladesh',[10]],960:['Maldives',[7]],961:['Lebanon',[7,8]],962:['Jordan',[9]],963:['Syria',[9]],964:['Iraq',[10]],965:['Kuwait',[8]],966:['Saudi Arabia',[9]],967:['Yemen',[9]],968:['Oman',[8]],970:['Palestine',[9]],971:['UAE',[9]],972:['Israel',[9]],973:['Bahrain',[8]],974:['Qatar',[8]],975:['Bhutan',[8]],976:['Mongolia',[8]],977:['Nepal',[10]],992:['Tajikistan',[9]],993:['Turkmenistan',[8]],994:['Azerbaijan',[9]],995:['Georgia',[9]],996:['Kyrgyzstan',[9]],998:['Uzbekistan',[9]]};
const PK_MOBILE=[[/^30\d/,'Jazz (Mobilink)'],[/^31[0-8]/,'Zong'],[/^32\d/,'Jazz (ex-Warid)'],[/^33[0-7]/,'Ufone'],[/^34\d/,'Telenor'],[/^355/,'SCOM / SCO'],[/^36[0-5]/,'Onic / Ufone block']];
const PK_AREA={51:'Islamabad / Rawalpindi',42:'Lahore',21:'Karachi',41:'Faisalabad',61:'Multan',91:'Peshawar',81:'Quetta',52:'Sialkot',55:'Gujranwala',62:'Bahawalpur',48:'Sargodha',22:'Hyderabad',53:'Gujrat',57:'Attock',68:'Rahim Yar Khan',71:'Sukkur',99:'Abbottabad',40:'Sahiwal',44:'Okara',47:'Jhang',49:'Kasur',56:'Sheikhupura',64:'Dera Ghazi Khan',66:'Muzaffargarh',86:'Gwadar',94:'Mardan',922:'Khairpur'};
function parsePhone(raw,defCC='92'){let s=String(raw).trim().replace(/[^\d+]/g,'');if(!s)return null;
  if(s.startsWith('00'))s='+'+s.slice(2);let cc,nsn;
  if(s.startsWith('+')){const d=s.slice(1);for(const L of[3,2,1]){const k=d.slice(0,L);if(CC[k]){cc=k;nsn=d.slice(L);break}}if(!cc)return{raw,valid:false,reason:'Unknown country code',variants:[]}}
  else if(s.startsWith('0')){cc=defCC;nsn=s.replace(/^0+/,'')}
  else{for(const L of[3,2,1]){const k=s.slice(0,L);if(CC[k]&&CC[k][1].includes(s.length-L)){cc=k;nsn=s.slice(L);break}}if(!cc){cc=defCC;nsn=s}}
  if(cc==='92'&&nsn.startsWith('0'))nsn=nsn.slice(1);
  const[country,lens]=CC[cc]||['Unknown',[]];const valid=lens.includes(nsn.length);
  const r={raw,cc,nsn,country,valid,e164:'+'+cc+nsn,type:'unknown',carrier:'',region:''};
  if(cc==='92'){if(/^3\d{9}$/.test(nsn)){r.type='mobile';const m=PK_MOBILE.find(p=>p[0].test(nsn));r.carrier=m?m[1]:'Unassigned / ported range';r.national='0'+nsn.slice(0,3)+'-'+nsn.slice(3)}
    else{r.type='landline';for(const L of[4,3,2]){const a=nsn.slice(0,L);if(PK_AREA[a]){r.region=PK_AREA[a];break}}r.national='0'+nsn}}
  else{r.national=nsn}
  r.intl='+'+cc+' '+nsn;r.variants=phoneVariants(r);return r}
function phoneVariants(p){const{cc,nsn}=p,v=new Set(['+'+cc+nsn,cc+nsn,'+'+cc+' '+nsn,nsn]);
  if(cc==='92'&&nsn.length===10){const a=nsn.slice(0,3),b=nsn.slice(3);['0'+nsn,'0'+a+'-'+b,'0'+a+' '+b,'+92 '+a+' '+b,'+92-'+a+'-'+b,'92'+a+b].forEach(x=>v.add(x))}
  else if(cc==='1'&&nsn.length===10){const a=nsn.slice(0,3),b=nsn.slice(3,6),c=nsn.slice(6);[`(${a}) ${b}-${c}`,`${a}-${b}-${c}`,`+1 ${a} ${b} ${c}`,'0'+nsn].forEach(x=>v.add(x))}
  else{v.add('0'+nsn)}
  return[...v]}

/* ---------- IOC / indicator extractor from pasted text ---------- */
function extractIOCs(text){const t=String(text||'');const out={email:new Set(),url:new Set(),domain:new Set(),ip:new Set(),phone:new Set(),btc:new Set(),eth:new Set(),hash:new Set(),cve:new Set()};
  (t.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,24}/gi)||[]).forEach(x=>out.email.add(x.toLowerCase().replace(/\.$/,'')));
  (t.match(/https?:\/\/[^\s"'<>)\]}]+/gi)||[]).forEach(x=>out.url.add(x.replace(/[.,;:!?]+$/,'')));
  (t.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g)||[]).forEach(x=>out.ip.add(x));
  (t.match(/(?:\+|00)\d[\d\s\-().]{7,17}\d/g)||[]).forEach(x=>{const d=x.replace(/[^\d+]/g,'');if(d.replace(/\D/g,'').length>=9)out.phone.add(d)});
  (t.match(/\b03\d{2}[\s-]?\d{7}\b/g)||[]).forEach(x=>out.phone.add(x.replace(/\D/g,'')));
  const noUrl=t.replace(/https?:\/\/[^\s]+/gi,' ').replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,24}/gi,' ');
  (noUrl.match(/\b(?:[a-z0-9-]+\.)+(?:com|net|org|pk|io|co|edu|gov|mil|info|me|dev|app|xyz|uk|in|ae|sa|tr|de|ru|biz|online|site|store|tech|ai|cloud|sh|gg)\b/gi)||[]).forEach(x=>{if(!/^\d+(\.\d+)+$/.test(x))out.domain.add(x.toLowerCase())});
  (t.match(/\b0x[a-fA-F0-9]{40}\b/g)||[]).forEach(x=>out.eth.add(x));
  (t.match(/\b(bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/g)||[]).forEach(x=>{if(x.startsWith('bc1')||(/[A-Z]/.test(x)&&/[a-z]/.test(x)))out.btc.add(x)});
  (t.match(/\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b/g)||[]).forEach(x=>{if(!/^0x/.test(x))out.hash.add(x.toLowerCase())});
  (t.match(/\bCVE-\d{4}-\d{4,7}\b/gi)||[]).forEach(x=>out.cve.add(x.toUpperCase()));
  const o={};for(const k in out)o[k]=[...out[k]];return o}

/* ---------- OSINT search links (manual, engine-agnostic) ---------- */
const ENGINES={google:{n:'Google',u:'https://www.google.com/search?q='},bing:{n:'Bing',u:'https://www.bing.com/search?q='},ddg:{n:'DuckDuckGo',u:'https://duckduckgo.com/?q='},yandex:{n:'Yandex',u:'https://yandex.com/search/?text='},brave:{n:'Brave',u:'https://search.brave.com/search?q='}};
function domainDorks(d){return[
  ['Subdomains',`site:*.${d} -www`],['Documents',`site:${d} (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx)`],
  ['Login / admin',`site:${d} (inurl:login OR inurl:admin OR inurl:portal OR inurl:signin OR inurl:dashboard)`],
  ['Open directories',`site:${d} intitle:"index of"`],['Config / backups',`site:${d} (ext:env OR ext:log OR ext:sql OR ext:bak OR ext:conf OR ext:ini OR ext:old OR ext:yml)`],
  ['Errors / stack traces',`site:${d} (intext:"stack trace" OR intext:"sql syntax" OR intext:"fatal error" OR intext:"warning:")`],
  ['APIs',`site:${d} (inurl:api OR inurl:swagger OR inurl:graphql OR inurl:v1 OR inurl:v2)`],
  ['WordPress',`site:${d} (inurl:wp-content OR inurl:wp-admin OR inurl:xmlrpc)`],
  ['Cloud buckets',`"${d}" (site:s3.amazonaws.com OR site:storage.googleapis.com OR site:blob.core.windows.net)`],
  ['Code leaks',`"${d}" ("api_key" OR "apikey" OR "secret" OR "password") (site:github.com OR site:gitlab.com OR site:pastebin.com)`],
  ['Pastes',`"${d}" (site:pastebin.com OR site:rentry.co OR site:justpaste.it OR site:paste.ee)`],
  ['Staff / company',`"${d}" (site:linkedin.com OR site:crunchbase.com OR site:glassdoor.com)`]
]}
/* ================= image forensics ================= */
const bstr=(dv,o,n)=>{let s='';for(let i=0;i<n&&o+i<dv.byteLength;i++)s+=String.fromCharCode(dv.getUint8(o+i));return s};
const EXT={0x010F:'Make',0x0110:'Model',0x0131:'Software',0x0132:'DateTime',0x013B:'Artist',0x8298:'Copyright',0x010E:'ImageDescription',0x0112:'Orientation',0x0100:'ImageWidth',0x0101:'ImageLength',0x9003:'DateTimeOriginal',0x9004:'DateTimeDigitized',0x9010:'OffsetTime',0x9011:'OffsetTimeOriginal',0xA434:'LensModel',0xA433:'LensMake',0xA431:'BodySerialNumber',0xA430:'CameraOwnerName',0xA420:'ImageUniqueID',0x829A:'ExposureTime',0x829D:'FNumber',0x8827:'ISO',0x920A:'FocalLength',0xA405:'FocalLength35mm',0x9209:'Flash',0xA002:'PixelXDimension',0xA003:'PixelYDimension',0x9286:'UserComment',0xA401:'CustomRendered',0xA406:'SceneCaptureType',0x9291:'SubSecTimeOriginal'};
const GPT={1:'GPSLatitudeRef',2:'GPSLatitude',3:'GPSLongitudeRef',4:'GPSLongitude',5:'GPSAltitudeRef',6:'GPSAltitude',7:'GPSTimeStamp',0x0C:'GPSSpeedRef',0x0D:'GPSSpeed',0x10:'GPSImgDirectionRef',0x11:'GPSImgDirection',0x12:'GPSMapDatum',0x1B:'GPSProcessingMethod',0x1D:'GPSDateStamp'};
function readTiff(dv,start,out){if(start+8>dv.byteLength)return;const bo=dv.getUint16(start);if(bo!==0x4949&&bo!==0x4D4D)return;const le=bo===0x4949;
  const g16=o=>dv.getUint16(start+o,le),g32=o=>dv.getUint32(start+o,le);if(g16(2)!==42)return;
  const SZ={1:1,2:1,3:2,4:4,5:8,6:1,7:1,8:2,9:4,10:8,11:4,12:8};
  const val=(type,count,eo)=>{const sz=(SZ[type]||1)*count;const o=sz>4?g32(eo):eo;if(start+o+Math.min(sz,4096)>dv.byteLength)return null;
    if(type===2){let s='';for(let i=0;i<count&&i<4096;i++){const ch=dv.getUint8(start+o+i);if(!ch)break;s+=String.fromCharCode(ch)}return s.trim()}
    if(type===7){let s='';for(let i=0;i<count&&i<2048;i++){const b=dv.getUint8(start+o+i);if(b>31&&b<127)s+=String.fromCharCode(b)}return s.replace(/^(ASCII|UNICODE|JIS)\s*/,'').trim()||null}
    const a=[];for(let i=0;i<count&&i<32;i++){if(type===3)a.push(g16(o+i*2));else if(type===4)a.push(g32(o+i*4));else if(type===9)a.push(dv.getInt32(start+o+i*4,le));else if(type===5){const n=g32(o+i*8),d=g32(o+i*8+4);a.push(d?n/d:0)}else if(type===10){const n=dv.getInt32(start+o+i*8,le),d=dv.getInt32(start+o+i*8+4,le);a.push(d?n/d:0)}else a.push(dv.getUint8(start+o+i))}
    return a.length===1?a[0]:a};
  const seen=new Set();
  const walk=(off,map,dst,depth)=>{if(!off||seen.has(off)||depth>4||start+off+2>dv.byteLength)return;seen.add(off);const n=g16(off);if(n>400)return;
    for(let i=0;i<n;i++){const e=off+2+i*12;if(start+e+12>dv.byteLength)break;const tag=g16(e),type=g16(e+2),count=g32(e+4);
      if(map===EXT&&tag===0x8769){walk(g32(e+8),EXT,dst,depth+1);continue}
      if(map===EXT&&tag===0x8825){out.gpsRaw=out.gpsRaw||{};walk(g32(e+8),GPT,out.gpsRaw,depth+1);continue}
      const nm=map[tag];if(!nm){if(map===EXT){try{const v=val(type,count,e+8);if(v!==null&&v!==''&&(typeof v==='number'||typeof v==='string')){out.rawTags=out.rawTags||{};const key='0x'+tag.toString(16).padStart(4,'0');if(!(key in out.rawTags)&&Object.keys(out.rawTags).length<120)out.rawTags[key]=String(v).slice(0,80)}}catch(_){}}continue}
      try{const v=val(type,count,e+8);if(v!==null&&v!==''&&!(nm in dst))dst[nm]=v}catch(_){}}};
  walk(g32(4),EXT,out.tags,0);
  try{const ifd0=g32(4),n0=g16(ifd0),nextOff=g32(ifd0+2+n0*12);
    if(nextOff&&start+nextOff+2<=dv.byteLength){const n1=g16(nextOff);let tOff=0,tLen=0;
      for(let i=0;i<n1&&i<400;i++){const e=nextOff+2+i*12;if(start+e+12>dv.byteLength)break;const tag=g16(e);if(tag===0x0201)tOff=g32(e+8);else if(tag===0x0202)tLen=g32(e+8)}
      if(tOff&&tLen&&tLen<2000000&&start+tOff+tLen<=dv.byteLength)out._thumb={pos:start+tOff,len:tLen}}}catch(_){}
  const gr=out.gpsRaw;if(gr&&gr.GPSLatitude!=null&&gr.GPSLongitude!=null){const dms=a=>Array.isArray(a)?(a[0]||0)+(a[1]||0)/60+(a[2]||0)/3600:+a;let lat=dms(gr.GPSLatitude),lon=dms(gr.GPSLongitude);
    if(/S/i.test(gr.GPSLatitudeRef))lat=-lat;if(/W/i.test(gr.GPSLongitudeRef))lon=-lon;
    if(isFinite(lat)&&isFinite(lon)&&Math.abs(lat)<=90&&Math.abs(lon)<=180&&!(lat===0&&lon===0))out.gps={lat:+lat.toFixed(6),lon:+lon.toFixed(6),alt:typeof gr.GPSAltitude==='number'?Math.round(gr.GPSAltitude*(gr.GPSAltitudeRef===1?-1:1)):null,dir:typeof gr.GPSImgDirection==='number'?Math.round(gr.GPSImgDirection):null,date:gr.GPSDateStamp||'',time:Array.isArray(gr.GPSTimeStamp)?gr.GPSTimeStamp.map(x=>String(Math.floor(x)).padStart(2,'0')).join(':'):''}}}
const STD_LUM=[16,11,10,16,24,40,51,61,12,12,14,19,26,58,60,55,14,13,16,24,40,57,69,56,14,17,22,29,51,87,80,62,18,22,37,56,68,109,103,77,24,35,55,64,81,104,113,92,49,64,78,87,103,121,120,101,72,92,95,98,112,100,103,99];
const ZZ=[0,1,8,16,9,2,3,10,17,24,32,25,18,11,4,5,12,19,26,33,40,48,41,34,27,20,13,6,7,14,21,28,35,42,49,56,57,50,43,36,29,22,15,23,30,37,44,51,58,59,52,45,38,31,39,46,53,60,61,54,47,55,62,63];
function parseImageMeta(buf){const dv=new DataView(buf);const out={tags:{},format:'',xmp:'',png:{},quality:null,gps:null,segments:[]};if(dv.byteLength<12)return out;
  if(dv.getUint16(0)===0xFFD8){out.format='JPEG';let off=2;
    while(off+4<dv.byteLength){const m=dv.getUint16(off);if((m&0xFF00)!==0xFF00)break;if(m===0xFFD8||(m>=0xFFD0&&m<=0xFFD7)){off+=2;continue}const len=dv.getUint16(off+2);out.segments.push(m.toString(16).toUpperCase());
      if(m===0xFFE1){const h=bstr(dv,off+4,6);if(h==='Exif\0\0')readTiff(dv,off+10,out);else{const ns='http://ns.adobe.com/xap/1.0/\0';if(bstr(dv,off+4,ns.length)===ns)out.xmp=bstr(dv,off+4+ns.length,len-2-ns.length)}}
      if(m===0xFFED)out.iptc=true;if(m===0xFFEE)out.adobe=true;if(m===0xFFE2&&bstr(dv,off+4,11)==='ICC_PROFILE'){const desc=bstr(dv,off+18,Math.min(len,400)).match(/(Display P3|sRGB[^\0]{0,20}|Adobe RGB[^\0]{0,10})/);if(desc)out.icc=desc[1]}
      if(m===0xFFDB&&out.quality==null){let p=off+4;const end=off+2+len;while(p<end){const pq=dv.getUint8(p)>>4,tq=dv.getUint8(p)&15;const vals=[];for(let i=0;i<64;i++)vals.push(pq?dv.getUint16(p+1+i*2):dv.getUint8(p+1+i));
          if(tq===0){let s=0;for(let i=0;i<64;i++)s+=vals[i]*100/STD_LUM[ZZ[i]];const sc=s/64;out.quality=Math.round(clamp(sc<=100?(200-sc)/2:5000/sc,1,100));break}p+=1+64*(pq?2:1)}}
      if(m>=0xFFC0&&m<=0xFFC3){out.precision=dv.getUint8(off+4);const nc=dv.getUint8(off+9);if(nc>=1){const samp=dv.getUint8(off+11),Hy=samp>>4,Vy=samp&15;out.subsampling=(Hy===2&&Vy===2)?'4:2:0':(Hy===2&&Vy===1)?'4:2:2':(Hy===1&&Vy===1)?'4:4:4':Hy+'x'+Vy;out.sof=(m===0xFFC2?'progressive':'baseline');out.components=nc}}
      if(m===0xFFDA)break;off+=2+len}}
  else if(dv.getUint32(0)===0x89504E47){out.format='PNG';let off=8;while(off+12<=dv.byteLength){const len=dv.getUint32(off),type=bstr(dv,off+4,4);
      if(type==='tEXt'||type==='iTXt'||type==='zTXt'){const s=bstr(dv,off+8,Math.min(len,20000));const i=s.indexOf('\0');const k=s.slice(0,i);let v=s.slice(i+1);if(type==='iTXt')v=v.replace(/^[\0\x01][\0\x01]?[^\0]*\0[^\0]*\0/,'');if(k==='XML:com.adobe.xmp')out.xmp=v;else out.png[k]=v.replace(/[^\x20-\x7e\n]/g,'').slice(0,400)}
      if(type==='eXIf')readTiff(dv,off+8,out);if(type==='tIME'){out.png['Modified (tIME)']=`${dv.getUint16(off+8)}-${String(dv.getUint8(off+10)).padStart(2,'0')}-${String(dv.getUint8(off+11)).padStart(2,'0')} ${dv.getUint8(off+12)}:${String(dv.getUint8(off+13)).padStart(2,'0')}`}
      if(type==='IEND')break;off+=12+len}}
  else if(bstr(dv,0,4)==='RIFF'&&bstr(dv,8,4)==='WEBP'){out.format='WEBP';let off=12;while(off+8<=dv.byteLength){const t=bstr(dv,off,4),len=dv.getUint32(off+4,true);if(t==='EXIF'){const st=bstr(dv,off+8,6)==='Exif\0\0'?off+14:off+8;readTiff(dv,st,out)}if(t==='XMP ')out.xmp=bstr(dv,off+8,len);off+=8+len+(len&1)}}
  else if(bstr(dv,4,4)==='ftyp'){out.format=/heic|heix|mif1|hevc/.test(bstr(dv,8,4))?'HEIC':'ISO-BMFF ('+bstr(dv,8,4)+')'}
  else if(dv.getUint16(0)===0x4949||dv.getUint16(0)===0x4D4D){out.format='TIFF';readTiff(dv,0,out)}
  else if(bstr(dv,0,3)==='GIF')out.format='GIF';
  if(!Object.keys(out.tags).length){const lim=Math.min(dv.byteLength-6,600000);for(let i=0;i<lim;i++){if(dv.getUint8(i)===0x45&&bstr(dv,i,6)==='Exif\0\0'){readTiff(dv,i+6,out);if(Object.keys(out.tags).length)break}}}
  if(!out.xmp){const lim=Math.min(dv.byteLength,400000);const s=bstr(dv,0,lim);const a=s.indexOf('<x:xmpmeta');if(a>=0){const b=s.indexOf('</x:xmpmeta>',a);if(b>a)out.xmp=s.slice(a,b+12)}}
  return out}
function xmpFacts(x){if(!x)return{};const g=rx=>{const m=x.match(rx);return m?m[1]:''};const f={CreatorTool:g(/xmp:CreatorTool(?:="|>)([^"<]+)/),CreateDate:g(/xmp:CreateDate(?:="|>)([^"<]+)/),ModifyDate:g(/xmp:ModifyDate(?:="|>)([^"<]+)/),MetadataDate:g(/xmp:MetadataDate(?:="|>)([^"<]+)/),DocumentID:g(/xmpMM:DocumentID(?:="|>)([^"<]+)/),OriginalDocumentID:g(/xmpMM:OriginalDocumentID(?:="|>)([^"<]+)/),Creator:g(/<dc:creator>[\s\S]*?<rdf:li[^>]*>([^<]+)/),Rights:g(/<dc:rights>[\s\S]*?<rdf:li[^>]*>([^<]+)/),Lens:g(/aux:Lens(?:="|>)([^"<]+)/),Serial:g(/aux:SerialNumber(?:="|>)([^"<]+)/),City:g(/photoshop:City(?:="|>)([^"<]+)/),Country:g(/photoshop:Country(?:="|>)([^"<]+)/)};
  const hist=[...x.matchAll(/stEvt:softwareAgent(?:="|>)([^"<]+)/g)].map(m=>m[1]);if(hist.length)f.EditHistory=[...new Set(hist)].join(' → ');
  const acts=(x.match(/stEvt:action(?:="|>)(saved|derived|converted|edited)/g)||[]).length;if(acts)f.EditActions=acts;
  if(/GCamera|Google/i.test(x)&&/MotionPhoto|MicroVideo/i.test(x))f.MotionPhoto='yes (Google Motion Photo)';if(/GDepth|DepthMap|GImage/i.test(x))f.Depth='portrait / depth data present';
  Object.keys(f).forEach(k=>{if(!f[k])delete f[k]});return f}
const FN_RX=[[/^PXL_(\d{8})_(\d{6})/i,'Google Pixel camera'],[/^IMG_(\d{8})_(\d{6})/i,'Android camera'],[/^IMG-(\d{8})-WA\d+/i,'WhatsApp (received / sent)'],[/^VID-(\d{8})-WA/i,'WhatsApp video'],[/^Screenshot_(\d{8})[-_](\d{6})/i,'Android screenshot'],[/^Screenshot_(\d{4}-\d{2}-\d{2})/i,'Screenshot'],[/^Screenshot (\d{4}-\d{2}-\d{2}) at/i,'macOS screenshot'],[/^signal-(\d{4}-\d{2}-\d{2})/i,'Signal'],[/^FB_IMG_(\d{13})/i,'Facebook app save'],[/^received_\d+/i,'Facebook Messenger'],[/^photo_(\d{4}-\d{2}-\d{2})/i,'Telegram'],[/^Snapchat-\d+/i,'Snapchat'],[/^InShot_(\d{8})/i,'InShot editor'],[/^DSC_\d+/i,'Nikon / Sony camera'],[/^DSCN?\d+/i,'Camera (DSC)'],[/^IMG_\d{4}\./i,'iPhone / Canon (sequential)'],[/^IMG_E\d{4}/i,'iPhone edited copy'],[/^GOPR\d+/i,'GoPro'],[/^DJI_\d+/i,'DJI drone'],[/^(\d{8})_(\d{6})\./,'Samsung camera'],[/^MVIMG_(\d{8})/i,'Google Motion Photo'],[/^lv_\d+/i,'CapCut'],[/^Picsart_/i,'PicsArt'],[/^Canva/i,'Canva export'],[/^image\d*\./i,'Generic paste / download'],[/^[0-9a-f]{8}-[0-9a-f]{4}-/i,'UUID (app download / upload)'],[/^\d{15,}_\d+_\d+_n\./i,'Facebook / Instagram CDN download']];
function filenameIntel(name){for(const[rx,src]of FN_RX){const m=name.match(rx);if(m){let date='';if(m[1]){if(/^\d{13}$/.test(m[1]))date=new Date(+m[1]).toISOString();else if(/^\d{8}$/.test(m[1]))date=`${m[1].slice(0,4)}-${m[1].slice(4,6)}-${m[1].slice(6,8)}`+(m[2]?` ${m[2].slice(0,2)}:${m[2].slice(2,4)}:${m[2].slice(4,6)}`:'');else date=m[1]}return{src,date}}}return null}
const EDIT_SW=/photoshop|gimp|lightroom|snapseed|picsart|canva|facetune|meitu|vsco|pixlr|affinity|paint\.net|capture one|luminar|polarr|inshot|capcut|remini|faceapp|photoroom|airbrush|b612|beautyplus|fotor|photopea|krita|darktable|rawtherapee|pixelmator|acdsee/i;
function manipulationSignals(meta,file,dims){const s=[],t=meta.tags,x=xmpFacts(meta.xmp);let score=0;
  const sw=[t.Software,x.CreatorTool,x.EditHistory].filter(Boolean).join(' | ');const ed=sw.match(EDIT_SW);if(ed){s.push(['r',`Edited with ${ed[0]}`]);score+=3}
  if(t.DateTime&&t.DateTimeOriginal&&t.DateTime!==t.DateTimeOriginal){s.push(['a',`Modified after capture (${t.DateTimeOriginal} → ${t.DateTime})`]);score+=1}
  if(x.EditActions){s.push(['r',`XMP edit history: ${x.EditActions} save/derive actions`]);score+=2}
  if(x.OriginalDocumentID&&x.DocumentID&&x.OriginalDocumentID!==x.DocumentID){s.push(['a','Derived from another document (XMP IDs differ)']);score+=1}
  if(meta.format==='JPEG'&&meta.quality!=null&&meta.quality<80){s.push(['a',`Low JPEG quality (${meta.quality}) — recompressed / platform processed`]);score+=1}
  if(meta.format==='JPEG'&&!Object.keys(t).length){s.push(['a','No EXIF: stripped (WhatsApp, Instagram, Facebook, X and most messengers do this) or deliberately cleaned']);score+=1}
  if(meta.adobe)s.push(['a','Adobe APP14 segment present (saved by Adobe software)']);
  if(dims&&Math.max(dims.w,dims.h)===1600&&meta.format==='JPEG')s.push(['w','1600px long side: typical WhatsApp compression size']);
  if(dims&&Math.max(dims.w,dims.h)===1080)s.push(['w','1080px: typical Instagram output size']);
  if(dims&&Math.max(dims.w,dims.h)===2048)s.push(['w','2048px: typical Facebook / X high-res output']);
  if(t.Make&&t.Model&&!t.DateTimeOriginal)s.push(['a','Camera make/model present but capture time missing']);
  if(!s.length)s.push(['w','No manipulation indicators in metadata (metadata alone cannot prove authenticity)']);
  return{signals:s,score}}
function loadImg(src){return new Promise((res,rej)=>{const i=new Image();i.onload=()=>res(i);i.onerror=()=>rej(new Error('Cannot decode image (HEIC is not decodable in Chrome; convert to JPEG first)'));i.src=src})}
function cvs(w,h){const c=document.createElement('canvas');c.width=w;c.height=h;return c}
async function elaCanvas(img,q=.9,amp=18){const r=Math.min(1,1400/Math.max(img.naturalWidth,img.naturalHeight));const W=Math.max(1,Math.round(img.naturalWidth*r)),H=Math.max(1,Math.round(img.naturalHeight*r));
  const a=cvs(W,H),ax=a.getContext('2d');ax.drawImage(img,0,0,W,H);const A=ax.getImageData(0,0,W,H);
  const blob=await new Promise(r=>a.toBlob(r,'image/jpeg',q));const url=URL.createObjectURL(blob);const i2=await loadImg(url);URL.revokeObjectURL(url);
  const b=cvs(W,H),bx=b.getContext('2d');bx.drawImage(i2,0,0);const B=bx.getImageData(0,0,W,H);const o=bx.createImageData(W,H);let max=0,sum=0;
  for(let i=0;i<A.data.length;i+=4){const d=(Math.abs(A.data[i]-B.data[i])+Math.abs(A.data[i+1]-B.data[i+1])+Math.abs(A.data[i+2]-B.data[i+2]))/3;sum+=d;if(d>max)max=d;const v=Math.min(255,d*amp);o.data[i]=v;o.data[i+1]=v*.25;o.data[i+2]=v*.2;o.data[i+3]=255}
  bx.putImageData(o,0,0);return{canvas:b,mean:sum/(A.data.length/4),max}}
function grayGrid(img,w,h){const c=cvs(w,h),x=c.getContext('2d',{willReadFrequently:true});x.drawImage(img,0,0,w,h);const d=x.getImageData(0,0,w,h).data;const g=[];for(let i=0;i<d.length;i+=4)g.push(d[i]*.299+d[i+1]*.587+d[i+2]*.114);return g}
function bitsHex(bits){let h='';for(let i=0;i<bits.length;i+=4)h+=parseInt(bits.slice(i,i+4).join(''),2).toString(16);return h}
function dHash(img){const g=grayGrid(img,9,8);const b=[];for(let y=0;y<8;y++)for(let x=0;x<8;x++)b.push(g[y*9+x]>g[y*9+x+1]?1:0);return bitsHex(b)}
function aHash(img){const g=grayGrid(img,8,8);const m=g.reduce((a,b)=>a+b,0)/64;return bitsHex(g.map(v=>v>m?1:0))}
function hamming(a,b){if(!a||!b||a.length!==b.length)return 64;let d=0;for(let i=0;i<a.length;i++){let x=parseInt(a[i],16)^parseInt(b[i],16);while(x){d+=x&1;x>>=1}}return d}
async function thumbData(img,max=180){const r=Math.min(1,max/Math.max(img.naturalWidth,img.naturalHeight));const c=cvs(Math.round(img.naturalWidth*r),Math.round(img.naturalHeight*r));c.getContext('2d').drawImage(img,0,0,c.width,c.height);return c.toDataURL('image/jpeg',.72)}
/* ================= advanced photo forensics (canvas, on-device) ================= */
function fitCanvas(img,max){const r=Math.min(1,max/Math.max(img.naturalWidth,img.naturalHeight));const w=Math.max(1,Math.round(img.naturalWidth*r)),h=Math.max(1,Math.round(img.naturalHeight*r));const c=cvs(w,h);c.getContext('2d',{willReadFrequently:true}).drawImage(img,0,0,w,h);return c}

/* histogram + clipping */
function histogram(img){const c=fitCanvas(img,360),x=c.getContext('2d'),W=c.width,H=c.height,d=x.getImageData(0,0,W,H).data;
  const r=new Array(256).fill(0),g=new Array(256).fill(0),b=new Array(256).fill(0),lum=new Array(256).fill(0);let lo=0,hi=0,n=W*H;
  for(let i=0;i<d.length;i+=4){r[d[i]]++;g[d[i+1]]++;b[d[i+2]]++;const l=(d[i]*.299+d[i+1]*.587+d[i+2]*.114)|0;lum[l]++;if(d[i]<=2&&d[i+1]<=2&&d[i+2]<=2)lo++;if(d[i]>=253&&d[i+1]>=253&&d[i+2]>=253)hi++}
  const cv=cvs(256,90),cx=cv.getContext('2d');cx.fillStyle='#050505';cx.fillRect(0,0,256,90);const mx=Math.max(...lum,1);
  const drawCh=(arr,col,mode)=>{cx.globalCompositeOperation=mode;cx.strokeStyle=col;cx.beginPath();for(let i=0;i<256;i++){const h=arr[i]/Math.max(...arr,1)*88;cx.moveTo(i,90);cx.lineTo(i,90-h)}cx.stroke()};
  cx.lineWidth=1;drawCh(r,'rgba(255,40,60,.8)','lighter');drawCh(g,'rgba(60,255,120,.7)','lighter');drawCh(b,'rgba(80,140,255,.7)','lighter');cx.globalCompositeOperation='source-over';
  return{canvas:cv,clipLow:(100*lo/n).toFixed(1),clipHigh:(100*hi/n).toFixed(1)}}

/* noise residual (splice hint) */
function noiseResidual(img){const c=fitCanvas(img,480),x=c.getContext('2d',{willReadFrequently:true}),W=c.width,H=c.height,src=x.getImageData(0,0,W,H).data;
  const out=cvs(W,H),ox=out.getContext('2d'),od=ox.createImageData(W,H);const gray=new Float32Array(W*H);
  for(let i=0,p=0;i<src.length;i+=4,p++)gray[p]=src[i]*.299+src[i+1]*.587+src[i+2]*.114;
  const res=new Float32Array(W*H);const gw=8,gh=6;const cellE=new Float64Array(gw*gh);const cellN=new Float64Array(gw*gh);
  for(let y=1;y<H-1;y++)for(let xx=1;xx<W-1;xx++){const p=y*W+xx;const v=4*gray[p]-gray[p-1]-gray[p+1]-gray[p-W]-gray[p+W];res[p]=v;
    const gx=Math.min(gw-1,(xx*gw/W)|0),gy=Math.min(gh-1,(y*gh/H)|0);cellE[gy*gw+gx]+=v*v;cellN[gy*gw+gx]++}
  for(let p=0;p<W*H;p++){const a=Math.min(255,Math.abs(res[p])*6);od.data[p*4]=a;od.data[p*4+1]=a*.3;od.data[p*4+2]=a*.25;od.data[p*4+3]=255}
  ox.putImageData(od,0,0);
  const energies=[];for(let i=0;i<cellE.length;i++)if(cellN[i])energies.push(Math.sqrt(cellE[i]/cellN[i]));
  const mean=energies.reduce((a,b)=>a+b,0)/energies.length||0;const sd=Math.sqrt(energies.reduce((a,b)=>a+(b-mean)**2,0)/energies.length||0);
  const cv=mean?sd/mean:0;return{canvas:out,uniformity:cv,verdict:cv<0.5?'noise looks consistent across the frame':cv<0.9?'some noise variation — normal for mixed scenes':'strong noise differences between regions — possible splice'}}

/* LSB plane (stego hint) */
function lsbPlane(img){const c=fitCanvas(img,420),x=c.getContext('2d',{willReadFrequently:true}),W=c.width,H=c.height,d=x.getImageData(0,0,W,H).data;
  const out=cvs(W,H),ox=out.getContext('2d'),od=ox.createImageData(W,H);let ones=[0,0,0];const n=W*H;
  for(let i=0;i<d.length;i+=4){for(let k=0;k<3;k++){const bit=d[i+k]&1;ones[k]+=bit;od.data[i+k]=bit?255:0}od.data[i+3]=255}
  ox.putImageData(od,0,0);const pr=ones.map(o=>o/n);
  const dev=Math.max(...pr.map(p=>Math.abs(p-0.5)));const verdict=dev<0.03?'LSBs look random (expected for untouched photos)':dev<0.08?'slight LSB bias':'strong LSB bias — possible hidden data or heavy processing';
  return{canvas:out,ratios:pr,verdict}}

/* copy-move / clone detection */
function cloneDetect(img){const max=240,c=fitCanvas(img,max),x=c.getContext('2d',{willReadFrequently:true}),W=c.width,H=c.height,d=x.getImageData(0,0,W,H).data;
  const gray=new Float32Array(W*H);for(let i=0,p=0;i<d.length;i+=4,p++)gray[p]=d[i]*.299+d[i+1]*.587+d[i+2]*.114;
  const B=8,step=4,blocks=[];
  for(let y=0;y+B<=H;y+=step)for(let xx=0;xx+B<=W;xx+=step){let sum=0,sum2=0;const feat=[0,0,0,0];
    for(let by=0;by<B;by++)for(let bx=0;bx<B;bx++){const v=gray[(y+by)*W+(xx+bx)];sum+=v;sum2+=v*v;const q=(by<B/2?0:2)+(bx<B/2?0:1);feat[q]+=v}
    const mean=sum/(B*B),varr=sum2/(B*B)-mean*mean;if(varr<70)continue; // skip flat regions (sky, walls)
    const key=(Math.round(mean/4))+','+feat.map(f=>Math.round(f/ (B*B/4) /4)).join(',');blocks.push({x:xx,y,key,mean})}
  blocks.sort((a,b)=>a.key<b.key?-1:a.key>b.key?1:0);const matches=[];
  for(let i=1;i<blocks.length;i++){if(blocks[i].key===blocks[i-1].key){const a=blocks[i-1],b=blocks[i];const dist=Math.hypot(a.x-b.x,a.y-b.y);if(dist>B*2&&Math.abs(a.mean-b.mean)<4)matches.push([a,b])}}
  const out=cvs(W,H),ox=out.getContext('2d');ox.drawImage(c,0,0);ox.strokeStyle='rgba(255,40,60,.9)';ox.fillStyle='rgba(255,40,60,.25)';ox.lineWidth=1;
  const shown=matches.slice(0,400);shown.forEach(([a,b])=>{ox.fillRect(a.x,a.y,B,B);ox.fillRect(b.x,b.y,B,B);ox.beginPath();ox.moveTo(a.x+B/2,a.y+B/2);ox.lineTo(b.x+B/2,b.y+B/2);ox.stroke()});
  return{canvas:out,count:matches.length,verdict:matches.length>25?'many duplicated regions — likely cloned/retouched areas':matches.length>6?'some duplicated regions — worth a look':'no significant duplicated regions'}}

/* thumbnail vs main comparison */
async function thumbCompare(mainImg,thumbURL){try{const t=await loadImg(thumbURL);const dist=hamming(dHash(mainImg),dHash(t));
  return{dist,verdict:dist<=12?'thumbnail matches the image':dist<=22?'thumbnail differs somewhat — mild edits/crop':'thumbnail shows a DIFFERENT scene than the image — strong tampering sign'}}catch(e){return null}}

/* AI-generation + C2PA signatures from already-parsed meta + raw bytes */
function aiProvenance(meta,buf){const out={ai:[],c2pa:false,prompt:'',genTool:''};
  const sw=[meta.tags&&meta.tags.Software,(meta.png&&(meta.png.Software||meta.png.parameters||meta.png.prompt||meta.png.Comment||meta.png['sd-metadata']||meta.png.workflow||meta.png.Dream)),meta.xmp].filter(Boolean).join(' | ');
  const AI=[[/stable[\s_-]?diffusion|sdxl|automatic1111|sd[-_ ]?webui/i,"Stable Diffusion"],[/midjourney/i,'Midjourney'],[/dall.?e/i,'DALL·E'],[/firefly|adobe firefly/i,'Adobe Firefly'],[/novelai/i,'NovelAI'],[/comfyui/i,'ComfyUI'],[/dreamstudio|dream by wombo/i,'Dream'],[/leonardo\.ai/i,'Leonardo'],[/flux\b/i,'FLUX'],[/gpt-?image|openai/i,'OpenAI image'],[/gemini|imagen/i,'Google Imagen'],[/ideogram/i,'Ideogram'],[/runwayml|runway/i,'Runway'],[/\bgenerative\b|ai generated|generated by ai/i,'Generative AI (generic)']];
  AI.forEach(([rx,n])=>{if(rx.test(sw)){out.ai.push(n);out.genTool=out.genTool||n}});
  if(meta.png&&(meta.png.parameters||meta.png.prompt)){out.prompt=(meta.png.parameters||meta.png.prompt).slice(0,500);if(!out.ai.length)out.ai.push('AI tool (prompt metadata present)')}
  // C2PA / Content Credentials: scan bounded bytes for markers
  const u=new Uint8Array(buf);const lim=Math.min(u.length,400000);let s='';for(let i=0;i<lim;i++)s+=String.fromCharCode(u[i]);
  if(/c2pa|jumbf|contentauth|urn:uuid:.*c2pa|cai\b/i.test(s)){out.c2pa=true}
  // Adobe/Photoshop generative fill leaves XMP hints
  if(/GenerativeFill|generativeFill|aiGenerated|digitalSourceType.*trainedAlgorithmicMedia/i.test(meta.xmp||''))out.ai.push('Adobe Generative');
  out.ai=[...new Set(out.ai)];return out}
/* ================= OSINT batch: wallets, chronolocation, MAC, IP ================= */

/* ---------- keccac-256 (for Ethereum EIP-55) ---------- */
function keccak256hex(bytes){
  const RC=[1n,0x8082n,0x800000000000808an,0x8000000080008000n,0x808bn,0x80000001n,0x8000000080008081n,0x8000000000008009n,0x8an,0x88n,0x80008009n,0x8000000an,0x8000808bn,0x800000000000008bn,0x8000000000008089n,0x8000000000008003n,0x8000000000008002n,0x8000000000000080n,0x800an,0x800000008000000an,0x8000000080008081n,0x8000000000008080n,0x80000001n,0x8000000080008008n];
  const r=[0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14];
  const M=(1n<<64n)-1n;const rotl=(x,n)=>((x<<BigInt(n))|(x>>(64n-BigInt(n))))&M;
  let A=new Array(25).fill(0n);
  const u=bytes instanceof Uint8Array?bytes:new Uint8Array(bytes);const rate=136;
  const pad=new Uint8Array(Math.ceil((u.length+1)/rate)*rate);pad.set(u);pad[u.length]^=0x01;pad[pad.length-1]^=0x80;
  for(let off=0;off<pad.length;off+=rate){
    for(let i=0;i<rate/8;i++){let lane=0n;for(let b=7;b>=0;b--)lane=(lane<<8n)|BigInt(pad[off+i*8+b]);A[i]^=lane}
    for(let round=0;round<24;round++){
      const C=new Array(5);for(let x=0;x<5;x++)C[x]=A[x]^A[x+5]^A[x+10]^A[x+15]^A[x+20];
      const D=new Array(5);for(let x=0;x<5;x++)D[x]=C[(x+4)%5]^rotl(C[(x+1)%5],1);
      for(let x=0;x<5;x++)for(let y=0;y<5;y++)A[x+5*y]^=D[x];
      const B=new Array(25);for(let x=0;x<5;x++)for(let y=0;y<5;y++)B[y+5*((2*x+3*y)%5)]=rotl(A[x+5*y],r[x+5*y]);
      for(let x=0;x<5;x++)for(let y=0;y<5;y++)A[x+5*y]=B[x+5*y]^((~B[(x+1)%5+5*y])&B[(x+2)%5+5*y]);
      A[0]^=RC[round];
    }
  }
  let out='';for(let i=0;i<4;i++){let lane=A[i];for(let b=0;b<8;b++){out+=(Number(lane&0xffn)).toString(16).padStart(2,'0');lane>>=8n}}
  return out}

/* ---------- base58 / bech32 ---------- */
const B58A='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const XRPA='rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz';
function b58dec(s,alpha){alpha=alpha||B58A;const bytes=[0];for(const ch of s){const v=alpha.indexOf(ch);if(v<0)return null;let carry=v;for(let j=0;j<bytes.length;j++){carry+=bytes[j]*58;bytes[j]=carry&0xff;carry=carry>>8}while(carry){bytes.push(carry&0xff);carry=carry>>8}}
  let zeros=0;for(const ch of s){if(ch===alpha[0])zeros++;else break}for(let i=0;i<zeros;i++)bytes.push(0);return new Uint8Array(bytes.reverse())}
async function b58check(s,alpha){const d=b58dec(s,alpha);if(!d||d.length<5)return null;const payload=d.slice(0,-4),csum=d.slice(-4);
  const h1=await crypto.subtle.digest('SHA-256',payload);const h2=new Uint8Array(await crypto.subtle.digest('SHA-256',h1));
  for(let i=0;i<4;i++)if(h2[i]!==csum[i])return null;return payload}
const BECH='qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function bech32Verify(s){s=s.toLowerCase();const pos=s.lastIndexOf('1');if(pos<1||pos+7>s.length)return null;const hrp=s.slice(0,pos),data=s.slice(pos+1);
  const vals=[];for(const c of data){const v=BECH.indexOf(c);if(v<0)return null;vals.push(v)}
  const hrpExp=[...hrp].map(c=>c.charCodeAt(0)>>5).concat([0],[...hrp].map(c=>c.charCodeAt(0)&31));
  let chk=1;const poly=v=>{for(const x of v){const b=chk>>25;chk=((chk&0x1ffffff)<<5)^x;const G=[0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3];for(let i=0;i<5;i++)if((b>>i)&1)chk^=G[i]}};
  poly(hrpExp);poly(vals);const m=chk;return(m===1||m===0x2bc830a3)?{hrp,m}:null}

async function validateWallet(addr){addr=String(addr).trim();if(!addr)return null;
  if(/^0x[0-9a-fA-F]{40}$/.test(addr)){const a=addr.slice(2);let checksum='n/a';
    if(a!==a.toLowerCase()&&a!==a.toUpperCase()){const h=keccak256hex(enc.encode(a.toLowerCase()));let ok=true;for(let i=0;i<40;i++){const up=parseInt(h[i],16)>=8;if(/[a-fA-F]/.test(a[i])&&((up&&a[i]!==a[i].toUpperCase())||(!up&&a[i]!==a[i].toLowerCase()))){ok=false;break}}checksum=ok?'valid (EIP-55)':'INVALID checksum — likely a typo';}
    else checksum='no mixed-case checksum (all one case)';
    return{valid:checksum!=='INVALID checksum — likely a typo',chain:'Ethereum / EVM (ETH, BNB, Polygon, Arbitrum…)',type:'0x address',note:'Checksum: '+checksum}}
  if(/^(bc1|tb1)[a-z0-9]{6,87}$/i.test(addr)){const v=bech32Verify(addr);return{valid:!!v,chain:'Bitcoin'+(/^tb1/i.test(addr)?' testnet':''),type:'bech32 (SegWit)',note:v?'checksum valid':'checksum FAILED'}}
  if(/^(ltc1)[a-z0-9]{6,87}$/i.test(addr)){const v=bech32Verify(addr);return{valid:!!v,chain:'Litecoin',type:'bech32',note:v?'checksum valid':'checksum FAILED'}}
  if(/^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$/.test(addr)){const p=await b58check(addr);if(!p)return{valid:false,chain:'Bitcoin (guess)',type:'base58',note:'checksum FAILED — not a valid address'};const ver=p[0];return{valid:true,chain:'Bitcoin',type:ver===0?'P2PKH (legacy, 1…)':ver===5?'P2SH (3…)':'base58 v'+ver,note:'checksum valid'}}
  if(/^T[a-km-zA-HJ-NP-Z1-9]{33}$/.test(addr)){const p=await b58check(addr);return{valid:!!p&&p[0]===0x41,chain:'TRON (TRX)',type:'base58check',note:p&&p[0]===0x41?'checksum valid':'checksum FAILED'}}
  if(/^[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}$/.test(addr)){const p=await b58check(addr);return{valid:!!p,chain:'Litecoin (legacy)',type:'base58',note:p?'checksum valid':'checksum FAILED'}}
  if(/^D[5-9A-HJ-NP-U][a-km-zA-HJ-NP-Z1-9]{32}$/.test(addr)){const p=await b58check(addr);return{valid:!!p,chain:'Dogecoin',type:'base58',note:p?'checksum valid':'checksum FAILED'}}
  if(/^r[a-km-zA-HJ-NP-Z1-9]{24,34}$/.test(addr)){const d=b58dec(addr,XRPA);if(d&&d.length>=5){const payload=d.slice(0,-4),csum=d.slice(-4);const h1=await crypto.subtle.digest('SHA-256',payload);const h2=new Uint8Array(await crypto.subtle.digest('SHA-256',h1));let ok=true;for(let i=0;i<4;i++)if(h2[i]!==csum[i])ok=false;return{valid:ok,chain:'XRP Ledger',type:'base58 (ripple alphabet)',note:ok?'checksum valid':'checksum FAILED'}}return{valid:false,chain:'XRP (guess)',type:'base58',note:'decode failed'}}
  if(/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(addr)){const d=b58dec(addr);if(d&&d.length===32)return{valid:true,chain:'Solana (likely)',type:'base58 32-byte',note:'length valid (Solana has no checksum)'};}
  return{valid:false,chain:'Unknown',type:'unrecognised',note:'Does not match a known address format'}}

/* ---------- solar position (NOAA) for chronolocation ---------- */
function solarPosition(lat,lon,date){const rad=Math.PI/180,deg=180/Math.PI;
  const jd=date.getTime()/86400000+2440587.5;const t=(jd-2451545)/36525;
  const L0=(280.46646+t*(36000.76983+t*0.0003032))%360;
  const M=357.52911+t*(35999.05029-0.0001537*t);
  const e=0.016708634-t*(0.000042037+0.0000001267*t);
  const C=Math.sin(M*rad)*(1.914602-t*(0.004817+0.000014*t))+Math.sin(2*M*rad)*(0.019993-0.000101*t)+Math.sin(3*M*rad)*0.000289;
  const trueLon=L0+C;const omega=125.04-1934.136*t;const lambda=trueLon-0.00569-0.00478*Math.sin(omega*rad);
  const eps=23+(26+((21.448-t*(46.815+t*(0.00059-t*0.001813))))/60)/60+0.00256*Math.cos(omega*rad);
  const decl=Math.asin(Math.sin(eps*rad)*Math.sin(lambda*rad))*deg;
  const y=Math.tan(eps/2*rad)**2;
  const Eq=4*deg*(y*Math.sin(2*L0*rad)-2*e*Math.sin(M*rad)+4*e*y*Math.sin(M*rad)*Math.cos(2*L0*rad)-0.5*y*y*Math.sin(4*L0*rad)-1.25*e*e*Math.sin(2*M*rad));
  const mins=date.getUTCHours()*60+date.getUTCMinutes()+date.getUTCSeconds()/60;
  const tst=(mins+Eq+4*lon)%1440;let ha=tst/4-180;if(ha< -180)ha+=360;
  const zenith=Math.acos(Math.sin(lat*rad)*Math.sin(decl*rad)+Math.cos(lat*rad)*Math.cos(decl*rad)*Math.cos(ha*rad))*deg;
  let elev=90-zenith;
  let az=Math.acos((Math.sin(decl*rad)-Math.sin(lat*rad)*Math.cos(zenith*rad))/(Math.cos(lat*rad)*Math.sin(zenith*rad)))*deg;
  if(isNaN(az))az=elev>0?180:0;if(ha>0)az=360-az;
  return{elevation:+elev.toFixed(1),azimuth:+((az)%360).toFixed(1),decl:+decl.toFixed(2)}}

/* ---------- posting-pattern analysis (your own activity, self-audit) ---------- */
function extractHandle(url){const s=String(url).trim();
  const pats=[[/instagram\.com\/([A-Za-z0-9_.]{1,30})/i,'Instagram'],[/(?:twitter|x)\.com\/([A-Za-z0-9_]{1,15})/i,'X'],[/tiktok\.com\/@([A-Za-z0-9_.]{2,24})/i,'TikTok'],[/facebook\.com\/([A-Za-z0-9.]{3,50})/i,'Facebook'],[/threads\.net\/@([A-Za-z0-9_.]{1,30})/i,'Threads'],[/youtube\.com\/@([A-Za-z0-9_.-]{3,30})/i,'YouTube'],[/linkedin\.com\/in\/([A-Za-z0-9-_%]{3,100})/i,'LinkedIn']];
  for(const[rx,net]of pats){const m=s.match(rx);if(m&&!['p','reel','explore','stories'].includes(m[1].toLowerCase()))return{net,handle:m[1]}}
  const bare=s.replace(/^@/,'');if(/^[A-Za-z0-9_.]{2,30}$/.test(bare))return{net:'',handle:bare};return null}
function postingPattern(text){const lines=String(text).split(/[\n,;]+/).map(x=>x.trim()).filter(Boolean);
  const hours=new Array(24).fill(0),days=new Array(7).fill(0);let ok=0,bad=0,dated=0;const dayNm=['Sun','Mon','Tue','Wed','Thu','Fri','Sat'];
  for(const l of lines){let d=null;
    if(/^\d{10,13}$/.test(l)){d=new Date(l.length===13?+l:+l*1000)}
    else if(/\d{4}-\d{2}-\d{2}/.test(l)||/\d{4}\/\d{2}\/\d{2}/.test(l)){d=new Date(l.replace(' ','T'))}
    else{const m=l.match(/(\d{1,2}):(\d{2})\s*(am|pm)?/i);if(m){let h=+m[1];if(m[3]){const pm=/pm/i.test(m[3]);if(h===12)h=pm?12:0;else if(pm)h+=12}if(h<24){hours[h]++;ok++;continue}}}
    if(d&&!isNaN(d)){hours[d.getHours()]++;days[d.getDay()]++;ok++;dated++}else bad++}
  if(!ok)return null;
  const peak=[...hours.keys()].sort((a,b)=>hours[b]-hours[a]).slice(0,3).filter(h=>hours[h]>0);
  let qStart=0,qMin=Infinity;for(let s=0;s<24;s++){let sum=0;for(let k=0;k<6;k++)sum+=hours[(s+k)%24];if(sum<qMin){qMin=sum;qStart=s}}
  const topDay=dated?dayNm[[...days.keys()].sort((a,b)=>days[b]-days[a])[0]]:'';
  const fmtH=h=>String(h).padStart(2,'0')+':00';
  return{hours,days,ok,bad,dated,peak,quiet:{start:qStart,end:(qStart+6)%24},topDay,fmtH,dayNm}}

/* ---------- MAC OUI (curated common vendors) ---------- */
const OUI={'001A11':'Google','3C5AB4':'Google','F4F5E8':'Google','DA A1 19':'Google','001124':'Apple','F0DBF8':'Apple','A45E60':'Apple','D0E140':'Apple','3C0754':'Apple','F0B479':'Apple','A8667F':'Apple','BCE143':'Apple','04D3CF':'Apple','E0ACCB':'Apple','001377':'Samsung','5CF6DC':'Samsung','E8508B':'Samsung','C01885':'Samsung','D0176A':'Samsung','4C6641':'Samsung','78F882':'Samsung','001E10':'Huawei','48435A':'Huawei','E0191D':'Huawei','0C37DC':'Huawei','ACE215':'Huawei','286ED4':'Huawei','FC64BA':'Xiaomi','64CC2E':'Xiaomi','7451BA':'Xiaomi','286C07':'Xiaomi','F8A45F':'Xiaomi','98FAE3':'Xiaomi','000C29':'VMware','005056':'VMware','080027':'VirtualBox','525400':'QEMU/KVM','001C42':'Parallels','B827EB':'Raspberry Pi','DCA632':'Raspberry Pi','E45F01':'Raspberry Pi','D83ADD':'Raspberry Pi','2CCF67':'Raspberry Pi','18FE34':'Espressif (ESP)','5CCF7F':'Espressif','A020A6':'Espressif','246F28':'Espressif','3C71BF':'Espressif','001B63':'Cisco','00000C':'Cisco','E0D173':'Cisco','00D0B7':'Intel','001517':'Intel','3448ED':'Dell','B8CA3A':'Dell','18DBF2':'Dell','001A4B':'HP','3863BB':'HP','001E0B':'HP','0017FA':'Microsoft','001DD8':'Microsoft','C83F26':'Netgear','A040A0':'Netgear','9C3DCF':'Netgear','503EAA':'TP-Link','EC086B':'TP-Link','B0487A':'TP-Link','1C61B4':'TP-Link','FC7516':'Ubiquiti','802AA8':'Ubiquiti','24A43C':'Ubiquiti','788A20':'Ubiquiti','000E8F':'Sony','FCF152':'Sony','001315':'LG','00E091':'LG','647033':'LG','0050F2':'Microsoft','001F3B':'Intel','7CD1C3':'Amazon','FC65DE':'Amazon','44650D':'Amazon','68375A':'Amazon','0024E4':'Withings','ACBC32':'Apple','D4619D':'Apple','001A79':'TiVo','FCFBFB':'Cisco Meraki','E0CB4E':'ASUSTek','AC220B':'ASUSTek','04D9F5':'ASUSTek','2C56DC':'ASUSTek'};
function macInfo(raw){const hex=String(raw).replace(/[^0-9a-fA-F]/g,'').toUpperCase();if(hex.length<6)return{valid:false};
  const valid=hex.length===12;const b0=parseInt(hex.slice(0,2),16);
  const prefix=hex.slice(0,6);let vendor=OUI[prefix]||OUI[prefix.replace(/(..)(..)(..)/,'$1 $2 $3')]||'';
  return{valid,hex,oui:prefix.replace(/(..)(..)(..)/,'$1:$2:$3'),vendor:vendor||'Not in local database (bundled set covers common vendors)',multicast:(b0&1)===1,local:(b0&2)===2}}
/* ================= QR generator (byte mode, versions 1-10, L/M/Q/H) ================= */
const QR=(function(){
  // GF(256) tables, primitive 0x11d
  const EXP=new Uint8Array(512),LOG=new Uint8Array(256);
  (function(){let x=1;for(let i=0;i<255;i++){EXP[i]=x;LOG[x]=i;x<<=1;if(x&0x100)x^=0x11d}for(let i=255;i<512;i++)EXP[i]=EXP[i-255]})();
  const mul=(a,b)=>a&&b?EXP[LOG[a]+LOG[b]]:0;
  function genPoly(n){let p=[1];for(let i=0;i<n;i++){const np=new Array(p.length+1).fill(0);for(let j=0;j<p.length;j++){np[j]^=mul(p[j],EXP[i]);np[j+1]^=p[j]}p=np}return p.reverse()}
  function rsEncode(data,ec){const gen=genPoly(ec);const res=new Array(ec).fill(0);
    for(let i=0;i<data.length;i++){const factor=data[i]^res[0];res.shift();res.push(0);if(factor)for(let j=0;j<ec;j++)res[j]^=mul(gen[j+1],factor)}return res}
  // [ecPerBlock, g1blocks, g1dc, g2blocks, g2dc] per version(1..10) per level L,M,Q,H
  const EC={L:0,M:1,Q:2,H:3};
  const TB=[
    [[7,1,19,0,0],[10,1,16,0,0],[13,1,13,0,0],[17,1,9,0,0]],
    [[10,1,34,0,0],[16,1,28,0,0],[22,1,22,0,0],[28,1,16,0,0]],
    [[15,1,55,0,0],[26,1,44,0,0],[18,2,17,0,0],[22,2,13,0,0]],
    [[20,1,80,0,0],[18,2,32,0,0],[26,2,24,0,0],[16,4,9,0,0]],
    [[26,1,108,0,0],[24,2,43,0,0],[18,2,15,2,16],[22,2,11,2,12]],
    [[18,2,68,0,0],[16,4,27,0,0],[24,4,19,0,0],[28,4,15,0,0]],
    [[20,2,78,0,0],[18,4,31,0,0],[18,2,14,4,15],[26,4,13,1,14]],
    [[24,2,97,0,0],[22,2,38,2,39],[22,4,18,2,19],[26,4,14,2,15]],
    [[30,2,116,0,0],[22,3,36,2,37],[20,4,16,4,17],[24,4,12,4,13]],
    [[18,2,68,2,69],[26,4,43,1,44],[24,6,19,2,20],[28,6,15,2,16]]
  ];
  const ALIGN=[[],[],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46],[6,28,50]];
  const VERINFO={7:0x7C94,8:0x85BC,9:0x9A99,10:0xA4D3};
  function dataCap(v,lvl){const t=TB[v-1][EC[lvl]];return t[1]*t[2]+t[3]*t[4]}
  function pickVersion(len,lvl){for(let v=1;v<=10;v++){const cap=dataCap(v,lvl);const cci=v<10?1:2;if(len+2+cci<=cap)return v}return null}
  function bits(str){const u=new TextEncoder().encode(str);const lvls=['H','Q','M','L'];let v=null,lvl='M';
    // choose smallest version at M; if too big, drop EC to fit
    for(const L of['M','L']){const vv=pickVersion(u.length,L);if(vv){v=vv;lvl=L;break}}
    if(!v)throw new Error('Too much data for a version-10 QR (max ~250 bytes). Shorten it.');
    const cap=dataCap(v,lvl);const bitArr=[];const put=(val,n)=>{for(let i=n-1;i>=0;i--)bitArr.push((val>>i)&1)};
    put(0b0100,4); // byte mode
    put(u.length,v<10?8:16);
    for(const b of u)put(b,8);
    const totalBits=cap*8;
    for(let i=0;i<4&&bitArr.length<totalBits;i++)bitArr.push(0); // terminator
    while(bitArr.length%8)bitArr.push(0);
    const bytesArr=[];for(let i=0;i<bitArr.length;i+=8){let b=0;for(let j=0;j<8;j++)b=(b<<1)|bitArr[i+j];bytesArr.push(b)}
    const pad=[0xEC,0x11];let pi=0;while(bytesArr.length<cap)bytesArr.push(pad[pi++%2]);
    return{v,lvl,data:bytesArr}}
  function interleave(v,lvl,data){const t=TB[v-1][EC[lvl]];const[ec,g1b,g1d,g2b,g2d]=t;const blocks=[],ecBlocks=[];let p=0;
    for(let i=0;i<g1b;i++){const blk=data.slice(p,p+g1d);p+=g1d;blocks.push(blk);ecBlocks.push(rsEncode(blk,ec))}
    for(let i=0;i<g2b;i++){const blk=data.slice(p,p+g2d);p+=g2d;blocks.push(blk);ecBlocks.push(rsEncode(blk,ec))}
    const out=[];const maxD=Math.max(g1d,g2d);
    for(let i=0;i<maxD;i++)for(const b of blocks)if(i<b.length)out.push(b[i]);
    for(let i=0;i<ec;i++)for(const e of ecBlocks)out.push(e[i]);
    return out}
  function buildMatrix(v,lvl,codewords,mask){const size=17+v*4;const m=Array.from({length:size},()=>new Array(size).fill(null));
    const setF=(r,c,val)=>{m[r][c]=val};
    const finder=(r,c)=>{for(let i=-1;i<=7;i++)for(let j=-1;j<=7;j++){const rr=r+i,cc=c+j;if(rr<0||cc<0||rr>=size||cc>=size)continue;const on=(i>=0&&i<=6&&(j===0||j===6))||(j>=0&&j<=6&&(i===0||i===6))||(i>=2&&i<=4&&j>=2&&j<=4);setF(rr,cc,on?1:0)}};
    finder(0,0);finder(0,size-7);finder(size-7,0);
    for(let i=8;i<size-8;i++){const b=(i%2===0)?1:0;if(m[6][i]===null)m[6][i]=b;if(m[i][6]===null)m[i][6]=b}
    const ap=ALIGN[v];for(const r of ap)for(const c of ap){if((r<=7&&c<=7)||(r<=7&&c>=size-8)||(r>=size-8&&c<=7))continue;for(let i=-2;i<=2;i++)for(let j=-2;j<=2;j++){const on=Math.max(Math.abs(i),Math.abs(j))!==1;m[r+i][c+j]=on?1:0}}
    m[size-8][8]=1; // dark module
    // reserve format areas
    const reserve=(r,c)=>{if(m[r][c]===null)m[r][c]=2};
    for(let i=0;i<9;i++){reserve(8,i);reserve(i,8)}for(let i=0;i<8;i++){reserve(8,size-1-i);reserve(size-1-i,8)}
    if(v>=7){for(let i=0;i<18;i++)reserve(Math.floor(i/3),size-11+i%3),reserve(size-11+i%3,Math.floor(i/3))}
    // place data
    let bitIdx=0;const maskFn=[(r,c)=>(r+c)%2,(r,c)=>r%2,(r,c)=>c%3,(r,c)=>(r+c)%3,(r,c)=>(Math.floor(r/2)+Math.floor(c/3))%2,(r,c)=>((r*c)%2)+((r*c)%3),(r,c)=>(((r*c)%2)+((r*c)%3))%2,(r,c)=>(((r+c)%2)+((r*c)%3))%2][mask];
    let col=size-1,up=true;
    while(col>0){if(col===6)col--;
      for(let i=0;i<size;i++){const r=up?size-1-i:i;for(let cc=0;cc<2;cc++){const c=col-cc;if(m[r][c]!==null&&m[r][c]!==2)continue;if(m[r][c]===2)continue;
        let bit=0;if(bitIdx<codewords.length*8){const byte=codewords[bitIdx>>3];bit=(byte>>(7-(bitIdx&7)))&1;bitIdx++}
        if(maskFn(r,c)===0)bit^=1;m[r][c]=bit}}
      up=!up;col-=2}
    // format info
    const fmtBits=(EC[lvl]===0?0b01:EC[lvl]===1?0b00:EC[lvl]===2?0b11:0b10);const fmt=(fmtBits<<3)|mask;
    let bch=fmt<<10;for(let i=4;i>=0;i--)if((bch>>(i+10))&1)bch^=0x537<<i;const fmt15=((fmt<<10)|bch)^0x5412;
    for(let i=0;i<=5;i++)m[8][i]=(fmt15>>i)&1;m[8][7]=(fmt15>>6)&1;m[8][8]=(fmt15>>7)&1;m[7][8]=(fmt15>>8)&1;
    for(let i=9;i<15;i++)m[14-i][8]=(fmt15>>i)&1;
    for(let i=0;i<8;i++)m[size-1-i][8]=(fmt15>>i)&1;for(let i=8;i<15;i++)m[8][size-15+i]=(fmt15>>i)&1;
    m[size-8][8]=1;
    return{m,size}}
  function versionBits(v){ // 18-bit version info with BCH
    let d=v<<12;let rem=d;for(let i=17;i>=12;i--)if((rem>>i)&1)rem^=0x1f25<<(i-12);return d|(rem&0xFFF)}
  function placeVersion(m,v,size){if(v<7)return;const vb=versionBits(v);for(let i=0;i<18;i++){const bit=(vb>>i)&1;const r=Math.floor(i/3),c=i%3;m[r][size-11+c]=bit;m[size-11+c][r]=bit}}
  function penalty(m,size){let p=0;
    for(let r=0;r<size;r++){let run=1;for(let c=1;c<size;c++){if(m[r][c]===m[r][c-1])run++;else{if(run>=5)p+=3+(run-5);run=1}}if(run>=5)p+=3+(run-5)}
    for(let c=0;c<size;c++){let run=1;for(let r=1;r<size;r++){if(m[r][c]===m[r-1][c])run++;else{if(run>=5)p+=3+(run-5);run=1}}if(run>=5)p+=3+(run-5)}
    for(let r=0;r<size-1;r++)for(let c=0;c<size-1;c++){const a=m[r][c];if(a===m[r][c+1]&&a===m[r+1][c]&&a===m[r+1][c+1])p+=3}
    let dark=0;for(let r=0;r<size;r++)for(let c=0;c<size;c++)if(m[r][c])dark++;
    const ratio=dark/(size*size)*100;p+=Math.floor(Math.abs(ratio-50)/5)*10;return p}
  function generate(text){const{v,lvl,data}=bits(text);const codewords=interleave(v,lvl,data);
    let best=null,bestP=Infinity;for(let mask=0;mask<8;mask++){const{m,size}=buildMatrix(v,lvl,codewords,mask);placeVersion(m,v,size);const p=penalty(m,size);if(p<bestP){bestP=p;best={m,size}}}
    return{matrix:best.m,size:best.size,version:v,level:lvl}}
  return{generate,dataCap}})();

function renderQR(text,px,fg,bg){const q=QR.generate(text);const n=q.size,quiet=4,total=n+quiet*2;const scale=Math.max(2,Math.floor((px||320)/total));
  const c=document.createElement('canvas');c.width=c.height=total*scale;const x=c.getContext('2d');x.fillStyle=bg||'#ffffff';x.fillRect(0,0,c.width,c.height);x.fillStyle=fg||'#0a0a0a';
  for(let r=0;r<n;r++)for(let col=0;col<n;col++)if(q.matrix[r][col])x.fillRect((col+quiet)*scale,(r+quiet)*scale,scale,scale);
  return{canvas:c,version:q.version,level:q.level}}

/* payload builders for "actionable" QR */
function qrPayload(kind,f){
  if(kind==='url')return f.url&&!/^[a-z]+:\/\//i.test(f.url)?'https://'+f.url:f.url;
  if(kind==='text')return f.text||'';
  if(kind==='wifi')return `WIFI:T:${f.enc||'WPA'};S:${(f.ssid||'').replace(/([\\;,:"])/g,'\\$1')};P:${(f.pass||'').replace(/([\\;,:"])/g,'\\$1')};${f.hidden?'H:true;':''};`;
  if(kind==='tel')return 'tel:'+(f.tel||'').replace(/\s/g,'');
  if(kind==='sms')return `SMSTO:${(f.tel||'').replace(/\s/g,'')}:${f.text||''}`;
  if(kind==='email')return `mailto:${f.email||''}${f.subject?'?subject='+encodeURIComponent(f.subject):''}`;
  if(kind==='geo')return `geo:${f.lat||0},${f.lon||0}`;
  if(kind==='app')return f.scheme||'';
  if(kind==='vcard')return `BEGIN:VCARD\nVERSION:3.0\nN:${f.last||''};${f.first||''}\nFN:${(f.first||'')+' '+(f.last||'')}\n${f.org?'ORG:'+f.org+'\n':''}${f.tel?'TEL:'+f.tel+'\n':''}${f.email?'EMAIL:'+f.email+'\n':''}${f.url?'URL:'+f.url+'\n':''}END:VCARD`;
  return''}
/* ================= analyst tools (keyless, on-device) ================= */

/* ---------- MD5 (crypto.subtle has no MD5) ---------- */
function md5(bytes){
  function rl(x,c){return(x<<c)|(x>>>(32-c))}
  function au(a,b){const l=(a&0xFFFF)+(b&0xFFFF),h=(a>>16)+(b>>16)+(l>>16);return(h<<16)|(l&0xFFFF)}
  function cmn(q,a,b,x,s,t){return au(rl(au(au(a,q),au(x,t)),s),b)}
  const FF=(a,b,c,d,x,s,t)=>cmn((b&c)|(~b&d),a,b,x,s,t),GG=(a,b,c,d,x,s,t)=>cmn((b&d)|(c&~d),a,b,x,s,t),
        HH=(a,b,c,d,x,s,t)=>cmn(b^c^d,a,b,x,s,t),II=(a,b,c,d,x,s,t)=>cmn(c^(b|~d),a,b,x,s,t);
  const data=bytes instanceof Uint8Array?bytes:new Uint8Array(bytes);const n=data.length;
  const words=[];for(let i=0;i<n;i++)words[i>>2]=(words[i>>2]||0)|(data[i]<<((i%4)*8));
  words[n>>2]=(words[n>>2]||0)|(0x80<<((n%4)*8));
  const bits=n*8;const len=(((n+8)>>6)+1)*16;while(words.length<len)words.push(0);words[len-2]=bits&0xFFFFFFFF;words[len-1]=Math.floor(bits/0x100000000);
  let a=1732584193,b=-271733879,c=-1732584194,d=271733878;
  for(let i=0;i<words.length;i+=16){const oa=a,ob=b,oc=c,od=d;
    a=FF(a,b,c,d,words[i],7,-680876936);d=FF(d,a,b,c,words[i+1],12,-389564586);c=FF(c,d,a,b,words[i+2],17,606105819);b=FF(b,c,d,a,words[i+3],22,-1044525330);
    a=FF(a,b,c,d,words[i+4],7,-176418897);d=FF(d,a,b,c,words[i+5],12,1200080426);c=FF(c,d,a,b,words[i+6],17,-1473231341);b=FF(b,c,d,a,words[i+7],22,-45705983);
    a=FF(a,b,c,d,words[i+8],7,1770035416);d=FF(d,a,b,c,words[i+9],12,-1958414417);c=FF(c,d,a,b,words[i+10],17,-42063);b=FF(b,c,d,a,words[i+11],22,-1990404162);
    a=FF(a,b,c,d,words[i+12],7,1804603682);d=FF(d,a,b,c,words[i+13],12,-40341101);c=FF(c,d,a,b,words[i+14],17,-1502002290);b=FF(b,c,d,a,words[i+15],22,1236535329);
    a=GG(a,b,c,d,words[i+1],5,-165796510);d=GG(d,a,b,c,words[i+6],9,-1069501632);c=GG(c,d,a,b,words[i+11],14,643717713);b=GG(b,c,d,a,words[i],20,-373897302);
    a=GG(a,b,c,d,words[i+5],5,-701558691);d=GG(d,a,b,c,words[i+10],9,38016083);c=GG(c,d,a,b,words[i+15],14,-660478335);b=GG(b,c,d,a,words[i+4],20,-405537848);
    a=GG(a,b,c,d,words[i+9],5,568446438);d=GG(d,a,b,c,words[i+14],9,-1019803690);c=GG(c,d,a,b,words[i+3],14,-187363961);b=GG(b,c,d,a,words[i+8],20,1163531501);
    a=GG(a,b,c,d,words[i+13],5,-1444681467);d=GG(d,a,b,c,words[i+2],9,-51403784);c=GG(c,d,a,b,words[i+7],14,1735328473);b=GG(b,c,d,a,words[i+12],20,-1926607734);
    a=HH(a,b,c,d,words[i+5],4,-378558);d=HH(d,a,b,c,words[i+8],11,-2022574463);c=HH(c,d,a,b,words[i+11],16,1839030562);b=HH(b,c,d,a,words[i+14],23,-35309556);
    a=HH(a,b,c,d,words[i+1],4,-1530992060);d=HH(d,a,b,c,words[i+4],11,1272893353);c=HH(c,d,a,b,words[i+7],16,-155497632);b=HH(b,c,d,a,words[i+10],23,-1094730640);
    a=HH(a,b,c,d,words[i+13],4,681279174);d=HH(d,a,b,c,words[i],11,-358537222);c=HH(c,d,a,b,words[i+3],16,-722521979);b=HH(b,c,d,a,words[i+6],23,76029189);
    a=HH(a,b,c,d,words[i+9],4,-640364487);d=HH(d,a,b,c,words[i+12],11,-421815835);c=HH(c,d,a,b,words[i+15],16,530742520);b=HH(b,c,d,a,words[i+2],23,-995338651);
    a=II(a,b,c,d,words[i],6,-198630844);d=II(d,a,b,c,words[i+7],10,1126891415);c=II(c,d,a,b,words[i+14],15,-1416354905);b=II(b,c,d,a,words[i+5],21,-57434055);
    a=II(a,b,c,d,words[i+12],6,1700485571);d=II(d,a,b,c,words[i+3],10,-1894986606);c=II(c,d,a,b,words[i+10],15,-1051523);b=II(b,c,d,a,words[i+1],21,-2054922799);
    a=II(a,b,c,d,words[i+8],6,1873313359);d=II(d,a,b,c,words[i+15],10,-30611744);c=II(c,d,a,b,words[i+6],15,-1560198380);b=II(b,c,d,a,words[i+13],21,1309151649);
    a=II(a,b,c,d,words[i+4],6,-145523070);d=II(d,a,b,c,words[i+11],10,-1120210379);c=II(c,d,a,b,words[i+2],15,718787259);b=II(b,c,d,a,words[i+9],21,-343485551);
    a=au(a,oa);b=au(b,ob);c=au(c,oc);d=au(d,od)}
  const toHex=x=>{let s='';for(let i=0;i<4;i++)s+=((x>>(i*8))&0xFF).toString(16).padStart(2,'0');return s};
  return toHex(a)+toHex(b)+toHex(c)+toHex(d)}
async function hashFile(bytes){const u=bytes instanceof Uint8Array?bytes:new Uint8Array(bytes);
  return{md5:md5(u),sha1:await sha('SHA-1',u),sha256:await sha('SHA-256',u),size:u.length}}

/* ---------- ZIP reader + inflate (for docx/xlsx/pptx) ---------- */
async function inflateRaw(bytes){if(typeof DecompressionStream==='undefined')throw new Error('DecompressionStream unavailable');
  const ds=new DecompressionStream('deflate-raw');const w=ds.writable.getWriter();w.write(bytes);w.close();
  const out=[];const r=ds.readable.getReader();for(;;){const{done,value}=await r.read();if(done)break;out.push(value)}
  let len=0;out.forEach(c=>len+=c.length);const res=new Uint8Array(len);let o=0;out.forEach(c=>{res.set(c,o);o+=c.length});return res}
async function zipRead(buf,wanted){const dv=new DataView(buf);const u=new Uint8Array(buf);const out={};
  let eocd=-1;for(let i=dv.byteLength-22;i>=0&&i>dv.byteLength-65558;i--){if(dv.getUint32(i,true)===0x06054b50){eocd=i;break}}
  if(eocd<0)throw new Error('Not a ZIP/Office file');
  let cdoff=dv.getUint32(eocd+16,true),cnt=dv.getUint16(eocd+10,true);
  for(let k=0,p=cdoff;k<cnt&&p+46<=dv.byteLength;k++){if(dv.getUint32(p,true)!==0x02014b50)break;
    const method=dv.getUint16(p+10,true),csize=dv.getUint32(p+20,true),nlen=dv.getUint16(p+28,true),elen=dv.getUint16(p+30,true),clen=dv.getUint16(p+32,true),lho=dv.getUint32(p+42,true);
    const name=new TextDecoder().decode(u.subarray(p+46,p+46+nlen));
    if(!wanted||wanted.includes(name)){const lnlen=dv.getUint16(lho+26,true),lelen=dv.getUint16(lho+28,true);const ds=lho+30+lnlen+lelen;const comp=u.subarray(ds,ds+csize);
      try{out[name]=method===0?new TextDecoder().decode(comp):new TextDecoder().decode(await inflateRaw(comp))}catch(e){out[name]='';}}
    p+=46+nlen+elen+clen}
  return out}
async function officeMeta(buf){const files=await zipRead(buf,['docProps/core.xml','docProps/app.xml','docProps/custom.xml','[Content_Types].xml']);
  const core=files['docProps/core.xml']||'',app=files['docProps/app.xml']||'';const g=(x,tag)=>{const m=x.match(new RegExp('<'+tag+'[^>]*>([\\s\\S]*?)</'+tag+'>'));return m?m[1].trim():''};
  const ct=files['[Content_Types].xml']||'';let kind='Office document';if(/word\//.test(ct))kind='Word (.docx)';else if(/spreadsheetml|xl\//.test(ct))kind='Excel (.xlsx)';else if(/presentationml|ppt\//.test(ct))kind='PowerPoint (.pptx)';
  return{kind,creator:g(core,'dc:creator'),lastModifiedBy:g(core,'cp:lastModifiedBy'),created:g(core,'dcterms:created'),modified:g(core,'dcterms:modified'),revision:g(core,'cp:revision'),title:g(core,'dc:title'),subject:g(core,'dc:subject'),keywords:g(core,'cp:keywords'),description:g(core,'dc:description'),
    application:g(app,'Application'),appVersion:g(app,'AppVersion'),company:g(app,'Company'),manager:g(app,'Manager'),template:g(app,'Template'),totalTime:g(app,'TotalTime'),pages:g(app,'Pages')||g(app,'Slides'),words:g(app,'Words'),
    custom:files['docProps/custom.xml']?[...files['docProps/custom.xml'].matchAll(/name="([^"]+)"[^>]*>\s*<vt:[^>]+>([^<]*)/g)].map(m=>m[1]+'='+m[2]).slice(0,10):[]}}

/* ---------- PDF metadata ---------- */
function pdfMeta(buf){const u=new Uint8Array(buf);let s='';const lim=Math.min(u.length,3000000);for(let i=0;i<lim;i++)s+=String.fromCharCode(u[i]);
  const out={pages:(s.match(/\/Type\s*\/Page[^s]/g)||[]).length||(s.match(/\/Type\s*\/Pages/)?'?':0),encrypted:/\/Encrypt\b/.test(s),hasJS:/\/JavaScript\b|\/JS\b|\/OpenAction\b|\/AA\b/.test(s),hasForm:/\/AcroForm\b/.test(s),hasEmbedded:/\/EmbeddedFile/.test(s)};
  const ver=s.match(/^%PDF-(\d\.\d)/);out.version=ver?ver[1]:'';
  const infoKeys=['Title','Author','Subject','Keywords','Creator','Producer','CreationDate','ModDate'];infoKeys.forEach(k=>{const m=s.match(new RegExp('/'+k+'\\s*\\(([^)]*)\\)'));if(m&&m[1].trim())out[k]=m[1].replace(/\\(.)/g,'$1').trim();else{const h=s.match(new RegExp('/'+k+'\\s*<([0-9A-Fa-f]+)>'));if(h){try{out[k]=decodeURIComponent(h[1].replace(/(..)/g,'%$1')).replace(/\u0000/g,'').trim()}catch(_){}}}});
  const a=s.indexOf('<x:xmpmeta');if(a>=0){const b=s.indexOf('</x:xmpmeta>',a);if(b>a)out.xmp=xmpFacts(s.slice(a,b+12))}
  const fmt=d=>{const m=String(d).match(/D:(\d{4})(\d{2})(\d{2})(\d{2})?(\d{2})?/);return m?`${m[1]}-${m[2]}-${m[3]}${m[4]?' '+m[4]+':'+(m[5]||'00'):''}`:d};
  if(out.CreationDate)out.CreationDate=fmt(out.CreationDate);if(out.ModDate)out.ModDate=fmt(out.ModDate);return out}

/* ---------- strings extractor ---------- */
function extractStrings(bytes,min=5,max=800){const u=bytes instanceof Uint8Array?bytes:new Uint8Array(bytes);const res=[];let cur='';
  for(let i=0;i<u.length&&res.length<max;i++){const c=u[i];if(c>=32&&c<127){cur+=String.fromCharCode(c)}else{if(cur.length>=min)res.push(cur);cur=''}}
  if(cur.length>=min)res.push(cur);return res}

/* ---------- email header analyzer ---------- */
function analyzeEmailHeaders(raw){const text=String(raw).replace(/\r\n/g,'\n');const head=text.split(/\n\n/)[0]||text;
  const lines=head.split('\n');const unfolded=[];for(const l of lines){if(/^[ \t]/.test(l)&&unfolded.length)unfolded[unfolded.length-1]+=' '+l.trim();else unfolded.push(l)}
  const get=name=>unfolded.filter(l=>l.toLowerCase().startsWith(name.toLowerCase()+':')).map(l=>l.slice(l.indexOf(':')+1).trim());
  const first=name=>get(name)[0]||'';
  const received=get('Received');const hops=received.map(r=>{const ip=(r.match(/\[?((?:\d{1,3}\.){3}\d{1,3})\]?/)||[])[1]||'';const from=(r.match(/from\s+([^\s;]+)/i)||[])[1]||'';const by=(r.match(/by\s+([^\s;]+)/i)||[])[1]||'';const date=(r.match(/;\s*(.+)$/)||[])[1]||'';return{from,by,ip,date}}).reverse();
  const auth=get('Authentication-Results').join(' ')+' '+first('ARC-Authentication-Results');
  const res={from:first('From'),returnPath:first('Return-Path').replace(/[<>]/g,''),replyTo:first('Reply-To'),to:first('To'),subject:first('Subject'),date:first('Date'),messageId:first('Message-ID'),
    mailer:first('X-Mailer')||first('User-Agent'),origIP:first('X-Originating-IP').replace(/[\[\]]/g,''),listUnsub:first('List-Unsubscribe'),
    spf:(auth.match(/spf=(\w+)/i)||[])[1]||'',dkim:(auth.match(/dkim=(\w+)/i)||[])[1]||'',dmarc:(auth.match(/dmarc=(\w+)/i)||[])[1]||'',hops,hopCount:received.length};
  const fromDom=(res.from.match(/@([^\s>]+)/)||[])[1]||'';const rpDom=(res.returnPath.match(/@([^\s>]+)/)||[])[1]||'';const replyDom=(res.replyTo.match(/@([^\s>]+)/)||[])[1]||'';
  const flags=[];
  if(res.spf&&/fail|softfail/i.test(res.spf))flags.push(['r','SPF '+res.spf]);
  if(res.dkim&&/fail|none/i.test(res.dkim))flags.push(['a','DKIM '+res.dkim]);
  if(res.dmarc&&/fail/i.test(res.dmarc))flags.push(['r','DMARC '+res.dmarc]);
  if(fromDom&&rpDom&&fromDom.toLowerCase()!==rpDom.toLowerCase())flags.push(['a',`From domain (${fromDom}) ≠ Return-Path (${rpDom})`]);
  if(fromDom&&replyDom&&fromDom.toLowerCase()!==replyDom.toLowerCase())flags.push(['a',`Reply-To domain differs (${replyDom})`]);
  if(!res.spf&&!res.dkim&&!res.dmarc)flags.push(['a','No authentication results present']);
  if(!flags.length)flags.push(['w','No obvious spoofing flags — authentication passed']);
  res.flags=flags;res.fromDom=fromDom;res.originIP=res.origIP||(hops[0]&&hops[0].ip)||'';return res}

/* ---------- decoders ---------- */
function tryDecode(kind,s){s=s.trim();try{
  if(kind==='b64d')return decodeURIComponent(escape(atob(s.replace(/-/g,'+').replace(/_/g,'/'))));
  if(kind==='b64e')return btoa(unescape(encodeURIComponent(s)));
  if(kind==='urld')return decodeURIComponent(s);
  if(kind==='urle')return encodeURIComponent(s);
  if(kind==='hexd')return s.replace(/[^0-9a-fA-F]/g,'').replace(/(..)/g,(m,h)=>String.fromCharCode(parseInt(h,16)));
  if(kind==='hexe')return[...s].map(c=>c.charCodeAt(0).toString(16).padStart(2,'0')).join('');
  if(kind==='rot13')return s.replace(/[a-zA-Z]/g,c=>String.fromCharCode((c<='Z'?90:122)>=(c=c.charCodeAt(0)+13)?c:c-26));
  if(kind==='ts'){let n=parseInt(s,10);if(!n)return'invalid';if(s.length<=10)n*=1000;return new Date(n).toISOString()+' UTC'}
  if(kind==='jwt'){const p=s.split('.');if(p.length<2)return'Not a JWT';const dec=x=>JSON.parse(decodeURIComponent(escape(atob(x.replace(/-/g,'+').replace(/_/g,'/')))));
    const h=dec(p[0]),b=dec(p[1]);let extra='';if(b.exp)extra='\n\nExpires: '+new Date(b.exp*1000).toISOString()+(b.exp*1000<Date.now()?' (EXPIRED)':'');if(b.iat)extra+='\nIssued: '+new Date(b.iat*1000).toISOString();
    return'HEADER\n'+JSON.stringify(h,null,2)+'\n\nPAYLOAD\n'+JSON.stringify(b,null,2)+extra}
}catch(e){return'decode error: '+e.message}return''}

/* ---------- passphrase ---------- */
const WL='able acid aged army atom aunt back band bank bare bark barn base bath beam bean bear beat beef bell belt bend best bike bird bite blue boat body bold bolt bone book boot born boss both bowl bulk bull bush busy cake calm camp cane card care cart case cash cave cell chat chef chip city clam claw clay clip club coal coat code coin cold comb cone cook cool cope copy cord core cork corn cost crew crop cube cult curl dark dart dash data date dawn deal dean deep deer desk dial dice diet dirt dish dock doll dome door dose dove drag draw drum dual duck dune dusk dust duty earn east easy edge exit face fact fade fair fall farm fast fate fawn fear feat feed feel fell fern file fill film find fine fire firm fish five flag flat flax flee flew flex flip flow foam fold font food foot fork form fort four fuel full fund gain game gate gear gift gold golf gone good gram gray grid grim grip grit gulf hair half hall hand hard hare harm hawk haze head heal heap heat heir herd here hero hide high hill hint hive hold hole holy hood hook hope horn host hour huge hull hunt hush icon idea inch iron isle item jade jail jazz joke jump junk keen keep kelp kept kick kind king kiss kite knee knit knob knot know lace lack lake lamb lamp land lane lark last late lawn lead leaf leak lean leap left lend lens levy lily limb lime line link lion list load loaf loan lock loft logo lone long look loop lord lose loss loud love luck lump lung lush mace main make male mall mane many mare mark mask mast mate math maze meal mean meat meet melt menu mere mesh mild mile milk mill mind mine mint mist moat mode mole monk mood moon moss most moth move much mule myth nail name navy near neat neck need nest news next nice node none noon norm nose note noun nova numb oath odds okay only onto open oral oval oven owl pace pack pact page pain pair pale palm park part pass past path peak pear peat peel pile pine pink pint pipe plan play plea plot plow plug plum poem poet pole poll pond pony pool poor pore port pose post pour pray prey prop pull pump pure push quit quiz race rack raft rail rain rake ramp rank rare rate read real reed reef reel rely rest rice rich ride ring riot ripe rise risk road roar robe rock rode role roll roof room root rope rose ruby ruin rule rush rust sail salt sand save scan seal seat seed seek self sell semi send sift sign silk silo sing sink site size skin skip slab slam slat sled slim slip slot slow slug snap snow soap sock soda sofa soft soil sole song sort soul soup sour span spin spot star stay stem step stir stop stow stub swan swap swim tail take tale talk tall tank tape tart task team tear teen tell tend tent term test text than that thaw them then thin this tide tidy tier tile till time tiny toad toll tomb tone tool toll torn tour town trap tray tree trek trim trip tube tune turf turn twin type unit urge used user vain vale vane vary vase vast veil vein vent verb very vest veto vial vibe view vine viny visa vise void volt vote wade wage wait wake walk wall wand want ward ware warm warn wart wash wasp wave wavy weak wear weed week weep well went were west wide wife wild will wind wine wing wink wipe wire wise wish wolf wood wool word wore work worm worn wrap yard yarn yawn year yell yoga yolk your zero zone zoom'.split(' ');
function genPassphrase(words=5,sep='-'){const arr=new Uint32Array(words);crypto.getRandomValues(arr);const w=[...arr].map(x=>WL[x%WL.length]);const d=crypto.getRandomValues(new Uint32Array(1))[0]%100;const bits=Math.round(words*Math.log2(WL.length)+6.6);return{phrase:w.join(sep)+sep+d,bits}}
function pwStrength(pw){if(!pw)return{bits:0,label:'—'};let set=0;if(/[a-z]/.test(pw))set+=26;if(/[A-Z]/.test(pw))set+=26;if(/\d/.test(pw))set+=10;if(/[^a-zA-Z0-9]/.test(pw))set+=33;
  const uniq=new Set(pw).size;const eff=Math.min(pw.length,uniq+Math.floor(pw.length/3));const bits=Math.round(eff*Math.log2(set||1));
  const label=bits<40?'WEAK':bits<60?'FAIR':bits<80?'STRONG':'VERY STRONG';return{bits,label}}

/* ---------- subdomain takeover fingerprints ---------- */
const TAKEOVER=[[/\.github\.io$/,'GitHub Pages'],[/\.herokudns\.com$|\.herokuapp\.com$/,'Heroku'],[/\.s3[.-].*amazonaws\.com$|\.s3\.amazonaws\.com$/,'AWS S3'],[/\.cloudfront\.net$/,'CloudFront'],[/\.azurewebsites\.net$|\.cloudapp\.net$|\.trafficmanager\.net$|\.blob\.core\.windows\.net$/,'Azure'],[/\.ghost\.io$/,'Ghost'],[/\.wordpress\.com$/,'WordPress'],[/\.pantheonsite\.io$/,'Pantheon'],[/\.fastly\.net$/,'Fastly'],[/\.netlify\.app$|\.netlify\.com$/,'Netlify'],[/\.readthedocs\.io$/,'Read the Docs'],[/\.surge\.sh$/,'Surge'],[/\.bitbucket\.io$/,'Bitbucket'],[/\.zendesk\.com$/,'Zendesk'],[/\.helpscoutdocs\.com$/,'Help Scout'],[/\.statuspage\.io$/,'Statuspage'],[/\.uservoice\.com$/,'UserVoice'],[/\.wpengine\.com$/,'WP Engine'],[/\.shopify\.com$/,'Shopify'],[/\.myshopify\.com$/,'Shopify'],[/\.webflow\.io$/,'Webflow'],[/\.vercel\.app$|\.now\.sh$/,'Vercel']];
async function takeoverScan(subs,onStep){const out=[];let i=0;
  for(const s of subs){i++;onStep&&onStep(i,subs.length);try{const c=await doh(s,'CNAME').catch(()=>[]);const tgt=(c[0]&&c[0].data||'').replace(/\.$/,'');
    if(tgt){const fp=TAKEOVER.find(f=>f[0].test(tgt));if(fp){const a=await doh(s,'A').catch(()=>[]);out.push({sub:s,cname:tgt,service:fp[1],resolves:a.length>0,risk:a.length?'points to '+fp[1]+' (verify ownership)':'DANGLING → '+fp[1]+' (possible takeover)'})}}}catch(e){}}
  return out}

/* ---------- typosquat generator ---------- */
function typoVariants(domain){const d=domain.toLowerCase();const dot=d.lastIndexOf('.');const name=d.slice(0,dot),tld=d.slice(dot+1);const set=new Set();
  const alpha='abcdefghijklmnopqrstuvwxyz';
  for(let i=0;i<name.length;i++){set.add(name.slice(0,i)+name.slice(i+1)+'.'+tld);
    for(const c of alpha)if(c!==name[i])set.add(name.slice(0,i)+c+name.slice(i+1)+'.'+tld);
    if(i<name.length-1)set.add(name.slice(0,i)+name[i+1]+name[i]+name.slice(i+2)+'.'+tld);
    set.add(name.slice(0,i+1)+name[i]+name.slice(i+1)+'.'+tld)}
  const homo={o:'0',l:'1',i:'1',e:'3',a:'4',s:'5',b:'8',g:'9'};for(const[a,b]of Object.entries(homo))if(name.includes(a))set.add(name.replace(a,b)+'.'+tld);
  ['com','net','org','co','io','info','online','site','pk','app'].forEach(t=>{if(t!==tld)set.add(name+'.'+t)});
  ['-','app','-app','login','secure','my','account','mail','portal'].forEach(p=>{set.add(name+p+'.'+tld);set.add(p+name+'.'+tld)});
  set.delete(d);return[...set].filter(x=>/^[a-z0-9.-]+$/.test(x)).slice(0,120)}
async function typoScan(domain,onStep){const vars=typoVariants(domain);const live=[];let i=0;
  const chunk=8;for(let k=0;k<vars.length;k+=chunk){const batch=vars.slice(k,k+chunk);
    await Promise.all(batch.map(async v=>{i++;try{const a=await doh(v,'A').catch(()=>[]);if(a.length)live.push({domain:v,ip:a[0].data})}catch(e){}}));onStep&&onStep(Math.min(i,vars.length),vars.length)}
  return{checked:vars.length,live}}

/* ---------- DNSSEC ---------- */
async function dnssecCheck(d){try{const r=await fetchX(`https://cloudflare-dns.com/dns-query?name=${E(d)}&type=DNSKEY&do=1`,{headers:{accept:'application/dns-json'}},9000);const j=await r.json();
  const keys=(j.Answer||[]).filter(a=>a.type===48).length;return{enabled:keys>0||!!j.AD,keys,ad:!!j.AD}}catch(e){return{error:errMsg(e)}}}

/* ---------- ASN / geo ---------- */
async function asnGeo(ip){const out={ip,errors:[]};
  try{const r=await fetchX(`https://api.bgpview.io/ip/${E(ip)}`,{},10000);if(r.ok){const j=await r.json();const d=j.data||{};out.asn=(d.prefixes&&d.prefixes[0]&&d.prefixes[0].asn)||{};out.prefix=d.prefixes&&d.prefixes[0]&&d.prefixes[0].prefix;out.rir=d.rir_allocation&&d.rir_allocation.rir_name}else out.errors.push('bgpview HTTP '+r.status)}catch(e){out.errors.push('bgpview: '+errMsg(e))}
  try{const r=await fetchX(`https://ipwho.is/${E(ip)}`,{},10000);if(r.ok){const j=await r.json();if(j.success!==false)out.geo={country:j.country,region:j.region,city:j.city,isp:j.connection&&j.connection.isp,org:j.connection&&j.connection.org,lat:j.latitude,lon:j.longitude}}}catch(e){out.errors.push('ipwho: '+errMsg(e))}
  return out}

/* ---------- metadata stripper ---------- */
async function stripImage(file){const buf=await file.arrayBuffer();const img=await loadImg(URL.createObjectURL(new Blob([buf],{type:file.type})));
  const c=document.createElement('canvas');c.width=img.naturalWidth;c.height=img.naturalHeight;c.getContext('2d').drawImage(img,0,0);
  const type=/png/i.test(file.type)?'image/png':'image/jpeg';return new Promise(res=>c.toBlob(b=>res(b),type,0.95))}

/* ---------- full text search ---------- */
function searchAll(q){q=q.toLowerCase().trim();if(!q)return[];const hits=[];
  S.cases.forEach(c=>{c.entities.forEach(e=>{const hay=[e.value,e.label,e.notes,(e.tags||[]).join(' '),e.source].join(' ').toLowerCase();if(hay.includes(q))hits.push({case:c,type:'entity',e})});
    c.events.forEach(ev=>{if((ev.title+' '+ev.detail).toLowerCase().includes(q))hits.push({case:c,type:'event',ev})})});
  return hits.slice(0,80)}

/* ---------- IOC export ---------- */
function exportIOCs(fmt){const c=cur();const map={email:'email-addr',domain:'domain-name',subdomain:'domain-name',host:'ipv4-addr',url:'url',phone:'phone',image:'file'};
  const items=c.entities.filter(e=>map[e.type]).map(e=>({type:e.type,value:e.value,source:e.source,tags:(e.tags||[]).join('|')}));
  if(fmt==='csv'){const rows=[['type','value','source','tags'],...items.map(i=>[i.type,i.value,i.source,i.tags])];return{data:rows.map(r=>r.map(x=>`"${String(x).replace(/"/g,'""')}"`).join(',')).join('\n'),name:'iocs.csv',mime:'text/csv'}}
  if(fmt==='misp'){const attrs=items.map(i=>({type:({email:'email-src',domain:'domain',subdomain:'domain',host:'ip-dst',url:'url',phone:'phone-number'})[i.type]||'text',value:i.value,category:'Network activity'}));return{data:JSON.stringify({Event:{info:c.name,date:new Date().toISOString().slice(0,10),Attribute:attrs}},null,2),name:'misp-event.json',mime:'application/json'}}
  if(fmt==='stix'){const now2=new Date().toISOString();const objs=items.map(i=>{const pat=({email:`[email-addr:value='${i.value}']`,domain:`[domain-name:value='${i.value}']`,subdomain:`[domain-name:value='${i.value}']`,host:`[ipv4-addr:value='${i.value}']`,url:`[url:value='${i.value}']`})[i.type];return pat?{type:'indicator',spec_version:'2.1',id:'indicator--'+uid()+'-'+uid(),created:now2,modified:now2,name:i.value,pattern:pat,pattern_type:'stix',valid_from:now2}:null}).filter(Boolean);
    return{data:JSON.stringify({type:'bundle',id:'bundle--'+uid(),objects:objs},null,2),name:'stix-bundle.json',mime:'application/json'}}}
/* ================= advanced forensics + mail helpers ================= */

/* ---------- appended data / polyglot detection ---------- */
function scanAppended(buf){const u=new Uint8Array(buf);const out={trailing:0,at:0,embeds:[]};
  const dv=new DataView(buf);let end=u.length;
  if(u.length>3&&dv.getUint16(0)===0xFFD8){ // JPEG: find last FFD9
    for(let i=u.length-2;i>=2;i--){if(u[i]===0xFF&&u[i+1]===0xD9){end=i+2;break}}
  }else if(u.length>8&&dv.getUint32(0)===0x89504E47){ // PNG: IEND + 4 crc
    for(let i=u.length-8;i>=8;i--){if(u[i]===0x49&&u[i+1]===0x45&&u[i+2]===0x4E&&u[i+3]===0x44){end=i+8;break}}
  }else return out;
  out.trailing=u.length-end;out.at=end;
  // scan whole file for embedded container signatures past the header
  const sigs=[[[0x50,0x4B,0x03,0x04],'ZIP / Office / APK'],[[0x52,0x61,0x72,0x21],'RAR'],[[0x37,0x7A,0xBC,0xAF],'7-Zip'],[[0x25,0x50,0x44,0x46],'PDF'],[[0x1F,0x8B],'GZIP'],[[0x75,0x73,0x74,0x61,0x72],'TAR']];
  for(const[sig,name]of sigs){const from= name==='PDF'?8:4;for(let i=from;i<u.length-sig.length;i++){let ok=true;for(let k=0;k<sig.length;k++)if(u[i+k]!==sig[k]){ok=false;break}if(ok){out.embeds.push({name,offset:i});break}}}
  return out}

/* ---------- entropy + secret scanning ---------- */
function shannon(s){if(!s)return 0;const f={};for(const c of s)f[c]=(f[c]||0)+1;let h=0;const n=s.length;for(const k in f){const p=f[k]/n;h-=p*Math.log2(p)}return h}
const SECRET_RX=[[/AKIA[0-9A-Z]{16}/g,'AWS access key'],[/(?:ASIA)[0-9A-Z]{16}/g,'AWS temp key'],[/AIza[0-9A-Za-z_\-]{35}/g,'Google API key'],[/gh[pousr]_[0-9A-Za-z]{36}/g,'GitHub token'],[/xox[baprs]-[0-9A-Za-z-]{10,}/g,'Slack token'],[/sk-[A-Za-z0-9]{20,}/g,'OpenAI-style key'],[/eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+/g,'JWT'],[/-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g,'Private key block'],[/(?:r|s)k_live_[0-9A-Za-z]{20,}/g,'Stripe live key'],[/SG\.[\w\-]{22}\.[\w\-]{43}/g,'SendGrid key'],[/glpat-[0-9A-Za-z_\-]{20}/g,'GitLab PAT'],[/(?:password|passwd|pwd|secret|api[_-]?key|token)\s*[=:]\s*["']?[^\s"'<>]{6,}/gi,'Hardcoded credential']];
function scanSecrets(text){const t=String(text);const hits=[];SECRET_RX.forEach(([rx,name])=>{const m=t.match(rx);if(m)[...new Set(m)].slice(0,8).forEach(v=>hits.push({name,value:v.length>60?v.slice(0,57)+'…':v}))});
  // high-entropy tokens not already caught
  (t.match(/[A-Za-z0-9+/=_\-]{24,}/g)||[]).forEach(tok=>{if(shannon(tok)>4.3&&!hits.some(h=>tok.startsWith(h.value.slice(0,12))))hits.push({name:'High-entropy token',value:tok.length>60?tok.slice(0,57)+'…':tok})});
  const seen=new Set();return hits.filter(h=>{const k=h.value;if(seen.has(k))return false;seen.add(k);return true}).slice(0,20)}

/* ---------- hash identifier ---------- */
function hashIdentify(s){s=String(s).trim();const L=s.length;const hex=/^[a-fA-F0-9]+$/.test(s);const guesses=[];
  if(/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(s))return['bcrypt'];
  if(/^\$argon2(id|i|d)\$/.test(s))return['Argon2'];
  if(/^\$6\$/.test(s))return['SHA-512 crypt (Linux shadow)'];if(/^\$5\$/.test(s))return['SHA-256 crypt'];if(/^\$1\$/.test(s))return['MD5 crypt'];
  if(/^[a-fA-F0-9]{32}:[a-fA-F0-9]{32}$/.test(s))return['NTLM:LM pair'];
  if(hex){if(L===32)guesses.push('MD5','NTLM','MD4');if(L===40)guesses.push('SHA-1');if(L===56)guesses.push('SHA-224');if(L===64)guesses.push('SHA-256');if(L===96)guesses.push('SHA-384');if(L===128)guesses.push('SHA-512');}
  if(/^[a-fA-F0-9]{8}$/.test(s))guesses.push('CRC-32 / short');
  if(/^[A-Za-z0-9+/]{27}=$/.test(s))guesses.push('SHA-1 (base64)');
  return guesses.length?guesses:['Unknown format']}

/* ---------- punycode / IDN homograph check ---------- */
function idnCheck(host){const parts=String(host).toLowerCase().split('.');const flags=[];
  parts.forEach(p=>{if(p.startsWith('xn--'))flags.push('Punycode label: '+p+' (internationalised — verify it is not a lookalike)');
    if(/[^\x00-\x7f]/.test(p)){const hasLatin=/[a-z]/.test(p),hasCyr=/[Ѐ-ӿ]/.test(p),hasGrk=/[Ͱ-Ͽ]/.test(p);if((hasLatin&&hasCyr)||(hasLatin&&hasGrk))flags.push('Mixed scripts in "'+p+'" — classic homograph spoof')}});
  return flags}

/* ---------- richer email: hop delays + body URLs/attachments ---------- */
function enrichEmail(raw){const base=analyzeEmailHeaders(raw);const text=String(raw).replace(/\r\n/g,'\n');
  // hop delays
  const times=base.hops.map(h=>{const d=new Date(h.date);return isNaN(d)?null:d.getTime()});
  base.delays=[];for(let i=1;i<times.length;i++){if(times[i]&&times[i-1]){const sec=Math.round((times[i]-times[i-1])/1000);base.delays.push({step:i,sec})}}
  base.slowHops=base.delays.filter(d=>d.sec>60);
  // body: everything after first blank line
  const body=text.split(/\n\n/).slice(1).join('\n\n');
  base.urls=[...new Set((body.match(/https?:\/\/[^\s"'<>)\]]+/gi)||[]).map(u=>u.replace(/[.,;]+$/,'')))].slice(0,30);
  base.urlHosts=[...new Set(base.urls.map(u=>{try{return new URL(u).hostname}catch(e){return''}}).filter(Boolean))];
  base.attachments=[...new Set((text.match(/filename="?([^"\n;]+\.[a-z0-9]{1,8})"?/gi)||[]).map(m=>m.replace(/filename=/i,'').replace(/"/g,'').trim()))].slice(0,20);
  base.riskyAttach=base.attachments.filter(a=>/\.(exe|scr|js|vbs|jar|bat|cmd|com|pif|hta|lnk|iso|img|docm|xlsm|pptm|zip|rar|7z|html?)$/i.test(a));
  // url host vs from-domain mismatch
  base.urlMismatch=base.fromDom&&base.urlHosts.some(h=>!h.endsWith(base.fromDom)&&base.fromDom&&!base.fromDom.endsWith(h.replace(/^www\./,'')));
  return base}

/* ---------- extra mail-security DNS records ---------- */
async function mailSecExtra(d){const out={};
  const tryTxt=async(name,key)=>{try{const r=await doh(name,'TXT');const v=r.map(x=>x.data).join(' ');if(v.trim())out[key]=v}catch(e){}};
  await Promise.all([tryTxt('_dmarc.'+d,'dmarc'),tryTxt('default._bimi.'+d,'bimi'),tryTxt('_mta-sts.'+d,'mtasts'),tryTxt('_smtp._tls.'+d,'tlsrpt')]);
  return out}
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
/* ================= link-analysis canvas ================= */
function GraphView(host){const c=cur();if(!c)return;
  host.innerHTML=`<div id="gwrap"><canvas id="gcv"></canvas>
    <div class="gtools">
      <button class="btn xs" data-g="fit">FIT</button>
      <button class="btn xs" data-g="relayout">RE-LAYOUT</button>
      <button class="btn xs" data-g="png">PNG</button>
      <button class="btn xs" data-g="add">+ NODE</button>
    </div>
    <div id="gsel"></div></div>
    <div class="legend" id="glegend"></div>
    <p class="tiny muted mt">Drag a node to move. Tap a node to act on it. Pinch or wheel to zoom.</p>`;
  const wrap=$('#gwrap',host),cv=$('#gcv',host),ctx=cv.getContext('2d');
  const hidden=c.view.hidden||(c.view.hidden={});
  let W=0,H=0,dpr=Math.min(2,devicePixelRatio||1);
  let cam=c.view.cam||(c.view.cam={x:0,y:0,z:1});
  function nodes(){return c.entities.filter(e=>!hidden[e.type])}
  function size(){W=wrap.clientWidth;H=Math.max(380,Math.round(innerHeight*0.56));cv.style.height=H+'px';cv.width=W*dpr;cv.height=H*dpr;ctx.setTransform(dpr,0,0,dpr,0,0)}
  /* positions */
  const pos=c.view.pos||(c.view.pos={});
  function seed(){const N=nodes();N.forEach((e,i)=>{if(!pos[e.id]){const a=i*2.399963;const r=40+Math.sqrt(i)*42;pos[e.id]={x:W/2+Math.cos(a)*r,y:H/2+Math.sin(a)*r,vx:0,vy:0}}})}
  function layout(steps){const N=nodes();const idx={};N.forEach((e,i)=>idx[e.id]=i);
    const L=c.links.filter(l=>idx[l.a]!=null&&idx[l.b]!=null);
    const deg={};N.forEach(e=>deg[e.id]=1);L.forEach(l=>{deg[l.a]++;deg[l.b]++});
    for(let s=0;s<steps;s++){
      for(let i=0;i<N.length;i++){const a=pos[N[i].id];for(let j=i+1;j<N.length;j++){const b=pos[N[j].id];let dx=a.x-b.x,dy=a.y-b.y,d2=dx*dx+dy*dy||0.01;if(d2<90000){const f=2600/d2;const d=Math.sqrt(d2);dx/=d;dy/=d;a.vx+=dx*f;a.vy+=dy*f;b.vx-=dx*f;b.vy-=dy*f}}}
      L.forEach(l=>{const a=pos[l.a],b=pos[l.b];let dx=b.x-a.x,dy=b.y-a.y,d=Math.sqrt(dx*dx+dy*dy)||0.01;const f=(d-96)*0.015;dx/=d;dy/=d;a.vx+=dx*f;a.vy+=dy*f;b.vx-=dx*f;b.vy-=dy*f});
      N.forEach(e=>{const p=pos[e.id];p.vx+=(W/2-p.x)*0.001;p.vy+=(H/2-p.y)*0.001;p.x+=clamp(p.vx,-30,30)*0.5;p.y+=clamp(p.vy,-30,30)*0.5;p.vx*=0.82;p.vy*=0.82})}
    save()}
  function fit(){const N=nodes();if(!N.length)return;let x0=1e9,y0=1e9,x1=-1e9,y1=-1e9;N.forEach(e=>{const p=pos[e.id];x0=Math.min(x0,p.x);y0=Math.min(y0,p.y);x1=Math.max(x1,p.x);y1=Math.max(y1,p.y)});
    const pad=60,bw=(x1-x0)||1,bh=(y1-y0)||1;cam.z=clamp(Math.min((W-pad)/bw,(H-pad)/bh),0.2,2.2);cam.x=W/2-((x0+x1)/2)*cam.z;cam.y=H/2-((y0+y1)/2)*cam.z;save()}
  const toScr=p=>({x:p.x*cam.z+cam.x,y:p.y*cam.z+cam.y});
  const toWorld=(sx,sy)=>({x:(sx-cam.x)/cam.z,y:(sy-cam.y)/cam.z});
  function draw(){ctx.clearRect(0,0,W,H);const N=nodes(),set=new Set(N.map(e=>e.id));
    ctx.lineWidth=1;c.links.forEach(l=>{if(!set.has(l.a)||!set.has(l.b))return;const a=toScr(pos[l.a]),b=toScr(pos[l.b]);
      ctx.strokeStyle='rgba(255,40,60,0.28)';ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.lineTo(b.x,b.y);ctx.stroke();
      if(l.label&&cam.z>0.7){ctx.fillStyle='#6b5252';ctx.font='9px monospace';ctx.fillText(l.label,(a.x+b.x)/2,(a.y+b.y)/2-2)}});
    N.forEach(e=>{const p=toScr(pos[e.id]),t=TYPES[e.type],r=(e.id===c.subjectId?12:9)*clamp(cam.z,0.6,1.4);
      ctx.beginPath();ctx.arc(p.x,p.y,r+3,0,7);ctx.fillStyle='rgba(0,0,0,.6)';ctx.fill();
      ctx.beginPath();ctx.arc(p.x,p.y,r,0,7);ctx.fillStyle=t.c;ctx.shadowColor=t.c;ctx.shadowBlur=10;ctx.fill();ctx.shadowBlur=0;
      ctx.fillStyle='#000';ctx.font=`${r}px monospace`;ctx.textAlign='center';ctx.textBaseline='middle';ctx.fillText(t.i,p.x,p.y+0.5);
      if(cam.z>0.5){ctx.fillStyle='#f2e6e6';ctx.font='10px monospace';ctx.textBaseline='top';const lab=(e.value||e.label||'').slice(0,22);ctx.fillText(lab,p.x,p.y+r+3)}
      ctx.textAlign='left';ctx.textBaseline='alphabetic'})}
  function legend(){const counts={};c.entities.forEach(e=>counts[e.type]=(counts[e.type]||0)+1);
    $('#glegend',host).innerHTML=Object.keys(TYPES).filter(t=>counts[t]).map(t=>`<span class="${hidden[t]?'off':''}" data-lt="${t}"><i class="dot" style="color:${TYPES[t].c};width:9px;height:9px;border-radius:50%;display:inline-block;background:${TYPES[t].c}"></i>${TYPES[t].l} ${counts[t]}</span>`).join('')}
  size();seed();if(!c.view._laid){layout(220);fit();c.view._laid=true}draw();legend();
  let anim=0;const settle=()=>{cancelAnimationFrame(anim);let n=60;const run=()=>{layout(1);draw();if(n-->0)anim=requestAnimationFrame(run)};run()};
  /* interaction */
  let drag=null,moved=false,pinch=null;
  const nodeAt=(sx,sy)=>{const N=nodes();for(let i=N.length-1;i>=0;i--){const p=toScr(pos[N[i].id]);if((p.x-sx)**2+(p.y-sy)**2<280)return N[i]}return null};
  const rect=()=>cv.getBoundingClientRect();
  cv.addEventListener('pointerdown',ev=>{cv.setPointerCapture(ev.pointerId);const rc=rect(),sx=ev.clientX-rc.left,sy=ev.clientY-rc.top;const n=nodeAt(sx,sy);moved=false;
    drag=n?{id:n.id,node:true}:{sx,sy,cx:cam.x,cy:cam.y}});
  cv.addEventListener('pointermove',ev=>{if(!drag)return;const rc=rect(),sx=ev.clientX-rc.left,sy=ev.clientY-rc.top;moved=true;
    if(drag.node){const w=toWorld(sx,sy);pos[drag.id].x=w.x;pos[drag.id].y=w.y;draw()}
    else{cam.x=drag.cx+(sx-drag.sx);cam.y=drag.cy+(sy-drag.sy);draw()}});
  cv.addEventListener('pointerup',ev=>{const rc=rect(),sx=ev.clientX-rc.left,sy=ev.clientY-rc.top;
    if(drag&&drag.node&&!moved){nodeMenu(c.entities.find(e=>e.id===drag.id))}else save();drag=null});
  cv.addEventListener('wheel',ev=>{ev.preventDefault();const rc=rect(),sx=ev.clientX-rc.left,sy=ev.clientY-rc.top;const w=toWorld(sx,sy);cam.z=clamp(cam.z*(ev.deltaY<0?1.12:0.89),0.2,3);cam.x=sx-w.x*cam.z;cam.y=sy-w.y*cam.z;draw()},{passive:false});
  cv.addEventListener('touchstart',ev=>{if(ev.touches.length===2){const[a,b]=ev.touches;pinch={d:Math.hypot(a.clientX-b.clientX,a.clientY-b.clientY),z:cam.z}}},{passive:true});
  cv.addEventListener('touchmove',ev=>{if(pinch&&ev.touches.length===2){const[a,b]=ev.touches;const d=Math.hypot(a.clientX-b.clientX,a.clientY-b.clientY);cam.z=clamp(pinch.z*d/pinch.d,0.2,3);draw()}},{passive:true});
  cv.addEventListener('touchend',()=>{pinch=null});
  wrap.addEventListener('click',e=>{const b=e.target.closest('[data-g]');if(b){const a=b.dataset.g;if(a==='fit')fit(),draw();if(a==='relayout'){c.view._laid=false;layout(240);fit();draw()}if(a==='png')exportPNG();if(a==='add')addNodeDialog();}
    const lt=e.target.closest('[data-lt]');if(lt){hidden[lt.dataset.lt]=!hidden[lt.dataset.lt];save();legend();seed();draw()}});
  function exportPNG(){const out=document.createElement('canvas');out.width=W*2;out.height=H*2;const o=out.getContext('2d');o.fillStyle='#050505';o.fillRect(0,0,out.width,out.height);o.scale(2,2);
    const N=nodes(),set=new Set(N.map(e=>e.id));o.strokeStyle='rgba(255,40,60,.3)';c.links.forEach(l=>{if(!set.has(l.a)||!set.has(l.b))return;const a=toScr(pos[l.a]),b=toScr(pos[l.b]);o.beginPath();o.moveTo(a.x,a.y);o.lineTo(b.x,b.y);o.stroke()});
    N.forEach(e=>{const p=toScr(pos[e.id]),t=TYPES[e.type];o.beginPath();o.arc(p.x,p.y,10,0,7);o.fillStyle=t.c;o.fill();o.fillStyle='#000';o.font='10px monospace';o.textAlign='center';o.fillText(t.i,p.x,p.y+3);o.fillStyle='#eee';o.font='10px monospace';o.fillText((e.value||'').slice(0,22),p.x,p.y+22)});
    out.toBlob(b=>download(`graph_${c.name.replace(/\W+/g,'_')}.png`,b,'image/png'),'image/png')}
  async function addNodeDialog(){const r=await modal({title:'Add node',body:`<label class="lb">Type</label><select class="in" name="t">${Object.keys(TYPES).map(k=>`<option value="${k}">${TYPES[k].l}</option>`).join('')}</select><label class="lb">Value</label><input class="in" name="v" autocomplete="off" spellcheck="false">`,buttons:[{t:'Cancel',v:false},{t:'Add',v:true,cls:'pri'}]});
    if(r.v&&r.data.v){const e=addEntity(r.data.t,r.data.v,{source:'manual'});if(e){delete c.view._laid;toast('Added')}else toast('Exists / invalid','bad');render()}}
  function nodeMenu(e){if(!e)return;const t=TYPES[e.type];const acts=transformsFor(e);
    modal({title:`${t.i} ${t.l}`,body:`<p class="mono-break wht" style="margin:0 0 4px">${esc(e.value)}</p>${e.source?`<p class="tiny muted">source: ${esc(e.source)}</p>`:''}
      <div class="chips mt">${acts.map((a,i)=>`<span class="chip on" data-act="${i}">${esc(a.label)}</span>`).join('')||'<span class="tiny muted">No transforms for this type.</span>'}</div>`,
      buttons:[{t:'Set as subject',v:'subj'},{t:'Delete',v:'del',cls:'bad'},{t:'Close',v:null}],
      onOpen:(bk,close)=>{bk.addEventListener('click',ev=>{const ch=ev.target.closest('[data-act]');if(ch){close(null);acts[+ch.dataset.act].run()}})}
    }).then(r=>{if(r.v==='subj'){c.subjectId=e.id;save();toast('Subject set');draw()}if(r.v==='del')removeEntity(e.id).then(()=>{delete c.view._laid;render()})})}
  window._graphRefresh=()=>{size();seed();legend();draw()};
  if(nodes().length)settle()}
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
