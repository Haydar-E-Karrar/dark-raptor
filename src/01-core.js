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
