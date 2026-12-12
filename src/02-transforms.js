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
