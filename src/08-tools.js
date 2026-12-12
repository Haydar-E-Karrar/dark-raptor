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
