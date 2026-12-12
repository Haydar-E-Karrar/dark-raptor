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
