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
