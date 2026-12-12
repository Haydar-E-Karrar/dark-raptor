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
