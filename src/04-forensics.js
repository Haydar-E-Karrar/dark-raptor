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
