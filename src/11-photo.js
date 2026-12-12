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
