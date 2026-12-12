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
