"use strict";
/* sillage-web · ui */
const $=s=>document.querySelector(s),out=$("#out");
const h=(t,c,x)=>{const e=document.createElement(t);if(c)e.className=c;if(x!=null)e.textContent=x;return e};
const hs=n=>n<1024?n+" o":n<1048576?Math.round(n/1024)+" Ko":(n/1048576).toFixed(1)+" Mo";
function gauge(s){const w=h("span","bar"),c=s>=50?COL[3]:s>=20?COL[2]:COL[1];w.style.setProperty("--c",c);for(let i=0;i<10;i++)w.append(h("i",i<Math.round(s/10)?"f":""));return w}
function dl(blob,name){const a=document.createElement("a");a.href=URL.createObjectURL(blob);a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5e3)}
function card(r,buf,explained){const c=h("section","card"),hd=h("div","hd");hd.append(h("span","n mono",r.name),h("span","m",r.ext.toUpperCase()+" · "+hs(r.size)));
 if(r.error){c.append(hd,h("div","err","Analyse impossible : "+r.error));return c}
 const sc=h("span","sc");sc.append(gauge(r.score),h("b",null,r.score+"/100"),h("span","m",verdict(r.score)));hd.append(sc);c.append(hd);
 const shown=r.findings.filter(f=>f.sev>=1);if(!shown.length)c.append(h("div","ok","Aucune trace notable."));
 for(const f of shown){const d=h("div","f"),row=h("div","row"),s=h("span","sev",SN[f.sev]);s.style.setProperty("--c",COL[f.sev]);row.append(s,h("span","lab",K[f.kind][0]),h("span","val mono",f.value));d.append(row,h("div","src",f.source));
  if(!explained.has(f.kind)){explained.add(f.kind);d.append(h("div","why","↳ "+K[f.kind][2]))}c.append(d)}
 if(r.inf.length){const i=h("div","inf");i.append(h("h3",null,"Ce qu'un inconnu patient pourrait en conclure"));const u=h("ul");for(const t of r.inf)u.append(h("li",null,t));i.append(u);c.append(i)}
 const act=h("div","act");
 if(r.ext=="pdf")act.append(h("span","m","Le nettoyage des PDF n'est volontairement pas proposé : les sauvegardes incrémentales rendent un nettoyage sur place peu fiable. Ré-imprimez vers un nouveau fichier."));
 else{const b=h("button",null,"Télécharger la copie nettoyée");b.onclick=async()=>{try{const bl=r.ext.startsWith("jp")?scrubJpeg(buf):await scrubOoxml(buf),nb=await bl.arrayBuffer(),a=await analyze(r.name,nb);dl(bl,r.name.replace(/(\.[^.]+)$/,".clean$1"));
   act.append(h("div","m","Exposition "+r.score+" → "+a.score+(a.findings.filter(f=>f.sev>=1).length?". Encore présent (contenu, pas métadonnées) : "+a.findings.filter(f=>f.sev>=1).map(f=>K[f.kind][0]+" "+f.value).join(" ; "):". Plus rien au-dessus du niveau INFO.")))}catch(e){act.append(h("div","err",e.message))}};act.append(b)}
 c.append(act);return c}
async function run(files){out.replaceChildren();const rs=[],bufs=[];
 for(const f of files){const buf=await f.arrayBuffer();bufs.push(buf);rs.push(await analyze(f.name,buf))}
 const pv=pivots(rs);if(pv.length){const p=h("section","piv");p.append(h("h3",null,"Pivots entre fichiers"));const u=h("ul");for(const t of pv)u.append(h("li",null,t));p.append(u);out.append(p)}
 const ex=new Set();rs.forEach((r,i)=>out.append(card(r,bufs[i],ex)))}
const drop=$("#drop"),inp=$("#inp");
drop.onclick=()=>inp.click();drop.onkeydown=e=>{if(e.key=="Enter"||e.key==" ")inp.click()};
inp.onchange=()=>inp.files.length&&run([...inp.files]);
drop.ondragover=e=>{e.preventDefault();drop.classList.add("on")};drop.ondragleave=()=>drop.classList.remove("on");
drop.ondrop=e=>{e.preventDefault();drop.classList.remove("on");e.dataTransfer.files.length&&run([...e.dataTransfer.files])};
