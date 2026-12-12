"use strict";
/* sillage-web · inference */
const nrm=s=>s.normalize("NFKD").replace(/[\u0300-\u036f]/g,"").toLowerCase().replace(/[^a-z0-9 ]/g,"").trim();
const CONV=[["initiale du prénom + nom",(a,b)=>a[0]+b],["prénom.nom",(a,b)=>a+"."+b],["prénomnom",(a,b)=>a+b],["nom + initiale du prénom",(a,b)=>b+a[0]],["prénom_nom",(a,b)=>a+"_"+b],["nom.prénom",(a,b)=>b+"."+a],["p.nom",(a,b)=>a[0]+"."+b]];
function infer(fs){const o=[],ppl={},lg={};
 for(const f of fs){if(PERSON.includes(f.kind))(ppl[f.value]??=new Set()).add(K[f.kind][0].toLowerCase());if(f.kind=="username")lg[f.value.toLowerCase()]="nom de compte";if(f.kind=="email")lg[f.value.split("@")[0].toLowerCase()]="partie locale de l'e-mail"}
 const names=Object.keys(ppl);if(names.length>=2)o.push(names.length+" personnes ont laissé des traces ici ("+names.map(n=>n+" : "+[...ppl[n]].join("/")).join(" ; ")+") : la chaîne de collaboration est lisible.");
 const used=new Set();for(const n of names){const p=nrm(n).split(" ");if(p.length<2)continue;for(const[l,fn]of CONV){const c=fn(p[0],p[p.length-1]);if(lg[c]&&!used.has(l)){used.add(l);o.push(`Convention de nommage exposée : « ${c} » (${lg[c]} de ${n}) suit le modèle « ${l} ». Toute personne dont le nom est public voit son identifiant devinable.`)}}}
 for(const f of fs){if(f.kind=="timezone")o.push("Horloge réglée sur "+f.value+" : indice à l'échelle d'une région qui, d'un fichier à l'autre, peut distinguer des sites.");if(f.kind=="gps")o.push("Position précise récupérée ("+f.value+"). Six décimales représentent environ 10 cm.")}
 const inf=[...new Set(fs.filter(f=>["unc_path","internal_host","private_ip"].includes(f.kind)).map(f=>f.value))];if(inf.length)o.push("Noms et adresses internes ("+inf.slice(0,4).join(", ")+") : ils esquissent le réseau interne sans émettre un seul paquet.");
 if(fs.some(f=>f.kind=="revision_history"||f.kind=="tracked_author"))o.push("Le fichier embarque son propre historique : des contenus antérieurs ou supprimés peuvent être récupérables.");
 const c=fs.find(f=>f.kind=="created"),m=fs.find(f=>f.kind=="modified");if(c&&m){const d=(Date.parse(m.value.replace(" ","T"))-Date.parse(c.value.replace(" ","T")))/864e5;if(d>0)o.push("Durée de vie : "+Math.floor(d)+" jour(s) entre la création et la dernière sauvegarde : le rythme de rédaction est visible.")}
 return o}
const WT=[0,4,12,30];
function score(fs){const n={};let t=0;for(const f of[...fs].sort((a,b)=>b.sev-a.sev)){const c=n[f.kind]=(n[f.kind]||0)+1;if(c<=2)t+=WT[f.sev]*(c==1?1:.5)}return Math.min(100,Math.round(t))}
const verdict=s=>s==0?"propre":s<20?"trace infime":s<50?"lisible":s<80?"bavard":"livre ouvert";
function merge(fs){const m=new Map();for(const f of fs){const k=f.kind+"\0"+f.value;if(!m.has(k))m.set(k,f);else if(!m.get(k).source.includes(f.source))m.get(k).source+="; "+f.source}return[...m.values()].sort((a,b)=>b.sev-a.sev||a.kind.localeCompare(b.kind))}
async function analyze(name,buf){const ext=name.split(".").pop().toLowerCase(),r={name,size:buf.byteLength,ext,findings:[],inf:[],score:0};
 try{const[f,bl]=/^(docx|docm|xlsx|xlsm|pptx|pptm)$/.test(ext)?await xOoxml(buf):ext=="pdf"?xPdf(buf):/^jpe?g$/.test(ext)?xJpeg(buf):(()=>{throw Error("type de fichier non pris en charge")})();
  const ex=[];for(const x of f)if(!["created","modified","gps","timezone"].includes(x.kind))ex.push(...scan(x.value,x.source));for(const[s,t]of bl)ex.push(...scan(t,s));
  r.findings=merge([...f,...ex]);r.inf=infer(r.findings);r.score=score(r.findings)}catch(e){r.error=e.message}return r}
function pivots(rs){const g=new Map();for(const r of rs)for(const f of r.findings){const p=PERSON.includes(f.kind);if(!p&&f.kind!="username"&&f.kind!="serial")continue;const k=p?"p:"+nrm(f.value):f.kind+":"+f.value.toLowerCase();if(!g.has(k))g.set(k,{v:f.value,l:p?"personne":K[f.kind][0].toLowerCase(),s:new Set()});g.get(k).s.add(r.name)}
 return[...g.values()].filter(x=>x.s.size>=2).sort((a,b)=>b.s.size-a.s.size).map(x=>`« ${x.v} » (${x.l}) apparaît dans ${x.s.size} fichiers (${[...x.s].join(", ")}) : un seul pivot les relie.`)}
