"use strict";
/* sillage-web · extractors */
async function xOoxml(buf){const z=await readZip(buf),f=[],bl=[],seen=new Set(),rd=async e=>td.decode(await entry(z,e));
 for(const e of z.ents){const n=e.name;let x;
  if(n=="docProps/core.xml"){x=await rd(e);for(const[t,k]of[["dc:creator","author"],["cp:lastModifiedBy","last_modified_by"],["dc:title","doc_title"],["dc:subject","doc_title"],["cp:keywords","doc_title"],["dcterms:created","created"],["dcterms:modified","modified"]]){const v=tag(x,t);if(v)f.push(F(k,v.replace("T"," ").replace(/Z$/,""),n+" ("+t+")"))}}
  else if(n=="docProps/app.xml"){x=await rd(e);const a=tag(x,"Application");if(a)f.push(F("software",(a+" "+tag(x,"AppVersion")).trim(),n));for(const[t,k]of[["Company","company"],["Manager","manager"],["Template","template"]]){const v=tag(x,t);if(v)f.push(F(k,v,n+" ("+t+")"))}}
  else if(n=="docProps/custom.xml"){x=await rd(e);for(const m of all(/<property\b[^>]*\bname="([^"]*)"[^>]*>([\s\S]*?)<\/property>/g,x).slice(0,50)){const v=un(m[1])+" = "+un(m[2].replace(/<[^>]+>/g,"")).trim();f.push(F("custom_property",v,n));bl.push([n,v])}}
  else if(/^word\/.*\.xml$/.test(n)){x=await rd(e);
   for(const m of all(/<w:(ins|del|moveFrom|moveTo|comment)\b[^>]*\bw:author="([^"]*)"/g,x)){const k=m[1]=="comment"?"comment_author":"tracked_author",w=un(m[2]).trim(),id=k+w;if(w&&!seen.has(id)){seen.add(id);f.push(F(k,w,n))}}
   if(/^word\/(document|header\d*|footer\d*|footnotes|endnotes)\.xml$/.test(n))bl.push([n+" (text)",all(/<w:t(?:\s[^>]*)?>([\s\S]*?)<\/w:t>/g,x).map(m=>un(m[1])).join(" ")])}
  else if(/^xl\/comments\d*\.xml$/.test(n)){for(const m of all(/<author>([\s\S]*?)<\/author>/g,await rd(e))){const w=un(m[1]).trim();if(w&&!seen.has("c"+w)){seen.add("c"+w);f.push(F("comment_author",w,n))}}}
  else if(n=="xl/sharedStrings.xml")bl.push([n,all(/<t(?:\s[^>]*)?>([\s\S]*?)<\/t>/g,await rd(e)).map(m=>un(m[1])).join(" ")]);
  else if(/^ppt\/slides\/slide\d+\.xml$/.test(n))bl.push([n,all(/<a:t(?:\s[^>]*)?>([\s\S]*?)<\/a:t>/g,await rd(e)).map(m=>un(m[1])).join(" ")]);
  else if(n=="ppt/commentAuthors.xml"){for(const m of all(/<p:cmAuthor\b[^>]*\bname="([^"]*)"/g,await rd(e)))f.push(F("comment_author",un(m[1]),n))}
  if(n.endsWith(".rels")){for(const r of all(/<Relationship\b[^>]*>/g,await rd(e))){if(!r[0].includes('TargetMode="External"'))continue;const m=r[0].match(/\bTarget="([^"]*)"/);if(!m)continue;const t=un(m[1]);bl.push([n,t]);if(/^(file:|\\\\|[a-z]:\\|\/)/i.test(t))f.push(F("external_target",t,n))}}}
 return[f,bl]}

function pdfStr(t){if(t[0]=="<"){let h=t.slice(1,-1).replace(/\s/g,"");if(h.length%2)h+="0";const b=h.match(/../g)||[];const u=Uint8Array.from(b.map(x=>parseInt(x,16)));return dec(u)}
 const r=t.slice(1,-1).replace(/\\([0-7]{1,3}|[nrtbf()\\]|\r\n|\r|\n)/g,(m,g)=>/^[0-7]/.test(g)?String.fromCharCode(parseInt(g,8)&255):({n:"\n",r:"\r",t:"\t",b:"\b",f:"\f"}[g]??(g.length>1||g=="\r"||g=="\n"?"":g)));
 return dec(Uint8Array.from(r,c=>c.charCodeAt(0)))}
function dec(u){if(u[0]==0xfe&&u[1]==0xff)return new TextDecoder("utf-16be").decode(u.subarray(2));if(u[0]==0xff&&u[1]==0xfe)return new TextDecoder("utf-16le").decode(u.subarray(2));if(u[0]==0xef&&u[1]==0xbb)return td.decode(u.subarray(3));return L1.decode(u)}
function xPdf(buf){const s=L1.decode(buf);if(!s.trimStart().startsWith("%PDF-"))throw Error("ce n'est pas un PDF (en-tête %PDF- absent)");
 const f=[],bl=[],seen=new Set(),zones=new Set(),M={Author:"author",Creator:"software",Producer:"software",Title:"doc_title",Subject:"doc_title",Keywords:"doc_title",CreationDate:"created",ModDate:"modified"};
 for(const m of all(/\/(Author|Creator|Producer|Title|Subject|Keywords|CreationDate|ModDate)\s*(\((?:\\.|[^\\()])*\)|<[0-9A-Fa-f\s]*>)/g,s)){let v=pdfStr(m[2]).trim();const k=M[m[1]],id=m[1]+v;if(!v||seen.has(id))continue;seen.add(id);
  if(k=="created"||k=="modified"){const d=v.match(/D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?([+-])?(?:(\d{2})'?(\d{2})?)?/);if(d){v=`${d[1]}-${d[2]||"01"}-${d[3]||"01"} ${d[4]||"00"}:${d[5]||"00"}:${d[6]||"00"}`;if(d[7])zones.add("UTC"+d[7]+(d[8]||"00")+":"+(d[9]||"00"))}}
  f.push(F(k,v,"Info /"+m[1]));bl.push(["Info /"+m[1],v])}
 const x=s.match(/<\?xpacket begin[\s\S]*?<\?xpacket end/);if(x){const xs=td.decode(Uint8Array.from(x[0],c=>c.charCodeAt(0)));
  for(const[re,k]of[[/<xmp:CreatorTool>([^<]+)</g,"software"],[/<dc:creator>\s*<rdf:Seq>\s*<rdf:li[^>]*>([^<]+)</g,"author"]])for(const m of all(re,xs)){const v=un(m[1]).trim();if(!f.some(y=>y.kind==k&&y.value==v))f.push(F(k,v,"Paquet XMP"))}}
 for(const z of zones)f.push(F("timezone",z,"Dates (Info)"));
 const n=(s.match(/%%EOF/g)||[]).length;if(n>(s.slice(0,2048).includes("/Linearized")?2:1))f.push(F("revision_history",n+" révisions enregistrées (mises à jour incrémentales)","marqueurs %EOF"));
 return[f,bl]}

function segs(b){if(b[0]!=0xff||b[1]!=0xd8)throw Error("ce n'est pas un JPEG (marqueur SOI absent)");const o=[];let i=2;
 while(i+4<=b.length&&b[i]==0xff){const m=b[i+1];if(m==0xff){i++;continue}if(m==0xd9||m==0xda)break;if(m==1||(m>=0xd0&&m<=0xd7)){i+=2;continue}
  const l=(b[i+2]<<8)|b[i+3];if(l<2)break;o.push([m,i,i+2+l]);i+=2+l}
 return[o,i]}
function tiff(b){const le=b[0]==0x49&&b[1]==0x49;if(!le&&!(b[0]==0x4d&&b[1]==0x4d))return{};const v=new DataView(b.buffer,b.byteOffset,b.length),g16=o=>v.getUint16(o,le),g32=o=>v.getUint32(o,le);
 if(b.length<8||g16(2)!=42)return{};const T={},SZ={1:1,2:1,3:2,4:4,5:8,7:1};
 const ifd=(off,ns,d)=>{if(d>2||off<8||off+2>b.length)return;const n=Math.min(g16(off),512);
  for(let i=0;i<n;i++){const p=off+2+12*i;if(p+12>b.length)break;const t=g16(p),ty=g16(p+2),c=g32(p+4),sz=SZ[ty];if(!sz||sz*c>65536)continue;const tot=sz*c,o=tot<=4?p+8:g32(p+8);if(o+tot>b.length)continue;let val;
   if(ty==2)val=td.decode(b.subarray(o,o+tot)).split("\0")[0].trim();
   else if(ty==3||ty==4){const a=[];for(let k=0;k<c;k++)a.push(ty==3?g16(o+2*k):g32(o+4*k));val=c==1?a[0]:a}
   else if(ty==5){const a=[];for(let k=0;k<c;k++){const dn=g32(o+8*k+4);a.push(dn?g32(o+8*k)/dn:0)}val=c==1?a[0]:a}
   else val=b.subarray(o,o+tot);
   T[ns+t]=val;if(ns=="i"&&(t==0x8769||t==0x8825)&&typeof val=="number")ifd(val,t==0x8769?"e":"g",d+1)}};
 ifd(g32(4),"i",0);return T}
function xJpeg(buf){const b=new Uint8Array(buf),[sg]=segs(b),f=[],bl=[];
 for(const[m,s,e]of sg){const p=b.subarray(s+4,e);if(m!=0xe1||td.decode(p.subarray(0,6))!="Exif\0\0")continue;const t=tiff(p.subarray(6)),st=k=>typeof t[k]=="string"?t[k]:"";
  const mk=st("i271"),md=st("i272");if(mk||md)f.push(F("device",md.toLowerCase().startsWith(mk.toLowerCase())?md:(mk+" "+md).trim(),"EXIF Make/Model"));
  const sw=st("i305");if(sw)f.push(F("software",/^[\d.]+$/.test(sw)?"firmware / OS "+sw:sw,"EXIF Software"));
  for(const[k,l]of[["i315","Artist"],["i33432","Copyright"]])if(st(k))f.push(F("author",st(k),"EXIF "+l));
  if(st("e42032"))f.push(F("camera_owner",st("e42032"),"EXIF CameraOwnerName"));
  for(const[k,l]of[["e42033","BodySerialNumber"],["e42037","LensSerialNumber"],["e42016","ImageUniqueID"]])if(st(k))f.push(F("serial",st(k),"EXIF "+l));
  const dt=x=>x.replace(/^(\d{4}):(\d{2}):(\d{2})/,"$1-$2-$3");if(st("e36867"))f.push(F("created",dt(st("e36867")),"EXIF DateTimeOriginal"));if(st("i306"))f.push(F("modified",dt(st("i306")),"EXIF DateTime"));
  const of=st("e36881")||st("e36880");if(/^[+-]\d\d:\d\d$/.test(of))f.push(F("timezone","UTC"+of,"EXIF OffsetTime"));
  const dms=(a,r)=>Array.isArray(a)&&a.length>=3?(a[0]+a[1]/60+a[2]/3600)*(r=="S"||r=="W"?-1:1):null,la=dms(t.g2,t.g1),lo=dms(t.g4,t.g3);
  if(la!=null&&lo!=null)f.push(F("gps",la.toFixed(6)+", "+lo.toFixed(6)+(typeof t.g6=="number"?", altitude "+Math.round(t.g6)+" m":""),"EXIF GPS IFD"))}
 return[f,bl]}
