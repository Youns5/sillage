"use strict";
/* sillage-web · scrub */
const blank=(x,t,v="")=>x.replace(new RegExp("(<"+t+"(?:\\s[^>]*)?>)[\\s\\S]*?(</"+t+">)","g"),(m,a,b)=>a+v+b);
async function scrubOoxml(buf){const z=await readZip(buf),out=[];
 for(const e of z.ents){if(e.name.endsWith("/"))continue;let d=await entry(z,e),x;const n=e.name;
  if(n=="docProps/core.xml"){x=td.decode(d);for(const t of["dc:creator","cp:lastModifiedBy","dc:title","dc:subject","cp:keywords","dc:description","cp:category","cp:lastPrinted"])x=blank(x,t);for(const t of["dcterms:created","dcterms:modified"])x=blank(x,t,"1980-01-01T00:00:00Z");d=te.encode(blank(x,"cp:revision","1"))}
  else if(n=="docProps/app.xml"){x=td.decode(d);for(const t of["Company","Manager","Template","HyperlinkBase"])x=blank(x,t);d=te.encode(blank(x,"TotalTime","0"))}
  else if(n=="docProps/custom.xml")d=te.encode('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"/>');
  else if(/^word\/.*\.xml$/.test(n)||/^xl\/comments\d*\.xml$/.test(n)||n=="ppt/commentAuthors.xml"){x=td.decode(d).replace(/(w:author=")[^"]*(")/g,"$1Author$2").replace(/(w:initials=")[^"]*(")/g,"$1A$2").replace(/(<author>)[\s\S]*?(<\/author>)/g,"$1Author$2").replace(/(<p:cmAuthor\b[^>]*\b(?:name|initials)=")[^"]*(")/g,"$1Author$2");d=te.encode(x)}
  out.push([n,d])}
 return writeZip(out)}
function scrubJpeg(buf){const b=new Uint8Array(buf),[sg,tail]=segs(b),keep=sg.filter(([m])=>m==0xe0||m==0xe2||!((m>=0xe0&&m<=0xef)||m==0xfe)).map(([,s,e])=>b.subarray(s,e));return new Blob([b.subarray(0,2),...keep,b.subarray(tail)])}
