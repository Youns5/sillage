"use strict";
/* sillage-web · zip */
async function readZip(buf){const v=new DataView(buf),b=new Uint8Array(buf);let e=-1;
 for(let i=buf.byteLength-22;i>=Math.max(0,buf.byteLength-65557);i--)if(v.getUint32(i,true)==0x06054b50){e=i;break}
 if(e<0)throw Error("conteneur Office Open XML invalide");
 const n=v.getUint16(e+10,true);let p=v.getUint32(e+16,true);if(n>5000)throw Error("archive refusée : trop de membres (zip bomb possible)");
 const ents=[];let tot=0;
 for(let i=0;i<n&&v.getUint32(p,true)==0x02014b50;i++){const nl=v.getUint16(p+28,true),el=v.getUint16(p+30,true),cl=v.getUint16(p+32,true),us=v.getUint32(p+24,true);tot+=us;
  ents.push({name:td.decode(b.subarray(p+46,p+46+nl)),m:v.getUint16(p+10,true),cs:v.getUint32(p+20,true),us,lo:v.getUint32(p+42,true)});p+=46+nl+el+cl}
 if(tot>3e8)throw Error("archive refusée : taille décompressée excessive (zip bomb possible)");
 return{b,v,ents}}
async function entry(z,e){if(e.us>32e6)throw Error("le membre "+e.name+" dépasse la limite de taille");
 const s=e.lo+30+z.v.getUint16(e.lo+26,true)+z.v.getUint16(e.lo+28,true),d=z.b.subarray(s,s+e.cs);if(e.m==0)return d;
 return new Uint8Array(await new Response(new Blob([d]).stream().pipeThrough(new DecompressionStream("deflate-raw"))).arrayBuffer())}
const T=(()=>{const t=[];for(let n=0;n<256;n++){let c=n;for(let k=0;k<8;k++)c=c&1?0xEDB88320^(c>>>1):c>>>1;t[n]=c>>>0}return t})();
const crc=d=>{let c=-1;for(let i=0;i<d.length;i++)c=T[(c^d[i])&255]^(c>>>8);return(~c)>>>0};
function writeZip(files){const parts=[],cd=[];let off=0;
 for(const[name,d]of files){const nm=te.encode(name),c=crc(d),h=new DataView(new ArrayBuffer(30));
  h.setUint32(0,0x04034b50,true);h.setUint16(4,20,true);h.setUint16(6,0x0800,true);h.setUint16(12,0x21,true);h.setUint32(14,c,true);h.setUint32(18,d.length,true);h.setUint32(22,d.length,true);h.setUint16(26,nm.length,true);
  const g=new DataView(new ArrayBuffer(46));g.setUint32(0,0x02014b50,true);g.setUint16(4,20,true);g.setUint16(6,20,true);g.setUint16(8,0x0800,true);g.setUint16(14,0x21,true);g.setUint32(16,c,true);g.setUint32(20,d.length,true);g.setUint32(24,d.length,true);g.setUint16(28,nm.length,true);g.setUint32(42,off,true);
  parts.push(new Uint8Array(h.buffer),nm,d);cd.push(new Uint8Array(g.buffer),nm);off+=30+nm.length+d.length}
 const cdl=cd.reduce((a,x)=>a+x.length,0),e=new DataView(new ArrayBuffer(22));
 e.setUint32(0,0x06054b50,true);e.setUint16(8,files.length,true);e.setUint16(10,files.length,true);e.setUint32(12,cdl,true);e.setUint32(16,off,true);
 return new Blob([...parts,...cd,new Uint8Array(e.buffer)])}
