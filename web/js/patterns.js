"use strict";
/* sillage-web · patterns */
function scan(t,src){t=t.slice(0,2e6);const o=[];
 for(const re of[/(?<![A-Za-z])[A-Za-z]:\\+(?:Users|Documents and Settings)\\+([^\\/:*?"<>|\r\n]{1,64}?)\\+/gi,/(?<![\w.:/-])\/home\/([a-z_][a-z0-9_.-]{0,31})\//g,/(?<![\w.:/-])\/Users\/([^/\s"'<>]{1,64})\//g])
  for(const m of all(re,t)){const u=m[1].trim();if(u&&!/^(public|default|default user|all users|shared)$/i.test(u))o.push(F("username",u,src))}
 for(const m of all(/(?<![\\\w:])\\\\+([A-Za-z0-9][A-Za-z0-9._-]{1,62})\\+([^\s\\"'<>|]{1,80})/g,t))o.push(F("unc_path","\\\\"+m[1]+"\\"+m[2],src));
 for(const m of all(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g,t)){const p=m[0].split(".").map(Number);if(p.some(n=>n>255))continue;
  if(p[0]==10||(p[0]==172&&p[1]>=16&&p[1]<=31)||(p[0]==192&&p[1]==168))o.push(F("private_ip",m[0],src))}
 for(const m of all(/\b[a-z0-9][a-z0-9-]{0,62}(?:\.[a-z0-9-]{1,63})*\.(?:corp|internal|intranet|lan|local|priv|home)\b/gi,t))o.push(F("internal_host",m[0].toLowerCase(),src));
 const cred=/(https?:\/\/)([^/\s:@"<>]{1,64}):([^/\s@"<>]{1,128})@([^\s"<>]+)/g;
 for(const m of all(cred,t))o.push(F("secret",m[1]+m[2]+":****@"+m[4].slice(0,60),src));
 for(const m of all(/[?&;](?:api[_-]?key|access[_-]?token|token|secret|signature|sig|password|pwd)=([^&\s"'<>]{6,})/gi,t))o.push(F("secret","paramètre d'URL "+mask(m[1]),src));
 for(const m of all(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,t))o.push(F("secret","ID de clé AWS "+mask(m[0]),src));
 for(const m of all(/\bgh[pousr]_[A-Za-z0-9]{36,}\b/g,t))o.push(F("secret","jeton GitHub "+mask(m[0]),src));
 if(/-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/.test(t))o.push(F("secret","bloc de clé privée PEM",src));
 for(const m of all(/[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}/g,t.replace(cred," ")))o.push(F("email",m[0],src));
 return o}
