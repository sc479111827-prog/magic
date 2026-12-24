// magic-v4-strict — public IPs or fully audited DNS endpoints; strict geographic and transport policy.
const SOURCE_URL = 'https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-all.txt';
const MAX_BYTES = 4_000_000;
// Xray auto selects AES-128-GCM or ChaCha20-Poly1305; require it explicitly.
const VM_CIPHERS = new Set(['aes-128-gcm','chacha20-poly1305','auto']);
const FLAG = /[\u{1F1E6}-\u{1F1FF}]{2}/u;
const bad = reason => ({ok:false,reason});
const good = (name,clean,integrity) => ({ok:true,name,clean,integrity});
const lower = x => String(x ?? '').toLowerCase();
function decode64(s) {
  s = s.replace(/-/g,'+').replace(/_/g,'/');
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s) || s.length % 4 === 1) throw Error('base64');
  return new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(atob(s.padEnd(Math.ceil(s.length/4)*4,'=')), c=>c.charCodeAt(0)));
}
function encode64(s) { let binary=''; for(const b of new TextEncoder().encode(s)) binary+=String.fromCharCode(b); return btoa(binary); }
function decoded(s) { try{return decodeURIComponent(s);}catch{return s;} }
function split(link) { const i=link.indexOf('#'); return i<0?[link,'']:[link.slice(0,i),link.slice(i+1)]; }
function flag(name) {return (FLAG.exec(decoded(decoded(name)))||[])[0]||'🌐';}
function country(name) {const f=flag(name); return f==='🌐'?'unknown':[...f].map(c=>String.fromCharCode(c.codePointAt(0)-0x1f1e6+65)).join('');}
function disabledCheck(entries) {
  // Explicit false values only; ambiguous/empty or conflicting insecure flags are rejected.
  const insecureKeys=new Set(['allowinsecure','insecure','skipcertverify','tlsinsecure','insecureskipverify','skipverify','tlsskipverify']);
  const verifyKeys=new Set(['verify','verifycert','verifycertificate','verifytls','tlsverify','certverify']);
  return entries.some(([k,v])=>{
    const key=lower(k).replace(/[-_]/g,'');
    if(insecureKeys.has(key)&&!['0','false'].includes(lower(v)))return true;
    if(verifyKeys.has(key)&&!['1','true'].includes(lower(v)))return true;
    return v!==null&&typeof v==='object'&&disabledCheck(Object.entries(v));
  });
}
function one(q,key) {
  const values=[...q].filter(([k])=>lower(k)===lower(key)).map(([,v])=>v);
  if(values.length>1)throw Error('ambiguous parameter');
  return values[0]??'';
}
function uri(link,protocol) {
  const [base,fragment]=split(link); let u;
  try {u=new URL(base);}catch{return bad('invalid_uri');}
  if(!u.hostname||!u.username) return bad('invalid_uri');
  if(disabledCheck([...u.searchParams])) return bad('certificate_verification_disabled');
  const sec=lower(one(u.searchParams,'security'));
  if(protocol==='trojan') {
    // Trojan uses TLS by default; non-TLS transport is rejected.
    if(sec && sec!=='tls') return bad('trojan_without_tls');
  } else if(protocol==='hysteria2') {
    // Hysteria2 uses QUIC/TLS 1.3; reject disabled verification above.
    if(sec && sec!=='tls') return bad('unrecognized_transport_security');
  }
  return good(fragment,label=>base+'#'+encodeURIComponent(label),out=>split(out)[0]===base);
}
// Locate only top-level JSON keys. Preserve all original JSON bytes except ps.
// This avoids reserializing numbers, nested objects, or any connection settings.
function jsonFields(raw) {
  const obj=JSON.parse(raw); if(!obj||typeof obj!=='object'||Array.isArray(obj)) throw Error('not object');
  const tokens=raw.matchAll(/"(?:\\[\s\S]|[^"\\])*"|[{}\[\]:,]|[^\s{}\[\]:,"]+/g);
  let depth=0, key=null, start=-1, expectingKey=false; const fields=new Map();
  for(const t of tokens){const s=t[0], pos=t.index;
    if(depth===1&&expectingKey&&s.startsWith('"')) {key=JSON.parse(s); if(fields.has(key))throw Error('duplicate key'); expectingKey=false; start=-1;continue;}
    if(depth===1&&key!==null&&start<0&&s!==':') start=pos;
    if(depth===1&&key!==null&&(s===','||s==='}')) {if(start<0||start===pos)throw Error('missing value');fields.set(key,[start,pos]);key=null;start=-1;expectingKey=s===',';}
    if(s==='{'||s==='['){depth++;if(depth===1)expectingKey=true;} else if(s==='}'||s===']')depth--;
  }
  return {obj,fields};
}
function vmess(link) {
  const [base,fragment]=split(link); const raw=decode64(base.slice(base.indexOf('://')+3));
  const {obj:o,fields}=jsonFields(raw);
  if(!o.add||!o.id||!o.port) return bad('invalid_vmess');
  if(![0,'0',undefined].includes(o.aid)||![0,'0',undefined].includes(o.alterId)||(o.aid===undefined&&o.alterId===undefined))return bad('vmess_legacy_or_ambiguous_auth');
  const tls=lower(o.tls)==='tls'; if(!tls)return bad('vmess_without_tls');
  if(disabledCheck(Object.entries(o))) return bad('certificate_verification_disabled');
  const cipher=lower(o.scy??o.security??'');
  if(!VM_CIPHERS.has(cipher)||(o.scy!==undefined&&o.security!==undefined&&lower(o.scy)!==lower(o.security)))return bad('vmess_weak_or_unknown_cipher');
  const span=fields.get('ps'); const end=raw.lastIndexOf('}');
  const prefix=span?raw.slice(0,span[0]):raw.slice(0,end)+(fields.size?',':'')+'"ps":';
  const suffix=span?raw.slice(span[1]):raw.slice(end);
  const name=typeof o.ps==='string'&&o.ps?o.ps:fragment;
  const clean=label=>base.slice(0,8)+encode64(prefix+JSON.stringify(label)+suffix)+(fragment?'#'+encodeURIComponent(label):'');
  const integrity=out=>{const [b]=split(out);const next=decode64(b.slice(8)); const nf=jsonFields(next).fields.get('ps');return !!nf&&next.slice(0,nf[0])===prefix&&next.slice(nf[1])===suffix;};
  return good(name,clean,integrity);
}
function inspect(link,p) {
  try {if(p==='vmess')return vmess(link); if(['ss','ssr','shadowsocks','shadowsocksr'].includes(p))return bad('shadowsocks_disabled'); if(p==='vless')return bad('vless_disabled'); if(['trojan','hysteria2'].includes(p))return uri(link,p);return bad('unsupported_protocol');}
  catch{return bad('invalid_or_ambiguous_format');}
}
function inc(o,k){o[k]=(o[k]||0)+1;}
// Geographic classification. Never changes connection data.
const BANNED = new Set(['RU','UA','BY','KZ']);
// Country names, common Ukrainian city labels and standalone country code.
const UKRAINE_LABEL = /(?:^|[^\p{L}\p{N}])(?:ua|ukr|ukraine|ukrainian|ukraina|украин[а-яё]*|україн[а-яіїєґ]*|kyiv|kiev|odesa|odessa|kharkiv|kharkov|lviv|lvov|dnipro|dnepr|киев|київ|одесса|одеса|харьков|харків|львов|львів|днепр|дніпро)(?=$|[^\p{L}\p{N}])/iu;
// Match explicit country names and common city labels. Avoid English lowercase "by".
const BELARUS_LABEL = /(?:^|[^\p{L}\p{N}])(?:belarus(?:ian)?|byelorussia|беларус[а-яё]*|белорус[а-яё]*|мінск|минск|minsk|gomel|гомель|grodno|гродно|vitebsk|витебск|mogilev|могилев)(?=$|[^\p{L}\p{N}])/iu;
const BELARUS_CODE = /(?:^|[^\p{L}\p{N}])BY(?=$|[^\p{L}\p{N}])/u;
const KAZAKHSTAN_LABEL = /(?:^|[^\p{L}\p{N}])(?:kz|kazakhstan|kazakh|казахстан[а-яё]*|қазақстан[а-яәіңғүұқөһ]*|astana|almaty|nur[- ]sultan|астана|алматы|алма[- ]ата|нур[- ]султан)(?=$|[^\p{L}\p{N}])/iu;
const RUSSIA_LABEL=/(?:^|[^\p{L}\p{N}])(?:ru|russia(?:n)?|rossiya|росси[а-яё]*|москва|moscow|санкт[- ]петербург|st[- .]petersburg|saint[- ]petersburg)(?=$|[^\p{L}\p{N}])/iu;
function bannedLabels(row) {return [...new Set([...row.flags.filter(c=>BANNED.has(c)), ...(row.russiaLabel?['RU']:[]), ...(row.ukraineLabel?['UA']:[]), ...(row.belarusLabel?['BY']:[]), ...(row.kazakhstanLabel?['KZ']:[])])];}
const VERSION = 'magic-v4.1-strict';
const CDN_HINT = /cloudflare|akamai|fastly|cloudfront|amazon|google|microsoft|azure|cdn|anycast|edgecast|stackpath|bunny|imperva|incapsula|sucuri|gcore|alibaba|tencent|cachefly|ddos.guard|relay|multi.hop/i;
function literalIP(host) {
  if(typeof host!=='string')return null;
  host=host.replace(/^\[|\]$/g,'');
  if(/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(host)) {
    const a=host.split('.').map(Number);if(a.some(n=>n>255))return null;
    return {text:host,bits:32,num:a.reduce((v,n)=>(v<<8n)+BigInt(n),0n)};
  }
  if(!host.includes(':')||!/^[a-f0-9:]+$/i.test(host))return null;
  try {const normalized=new URL('http://['+host+']/').hostname.slice(1,-1);
    const sides=normalized.split('::');const l=sides[0]?sides[0].split(':'):[];const r=sides.length===2&&sides[1]?sides[1].split(':'):[];
    const words=sides.length===2?[...l,...Array(8-l.length-r.length).fill('0'),...r]:l;
    if(words.length!==8)return null;
    return {text:normalized,bits:128,num:words.reduce((v,n)=>(v<<16n)+BigInt('0x'+n),0n)};
  }catch{return null;}
}
function cidr(s){const [host,prefix]=s.split('/');const ip=literalIP(host);const n=Number(prefix);if(!ip||!Number.isInteger(n)||n<0||n>ip.bits)throw Error('invalid range');return {...ip,shift:BigInt(ip.bits-n)};}
function inRange(ip,r){return ip.bits===r.bits&&(ip.num>>r.shift)===(r.num>>r.shift);}
const NONPUBLIC=['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.168.0.0/16','198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/3','::/96','::ffff:0:0/96','fc00::/7','fe80::/10','ff00::/8','2001:db8::/32'].map(cidr);
function endpoint(link,p){
  const [base,fragment]=split(link); let body=base.slice(base.indexOf('://')+3);
  if(p==='vmess') {const o=JSON.parse(decode64(body));return {host:o.add,extra:fragment};}
  body=body.split('?')[0];
  const at=body.lastIndexOf('@');if(at<0)return {};
  const m=/^(\[[a-f0-9:]+\]|[^:/?#]+):\d+\/?$/i.exec(body.slice(at+1));
  return {host:m?.[1],extra:''};
}
function auditRow(link,p,name,index){
  const row={index,protocol:p,flags:[],hint:false};
  try {
    const e=endpoint(link,p);const full=decoded(decoded(name+' '+(e.extra||'')));
    row.flags=[...new Set((full.match(/[\u{1F1E6}-\u{1F1FF}]{2}/gu)||[]).map(country))];
    row.russiaLabel=RUSSIA_LABEL.test(full);
    row.ukraineLabel=UKRAINE_LABEL.test(full);
    row.belarusLabel=BELARUS_LABEL.test(full)||BELARUS_CODE.test(full);
    row.kazakhstanLabel=KAZAKHSTAN_LABEL.test(full);
    row.hint=CDN_HINT.test(full)||CDN_HINT.test(e.host||'');
    const ip=literalIP(e.host);
    if(!ip)return {...row,host:typeof e.host==='string'?e.host:'',reason:e.host?'domain_endpoint':'unparsed_endpoint'};
    if(NONPUBLIC.some(r=>inRange(ip,r)))return {...row,reason:'nonpublic_ip'};
    return {...row,ip};
  }catch{return {...row,reason:'unparsed_endpoint'};}
}
// Bounded retries: retry transient failures only, respect short Retry-After,
// and leave the previous publication intact when the provider is unavailable.
const DEFAULT_SLEEP = ms => new Promise(resolve => setTimeout(resolve,ms));
export function httpFailure(res,prefix='http_') {
  const error = Error(prefix+res.status);
  const value = res.headers?.get?.('retry-after');
  if(value) {
    const seconds = /^\d+$/.test(value)?Number(value)*1000:Date.parse(value)-Date.now();
    if(Number.isFinite(seconds))error.retryAfterMs=Math.max(0,seconds);
  }
  return error;
}
export async function retryTransient(operation,{sleep=DEFAULT_SLEEP,onAttempt=()=>{}}={}) {
  for(let attempt=1;attempt<=3;attempt++) {
    onAttempt();
    try {return await operation();}
    catch(error) {
      const code=String(error?.message||'');
      const temporary=/^(?:source_)?(?:timeout|fetch_type_error|fetch_failed|http_(?:408|425|429|5\d\d))$/.test(code);
      if(!temporary||attempt===3)throw error;
      const wait=Math.max(1000*2**(attempt-1),error.retryAfterMs||0);
      // A long rate-limit window is not a reason to hammer the service.
      if(wait>30000)throw error;
      await sleep(wait);
    }
  }
}
// Accept only ordinary ASCII or explicit punycode DNS names. Never treat
// unusual numeric address spellings as hostnames; never rewrite the original link.
function domainHost(host){
  if(typeof host!=='string')return null;
  const h=host.toLowerCase().replace(/\.$/,'');
  if(h.length>253||!h.includes('.')||!/[a-z]/.test(h.split('.').at(-1)))return null;
  return h.split('.').every(x=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x))?h:null;
}
async function auditDomains(domains,resolveDomain){
  const results=new Map();
  const names=[...domains];
  let next=0;
  async function worker(){
    while(next<names.length){
      const host=names[next++];
      if(typeof resolveDomain!=='function'){results.set(host,{reason:'dns_resolver_unavailable'});continue;}
      let answer;
      try{answer=await resolveDomain(host);}catch{results.set(host,{reason:'dns_failed'});continue;}
      if(!answer||!Array.isArray(answer.addresses)||!Array.isArray(answer.aliases)){results.set(host,{reason:'dns_failed'});continue;}
      if(answer.aliases.some(x=>!domainHost(x))){results.set(host,{reason:'dns_invalid_alias'});continue;}
      if(answer.aliases.some(x=>CDN_HINT.test(x))){results.set(host,{reason:'cdn_or_relay_hint'});continue;}
      if(!answer.addresses.length){results.set(host,{reason:'dns_no_addresses'});continue;}
      const ips=answer.addresses.map(literalIP);
      if(ips.some(ip=>!ip||NONPUBLIC.some(r=>inRange(ip,r)))){results.set(host,{reason:'dns_nonpublic_or_invalid_ip'});continue;}
      results.set(host,{ips:[...new Map(ips.map(ip=>[ip.text,ip])).values()]});
    }
  }
  await Promise.all(Array.from({length:Math.min(8,names.length)},worker));
  return results;
}

export async function geoAudit(rows,token,fetcher=fetch,retryOptions={}){
  const counts=()=>Object.create(null);
  const g={mode:'diagnostic_only',scope:'all_accepted_configurations',excludedCountries:[...BANNED],excludedByGeo:0,
    totalAuditedConfigurations:rows.length,publicLiteralIPConfigurations:0,domainConfigurations:0,resolvedDomainConfigurations:0,
    checkedUniqueIPs:0,checkedConfigurations:0,requestedUniqueIPs:0,lookupStatus:'not_needed',cloudflareRangesStatus:'not_needed',
    decisions:counts(),entryCountryByGeoIP:counts(),entryCountryByGeoIPNonCDN:counts(),
    lookupBatches:0,serviceAttempts:{lookup:0,cloudflareRanges:0,tokenProbe:0},
    dnsUniqueDomains:0,dnsDecisions:counts(),
    labelSignals:{configurationsWithBannedFlag:0,byCountry:counts(),russiaNameMatches:0,ukraineNameMatches:0,belarusNameMatches:0,kazakhstanNameMatches:0,unknownOrMultipleFlags:0,singleFlagMismatch:0},
    candidateByCountry:counts(),candidateByProtocol:counts(),candidateTotal:0,projectedDeliveredTotal:rows.length,candidates:[],allowedEntries:[],
    labelOnlySuspicionTotal:0,entryBannedButAmbiguousTotal:0,
    note:'Literal and DNS-resolved public entry IPs are audited; all DNS answers must be public, non-CDN, fully classified and in one permitted country. DNS can change or differ by client location; hidden hops and actual exit country cannot be verified.'};
  const pending=[],domainRows=[],domains=new Set();
  for(const r of rows){
    const bannedFlags=r.flags.filter(c=>BANNED.has(c));
    if(bannedFlags.length){g.labelSignals.configurationsWithBannedFlag++;for(const c of bannedFlags)inc(g.labelSignals.byCountry,c);}
    if(r.russiaLabel)g.labelSignals.russiaNameMatches++;
    if(r.ukraineLabel)g.labelSignals.ukraineNameMatches++;
    if(r.belarusLabel)g.labelSignals.belarusNameMatches++;
    if(r.kazakhstanLabel)g.labelSignals.kazakhstanNameMatches++;
    if(r.flags.length!==1)g.labelSignals.unknownOrMultipleFlags++;
    if(r.reason==='domain_endpoint'){
      g.domainConfigurations++;
      const host=domainHost(r.host);
      if(!host){inc(g.decisions,'dns_invalid_name');if(bannedLabels(r).length)g.labelOnlySuspicionTotal++;continue;}
      if(r.hint){inc(g.decisions,'cdn_or_relay_hint');if(bannedLabels(r).length)g.labelOnlySuspicionTotal++;continue;}
      domains.add(host);domainRows.push({...r,host});continue;
    }
    if(r.reason){inc(g.decisions,r.reason);if(bannedLabels(r).length)g.labelOnlySuspicionTotal++;}
    else {g.publicLiteralIPConfigurations++;pending.push({...r,ips:[r.ip],endpointType:'literal'});}
  }
  g.dnsUniqueDomains=domains.size;
  const dns=await auditDomains(domains,retryOptions.resolveDomain);
  for(const r of domainRows){
    const result=dns.get(r.host);
    if(!result?.ips){const reason=result?.reason||'dns_failed';inc(g.dnsDecisions,reason);inc(g.decisions,reason);if(bannedLabels(r).length)g.labelOnlySuspicionTotal++;continue;}
    g.resolvedDomainConfigurations++;inc(g.dnsDecisions,'resolved');
    pending.push({...r,ips:result.ips,endpointType:'domain'});
  }
  // Maintain original input order in the subscription.
  pending.sort((a,b)=>a.index-b.index);
  const ips=[...new Set(pending.flatMap(r=>r.ips.map(ip=>ip.text)))];
  g.requestedUniqueIPs=ips.length;
  if(!pending.length)return g;
  if(typeof token!=='string'||!token.trim()){g.lookupStatus='missing_token';g.decisions.geo_unavailable=pending.length;return g;}
  // Keep each IPinfo batch within the original 1000-IP API limit.
  // Do not use a partial set if any batch fails.
  const diagnostic=async(service,url,options,timeout)=>retryTransient(async()=>{
    const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),timeout);
    try {
      let res;
      try {res=await fetcher(url,{...options,signal:controller.signal,redirect:'manual'});}
      catch(e){throw Error(controller.signal.aborted?'timeout':e?.name==='TypeError'?'fetch_type_error':'fetch_failed');}
      if(!res.ok)throw httpFailure(res);
      try{return await res.json();}catch{throw Error(controller.signal.aborted?'timeout':'invalid_json');}
    }finally{clearTimeout(timer);}
  },{...retryOptions,onAttempt:()=>{g.serviceAttempts[service]++;}});
  const headers={Authorization:'Bearer '+token.trim(),Accept:'application/json'};
  const lookupBatches=async()=>{
    const data=Object.create(null);
    for(let start=0;start<ips.length;start+=1000){
      const batch=ips.slice(start,start+1000);
      g.lookupBatches++;
      const response=await diagnostic('lookup','https://api.ipinfo.io/batch/lite',{method:'POST',headers:{...headers,'Content-Type':'application/json'},body:JSON.stringify(batch)},25000);
      if(!response||typeof response!=='object'||Array.isArray(response))throw Error('invalid_response');
      // Only copy the requested keys, never trust unexpected keys.
      for(const ip of batch)if(Object.hasOwn(response,ip))data[ip]=response[ip];
    }
    return data;
  };
  const [lookup,ranges,probe]=await Promise.allSettled([
    lookupBatches(),
    (async()=>{const j=await diagnostic('cloudflareRanges','https://api.cloudflare.com/client/v4/ips',{headers:{Accept:'application/json'}},15000);const a=j.result?.ipv4_cidrs,b=j.result?.ipv6_cidrs;if(!j.success||!Array.isArray(a)||!a.length||!Array.isArray(b)||!b.length)throw Error('invalid_ranges');try{return [...a,...b].map(cidr);}catch{throw Error('invalid_ranges');}})(),
    (async()=>{const j=await diagnostic('tokenProbe','https://api.ipinfo.io/lite/8.8.8.8',{headers},15000);if(j?.ip!=='8.8.8.8'||!j.country_code)throw Error('invalid_response');return true;})()
  ]);
  const status=r=>r.status==='fulfilled'?'ok':/^(?:http_\d{3}|timeout|fetch_type_error|fetch_failed|invalid_json|invalid_response|invalid_ranges)$/.test(r.reason?.message)?r.reason.message:'unavailable';
  g.lookupStatus=status(lookup);g.cloudflareRangesStatus=status(ranges);g.tokenProbeStatus=status(probe);
  if(lookup.status!=='fulfilled'){g.decisions.geo_unavailable=pending.length;return g;}
  const valid=new Map();for(const key of ips){const v=lookup.value[key];if(v&&typeof v==='object'&&literalIP(v.ip)?.text===key&&/^[A-Z]{2}$/.test(v.country_code||'')){valid.set(key,v);}}
  g.checkedUniqueIPs=valid.size;
  for(const r of pending){
    const values=r.ips.map(ip=>({ip,v:valid.get(ip.text)}));
    const unknown=values.some(({v})=>!v);
    const countries=[...new Set(values.filter(({v})=>v).map(({v})=>v.country_code))];
    const bannedCountry=countries.find(c=>BANNED.has(c));
    const bannedFlags=bannedLabels(r);
    let decision;
    if(!unknown){g.checkedConfigurations++;if(countries.length===1){
      const c=countries[0];inc(g.entryCountryByGeoIP,c);
      if(r.flags.length===1&&r.flags[0]!==c)g.labelSignals.singleFlagMismatch++;
    }else inc(g.entryCountryByGeoIP,'mixed');}
    if(ranges.status!=='fulfilled')decision='cdn_ranges_unavailable';
    else if(values.some(({ip})=>ranges.value.some(c=>inRange(ip,c))))decision='cloudflare_range';
    else if(unknown)decision='geo_unknown';
    else if(r.hint||values.some(({v})=>v.anycast===true||v.is_anycast===true||v.bogon===true||v.is_bogon===true||v.asn==='AS13335'||CDN_HINT.test(String(v.as_name||'')+' '+String(v.as_domain||''))))decision='cdn_or_relay_hint';
    else if(values.some(({v})=>!/^AS\d+$/.test(v.asn||'')||!v.as_name||!v.as_domain))decision='asn_unknown';
    else {
      if(countries.length===1)inc(g.entryCountryByGeoIPNonCDN,countries[0]);else inc(g.entryCountryByGeoIPNonCDN,'mixed');
      if(bannedCountry){
        decision='candidate';g.candidateTotal++;inc(g.candidateByCountry,bannedCountry);inc(g.candidateByProtocol,r.protocol);
        g.candidates.push({number:r.index,protocol:r.protocol,flagCountries:r.flags,ipCountry:bannedCountry,asn:values.find(({v})=>v.country_code===bannedCountry).v.asn,flagAgrees:r.flags.includes(bannedCountry)});
      }else if(countries.length!==1)decision='domain_geo_mixed';
      else {
        decision=bannedFlags.length?'allowed_entry_banned_label':'allowed_entry';
        if(decision==='allowed_entry')g.allowedEntries.push({number:r.index,protocol:r.protocol,ipCountry:countries[0],endpointType:r.endpointType});
      }
    }
    if(decision!=='candidate'&&bannedCountry)g.entryBannedButAmbiguousTotal++;
    if(decision!=='candidate'&&bannedFlags.length)g.labelOnlySuspicionTotal++;
    inc(g.decisions,decision);
  }
  g.projectedDeliveredTotal=g.allowedEntries.length;
  return g;
}


export function buildSubscription(input, collectGeo=false) {
  const counts=()=>Object.create(null);
  const stats={version:VERSION,sourceLinks:0,sourceByProtocol:counts(),excludedByReason:counts(),excludedByProtocol:counts(),deliveredTotal:0,deliveredByProtocol:counts(),deliveredByCountry:counts(),cleanedNames:0,unchangedNamesDueToIntegrity:0,connectionIntegrityFailures:0,geoFilter:false};
  const lines=[]; const geoRows=[];
  for(const line of input.replace(/^\uFEFF/,'').split(/\r?\n/)) {
    const link=line.trim(); const m=/^([a-z][a-z\d+.-]*):\/\//i.exec(link); if(!m)continue;
    let p=lower(m[1]);if(p==='hy2')p='hysteria2';
    stats.sourceLinks++;inc(stats.sourceByProtocol,p);
    const r=inspect(link,p); if(!r.ok){inc(stats.excludedByReason,r.reason);inc(stats.excludedByProtocol,p);continue;}
    const label=flag(r.name)+' '+String(lines.length+1).padStart(3,'0');
    let result=link;
    try {const candidate=r.clean(label);if(!r.integrity(candidate))throw Error('integrity');result=candidate;if(result!==link)stats.cleanedNames++;}
    catch{stats.connectionIntegrityFailures++;stats.unchangedNamesDueToIntegrity++;}
    if(collectGeo)geoRows.push(auditRow(link,p,r.name,lines.length+1));
    lines.push(result);inc(stats.deliveredByProtocol,p);inc(stats.deliveredByCountry,country(r.name));
  }
  stats.deliveredTotal=lines.length;stats.excludedTotal=stats.sourceLinks-lines.length;
  // Cleaning must not remove accepted configurations, even if a name cannot be safely changed.
  if(!stats.sourceLinks||!lines.length)throw Error('empty_or_unsupported_source');
  const body=['#profile-title: magic','#profile-update-interval: 1',`#announce: Серверов: ${lines.length}`,'',...lines,''].join('\n');
  return {body,stats,geoRows};
}
// Use the very same classification for subscription and stats. No server addresses are sent except to IPinfo.
export async function buildStrictSubscription(input, token, fetcher=fetch, retryOptions={}){
  const base=buildSubscription(input,true);
  const {stats,geoRows}=base;
  const geo=await geoAudit(geoRows,token,fetcher,retryOptions);
  const acceptedBeforeGeo=stats.deliveredTotal;
  const securityExcludedTotal=stats.excludedTotal;
  const unavailable=geo.requestedUniqueIPs>0 && (geo.lookupStatus!=='ok'||geo.cloudflareRangesStatus!=='ok'||geo.tokenProbeStatus!=='ok'||geo.checkedUniqueIPs!==geo.requestedUniqueIPs);
  // Do not publish an unfiltered or empty subscription on a provider failure.
  const allowed=unavailable?[]:geo.allowedEntries;
  const originalLines=base.body.split('\n').filter(l=>/^[a-z][a-z\d+.-]*:\/\//i.test(l));
  const selected=[];
  const deliveredByProtocol=Object.create(null), deliveredByCountry=Object.create(null), deliveredByLabelCountry=Object.create(null);
  for(const entry of allowed){
    const link=originalLines[entry.number-1];
    if(!link)throw Error('selection_integrity_failure');
    // Use existing cleaned link byte for byte, including its original display number.
    selected.push(link);inc(deliveredByProtocol,entry.protocol);inc(deliveredByCountry,entry.ipCountry);
    const row=geoRows[entry.number-1];inc(deliveredByLabelCountry,row.flags[0]||'unknown');
  }
  const status=unavailable?(geo.lookupStatus==='ok'&&geo.cloudflareRangesStatus==='ok'&&geo.tokenProbeStatus==='ok'&&geo.checkedUniqueIPs!==geo.requestedUniqueIPs?'incomplete_geo_lookup':'geo_unavailable'):selected.length?'ok':'no_eligible_servers';
  geo.mode='strict';geo.excludedByGeo=unavailable?null:acceptedBeforeGeo-selected.length;
  stats.geoFilter=true;stats.status=status;stats.acceptedBeforeGeo=acceptedBeforeGeo;
  stats.securityExcludedTotal=securityExcludedTotal;stats.excludedByGeo=geo.excludedByGeo;
  stats.excludedTotal=unavailable?null:stats.sourceLinks-selected.length;
  stats.deliveredTotal=selected.length;stats.deliveredByProtocol=deliveredByProtocol;
  stats.deliveredByCountry=deliveredByCountry;stats.deliveredByLabelCountry=deliveredByLabelCountry;
  stats.countryBasis='GeoIP of public literal or all DNS-resolved entry IPs (not physical route or exit country)';
  stats.cleanedNamesScope='before geographic filter';
  stats.geoAudit=geo;
  const body=['#profile-title: magic','#profile-update-interval: 1',`#announce: Серверов: ${selected.length}`,'',...selected,''].join('\n');
  return {body,stats,status};
}
export default {async fetch(request,env){
  const path=new URL(request.url).pathname;
  if(!['GET','HEAD'].includes(request.method))return new Response('Method not allowed',{status:405});
  if(path!=='/'&&path!=='/stats')return new Response('Not found',{status:404});
  const isStats=path==='/stats';
  const headers={'content-type':isStats?'application/json; charset=utf-8':'text/plain; charset=utf-8','cache-control':'no-store'};
  try{
    const upstream=await fetch(SOURCE_URL,{signal:AbortSignal.timeout(10000),cf:{cacheTtl:0,cacheEverything:false}});
    if(!upstream.ok)throw Error('upstream_http_'+upstream.status);
    if(Number(upstream.headers.get('content-length'))>MAX_BYTES)throw Error('source_too_large');
    const reader=upstream.body.getReader();const parts=[];let n=0;
    for(;;){const {done,value}=await reader.read();if(done)break;n+=value.byteLength;if(n>MAX_BYTES){await reader.cancel();throw Error('source_too_large');}parts.push(value);}
    const decoder=new TextDecoder('utf-8',{fatal:true});let input='';for(const part of parts)input+=decoder.decode(part,{stream:true});input+=decoder.decode();
    const {body,stats,status}=await buildStrictSubscription(input,env?.IPINFO_TOKEN);
    if(isStats){const digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(input));stats.sourceFingerprint=Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,'0')).join('');}
    return new Response(request.method==='HEAD'?null:isStats?JSON.stringify(stats,null,2):status==='ok'?body:'Subscription temporarily unavailable: '+status,{status:isStats||status==='ok'?200:503,headers});
  }catch(e){const reason=e instanceof Error?e.message:'unknown';console.warn('magic subscription failure',reason);return new Response(request.method==='HEAD'?null:isStats?JSON.stringify({version:VERSION,error:'subscription_unavailable',reason}):'Subscription temporarily unavailable',{status:502,headers});}
}};
