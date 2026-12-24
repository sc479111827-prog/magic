import { createHash } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { Resolver } from 'node:dns/promises';
import { buildStrictSubscription, retryTransient, httpFailure } from './filter.mjs';
const SOURCE = 'https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-all.txt';
const MAX_BYTES = 4_000_000;
// Log controlled service statuses only: no URLs, IP addresses, or credentials.
const safeStatus = value => typeof value==='string' && /^[a-z0-9_]{1,40}$/.test(value) ? value : 'unknown';
const safeCount = value => Number.isSafeInteger(value) && value >= 0 ? value : 0;
function geoFailure(code,g){
  if(!g)return Error(code);
  const e=Error(code);
  e.diagnostic='lookup='+safeStatus(g.lookupStatus)+' cf='+safeStatus(g.cloudflareRangesStatus)+' probe='+safeStatus(g.tokenProbeStatus)+' checked='+safeCount(g.checkedUniqueIPs)+'/'+safeCount(g.requestedUniqueIPs)+' dns='+safeCount(g.resolvedDomainConfigurations)+'/'+safeCount(g.domainConfigurations);
  return e;
}
// Resolve A, AAAA and CNAME from the runner's DNS. ENODATA means no records
// of that type; timeouts, NXDOMAIN and other failures must not be treated as success.
export function createDomainResolver(resolver=new Resolver({timeout:3000,tries:2})){
  async function records(fn,host){
    try{return await fn.call(resolver,host);}
    catch(e){if(e?.code==='ENODATA')return [];throw Error('dns_failed');}
  }
  return async host=>{
    const addressesPromise=Promise.all([records(resolver.resolve4,host),records(resolver.resolve6,host)]);
    const aliasesPromise=(async()=>{
      const aliases=[],seen=new Set([host]);let name=host;
      for(let depth=0;depth<8;depth++){
        const answers=await records(resolver.resolveCname,name);
        if(!Array.isArray(answers)||answers.length>1)throw Error('ambiguous_cname');
        if(!answers.length)return aliases;
        const next=String(answers[0]).toLowerCase().replace(/\.$/,'');
        if(seen.has(next))throw Error('cname_loop');
        // Never resolve an arbitrary malformed alias.
        if(next.length>253||!next.includes('.')||!/[a-z]/.test(next.split('.').at(-1))||!next.split('.').every(x=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x)))throw Error('invalid_cname');
        aliases.push(next);seen.add(next);name=next;
      }
      throw Error('cname_depth_limit');
    })();
    const [[a,aaaa],aliases]=await Promise.all([addressesPromise,aliasesPromise]);
    if(!Array.isArray(a)||!Array.isArray(aaaa))throw Error('invalid_dns_response');
    return {addresses:[...a,...aaaa],aliases};
  };
}
async function readSource(fetcher) {
  const signal=AbortSignal.timeout(20000);
  try {
    const res=await fetcher(SOURCE,{signal,redirect:'error'});
    if(!res.ok)throw httpFailure(res,'source_http_');
    if(Number(res.headers.get('content-length'))>MAX_BYTES||!res.body)throw Error('invalid_source_size');
    const reader=res.body.getReader();
    const decoder=new TextDecoder('utf-8',{fatal:true});
    let input='',size=0;
    for(;;){
      const {done,value}=await reader.read();
      if(done)break;
      size+=value.byteLength;
      if(size>MAX_BYTES){await reader.cancel();throw Error('source_too_large');}
      try{input+=decoder.decode(value,{stream:true});}catch{throw Error('invalid_source_encoding');}
    }
    try{return input+decoder.decode();}catch{throw Error('invalid_source_encoding');}
  }catch(e){
    if(signal.aborted)throw Error('source_timeout');
    if(e?.name==='TypeError')throw Error('source_fetch_type_error');
    if(typeof e?.message==='string'&&/^(?:source_http_\d{3}|invalid_source_size|source_too_large|invalid_source_encoding)$/.test(e.message))throw e;
    throw Error('source_fetch_failed');
  }
}
export async function generate(token, fetcher=fetch, retryOptions={}) {
  if (!token?.trim()) throw new Error('missing_IPINFO_TOKEN');
  let sourceAttempts=0;
  const input=await retryTransient(()=>readSource(fetcher),{...retryOptions,onAttempt:()=>sourceAttempts++});
  const resolveDomain=typeof retryOptions.resolveDomain==='function'?retryOptions.resolveDomain:createDomainResolver();
  const result=await buildStrictSubscription(input,token,fetcher,{...retryOptions,resolveDomain});
  const g=result.stats.geoAudit;
  if(result.status!=='ok'||!result.stats.deliveredTotal)throw geoFailure('filter_'+result.status,g);
  if(g.tokenProbeStatus!=='ok'||g.lookupStatus!=='ok'||g.cloudflareRangesStatus!=='ok')throw geoFailure('geo_services_unavailable',g);
  if(g.checkedUniqueIPs!==g.requestedUniqueIPs)throw geoFailure('incomplete_geo_lookup',g);
  if (result.stats.connectionIntegrityFailures !== 0) throw new Error('connection_integrity_failure');
  const count = result.body.split('\n').filter(l => /^[a-z][a-z\d+.-]*:\/\//i.test(l)).length;
  if (count !== result.stats.deliveredTotal || result.stats.sourceLinks !== count + result.stats.excludedTotal) throw new Error('count_mismatch');
  return {body: result.body, stats: {...result.stats, sourceFingerprint: createHash('sha256').update(input).digest('hex'), publisher:'github-actions',sourceAttempts,resilienceRevision:2}};
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const {body,stats} = await generate(process.env.IPINFO_TOKEN);
    // No files are touched until all checks pass. Only successful runs are committed.
    await writeFile('magic.txt', body, 'utf8');
    await writeFile('stats.json', JSON.stringify(stats, null, 2)+'\n', 'utf8');
    console.log(`Accepted ${stats.deliveredTotal} of ${stats.sourceLinks} configurations; DNS resolved ${stats.geoAudit.resolvedDomainConfigurations} of ${stats.geoAudit.domainConfigurations} domain configurations.`);
  } catch (e) {
    // No request payloads, subscription strings, or tokens in public logs.
    const msg = typeof e?.message === 'string' && /^[a-zA-Z0-9_]{1,220}$/.test(e.message) ? e.message : 'unexpected_error';
    console.error('Update failed: '+msg);
    if(typeof e?.diagnostic==='string'&&/^lookup=[a-z0-9_]+ cf=[a-z0-9_]+ probe=[a-z0-9_]+ checked=\d+\/\d+ dns=\d+\/\d+$/.test(e.diagnostic)) console.error('Geo diagnostics: '+e.diagnostic);
    process.exitCode = 1;
  }
}
