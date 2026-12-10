import test from 'node:test';
import assert from 'node:assert/strict';
import {generate} from './update.mjs';
const link = (host, name, security='tls') => `vless://00000000-0000-4000-8000-000000000001@${host}:443?security=${security}&type=tcp#${encodeURIComponent(name)}`;
const ok=link('9.9.9.9','🇫🇷 sample');
const source=[ok,link('8.8.4.4','🇫🇷 sample'),link('example.org','🇫🇷 sample'),link('1.1.1.1','🇫🇷 sample'),link('4.2.2.2','🇺🇸 sample'),link('5.5.5.5','🇫🇷 CDN'),link('6.6.6.6','🇫🇷 sample','none')].join('\n');
function mocked({failure='',partial=false}={}) {return async (url,opt) => {
  if(url.includes('raw.githubusercontent.com')) return new Response(source);
  if(url.includes('/batch/lite')) {
    if(failure==='batch') return new Response('',{status:503});
    const data={}; for(const ip of JSON.parse(opt.body)) { if(partial && ip==='5.5.5.5')continue; data[ip]={ip,country_code:ip==='8.8.4.4'?'US':'FR',asn:'AS12345',as_name:'Example Network',as_domain:'example.org'}; }
    return Response.json(data);
  }
  if(url.includes('cloudflare.com')) return failure==='ranges'?new Response('',{status:503}):Response.json({success:true,result:{ipv4_cidrs:['1.1.1.0/24'],ipv6_cidrs:['2606:4700::/32']}});
  if(url.includes('/lite/8.8.8.8'))return failure==='probe'?new Response('',{status:403}):Response.json({ip:'8.8.8.8',country_code:'US'});
  throw Error('unexpected_request');
};}
test('strict selection, count and unchanged connection parameters',async()=>{const {body,stats}=await generate('test-token',mocked());assert.equal(stats.deliveredTotal,1);assert.equal(stats.excludedTotal,6);assert.equal(stats.securityExcludedTotal,1);assert.equal(stats.geoAudit.decisions.domain_endpoint,1);assert.equal(stats.geoAudit.decisions.candidate,1);assert.equal(stats.geoAudit.decisions.cloudflare_range,1);assert.equal(stats.geoAudit.decisions.allowed_entry_banned_label,1);assert.equal(stats.geoAudit.decisions.cdn_or_relay_hint,1);assert.equal(body.split('\n').find(l=>l.startsWith('vless://')).split('#')[0],ok.split('#')[0]);assert.match(body,/#profile-title: magic\n#profile-update-interval: 1\n#announce: Серверов: 1/);});
for(const failure of ['batch','ranges','probe'])test(`reject ${failure} failure`,async()=>assert.rejects(generate('test-token',mocked({failure}))));
test('reject incomplete geo response',async()=>assert.rejects(generate('test-token',mocked({partial:true})),/incomplete_geo_lookup/));
test('reject missing secret',async()=>assert.rejects(generate('',mocked()),/missing_IPINFO_TOKEN/));
