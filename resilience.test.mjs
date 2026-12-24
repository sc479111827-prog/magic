import test from 'node:test';
import assert from 'node:assert/strict';
import {generate} from './update.mjs';
const link=(ip,name='🇫🇷 test',security='tls')=>'vless://00000000-0000-4000-8000-000000000001@'+ip+':443?security='+security+'&type=tcp#'+encodeURIComponent(name);
const valid=link('9.9.9.9');
const info=(ip,country='FR')=>({ip,country_code:country,asn:'AS12345',as_name:'Example Network',as_domain:'example.org'});
const ranges={success:true,result:{ipv4_cidrs:['1.1.1.0/24'],ipv6_cidrs:['2606:4700::/32']}};
const options={sleep:async()=>{},resolveDomain:async()=>{throw Error('dns_fixture_unavailable');}};

function fixture({input=valid,failures={},countries={},omit=[],rangeData=ranges}={}){
  const calls={source:0,lookup:0,cloudflare:0,probe:0};
  const batches=[];
  async function fetcher(url,opt){
    const service=url.includes('raw.githubusercontent.com')?'source':url.includes('/batch/lite')?'lookup':url.includes('cloudflare.com')?'cloudflare':url.includes('/lite/8.8.8.8')?'probe':null;
    assert.ok(service,'Unexpected request');
    calls[service]++;
    if(service==='lookup')batches.push(JSON.parse(opt.body));
    const f=failures[service]?.[calls[service]-1];
    if(f==='network')throw new TypeError('simulated network failure');
    if(f){
      const status=typeof f==='object'?f.status:f;
      return new Response('',{status,headers:typeof f==='object'?{'Retry-After':String(f.retryAfter)}:{}});
    }
    if(service==='source')return new Response(input);
    if(service==='cloudflare')return Response.json(rangeData);
    if(service==='probe')return Response.json({ip:'8.8.8.8',country_code:'US'});
    return Response.json(Object.fromEntries(batches.at(-1).filter(ip=>!omit.includes(ip)).map(ip=>[ip,info(ip,countries[ip]||'FR')])));
  }
  return {fetcher,calls,batches};
}

test('all four services recover from transient failures',async()=>{
  const f=fixture({failures:{source:['network'],lookup:[503],cloudflare:[429],probe:[502]}});
  const {stats}=await generate('test-token',f.fetcher,options);
  assert.equal(stats.deliveredTotal,1);
  assert.deepEqual(f.calls,{source:2,lookup:2,cloudflare:2,probe:2});
  assert.equal(stats.sourceAttempts,2);
  assert.deepEqual(stats.geoAudit.serviceAttempts,{lookup:2,cloudflareRanges:2,tokenProbe:2});
});
test('honor a short Retry-After before retry',async()=>{
  const f=fixture({failures:{lookup:[{status:429,retryAfter:3}]}});
  const waits=[];
  await generate('test-token',f.fetcher,{sleep:async ms=>waits.push(ms)});
  assert.deepEqual(waits,[3000]);
});
test('long Retry-After stops instead of hammering API',async()=>{
  const f=fixture({failures:{lookup:[{status:429,retryAfter:120}]}});
  await assert.rejects(generate('test-token',f.fetcher,options),e=>e.message==='filter_geo_unavailable'&&e.diagnostic.includes('lookup=http_429'));
  assert.equal(f.calls.lookup,1);
});
test('a permanent authorization failure is not retried and has safe diagnostic',async()=>{
  const f=fixture({failures:{lookup:[403]}});
  await assert.rejects(generate('test-token',f.fetcher,options),e=>e.message==='filter_geo_unavailable'&&e.diagnostic==='lookup=http_403 cf=ok probe=ok checked=0/1 dns=0/0'&&!e.diagnostic.includes('test-token'));
  assert.equal(f.calls.lookup,1);
});
test('persistent batch failure rejects publication after three attempts',async()=>{
  const f=fixture({failures:{lookup:[503,503,503]}});
  await assert.rejects(generate('test-token',f.fetcher,options),e=>e.message==='filter_geo_unavailable'&&e.diagnostic.includes('http_503'));
  assert.equal(f.calls.lookup,3);
});
test('persistent Cloudflare failure rejects publication',async()=>{
  const f=fixture({failures:{cloudflare:[503,503,503]}});
  await assert.rejects(generate('test-token',f.fetcher,options),e=>e.message==='filter_geo_unavailable'&&e.diagnostic.includes('cf=http_503'));
});
test('failed token probe rejects publication',async()=>{
  const f=fixture({failures:{probe:[403]}});
  await assert.rejects(generate('test-token',f.fetcher,options),e=>e.message==='filter_geo_unavailable'&&e.diagnostic.includes('probe=http_403'));
});
test('incomplete GeoIP data rejects publication',async()=>{
  const f=fixture({input:[valid,link('8.8.4.4')].join('\n'),omit:['8.8.4.4']});
  await assert.rejects(generate('test-token',f.fetcher,options),e=>e.message==='filter_incomplete_geo_lookup'&&e.diagnostic.includes('checked=1/2'));
});
function many(count){return Array.from({length:count},(_,i)=>link('11.10.'+Math.floor(i/250)+'.'+(i%250+1))).join('\n');}
test('more than 1000 unique IPs are split and all checked',async()=>{
  const f=fixture({input:many(1001)});
  const {stats}=await generate('test-token',f.fetcher,options);
  assert.deepEqual(f.batches.map(b=>b.length),[1000,1]);
  assert.equal(stats.geoAudit.lookupBatches,2);
  assert.equal(stats.geoAudit.checkedUniqueIPs,1001);
  assert.equal(stats.deliveredTotal,1001);
});
test('failure in a later batch rejects all publication',async()=>{
  const f=fixture({input:many(1001),failures:{lookup:[null,503,503,503]}});
  await assert.rejects(generate('test-token',f.fetcher,options),e=>e.message==='filter_geo_unavailable');
  assert.deepEqual(f.batches.map(b=>b.length),[1000,1,1,1]);
});
test('missing token rejects before requests',async()=>{
  const f=fixture();
  await assert.rejects(generate('',f.fetcher,options),/missing_IPINFO_TOKEN/);
  assert.equal(f.calls.source,0);
});
test('malformed Cloudflare ranges never permit unfiltered publication',async()=>{
  const f=fixture({rangeData:{success:true,result:{ipv4_cidrs:[],ipv6_cidrs:['2606:4700::/32']}}});
  await assert.rejects(generate('test-token',f.fetcher,options),e=>e.message==='filter_geo_unavailable'&&e.diagnostic.includes('invalid_ranges'));
});
test('permanent upstream HTTP failure is not retried',async()=>{
  const f=fixture({failures:{source:[404]}});
  await assert.rejects(generate('test-token',f.fetcher,options),/source_http_404/);
  assert.deepEqual(f.calls,{source:1,lookup:0,cloudflare:0,probe:0});
});
