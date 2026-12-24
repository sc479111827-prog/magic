import test from 'node:test';
import assert from 'node:assert/strict';
import {generate,createDomainResolver} from './update.mjs';

const trojan=(host,label='sample',query='security=tls')=>'trojan://synthetic-password@'+host+':443?'+query+'#'+encodeURIComponent(label);
const hysteria=(host,label='sample',query='sni=example.org')=>'hysteria2://synthetic-password@'+host+':443?'+query+'#'+encodeURIComponent(label);
const vmessObject={v:'2',ps:'sample',add:'9.9.9.9',port:'443',id:'00000000-0000-4000-8000-000000000002',aid:'0',scy:'aes-128-gcm',net:'tcp',tls:'tls'};
const vmess=changes=>'vmess://'+Buffer.from(JSON.stringify({...vmessObject,...changes})).toString('base64');
const vless='vless://00000000-0000-4000-8000-000000000001@9.9.9.9:443?security=tls';
const valid=trojan('9.9.9.9','🇫🇷 safe');
const info=(ip,country='FR',props={})=>({ip,country_code:country,asn:'AS12345',as_name:'Example Network',as_domain:'example.org',...props});
const ranges={success:true,result:{ipv4_cidrs:['1.1.1.0/24'],ipv6_cidrs:['2606:4700::/32']}};

function fixture({input=valid,countries={},metadata={},domains={},omit=[]}={}){
  let queriedIPs=[];
  const queriedDomains=[];
  async function fetcher(url,opt){
    if(url.includes('raw.githubusercontent.com'))return new Response(input);
    if(url.includes('/batch/lite')){
      const ips=JSON.parse(opt.body);queriedIPs.push(...ips);
      return Response.json(Object.fromEntries(ips.filter(ip=>!omit.includes(ip)).map(ip=>[ip,info(ip,countries[ip]||'FR',metadata[ip])])));
    }
    if(url.includes('cloudflare.com'))return Response.json(ranges);
    if(url.includes('/lite/8.8.8.8'))return Response.json({ip:'8.8.8.8',country_code:'US'});
    throw Error('unexpected_request');
  }
  const options={sleep:async()=>{},resolveDomain:async host=>{
    queriedDomains.push(host);
    const entry=domains[host];if(!entry)throw Error('dns_failed');
    return entry;
  }};
  return {run:()=>generate('test-token',fetcher,options),queriedIPs:()=>queriedIPs.slice(),queriedDomains};
}
const dns=(addresses,aliases=[])=>({addresses,aliases});

test('strict protocols: only verified TLS VMess, Trojan and Hysteria2; VLESS/SS/SSR blocked',async()=>{
  const originals=[valid,hysteria('9.9.9.9'),vmess({}),vmess({scy:'chacha20-poly1305'}),vmess({scy:'auto'})];
  const bad=[vless,'ss://example','ssr://example',vmess({scy:undefined}),vmess({scy:'none'}),vmess({scy:'zero'}),vmess({scy:'aes-128-cfb'}),vmess({aid:'1'}),vmess({aid:undefined}),vmess({tls:''}),vmess({allowInsecure:true}),trojan('9.9.9.9','sample','security=none'),trojan('9.9.9.9','sample','security=tls&skip-cert-verify=1'),hysteria('9.9.9.9','sample','insecure=1'),trojan('9.9.9.9','sample','security=tls&allowInsecure='),hysteria('9.9.9.9','sample','skip_cert_verify=true')];
  const f=fixture({input:[...originals,...bad].join('\n')});
  const {body,stats}=await f.run();
  assert.equal(stats.version,'magic-v4.1-strict');
  assert.equal(stats.sourceLinks,21);
  assert.equal(stats.deliveredTotal,5);
  assert.deepEqual({...stats.deliveredByProtocol},{trojan:1,hysteria2:1,vmess:3});
  assert.equal(stats.excludedByReason.vless_disabled,1);
  assert.equal(stats.excludedByReason.shadowsocks_disabled,2);
  assert.equal(stats.excludedByReason.certificate_verification_disabled,5);
  assert.equal(stats.connectionIntegrityFailures,0);
  const sent=body.split('\n').filter(l=>l.includes('://'));
  assert.equal(sent.length,5);
  for(const link of originals.slice(0,2))assert.ok(sent.some(s=>s.split('#')[0]===link.split('#')[0]));
  const vmessSent=sent.filter(s=>s.startsWith('vmess://')).map(s=>JSON.parse(Buffer.from(s.slice(8),'base64').toString('utf8')));
  assert.deepEqual({...vmessSent[0],ps:vmessObject.ps},vmessObject);
  assert.deepEqual({...vmessSent[1],ps:vmessObject.ps},{...vmessObject,scy:'chacha20-poly1305'});
  assert.deepEqual({...vmessSent[2],ps:vmessObject.ps},{...vmessObject,scy:'auto'});
  assert.equal(stats.geoAudit.requestedUniqueIPs,1);
});

test('US is allowed, Russia Ukraine Belarus Kazakhstan excluded by IP, flags and explicit labels',async()=>{
  const input=[valid,trojan('8.8.4.4','🇺🇸 sample'),trojan('4.2.2.1'),trojan('4.2.2.2'),trojan('4.2.2.3'),trojan('4.2.2.4'),
    trojan('4.2.2.5','🇷🇺'),trojan('4.2.2.6','Kyiv'),trojan('4.2.2.7','Minsk'),trojan('4.2.2.8','Almaty'),trojan('4.2.2.9','Moscow')].join('\n');
  const f=fixture({input,countries:{'8.8.4.4':'US','4.2.2.1':'RU','4.2.2.2':'UA','4.2.2.3':'BY','4.2.2.4':'KZ'}});
  const {stats}=await f.run();
  assert.deepEqual(stats.geoAudit.excludedCountries,['RU','UA','BY','KZ']);
  assert.deepEqual({...stats.deliveredByCountry},{FR:1,US:1});
  assert.equal(stats.geoAudit.decisions.candidate,4);
  assert.equal(stats.geoAudit.decisions.allowed_entry_banned_label,5);
});

test('domain DNS A+AAAA same allowed country: preserve exact hostname, dedupe queries and order',async()=>{
  const a=trojan('vpn.example.org','🇫🇷 sample','security=tls&sni=vpn.example.org');
  const b=hysteria('vpn.example.org');
  const f=fixture({input:[a,valid,b].join('\n'),domains:{'vpn.example.org':dns(['9.9.9.9','2001:4860::1'])}});
  const {body,stats}=await f.run();
  assert.equal(stats.deliveredTotal,3);
  assert.equal(stats.geoAudit.domainConfigurations,2);
  assert.equal(stats.geoAudit.resolvedDomainConfigurations,2);
  assert.equal(stats.geoAudit.requestedUniqueIPs,2);
  assert.deepEqual(f.queriedDomains,['vpn.example.org']);
  const sent=body.split('\n').filter(l=>l.includes('://'));
  assert.deepEqual(sent.map(x=>x.split('#')[0]),[a,valid,b].map(x=>x.split('#')[0]));
  assert.deepEqual(stats.geoAudit.allowedEntries.map(e=>e.endpointType),['domain','literal','domain']);
});

test('mixed geography, banned address, unknown DNS, private answer and known CDN all excluded',async()=>{
  const hosts=['mixed.example.org','banned.example.org','unknown.example.org','private.example.org','cname.example.org','cf.example.org','cdnnet.example.org','noasn.example.org','empty.example.org','alias.example.org'];
  const f=fixture({input:[valid,...hosts.map(h=>trojan(h))].join('\n'),domains:{
    'mixed.example.org':dns(['8.8.4.4','9.9.9.9']),
    'banned.example.org':dns(['4.2.2.1','9.9.9.9']),
    'private.example.org':dns(['192.168.1.10','9.9.9.9']),
    'cname.example.org':dns(['9.9.9.9'],['edge.cloudflare.net']),
    'cf.example.org':dns(['1.1.1.1','9.9.9.9']),
    'cdnnet.example.org':dns(['4.2.2.2','9.9.9.9']),
    'noasn.example.org':dns(['4.2.2.3']),
    'empty.example.org':dns([]),
    'alias.example.org':dns(['9.9.9.9'],['invalid-name'])
  },countries:{'8.8.4.4':'US','4.2.2.1':'RU'},metadata:{'4.2.2.2':{as_name:'Known CDN'},'4.2.2.3':{asn:''}}});
  const {stats}=await f.run();
  assert.equal(stats.deliveredTotal,1);
  const d=stats.geoAudit.decisions;
  assert.equal(d.domain_geo_mixed,1);
  assert.equal(d.candidate,1);
  assert.equal(d.dns_failed,1);
  assert.equal(d.dns_nonpublic_or_invalid_ip,1);
  assert.equal(d.cdn_or_relay_hint,2);
  assert.equal(d.cloudflare_range,1);
  assert.equal(d.asn_unknown,1);
  assert.equal(d.dns_no_addresses,1);
  assert.equal(d.dns_invalid_alias,1);
  assert.equal(Object.values(d).reduce((a,b)=>a+b,0),stats.acceptedBeforeGeo);
});

test('domain with a missing GeoIP answer cannot be published',async()=>{
  const f=fixture({input:[valid,trojan('vpn.example.org')].join('\n'),domains:{'vpn.example.org':dns(['9.9.9.9','8.8.4.4'])},omit:['8.8.4.4']});
  await assert.rejects(f.run(),e=>e.message==='filter_incomplete_geo_lookup');
});

test('only domains, valid DNS and US: publication works',async()=>{
  const f=fixture({input:trojan('vpn.example.org','🇺🇸'),domains:{'vpn.example.org':dns(['8.8.4.4'])},countries:{'8.8.4.4':'US'}});
  const {stats}=await f.run();
  assert.equal(stats.deliveredTotal,1);
  assert.equal(stats.geoAudit.publicLiteralIPConfigurations,0);
  assert.deepEqual({...stats.deliveredByCountry},{US:1});
});
test('all DNS unavailable: refuse empty publication',async()=>{
  const f=fixture({input:trojan('vpn.example.org')});
  await assert.rejects(f.run(),/filter_no_eligible_servers/);
});

test('Node DNS adapter audits A and AAAA and follows CNAME chain',async()=>{
  const noData=()=>{const e=Error('no data');e.code='ENODATA';throw e;};
  const resolver={
    resolve4:async()=>['9.9.9.9'],resolve6:async()=>['2001:4860::1'],
    resolveCname:async name=>name==='vpn.example.org'?['origin.example.org']:noData()
  };
  assert.deepEqual(await createDomainResolver(resolver)('vpn.example.org'),dns(['9.9.9.9','2001:4860::1'],['origin.example.org']));
});
test('Node DNS adapter distinguishes no AAAA from timeout',async()=>{
  const error=code=>{const e=Error('mock');e.code=code;throw e;};
  const resolver={resolve4:async()=>['9.9.9.9'],resolve6:async()=>error('ENODATA'),resolveCname:async()=>error('ENODATA')};
  assert.deepEqual(await createDomainResolver(resolver)('vpn.example.org'),dns(['9.9.9.9']));
  resolver.resolve6=async()=>error('ETIMEOUT');
  await assert.rejects(createDomainResolver(resolver)('vpn.example.org'),/dns_failed/);
});
test('Node DNS adapter rejects a CNAME loop',async()=>{
  const resolver={resolve4:async()=>['9.9.9.9'],resolve6:async()=>[],resolveCname:async()=>['vpn.example.org']};
  await assert.rejects(createDomainResolver(resolver)('vpn.example.org'),/cname_loop/);
});
test('nested insecure flags, positive verification disabled, and ambiguous security ignored by no parser',async()=>{
  const f=fixture({input:[valid,
    vmess({tlsSettings:{allowInsecure:true}}),
    trojan('9.9.9.9','sample','security=tls&verifyCert=false'),
    hysteria('9.9.9.9','sample','security=tls&Security=none')
  ].join('\n')});
  const {stats}=await f.run();
  assert.equal(stats.deliveredTotal,1);
  assert.equal(stats.excludedByReason.certificate_verification_disabled,2);
  assert.equal(stats.excludedByReason.invalid_or_ambiguous_format,1);
});


test('explicit VMess auto requires TLS, explicit zero AlterId, verified certificates, and no conflicting cipher',async()=>{
  const accepted=vmess({scy:'auto'});
  const bad=[vmess({scy:'auto',tls:''}),vmess({scy:'auto',aid:'1'}),vmess({scy:'auto',aid:undefined}),vmess({scy:'auto',allowInsecure:true}),vmess({scy:'auto',security:'none'}),vmess({scy:undefined}),vmess({scy:'none'})];
  const f=fixture({input:[accepted,...bad].join('\n')});
  const {stats,body}=await f.run();
  assert.equal(stats.sourceLinks,8);
  assert.equal(stats.deliveredTotal,1);
  assert.equal(stats.deliveredByProtocol.vmess,1);
  const link=body.split('\n').find(l=>l.startsWith('vmess://'));
  const actual=JSON.parse(Buffer.from(link.slice(8),'base64').toString('utf8'));
  assert.deepEqual({...actual,ps:vmessObject.ps},{...vmessObject,scy:'auto'});
});
