import test from 'node:test';
import assert from 'node:assert/strict';
import {generate} from './update.mjs';
const link = (host, name, security='tls') => `vless://00000000-0000-4000-8000-000000000001@${host}:443?security=${security}&type=tcp#${encodeURIComponent(name)}`;
const ok=link('9.9.9.9','🇫🇷 sample');
const source=[ok,link('8.8.4.4','🇫🇷 sample'),link('example.org','🇫🇷 sample'),link('1.1.1.1','🇫🇷 sample'),link('4.2.2.2','🇺🇸 sample'),link('5.5.5.5','🇫🇷 CDN'),link('6.6.6.6','🇫🇷 sample','none')].join('\n');
function mocked({failure='',partial=false,input=source,countries={}}={}) {return async (url,opt) => {
  if(url.includes('raw.githubusercontent.com')) return new Response(input);
  if(url.includes('/batch/lite')) {
    if(failure==='batch') return new Response('',{status:503});
    const data={}; for(const ip of JSON.parse(opt.body)) { if(partial && ip==='5.5.5.5')continue; data[ip]={ip,country_code:countries[ip]??(ip==='8.8.4.4'?'US':'FR'),asn:'AS12345',as_name:'Example Network',as_domain:'example.org'}; }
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

// Verify the new policy end-to-end using synthetic source links and GeoIP.
const vm = (host, name, fragment='') => 'vmess://'+Buffer.from(JSON.stringify({v:'2',ps:name,add:host,port:'443',id:'00000000-0000-4000-8000-000000000001',aid:'0',scy:'auto',tls:'tls'})).toString('base64')+(fragment?'#'+encodeURIComponent(fragment):'');
test('exclude Ukraine by GeoIP, any flag, country name or city, including VMess fragment',async()=>{
  const input=[ok,link('9.9.9.10','🇫🇷 sample'),link('9.9.9.11','🇫🇷 🇺🇦 sample'),link('9.9.9.12','🇺🇦 sample'),link('9.9.9.13','Ukraine'),link('9.9.9.14','Україна'),link('9.9.9.15','Киев'),link('9.9.9.16','UA-01'),vm('9.9.9.17','🇫🇷 sample','🇺🇦'),vm('9.9.9.18','Kyiv'),link('9.9.9.19','%F0%9F%87%BA%F0%9F%87%A6')].join('\n');
  const {body,stats}=await generate('test-token',mocked({input,countries:{'9.9.9.10':'UA'}}));
  assert.equal(stats.deliveredTotal,1);assert.equal(stats.excludedByGeo,10);
  assert.equal(stats.geoAudit.candidateByCountry.UA,1);
  assert.equal(stats.geoAudit.decisions.allowed_entry_banned_label,9);
  assert.equal(stats.geoAudit.labelSignals.ukraineNameMatches,5);
  assert.ok(stats.geoAudit.excludedCountries.includes('UA'));
  assert.equal(stats.deliveredByCountry.UA,undefined);assert.equal(stats.deliveredByLabelCountry.UA,undefined);
  assert.equal(body.split('\n').find(l=>l.startsWith('vless://')).split('#')[0],ok.split('#')[0]);
});
test('exclude all Shadowsocks variants while preserving VLESS, VMess, Trojan and Hysteria2',async()=>{
  const ss='ss://'+Buffer.from('aes-256-gcm:synthetic').toString('base64')+'@9.9.9.20:443#sample';
  const allowed=[ok,vm('9.9.9.21','🇫🇷 sample'),'trojan://synthetic@9.9.9.22:443#sample','hysteria2://synthetic@9.9.9.23:443#sample','hy2://synthetic@9.9.9.24:443#sample'];
  const input=[...allowed,ss,ss.replace(/^ss:/,'SS:'),'ss://'+Buffer.from('aes-256-gcm:synthetic@9.9.9.20:443').toString('base64'),'ssr://synthetic','shadowsocks://synthetic','shadowsocksr://synthetic'].join('\n');
  const {body,stats}=await generate('test-token',mocked({input}));
  assert.equal(stats.deliveredTotal,5);assert.equal(stats.excludedByReason.shadowsocks_disabled,6);assert.equal(stats.excludedByProtocol.ss,3);
  assert.deepEqual({...stats.deliveredByProtocol},{vless:1,vmess:1,trojan:1,hysteria2:2});
  assert.doesNotMatch(body,/^(ss|ssr|shadowsocks|shadowsocksr):\/\//im);
  const published=body.split('\n').filter(l=>/^[a-z][a-z\d+.-]*:\/\//i.test(l));
  for(const i of [0,2,3,4]) assert.equal(published[i].split('#')[0],allowed[i].split('#')[0]);
  const data=l=>JSON.parse(Buffer.from(l.slice(8).split('#')[0],'base64').toString());
  const {ps:oldName,...before}=data(allowed[1]);const {ps:newName,...after}=data(published[1]);assert.deepEqual(after,before);
});

test('restore DE and NL, reject BY and KZ by GeoIP, flags and explicit labels',async()=>{
  const allowed=[ok,link('9.9.9.30','🇩🇪 Germany'),link('9.9.9.31','🇳🇱 Netherlands'),link('9.9.9.32','🇩🇪 🇳🇱 sample'),link('9.9.9.33','provided by sample')];
  const rejected=[link('9.9.9.40','🇫🇷 sample'),link('9.9.9.41','🇫🇷 sample'),link('9.9.9.42','🇩🇪 🇧🇾 sample'),link('9.9.9.43','🇰🇿 sample'),link('9.9.9.44','Belarus'),link('9.9.9.45','Казахстан'),link('9.9.9.46','BY-01'),link('9.9.9.47','KZ-01'),vm('9.9.9.48','🇩🇪 sample','🇧🇾'),link('9.9.9.49','🇩🇪 🇷🇺 sample'),link('9.9.9.50','🇳🇱 🇺🇸 sample'),link('9.9.9.51','🇩🇪 🇺🇦 sample')];
  const {body,stats}=await generate('test-token',mocked({input:[...allowed,...rejected].join('\n'),countries:{'9.9.9.30':'DE','9.9.9.31':'NL','9.9.9.32':'DE','9.9.9.40':'BY','9.9.9.41':'KZ','9.9.9.49':'DE','9.9.9.50':'NL','9.9.9.51':'DE'}}));
  assert.equal(stats.version,'magic-v3.2-strict');
  assert.deepEqual(stats.geoAudit.excludedCountries,['RU','US','UA','BY','KZ']);
  assert.equal(stats.deliveredTotal,allowed.length);
  assert.equal(stats.excludedByGeo,rejected.length);
  assert.equal(stats.deliveredByCountry.DE,2);assert.equal(stats.deliveredByCountry.NL,1);
  assert.equal(stats.geoAudit.candidateByCountry.BY,1);assert.equal(stats.geoAudit.candidateByCountry.KZ,1);
  for(const c of ['RU','US','UA','BY','KZ']){assert.equal(stats.deliveredByCountry[c],undefined);assert.equal(stats.deliveredByLabelCountry[c],undefined);}
  const published=body.split('\n').filter(l=>l.startsWith('vless://'));
  assert.deepEqual(published.map(l=>l.split('#')[0]),allowed.map(l=>l.split('#')[0]));
});
