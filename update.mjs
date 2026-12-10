import { createHash } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { buildStrictSubscription } from './filter.mjs';
const SOURCE = 'https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-all.txt';
const MAX_BYTES = 4_000_000;
export async function generate(token, fetcher = fetch) {
  if (!token?.trim()) throw new Error('missing_IPINFO_TOKEN');
  const res = await fetcher(SOURCE, { signal: AbortSignal.timeout(20000), redirect: 'error' });
  if (!res.ok) throw new Error('source_http_' + res.status);
  if (Number(res.headers.get('content-length')) > MAX_BYTES || !res.body) throw new Error('invalid_source_size');
  const reader = res.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let input = '', size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_BYTES) { await reader.cancel(); throw new Error('source_too_large'); }
    input += decoder.decode(value, { stream: true });
  }
  input += decoder.decode();
  const result = await buildStrictSubscription(input, token, fetcher);
  if (result.status !== 'ok' || !result.stats.deliveredTotal) throw new Error('filter_' + result.status);
  const g = result.stats.geoAudit;
  if (g.tokenProbeStatus !== 'ok' || g.lookupStatus !== 'ok' || g.cloudflareRangesStatus !== 'ok') throw new Error('geo_services_unavailable');
  if (g.checkedUniqueIPs !== g.requestedUniqueIPs) throw new Error('incomplete_geo_lookup');
  if (result.stats.connectionIntegrityFailures !== 0) throw new Error('connection_integrity_failure');
  const count = result.body.split('\n').filter(l => /^[a-z][a-z\d+.-]*:\/\//i.test(l)).length;
  if (count !== result.stats.deliveredTotal || result.stats.sourceLinks !== count + result.stats.excludedTotal) throw new Error('count_mismatch');
  return {body: result.body, stats: {...result.stats, sourceFingerprint: createHash('sha256').update(input).digest('hex'), publisher:'github-actions'}};
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const {body,stats} = await generate(process.env.IPINFO_TOKEN);
    // No files are touched until all checks pass. Only successful runs are committed.
    await writeFile('magic.txt', body, 'utf8');
    await writeFile('stats.json', JSON.stringify(stats, null, 2)+'\n', 'utf8');
    console.log(`Accepted ${stats.deliveredTotal} of ${stats.sourceLinks} configurations.`);
  } catch (e) {
    // No request payloads, subscription strings, or tokens in public logs.
    const msg = typeof e?.message === 'string' && /^[a-zA-Z0-9_]{1,100}$/.test(e.message) ? e.message : 'unexpected_error';
    console.error('Update failed: '+msg); process.exitCode = 1;
  }
}
