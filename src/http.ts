import { connect } from 'node:tls';
import { isIP } from 'node:net';
import type { FetchResult, Hop, OsvVuln, TlsInfo } from './types.ts';
import { USER_AGENT } from './version.ts';

const MAX_REDIRECTS = 10;
const MAX_PAGE = 10_000_000;
const MAX_EXTRA = 1_000_000;
const MAX_OSV_PAGES = 20;

/** Charset from Content-Type, else from a <meta> in the first bytes, else UTF-8. */
function charset(contentType: string | null, head: Uint8Array): string {
  const declared = /charset\s*=\s*["']?([\w.:-]+)/i.exec(contentType ?? '')?.[1]
    ?? /<meta[^>]+charset\s*=\s*["']?([\w.:-]+)/i.exec(new TextDecoder('latin1').decode(head.subarray(0, 1024)))?.[1];
  try {
    return new TextDecoder(declared).encoding;
  } catch {
    return 'utf-8';
  }
}

function request(url: string, timeout: number, follow = false): Promise<Response> {
  return fetch(url, {
    redirect: follow ? 'follow' : 'manual',
    headers: { 'user-agent': USER_AGENT, 'accept-encoding': 'br, gzip, deflate' },
    signal: AbortSignal.timeout(timeout),
  });
}

async function readBody(res: Response, max: number): Promise<{ text: string; bytes: number; truncated: boolean }> {
  if (!res.body) return { text: '', bytes: 0, truncated: false };
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    bytes += value.length;
    if (bytes >= max) {
      truncated = !(await reader.read()).done;
      await reader.cancel();
      break;
    }
  }
  const body = Buffer.concat(chunks);
  return { text: new TextDecoder(charset(res.headers.get('content-type'), body)).decode(body), bytes, truncated };
}

export interface Page extends FetchResult {
  redirects: Hop[];
  timings: { ttfb: number; total: number };
  bytes: number;
  truncated: boolean;
}

/** Fetch the audited page, following redirects by hand to record the chain and time the last hop. */
export async function fetchPage(start: string, timeout: number): Promise<Page> {
  const redirects: Hop[] = [];
  let url = start;
  for (;;) {
    const t0 = performance.now();
    // The failing hop and the chain so far ride on the error: a redirect target may be the one with a refused certificate.
    const res = await request(url, timeout).catch((error: Error) => Promise.reject(Object.assign(error, { url, redirects })));
    const location = res.headers.get('location');
    if (res.status >= 300 && res.status < 400 && location) {
      await res.body?.cancel();
      if (redirects.length >= MAX_REDIRECTS) throw new Error('Too many redirects');
      redirects.push({ url, status: res.status });
      url = new URL(location, url).href;
      continue;
    }
    const ttfb = performance.now() - t0;
    const { text, bytes, truncated } = await readBody(res, MAX_PAGE);
    const total = performance.now() - t0;
    return { url, status: res.status, headers: res.headers, body: text, redirects, timings: { ttfb, total }, bytes, truncated };
  }
}

export async function fetchOnce(url: string, timeout: number, follow: boolean): Promise<FetchResult> {
  const res = await request(url, timeout, follow);
  const { text } = await readBody(res, MAX_EXTRA);
  return { url: res.url || url, status: res.status, headers: res.headers, body: text };
}

export function getTlsInfo(hostname: string, port: number, timeout: number): Promise<TlsInfo> {
  const host = hostname.replace(/^\[|\]$/g, '');
  return new Promise((resolve, reject) => {
    const socket = connect(
      { host, port, servername: isIP(host) ? undefined : host, rejectUnauthorized: false, minVersion: 'TLSv1', timeout },
      () => {
        const cert = socket.getPeerCertificate();
        const issuer = cert.issuer ? [cert.issuer.O, cert.issuer.CN].filter(Boolean).join(' - ') : '';
        const error = socket.authorized ? null : String(socket.authorizationError);
        resolve({ protocol: socket.getProtocol(), validTo: new Date(cert.valid_to), issuer: issuer || 'inconnu', error });
        socket.end();
      },
    );
    socket.on('timeout', () => socket.destroy(Object.assign(new Error('TLS timeout'), { name: 'TimeoutError' })));
    socket.on('error', reject);
  });
}

/** All OSV vulnerabilities for one npm package version, following next_page_token across pages. Withdrawn advisories are dropped. */
export async function queryOsv(name: string, version: string, timeout: number): Promise<OsvVuln[]> {
  const vulns: OsvVuln[] = [];
  const seen = new Set<string>();
  let pageToken: string | undefined;
  for (let page = 1; ; page++) {
    const res = await fetch(process.env.SITE_AUDIT_OSV_URL ?? 'https://api.osv.dev/v1/query', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'user-agent': USER_AGENT },
      body: JSON.stringify({ package: { name, ecosystem: 'npm' }, version, page_token: pageToken }),
      signal: AbortSignal.timeout(timeout),
    });
    if (!res.ok) throw new Error(`OSV a répondu ${res.status}`);
    const data = (await res.json()) as { vulns?: OsvVuln[]; next_page_token?: string };
    vulns.push(...(data.vulns ?? []).filter((v) => !v.withdrawn));
    pageToken = data.next_page_token;
    if (!pageToken) return vulns;
    if (seen.has(pageToken)) throw new Error('OSV renvoie deux fois le même jeton de page');
    if (page >= MAX_OSV_PAGES) throw new Error(`OSV renvoie plus de ${MAX_OSV_PAGES} pages`);
    seen.add(pageToken);
  }
}
