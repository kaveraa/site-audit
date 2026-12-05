import { afterEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { fetchPage, queryOsv } from '../src/http.ts';

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

function mockFetch(handler: (body: Record<string, unknown>) => Response) {
  const calls: Record<string, unknown>[] = [];
  globalThis.fetch = async (_url, init) => {
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
    calls.push(body);
    return handler(body);
  };
  return calls;
}

test('queryOsv follows pages and drops withdrawn advisories', async () => {
  const calls = mockFetch((body) => Response.json(body.page_token
    ? { vulns: [{ id: 'B' }, { id: 'C', withdrawn: '2024-01-01T00:00:00Z' }] }
    : { vulns: [{ id: 'A' }], next_page_token: 'p2' }));
  assert.deepEqual((await queryOsv('jquery', '3.4.1', 1000)).map((v) => v.id), ['A', 'B']);
  assert.equal(calls.length, 2);
});

test('queryOsv stops on a repeated or endless page token', async () => {
  mockFetch(() => Response.json({ vulns: [], next_page_token: 'same' }));
  await assert.rejects(queryOsv('jquery', '3.4.1', 1000), /jeton/);
  let n = 0;
  const calls = mockFetch(() => Response.json({ vulns: [], next_page_token: `p${n++}` }));
  await assert.rejects(queryOsv('jquery', '3.4.1', 1000), /pages/);
  assert.equal(calls.length, 20);
});

test('fetchPage flags a body cut at the size limit', async () => {
  const chunk = new Uint8Array(1_000_000).fill(0x61);
  let sent = 0;
  globalThis.fetch = async () => new Response(new ReadableStream({
    pull(controller) {
      if (sent++ < 12) controller.enqueue(chunk);
      else controller.close();
    },
  }));
  const page = await fetchPage('https://example.test/', 1000);
  assert.equal(page.truncated, true);
  assert.equal(page.bytes, 10_000_000);
});

test('fetchPage decodes the declared charset', async () => {
  const latin1 = Uint8Array.from([...'<title>Caf'].map((c) => c.charCodeAt(0)).concat(0xe9));
  globalThis.fetch = async () => new Response(latin1, { headers: { 'content-type': 'text/html; charset=iso-8859-1' } });
  assert.equal((await fetchPage('https://example.test/', 1000)).body, '<title>Café');
  globalThis.fetch = async () => new Response(Uint8Array.from([...'<meta charset="windows-1252">'].map((c) => c.charCodeAt(0)).concat(0xe9)));
  assert.match((await fetchPage('https://example.test/', 1000)).body, /é$/);
  globalThis.fetch = async () => new Response('<p>été</p>');
  const page = await fetchPage('https://example.test/', 1000);
  assert.equal(page.body, '<p>été</p>');
  assert.equal(page.truncated, false);
});
