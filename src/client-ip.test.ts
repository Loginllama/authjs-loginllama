import assert from 'node:assert/strict';
import { afterEach, beforeEach, mock, test } from 'node:test';
import { clientIp } from './client-ip.ts';

const headers = (init: Record<string, string>) => new Headers(init);
const forwarded = (chain: string, more: Record<string, string> = {}) =>
  clientIp(headers({ 'x-forwarded-for': chain, ...more }), undefined);
const guessed = (ip_address: string) => ({
  ip_address,
  ip_address_source: 'guessed'
});

const warn = mock.method(console, 'warn', () => {});
const HOSTS = ['VERCEL', 'FLY_APP_NAME'];
beforeEach(() => HOSTS.forEach((name) => delete process.env[name]));
afterEach(() => HOSTS.forEach((name) => delete process.env[name]));

test('reads only the header a named source overwrites', () => {
  const all = headers({
    'x-forwarded-for': '198.51.100.9',
    'cf-connecting-ip': '203.0.113.1',
    'x-real-ip': '203.0.113.2',
    'fly-client-ip': '2001:db8::3',
    'x-my-ip': '203.0.113.4'
  });
  const configured = (ip_address: string) => ({
    ip_address,
    ip_address_source: 'configured'
  });
  assert.deepEqual(clientIp(all, 'cloudflare'), configured('203.0.113.1'));
  assert.deepEqual(clientIp(all, 'vercel'), configured('203.0.113.2'));
  assert.deepEqual(clientIp(all, 'fly'), configured('2001:db8::3'));
  assert.deepEqual(
    clientIp(all, { header: 'X-My-IP' }),
    configured('203.0.113.4')
  );
});

test('counts trusted proxies from the right, past a forged entry', () => {
  const read = (trustedProxies: number) =>
    clientIp(
      headers({ 'x-forwarded-for': '198.51.100.9, 203.0.113.7, 10.0.0.1' }),
      { trustedProxies }
    ).ip_address;
  assert.equal(read(1), '10.0.0.1');
  assert.equal(read(2), '203.0.113.7');
  assert.equal(read(4), undefined);
  assert.equal(read(0), undefined);
});

test('a source that is set is never second-guessed', () => {
  assert.deepEqual(
    clientIp(headers({ 'x-forwarded-for': '203.0.113.7' }), 'cloudflare'),
    {}
  );
});

test('knows the header on Vercel, Fly and Cloudflare Workers', (t) => {
  const forged = { 'x-forwarded-for': '198.51.100.9' };
  process.env.VERCEL = '1';
  assert.deepEqual(
    clientIp(headers({ ...forged, 'x-real-ip': '203.0.113.2' }), undefined),
    { ip_address: '203.0.113.2', ip_address_source: 'platform' }
  );
  delete process.env.VERCEL;

  process.env.FLY_APP_NAME = 'app';
  assert.deepEqual(
    clientIp(headers({ ...forged, 'fly-client-ip': '203.0.113.3' }), undefined),
    { ip_address: '203.0.113.3', ip_address_source: 'platform' }
  );
  delete process.env.FLY_APP_NAME;

  t.mock.getter(globalThis, 'navigator', () => ({
    userAgent: 'Cloudflare-Workers'
  }));
  assert.deepEqual(
    clientIp(
      headers({ ...forged, 'cf-connecting-ip': '203.0.113.1' }),
      undefined
    ),
    { ip_address: '203.0.113.1', ip_address_source: 'platform' }
  );
});

test('guesses the nearest public address, never one the visitor typed', () => {
  assert.deepEqual(forwarded('203.0.113.7'), guessed('203.0.113.7'));
  // Forged entries sit to the left of the one the proxy added.
  assert.deepEqual(
    forwarded('198.51.100.9, 8.8.8.8, 203.0.113.7'),
    guessed('203.0.113.7')
  );
  // Proxies inside the network add their own private addresses.
  assert.deepEqual(
    forwarded('198.51.100.9, 203.0.113.7, 100.64.0.3, 10.0.0.1, fd00::1'),
    guessed('203.0.113.7')
  );
});

test('reads through Cloudflare only when Cloudflare is the last hop', () => {
  const visitor = { 'cf-connecting-ip': '203.0.113.1' };
  for (const edge of ['172.68.1.1', '104.16.0.9', '2606:4700:10::1']) {
    assert.deepEqual(
      forwarded(`198.51.100.9, ${edge}`, visitor),
      guessed('203.0.113.1')
    );
    // Cloudflare's own address would make every user look like one machine.
    assert.deepEqual(forwarded(edge), {});
  }
  // Not from Cloudflare, so the header is the visitor's own. 104.28 is WARP.
  for (const ip of ['203.0.113.7', '104.28.1.1', '172.128.0.1']) {
    assert.deepEqual(forwarded(ip, visitor), guessed(ip));
  }

  process.env.VERCEL = '1';
  assert.deepEqual(
    clientIp(headers({ 'x-real-ip': '172.68.1.1', ...visitor }), undefined),
    { ip_address: '203.0.113.1', ip_address_source: 'platform' }
  );
});

test('uses X-Real-IP only when there is no X-Forwarded-For', () => {
  const real = { 'x-real-ip': '203.0.113.2' };
  assert.deepEqual(clientIp(headers(real), undefined), guessed('203.0.113.2'));
  assert.deepEqual(forwarded('203.0.113.7', real), guessed('203.0.113.7'));
});

test('sends nothing when there is no usable public address', () => {
  for (const chain of [
    '10.0.0.1',
    '::1',
    'unknown',
    '999.1.1.1',
    '1:2',
    // Do not walk past a value we cannot read.
    '198.51.100.9, unknown'
  ]) {
    assert.deepEqual(forwarded(chain), {});
  }
  assert.deepEqual(clientIp(headers({}), undefined), {});
  assert.deepEqual(clientIp(undefined, 'vercel'), {});
});

test('strips a port and an IPv4-mapped prefix', () => {
  assert.deepEqual(forwarded('203.0.113.7:4312'), guessed('203.0.113.7'));
  assert.deepEqual(forwarded('[2001:db8::7]:4312'), guessed('2001:db8::7'));
  assert.deepEqual(forwarded('::ffff:203.0.113.7'), guessed('203.0.113.7'));
});

test('warns once, without logging an address', () => {
  assert.equal(warn.mock.callCount(), 1);
  assert.doesNotMatch(String(warn.mock.calls[0].arguments[0]), /203\.0/);
});
