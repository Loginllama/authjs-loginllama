import assert from 'node:assert/strict';
import { beforeEach, test } from 'node:test';
import { Auth } from '@auth/core';
import Credentials from '@auth/core/providers/credentials';
import { withLoginLlama } from './index.ts';

// Stands in for the LoginLlama API: answers with `score`, records each call.
let score: number | 'down' | 'error' = 0;
let action: string | undefined;
let calls: {
  identity_key: string;
  authentication_outcome: string;
  ip_address?: string;
  ip_address_source?: string;
  user_agent?: string;
  device_id?: string;
  timezone?: string;
}[] = [];
const realFetch = globalThis.fetch;
let source: string | null = null;
globalThis.fetch = async (input, init) => {
  if (String(input).startsWith('https://loginllama.app/')) {
    source = new Headers(init?.headers).get('x-loginllama-source');
    if (score === 'down') throw new TypeError('fetch failed');
    calls.push(JSON.parse(String(init?.body)));
    if (score === 'error') return new Response('boom', { status: 500 });
    return Response.json({
      data: {
        attributes: {
          risk_score: score,
          risk_codes: [],
          ...(action ? { recommended_action: action } : {})
        }
      }
    });
  }
  return realFetch(input, init);
};

const PASSWORD = 'correct-horse-battery';
const makeConfig = (options = {}) => ({
  secret: 'test-secret-that-is-long-enough-for-auth-js',
  trustHost: true,
  basePath: '/auth',
  providers: [
    Credentials({
      credentials: { email: {}, password: {} },
      authorize: withLoginLlama(
        ({ email, password }) =>
          password === PASSWORD ? { id: '1', email: String(email) } : null,
        { apiKey: 'test-key', ...options }
      )
    })
  ]
});

// Through the HTTP handler, so each test sees what a browser would: fetch a
// CSRF token, then post the form.
async function signIn(
  password = PASSWORD,
  {
    config = makeConfig(),
    email = 'ada@example.test',
    headers = {
      // The visitor wrote the first entry. The proxy added the second.
      'x-forwarded-for': '198.51.100.9, 203.0.113.7',
      'user-agent': 'Mozilla/5.0 (test)'
    } as Record<string, string>,
    fields = {} as Record<string, string>
  } = {}
) {
  const csrf = await Auth(new Request('http://localhost/auth/csrf'), config);
  const { csrfToken } = await csrf.json();
  const cookie = csrf.headers
    .getSetCookie()
    .map((c) => c.split(';')[0])
    .join('; ');

  const response = await Auth(
    new Request('http://localhost/auth/callback/credentials', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        ...headers,
        cookie
      },
      body: new URLSearchParams({ csrfToken, email, password, ...fields })
    }),
    config
  );
  const location = response.headers.get('location') ?? '';
  const sessionSet = response.headers
    .getSetCookie()
    .some((c) => c.startsWith('authjs.session-token='));
  return { location, sessionSet };
}

beforeEach(() => {
  score = 0;
  action = undefined;
  calls = [];
});

test('sends the device and time zone from the browser header', async () => {
  await signIn(PASSWORD, {
    headers: {
      'x-loginllama-client': '{"device_id":"tm_abc","timezone":"Europe/London"}'
    }
  });
  assert.equal(calls[0].device_id, 'tm_abc');
  assert.equal(calls[0].timezone, 'Europe/London');
});

test('reads them from a loginllama_client form field too', async () => {
  await signIn(PASSWORD, {
    fields: { loginllama_client: '{"timezone":"Asia/Tokyo","device_id":7}' }
  });
  assert.equal(calls[0].timezone, 'Asia/Tokyo');
  assert.equal(calls[0].device_id, undefined);
});

test('refuses a sign-in the API says to deny', async () => {
  score = 7;
  action = 'deny';
  const { sessionSet } = await signIn();
  assert.equal(sessionSet, false);
});

test('lets a step-up through by default, and refuses it when asked', async () => {
  score = 6;
  action = 'step_up';
  assert.equal((await signIn()).sessionSet, true);

  const { sessionSet, location } = await signIn(PASSWORD, {
    config: makeConfig({ stepUp: 'refuse' })
  });
  assert.equal(sessionSet, false);
  assert.match(location, /code=step_up/);
});

test('lets a low-risk sign-in through and reports success', async () => {
  const { sessionSet } = await signIn();
  assert.equal(sessionSet, true);
  assert.deepEqual(calls, [
    {
      identity_key: 'ada@example.test',
      ip_address: '203.0.113.7',
      ip_address_source: 'guessed',
      user_agent: 'Mozilla/5.0 (test)',
      authentication_outcome: 'success'
    }
  ]);
});

test('refuses a sign-in at the block threshold', async () => {
  score = 8;
  const { sessionSet, location } = await signIn();
  assert.equal(sessionSet, false);
  assert.match(location, /code=risky_sign_in/);
});

test('reports a wrong password as failed', async () => {
  const { sessionSet } = await signIn('wrong-password');
  assert.equal(sessionSet, false);
  assert.equal(calls[0].authentication_outcome, 'failed');
});

test('fails open when LoginLlama is unreachable', async () => {
  score = 'down';
  const { sessionSet } = await signIn();
  assert.equal(sessionSet, true);
});

test('refuses to start without an API key', () => {
  const saved = process.env.LOGINLLAMA_API_KEY;
  delete process.env.LOGINLLAMA_API_KEY;
  try {
    assert.throws(() => withLoginLlama(() => null), /LOGINLLAMA_API_KEY/);
  } finally {
    if (saved) process.env.LOGINLLAMA_API_KEY = saved;
  }
});

test('tells LoginLlama which integration sent the check', async () => {
  await signIn();
  assert.equal(source, 'authjs-loginllama');
});

test('skips the check when the sign-in has no email', async () => {
  const { sessionSet } = await signIn(PASSWORD, { email: '' });
  assert.equal(sessionSet, true);
  assert.deepEqual(calls, []);
});

test('fails open when LoginLlama answers with an error status', async () => {
  score = 'error';
  const { sessionSet } = await signIn();
  assert.equal(sessionSet, true);
});

test('refuses at a custom blockAt and lets lower scores through', async () => {
  const config = makeConfig({ blockAt: 5 });
  score = 5;
  assert.equal((await signIn(PASSWORD, { config })).sessionSet, false);
  score = 4;
  assert.equal((await signIn(PASSWORD, { config })).sessionSet, true);
});

test('sends the check without ip address or user agent when the request has none', async () => {
  await signIn(PASSWORD, { headers: {} });
  assert.equal(calls.length, 1);
  assert.equal('ip_address' in calls[0], false);
  assert.equal('user_agent' in calls[0], false);
});
