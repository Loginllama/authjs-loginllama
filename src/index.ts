import { CredentialsSignin } from '@auth/core/errors';
import type { User } from '@auth/core/types';
import { clientIp, type IpSource } from './client-ip.ts';

export type { IpSource };

export type LoginLlamaOptions = {
  /** Defaults to `process.env.LOGINLLAMA_API_KEY`. */
  apiKey?: string;
  /**
   * Refuse the sign-in at this score or above (0 to 10), instead of following
   * LoginLlama's `recommended_action`, which refuses at 8 and up.
   */
  blockAt?: number;
  /**
   * What to do when LoginLlama recommends a step up (a score of 6 or 7).
   * 'allow' (the default) lets them in, and LoginLlama emails the user.
   * 'refuse' fails with `StepUpRequired` (code `step_up`), so your page can
   * offer a magic link or an emailed code instead.
   */
  stepUp?: 'allow' | 'refuse';
  /**
   * Which credential names the person. Defaults to the `email` field, which is
   * also where LoginLlama sends new-login alerts.
   */
  identify?: (credentials: Partial<Record<string, unknown>>) => string;
  /**
   * Where the visitor's IP address comes from: 'vercel', 'cloudflare', 'fly',
   * `{ header }` for one your proxy overwrites, or `{ trustedProxies }` to
   * count X-Forwarded-For from the right. Without it the address is worked out
   * from the host and the forwarding headers, and the dashboard says when that
   * was a guess.
   */
  ipSource?: IpSource;
};

type Authorize = (
  credentials: Partial<Record<string, unknown>>,
  request: Request
) => Promise<User | null> | User | null;

type Outcome = 'success' | 'failed';
type Action = 'allow' | 'step_up' | 'deny';
type LoginCheck = {
  risk_score: number;
  risk_codes: string[];
  recommended_action?: Action;
};

// The API's ladder, for an API too old to send recommended_action.
const actionFor = (result: LoginCheck): Action =>
  result.recommended_action ??
  (result.risk_score >= 8
    ? 'deny'
    : result.risk_score >= 6
      ? 'step_up'
      : 'allow');

const isTimeZone = (value: string) => {
  try {
    new Intl.DateTimeFormat('en-GB', { timeZone: value });
    return true;
  } catch {
    return false;
  }
};

/**
 * The device id and time zone from `collectClientContext()` in
 * `loginllama/browser`: the X-LoginLlama-Client header, or a
 * `loginllama_client` credential for a form post. It comes from the browser,
 * so anything malformed is dropped.
 */
function clientContext(value: unknown) {
  let raw: unknown;
  try {
    raw = JSON.parse(String(value ?? ''));
  } catch {
    return {};
  }
  const { device_id, timezone } = (raw ?? {}) as Record<string, unknown>;
  return {
    device_id:
      typeof device_id === 'string' && device_id && device_id.length <= 128
        ? device_id
        : undefined,
    timezone:
      typeof timezone === 'string' &&
      timezone.length <= 64 &&
      isTimeZone(timezone)
        ? timezone
        : undefined
  };
}

const CHECK_URL = 'https://loginllama.app/api/v1/login/check';

/** Thrown for a risky sign-in. Auth.js puts `code` in the redirect URL. */
export class RiskySignIn extends CredentialsSignin {
  code = 'risky_sign_in';
}

/** Thrown for a step up when `stepUp` is 'refuse'. */
export class StepUpRequired extends CredentialsSignin {
  code = 'step_up';
}

/**
 * Wraps a Credentials provider's `authorize`. Once your code has accepted the
 * password, LoginLlama scores the sign-in, and at `blockAt` or above the
 * sign-in fails with `RiskySignIn` before a session exists. A wrong password
 * is reported too, so LoginLlama can spot someone guessing.
 */
export const withLoginLlama = (
  authorize: Authorize,
  {
    apiKey = process.env.LOGINLLAMA_API_KEY,
    blockAt,
    stepUp = 'allow',
    identify = (credentials) => String(credentials.email ?? ''),
    ipSource
  }: LoginLlamaOptions = {}
): Authorize => {
  if (!apiKey) {
    throw new Error(
      'authjs-loginllama: set LOGINLLAMA_API_KEY or pass { apiKey }. Get a free key at https://loginllama.app/signup'
    );
  }

  // Fails open: an outage, on our side or yours, must never lock people out.
  async function check(
    identity: string,
    request: Request,
    outcome: Outcome,
    client: { device_id?: string; timezone?: string }
  ): Promise<LoginCheck | null> {
    const response = await fetch(CHECK_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/vnd.api+json',
        'X-API-KEY': apiKey!,
        'X-LOGINLLAMA-SOURCE': 'authjs-loginllama'
      },
      body: JSON.stringify({
        identity_key: identity,
        ...clientIp(request.headers, ipSource),
        user_agent: request.headers.get('user-agent') ?? undefined,
        authentication_outcome: outcome,
        ...client
      }),
      signal: AbortSignal.timeout(2000)
    }).catch(() => null);

    if (!response?.ok) return null;
    return (await response.json()).data.attributes;
  }

  return async (credentials, request) => {
    const identity = identify(credentials);
    const user = await authorize(credentials, request);
    if (!identity) return user;

    // The form field wins, key by key, over the header.
    const header = clientContext(request.headers.get('x-loginllama-client'));
    const field = clientContext(credentials.loginllama_client);
    const client = {
      device_id: field.device_id ?? header.device_id,
      timezone: field.timezone ?? header.timezone
    };
    const result = await check(
      identity,
      request,
      user ? 'success' : 'failed',
      client
    );
    if (!user || !result) return user;

    const action = actionFor(result);
    const refuse =
      blockAt === undefined ? action === 'deny' : result.risk_score >= blockAt;
    if (refuse) throw new RiskySignIn();
    if (action === 'step_up' && stepUp === 'refuse') throw new StepUpRequired();
    return user;
  };
};
