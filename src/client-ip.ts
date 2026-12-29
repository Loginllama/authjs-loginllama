/** Where the visitor's address comes from. Same values as the `loginllama` SDK. */
export type IpSource =
  | 'cloudflare'
  | 'vercel'
  | 'fly'
  | { header: string }
  | { trustedProxies: number };

/**
 * How sure we are of the address. LoginLlama shows a notice in the dashboard
 * while a project's addresses are 'guessed'.
 */
export type IpCertainty = 'configured' | 'platform' | 'guessed';

export type ClientIp = {
  ip_address?: string;
  ip_address_source?: IpCertainty;
};

const NAMED_HEADERS = {
  cloudflare: 'cf-connecting-ip',
  vercel: 'x-real-ip',
  fly: 'fly-client-ip'
} as const;

const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/;

// Not node:net, which edge runtimes do not have.
const isIp = (value: string) =>
  IPV4.test(value)
    ? value.split('.').every((part) => Number(part) <= 255)
    : /^[0-9a-f:.]*:[0-9a-f:.]*$/i.test(value) &&
      URL.canParse(`http://[${value}]`);

// The API refuses a malformed address, and a refused check fails open. Some
// proxies add the port: 1.2.3.4:5678 or [2001:db8::1]:5678.
const parseIp = (value: string | null | undefined) => {
  const ip = value
    ?.trim()
    .replace(/^\[(.*)\](:\d+)?$/, '$1')
    .replace(/^([\d.]+):\d+$/, '$1')
    .replace(/^::ffff:(?=[\d.]+$)/i, '');
  return ip && isIp(ip) ? ip : undefined;
};

const toNumber = (ip: string) =>
  ip.split('.').reduce((sum, part) => sum * 256 + Number(part), 0);

const inRanges = (ip: string, ranges: string[], v6: RegExp) =>
  IPV4.test(ip)
    ? ranges.some((range) => {
        const [base, bits] = range.split('/');
        const size = 2 ** (32 - Number(bits));
        return (
          Math.floor(toNumber(ip) / size) === Math.floor(toNumber(base!) / size)
        );
      })
    : v6.test(ip);

/** Proxies inside a network, never a visitor from the internet. */
const isPrivate = (ip: string) =>
  inRanges(
    ip,
    [
      '10.0.0.0/8',
      '172.16.0.0/12',
      '192.168.0.0/16',
      '127.0.0.0/8',
      '169.254.0.0/16',
      '100.64.0.0/10'
    ],
    /^(::1$|f[cd]|fe[89ab])/i
  );

/** https://www.cloudflare.com/ips/. WARP users come from other ranges. */
const isCloudflare = (ip: string) =>
  inRanges(
    ip,
    [
      '173.245.48.0/20',
      '103.21.244.0/22',
      '103.22.200.0/22',
      '103.31.4.0/22',
      '141.101.64.0/18',
      '108.162.192.0/18',
      '190.93.240.0/20',
      '188.114.96.0/20',
      '197.234.240.0/22',
      '198.41.128.0/17',
      '162.158.0.0/15',
      '104.16.0.0/13',
      '104.24.0.0/14',
      '172.64.0.0/13',
      '131.0.72.0/22'
    ],
    /^(2400:cb00|2606:4700|2803:f800|2405:b500|2405:8100|2a06:98c[0-7]|2c0f:f248):/i
  );

function configuredIp(headers: Headers, source: IpSource) {
  if (typeof source === 'string') {
    return parseIp(headers.get(NAMED_HEADERS[source]));
  }
  if ('header' in source) return parseIp(headers.get(source.header));
  if (source.trustedProxies < 1) return undefined;
  // Each proxy adds the address it saw on the right. Count from there:
  // entries further left are the visitor's own.
  return parseIp(
    headers.get('x-forwarded-for')?.split(',').at(-source.trustedProxies)
  );
}

/** The host we are running on, where it always overwrites one header. */
function platform(): keyof typeof NAMED_HEADERS | undefined {
  if (globalThis.navigator?.userAgent === 'Cloudflare-Workers') {
    return 'cloudflare';
  }
  const env = globalThis.process?.env;
  if (env?.VERCEL) return 'vercel';
  if (env?.FLY_APP_NAME) return 'fly';
  return undefined;
}

/**
 * The nearest public address in X-Forwarded-For, reading from the right. A
 * visitor can only write entries to the left of the one a proxy adds, so this
 * can be another proxy but, behind any proxy at all, never a forged address.
 */
function forwardedIp(headers: Headers) {
  const chain = headers.get('x-forwarded-for');
  if (!chain) return parseIp(headers.get('x-real-ip'));
  for (const entry of chain.split(',').reverse()) {
    const ip = parseIp(entry);
    if (!ip) return undefined;
    if (!isPrivate(ip)) return ip;
  }
  return undefined;
}

let warned = false;

/**
 * The visitor's address and how sure we are of it. With no `ipSource` it is
 * worked out from the host and the forwarding headers.
 */
export function clientIp(
  headers: Headers | undefined,
  source: IpSource | undefined
): ClientIp {
  if (!headers) return {};
  const found = (
    ip_address: string | undefined,
    ip_address_source: IpCertainty
  ): ClientIp => (ip_address ? { ip_address, ip_address_source } : {});

  if (source) return found(configuredIp(headers, source), 'configured');

  const host = platform();
  let ip = host
    ? parseIp(headers.get(NAMED_HEADERS[host]))
    : forwardedIp(headers);
  const certainty: IpCertainty = host ? 'platform' : 'guessed';

  // Cloudflare in front of the host: the address is Cloudflare's, and
  // Cloudflare says who the visitor was.
  if (ip && host !== 'cloudflare' && isCloudflare(ip)) {
    ip = parseIp(headers.get('cf-connecting-ip'));
  }

  if (ip && certainty === 'guessed' && !warned) {
    warned = true;
    console.warn(
      "loginllama: no ipSource set, so the visitor's IP address is a best guess from X-Forwarded-For. " +
        "If that is wrong, pass { ipSource: 'vercel' | 'cloudflare' | 'fly' | { header } | { trustedProxies } }."
    );
  }
  return found(ip, certainty);
}
