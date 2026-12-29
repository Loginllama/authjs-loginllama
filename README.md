# authjs-loginllama

Scores every [Auth.js](https://authjs.dev) (NextAuth) sign-in for risk and
refuses the dangerous ones before a session exists.

Auth.js checks the password. It does not ask whether the login looks right. A
correct password from a Tor exit node, a country the user has never been to, or
a bot that has just tried four thousand other accounts still gets a session.
This package asks [LoginLlama](https://loginllama.app/?utm_source=npm&utm_medium=readme&utm_campaign=authjs-loginllama) first.

```bash
npm install authjs-loginllama
```

Wrap the `authorize` function of your Credentials provider:

```ts
// auth.ts
import NextAuth from 'next-auth';
import Credentials from 'next-auth/providers/credentials';
import { withLoginLlama } from 'authjs-loginllama';
import { verifyPassword } from './users'; // your own user lookup

export const { handlers, auth, signIn, signOut } = NextAuth({
  providers: [
    Credentials({
      credentials: { email: {}, password: {} },
      authorize: withLoginLlama(({ email, password }) =>
        verifyPassword(String(email), String(password))
      )
    })
  ]
});
```

Set `LOGINLLAMA_API_KEY` in your environment. The first 1,000 checks are free:
[get a key](https://loginllama.app/signup?utm_source=npm&utm_medium=readme&utm_campaign=authjs-loginllama).

It works the same with SvelteKit, Express and anything else on `@auth/core`.

## What it does

Your `authorize` runs first. When it accepts the password, the package sends
the email, IP address and user agent to LoginLlama. It gets back a score from 0
to 10 and reason codes such as `known_tor_exit_node`, `known_vpn`,
`impossible_travel_detected`, `new_login_location` and `known_bot`, and a
`recommended_action`. When it says `deny` (8 and above) the sign-in fails with
`RiskySignIn`, and Auth.js sends the user back to the sign-in page with
`?code=risky_sign_in`.

When `authorize` returns `null` the package reports a failed attempt. That is
how LoginLlama spots someone guessing passwords, and how it learns each user's
usual devices and places. Each attempt shows up in the
[dashboard](https://loginllama.app/account/dashboard?utm_source=npm&utm_medium=readme&utm_campaign=authjs-loginllama) with its score and
reasons.

If LoginLlama is down or takes longer than two seconds, the sign-in goes
through. A fraud check should never lock your users out.

## Options

```ts
withLoginLlama(authorize, {
  apiKey: process.env.LOGINLLAMA_API_KEY, // the default
  ipSource: undefined, // worked out for you, see "Where the IP address comes from"
  stepUp: 'allow', // or 'refuse' for a score of 6 or 7
  blockAt: undefined, // set a score to refuse at instead of following LoginLlama
  identify: (credentials) => String(credentials.email) // the default
});
```

By default the wrapper follows LoginLlama's `recommended_action`: it refuses
`deny` (8 and above) and lets the rest through. For a score of 6 or 7
LoginLlama recommends a step up. With `stepUp: 'refuse'` the sign-in fails with
code `step_up`, so your page can offer a magic link or an emailed code. If your
users sign in with a username, point `identify` at that field.

## Where the IP address comes from

You don't have to set anything. On Vercel, Fly.io and Cloudflare Workers the
package reads the header the host always overwrites. Anywhere else it takes the
nearest public address in `X-Forwarded-For`, reading from the right, and looks
past Cloudflare if that is what it finds. A visitor can only add entries on the
left, so behind a proxy they can't choose the address you see.

That second case is a guess, and it is wrong if you run two public proxies, or
no proxy at all. The LoginLlama dashboard tells you when it is guessing. To
settle it, set `ipSource`:

| `ipSource`              | Reads                                                  |
| ----------------------- | ------------------------------------------------------ |
| `'vercel'`              | `x-real-ip`                                            |
| `'cloudflare'`          | `cf-connecting-ip`                                     |
| `'fly'`                 | `fly-client-ip`                                        |
| `{ header: 'x-my-ip' }` | a header your own proxy overwrites                     |
| `{ trustedProxies: 1 }` | `x-forwarded-for`, that many entries in from the right |

Version 1.1 and earlier used the first entry of `X-Forwarded-For`. The visitor
writes that entry, so an attacker could claim to sign in from anywhere.

## Send the device and time zone

The browser's device id and time zone tell apart two laptops running Chrome on
Windows, and catch a VPN no list knows. Send them as a credential:

```ts
import { collectClientContext } from 'loginllama/browser';

await signIn('credentials', {
  email,
  password,
  loginllama_client: await collectClientContext()
});
```

The wrapper also reads an `X-LoginLlama-Client` header. Anything malformed is
dropped, never sent.

## Show the error

```ts
// app/login/page.tsx
const code = searchParams.code;
if (code === 'risky_sign_in') {
  // Don't say why. Offer a password reset or a support link.
}
if (code === 'step_up') {
  // Offer a magic link or an emailed code.
}
```

## OAuth sign-ins

Only the Credentials provider gives Auth.js code a password to check. OAuth
providers such as GitHub and Google have already authenticated the user
somewhere else, so this package does not cover them.

## Requirements

`@auth/core` 0.40 or newer (NextAuth v5 ships it), Node 22.18 or newer. The
package uses `fetch` and has no other dependencies.

## Links

- [Step-by-step guide for Auth.js](https://loginllama.app/blog/authjs-login-risk-scoring?utm_source=npm&utm_medium=readme&utm_campaign=authjs-loginllama)
- [LoginLlama for Auth.js](https://loginllama.app/for-authjs?utm_source=npm&utm_medium=readme&utm_campaign=authjs-loginllama)
- [LoginLlama docs](https://loginllama.app/docs?utm_source=npm&utm_medium=readme&utm_campaign=authjs-loginllama)
- [Free IP reputation checker](https://loginllama.app/tools/ip-reputation-checker?utm_source=npm&utm_medium=readme&utm_campaign=authjs-loginllama)

## Licence

MIT
