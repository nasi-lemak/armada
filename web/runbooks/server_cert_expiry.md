# Server certificate expiring

## What it means

The TLS certificate devices use to reach the Armada server expires soon. **When it expires, every
device stops checking in at once.** Treat it as urgent.

## Already done automatically (L0)

- The server reloads its certificate file by itself when it's replaced, without a restart.
- The overview shows a red banner to admins while it's near expiry.

## First checks (L1, support)

1. Note the expiry date in the alert. Find out who owns the server's certificate (your operations
   team, a reverse proxy, a managed load balancer).

## Fixes (L2, operator)

- If the server uses `-tls-cert`: renew the certificate and replace the file; the server picks it up.
- If a reverse proxy terminates TLS: renew it there (for example, check the proxy's ACME renewal).
- Afterwards, check from outside: open the dashboard and look at the certificate's dates.

## Escalate (L3, engineering) when

- Automatic renewal (ACME) is failing and you can't see why.

## Outside help (L4)

- Your certificate authority or DNS provider, if validation fails.
