# Remote support tunnels

A tunnel lets an operator reach one TCP port on a device (SSH, RDP, VNC, a
local web UI) through the Armada server, without a VPN and without opening
any inbound port on the device or its network. Everything is outbound from
both ends: the device connects to the server, and so does the operator's
`armadactl`.

```
ssh client ──► armadactl (127.0.0.1:PORT) ══WebSocket══► server ══WebSocket══► agent ──► 127.0.0.1:22 on the device
```

Tunnels are **off by default** and need three things:

1. The server runs with `-tunnels` (`ARMADA_TUNNELS=1`).
2. The device's agent config lists exactly which addresses may be reached, in
   `tunnel_targets` (see [agent configuration](agent.md)). A
   device with no `tunnel_targets` refuses every tunnel; a target not in the
   list is refused too.
3. The operator has the operator role **on the whole fleet** and the
   `tunnels` permission (a [grant](users.md) can leave it out). Client
   (customer-scoped) accounts can't open tunnels.

```json
{ "tunnel_targets": ["127.0.0.1:22", "127.0.0.1:3389"] }
```

## Using one

```bash
armadactl tunnel dev_abc123 --to 127.0.0.1:22 --reason "ticket 4711: kiosk app stuck"
```

```
Waiting for till-7 to connect tunnel tun_x7...
Tunnel tun_x7 open to 127.0.0.1:22 on till-7 until 15:42.
Connect to 127.0.0.1:53211 (e.g. ssh -p 53211 user@127.0.0.1). Ctrl-C closes the tunnel.
```

Then `ssh -p 53211 user@127.0.0.1` from another terminal. Several
connections can share the tunnel (up to 16 at once). Ctrl-C closes it.

| Option | Default | Meaning |
|---|---|---|
| `--to HOST:PORT` | required | The address *as seen from the device*; must be in its `tunnel_targets` |
| `--reason TEXT` | required | Why: kept in the activity log with who opened it |
| `--listen ADDR` | `127.0.0.1:0` | The local address to serve on (`0` picks a free port) |
| `--for DURATION` | `1h` | How long the tunnel may stay open (1 minute to 8 hours) |

`armadactl tunnel list [--device ID]` shows open and recently closed tunnels;
`armadactl tunnel close ID` closes one (the opener, or an operator on the
device). The device page in the dashboard lists them too, with a Close
button. A browser can't open a tunnel: the connect step accepts an API token
only, and only the token's owner who opened the tunnel can connect through it.

## Limits and timeouts

| | |
|---|---|
| Lifetime | 1 hour by default, at most 8 hours, then closed |
| Idle | closed after 15 minutes with no traffic |
| Device must connect | within 2 minutes of the request, or the tunnel closes and says why |
| Per device | 2 tunnels open at once |
| Server-wide | 200 tunnels open at once |
| Connections | 16 at once per tunnel |

Tunnels live in the server's memory. A server restart closes them all (the
activity log keeps the record), and so does the device going offline.

## What is recorded

Every step goes in the activity log: `tunnel.requested` (who, which target,
for how long, the reason), `tunnel.opened` when the device connects, and
`tunnel.closed` with why (closed by NAME, expired, idle, the device
disconnected or refused), how long it was open, how many connections it
carried and how many bytes went each way. The contents of the connections
are not recorded.

## Security notes

- The device decides what can be reached. The server can't widen
  `tunnel_targets`; a target that isn't listed is refused on the device. The
  agent never accepts inbound connections.
- Opening a tunnel asks for [step-up confirmation](security.md) in a stale
  dashboard session; API tokens are never asked. Connecting refuses cookie
  sessions entirely, and refuses anyone but the tunnel's opener.
- The server relays bytes; it does not decrypt the protocol inside. Use an
  encrypted protocol (SSH, RDP with TLS) through the tunnel: the server and
  anyone with access to it can otherwise see the traffic. Authentication on
  the device (SSH keys, Windows credentials) still applies: a tunnel is a
  network path, not a login.
- The Android agent doesn't support tunnels, and peripherals have no agent.

## Reverse proxies

Tunnels are WebSockets on `/api/v1/tunnels/{id}/connect` (operators) and
`/api/v1/agent/tunnels/...` (devices). A reverse proxy in front of the server
must pass WebSocket upgrades and not time them out quickly. For nginx:

```nginx
location /api/v1/ {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;  # map $http_upgrade → "upgrade" / "close"
    proxy_read_timeout 1h;
}
```

The server pings both sides every 25 seconds, so proxies that drop idle
connections after a minute or more are fine. Caddy passes WebSockets with a
plain `reverse_proxy`.
