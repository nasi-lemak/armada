# Site artifact caches

A site with many devices behind one slow or metered internet link can keep release files on one
machine there. Each file then crosses the link once: the first device to need it makes the cache
fetch it from the server, and the others get it from the cache over the local network.

The cache is an ordinary Linux, macOS or Windows agent with `artifact_cache` in its configuration.
It has no state of its own beyond the files, and devices don't depend on it: when it is down, slow
or wrong they download from the server as before.

## Setting one up

1. On a machine at the site that already runs the agent, add `artifact_cache` to its
   [agent configuration](agent.md) and restart the agent:

   ```json
   "artifact_cache": {
     "listen": ":8089",
     "max_size_mb": 20480
   }
   ```

   | Key | Default | Meaning |
   |---|---|---|
   | `listen` | required | Address to listen on, e.g. `":8089"` or `"10.9.0.2:8089"` |
   | `dir` | `<state_dir>/cache` | Where the files are kept |
   | `max_size_mb` | `20480` (20 GB) | Least recently used files are removed above this |
   | `tls_cert`, `tls_key` | none | Serve HTTPS with this certificate and key. Devices check it against their `ca_cert` or the system roots |

2. Register it on the server, saying which devices it serves (labels, all of which must match):

   ```bash
   armadactl caches add "Globex HQ" --device dev_123 --url http://10.9.0.2:8089 --serve site=hq
   ```

   Or under **Releases → Site caches → Add site cache…** in the dashboard. Admins only.

3. Check it: `armadactl caches` lists each cache with the devices it serves, whether it is online,
   and what it last reported (files, size, hits, fills, errors and the last error). The machine
   itself answers `GET /v1/status` with the same figures.

A device uses up to three caches that serve it, in name order. The cache machine itself and other
customers' devices are never served, and a retired cache machine serves no one. A BLE gateway uses its caches for its
peripherals' firmware too.

## What happens on an update

1. The update instruction lists the cache URLs for the device.
2. The device asks the first cache for `GET /v1/artifacts/<sha256>`, with no credentials.
3. If the cache has the file, it sends it (resumable with `Range`).
4. If not, the cache starts fetching it from the server, once however many devices ask, and
   answers `503` with `Retry-After: 2` and its progress so far. The device waits while the
   progress moves, and gives up on that cache after two minutes without progress.
5. The device checks the file's size and SHA-256 against the release, and then the signature as
   for any download. On any failure it removes what it got and tries the next cache, then a
   delta or full download from the server.

The update's result says where the file came from, e.g. `installed 1.4.0 (downloaded from the site
cache 10.9.0.2:8089)`, or why the cache wasn't used: `site cache 10.9.0.2:8089: connection refused;
downloaded from the server`.

## Security

- **The cache can't change an update.** Devices check every file against the release they were
  told to install (size, SHA-256 and the release signature). A cache that sends something else
  only delays the update; the device logs it and downloads from the server.
- **No device credentials go to the cache.** Devices send no key or token; files are asked for by
  their SHA-256, which a device learns only from its own update instructions.
- **The cache only gets files its devices were offered.** It fetches from the server with its own
  device key, and the server sends a file only when it has been offered to a device (or a
  gateway's peripheral) that this cache serves. A device that isn't a registered cache gets `403`.
- **Customers are kept apart.** A cache on a customer's device can only serve that customer's
  devices; the server refuses to register one that would serve another customer, and doesn't
  list it for other customers' devices if labels change later.
- **Plain HTTP on the local network** lets anyone there see which releases are being installed
  and read the files. Use `tls_cert` and `tls_key` if release files are confidential.
- Adding and removing caches is in the activity log (`cache.added`, `cache.removed`).

## Limits

- Android devices can't run a cache or use one; they download from the server.
- A cache doesn't prefetch: the first device to need a file waits while the cache fetches it.
- Files are removed only when the cache is over its size; nothing is removed when a release is
  deleted on the server.
- Devices don't find caches by themselves; each one is registered with the labels it serves.
- Tested with real agents and a real server on Linux. macOS and Windows agents use the same code
  but have not been run as caches.
