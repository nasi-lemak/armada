# Security policy

Armada runs code as root (or SYSTEM) on every device it manages, so a vulnerability in it can be
serious. Please report one privately.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: the repository's **Security** tab, then **Report a
vulnerability**. Please don't open a public issue or pull request for it.

Include what you can of:

- the component (server, agent, `armadactl`, Android agent or client library, installers) and the
  version or commit;
- what an attacker needs (network position, an account and its role, access to a device);
- steps to reproduce, or a proof of concept;
- what you think the impact is.

We aim to acknowledge a report within 3 working days and to agree a disclosure date with you once
the issue is understood. Fixes are released before the details are published.

## Supported versions

Until the first tagged release, only the `main` branch is supported. After it, security fixes go
into the latest minor release; upgrade to get them (`docs/operations.md#upgrading`).

## What's in scope

The threat model ([docs/threat-model.md](docs/threat-model.md)) lists what Armada defends against
and its known limits. Reports about a documented limit are welcome when they show a practical
attack or a cheap fix.

Out of scope: attacks that need the server's own administrator rights or its data directory (they
can sign releases unless [release trust](docs/security.md#release-trust) is set up, which is
documented), denial of service by volume against an internet-facing server without a rate-limiting
proxy, and vulnerabilities in dependencies that Armada doesn't reach (`govulncheck` runs in CI).

## Hardening guidance

See the production checklist in [docs/security.md](docs/security.md) and `-profile production`, the
setup check page, and the hardened agent profile in [docs/agent.md](docs/agent.md#service-profiles).
