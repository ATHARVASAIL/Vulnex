# Security policy

VULNEX stores the most sensitive data a security team has: client weaknesses, evidence and reports. Security issues in VULNEX itself are taken seriously.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report them privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability** (GitHub private vulnerability reporting). Include:

- the affected version or commit,
- what an attacker can do and what they need (an account? which role?),
- steps to reproduce, or a proof of concept against your own test instance.

You should get an acknowledgement within a few days. Fixes are released as soon as they are ready, and reporters are credited in the changelog unless they prefer not to be.

## Scope

In scope: the VULNEX backend, frontend, the supplied deployment files (`docker-compose.prod.yml`, `deploy/`) and the documented configuration.

Out of scope: deployments that disable the documented safeguards (for example `ENVIRONMENT=development` exposed to the internet), denial of service by volume alone, and issues in third-party dependencies that are already public (report those upstream; Dependabot keeps them current here).

Only test against instances you own or are explicitly authorized to test.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | ✅ |

## How VULNEX protects data

[`docs/SECURITY.md`](docs/SECURITY.md) lists the security controls, the threat model and the residual risks. [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) covers a hardened deployment.
