# Security Policy

## Reporting a vulnerability in RSAShift Scanner

Please report security vulnerabilities in this project privately through
[GitHub private vulnerability reporting](https://github.com/roy203/rsashift-scanner/security/advisories/new).
Do not open a public issue for a suspected vulnerability.

We aim to acknowledge reports within 5 business days. We follow coordinated
disclosure with a default 90-day window, which we extend when a fix is in
active progress. We credit reporters who wish to be credited.

## Scope

In scope: the scanner's code, rules, policies, schemas, release artifacts and
GitHub Action. Examples include code execution triggered by scanning a
repository, escaping the scan root, leaking secrets or key material into
reports or logs, resource-limit bypasses, and supply-chain weaknesses in our
release process.

Out of scope: findings that RSAShift reports about other repositories. A
repository that uses classical public-key cryptography such as RSA or
elliptic curves is not, by that fact alone, vulnerable today. Exposure to
future quantum computers is a migration-planning concern and is reported as
such, never as a present-day vulnerability.

## What to include

The RSAShift version (`rsashift version --json`), the command you ran, and a
minimal repository or file that reproduces the problem. Do not send real
private keys or secrets. Use synthetic material.

## Safe harbour

Good-faith research on your own copies of RSAShift, within this policy, is
welcome. We will not pursue or support legal action against it. Do not test
against repositories or systems you are not authorised to use.

## Supported versions

Only the latest release receives security fixes. No release has been
published yet.
