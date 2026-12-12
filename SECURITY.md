# Security policy

strokepack protects software updates, so we treat security reports as our highest priority. This page says how to report a problem privately and what happens next.

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Report it privately through the repository's GitHub security advisories: open the **Security** tab and choose **Report a vulnerability**, or go straight to <https://github.com/steleios-tech/strokepack/security/advisories/new>. Only the maintainer can see the report.

Please include:

- what an attacker can do, and what they need first (for example, write access to a file or a stolen role key);
- the version or commit, and the command or code that shows the problem;
- any test vectors, packs or roots that reproduce it. Use throwaway keys, never production keys.

## What happens next

1. We acknowledge your report within 3 working days.
2. We confirm or rule out the problem and agree a disclosure date with you, normally within 90 days.
3. We fix it, add a regression test, and publish an advisory that credits you, unless you prefer not to be named.

## Supported versions

Until version 1.0, only the latest release receives security fixes.

## Scope

In scope: the strokepack CLI and formats, the TypeScript wrapper, the SFI readers, and the claims in the documentation and proofs.

Out of scope: weaknesses that need the attacker to already hold the device's keys or write access to its trusted-root or state files. The [security model](docs/security.md) explains why those are trusted.

## Known limits

The [security model](docs/security.md) lists what strokepack does not protect against. In particular, it has had no independent audit, and the ML-DSA library it uses is not audited either. Reports in those areas are especially welcome.
