# Security policy

strokepack protects software updates, so security reports have the highest priority. This page says how to report a problem privately and what happens next.

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Report it privately through the repository's GitHub security advisories: open the **Security** tab and choose **Report a vulnerability**, or go straight to <https://github.com/steleios-tech/strokepack/security/advisories/new>. Only the maintainer can see the report.

Please include:

- what an attacker can do, and what they need first (for example, write access to a file or a stolen role key);
- the version or commit, and the command or code that shows the problem;
- any test vectors, packs or roots that reproduce it. Use throwaway keys, never production keys.

## What happens next

1. The maintainer acknowledges your report within 3 working days.
2. The maintainer confirms or rules out the problem and agrees a disclosure date with you, normally within 90 days.
3. The fix ships with a regression test and a published advisory that credits you, unless you prefer not to be named.

## Supported versions

Until version 1.0, only the latest release receives security fixes.

## Scope

In scope: the strokepack CLI and formats, the TypeScript wrapper, the SFI readers, the fleet module (`fleet/`: device agent, fleet server library and dashboard), and the claims in the documentation and proofs.

Out of scope: weaknesses that need the attacker to already hold the device's keys, or write access to its trusted-root, state or verify-key files. The [security model](docs/security.md) explains why those are trusted. With [device binding](docs/device-binding.md), copied or older state files and slot records are meant to be refused: a way around that is in scope.

## Known limits

The [security model](docs/security.md) lists what strokepack does not protect against. In particular, it has had no independent audit, and the ML-DSA library it uses is not audited either. Reports in those areas are especially welcome.
