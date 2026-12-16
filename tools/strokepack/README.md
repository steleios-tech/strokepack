# strokepack

Over-the-air updates that a device can check by itself, offline.

`strokepack` compresses and encrypts a release (AES-256-GCM), signs it, and numbers it so a device can refuse older releases. It signs with ML-DSA-87, a post-quantum standard, with Ed25519 and ML-DSA together, or with Ed25519 alone. It is a command-line tool; you bring your own way to deliver the files.

```sh
cargo install strokepack --locked
```

```sh
# Keys: one for encryption, one signing pair
strokepack keygen ./release.key
strokepack sign-keygen ./sign.key ./sign.pub --pure-ml-dsa-87

# Build server
STROKEPACK_KEY_FILE=./release.key STROKEPACK_SIGN_KEY=./sign.key \
  strokepack pack ./app.tar ./app-v1.spk --encrypt --release 1

# Device: refuses a pack that is unsigned, changed or older than release 1
STROKEPACK_KEY_FILE=./release.key STROKEPACK_VERIFY_KEY=./sign.pub \
  strokepack unpack ./app-v1.spk ./app.tar --min-release 1
```

- [Guide and all features](https://github.com/steleios-tech/strokepack)
- [Commands](https://github.com/steleios-tech/strokepack/blob/main/docs/cli.md)
- [What it protects and what it does not](https://github.com/steleios-tech/strokepack/blob/main/docs/security.md)

It is a beta, and there has been no independent security audit.
