# Device binding: device keys and counters

strokepack keeps two files on each device: the **device state** (the last manifest version accepted and a time floor) and, for A/B install, the **slot record**. Device binding ties both files to one device and to their newest copy. Without it, anyone who can write a device's storage can copy back older files, or files from another device of the same fleet.

All binding options work with `unpack --manifest`, the `slot-*` commands and `seal`.

| Option | What it stops | Where the secret lives |
| --- | --- | --- |
| `--device-key <file>` | Files copied from another device, and edits | A key file on the device |
| `--device-key-helper <path>` | The same, and forging after the key file was read or the disk copied | In hardware (TPM, secure element); strokepack never holds it |
| `--counter <file>` | Older copies of the device's own files (if the counter file is on separate, protected storage) | A counter file |
| `--counter-helper <path>` | Older copies of the device's own files | A hardware counter (TPM NV counter, eMMC RPMB, secure element) |

A counter needs a device key of either kind.

**Recommended for fleets:** `--device-key-helper` with `--counter-helper`. Both the key and the counter are then in hardware, and nothing on the device's storage can be used to forge or roll back its state.

## Profiles: one valid way to run per device

`--profile <name>` (or `STROKEPACK_PROFILE`) refuses any binding weaker than the profile:

| Profile | For | Device key | Counter |
| --- | --- | --- | --- |
| `hardware` | Production devices | `--device-key-helper` | `--counter-helper` |
| `keyfile` | Devices without a TPM | `--device-key` (or `STROKEPACK_DEVICE_KEY`) or `--device-key-helper` | `--counter-helper` |
| `dev` (default) | Tests and development | any or none | any or none; the only profile that takes `--counter <file>` |

A profile is a floor: a run that binds more strongly than it asks is accepted.

- **Profiles are per device.** A fleet can mix them: devices with a TPM run `hardware`, older ones `keyfile`, all from the same pack key, signing key and releases.
- **The profile sticks.** `seal --profile <p>` writes the profile into the sealed state file and slot record, under their MACs. Every later run must meet the highest of what it declares and what the files carry, even when nobody passes `--profile`. A device sealed at `hardware` refuses to run with a counter file, without its counter, or with a key file. The refusal is `key_missing` (exit 11), and the device's files are left as they were.
- **It only goes up.** `seal --profile <higher>` raises it (the files are re-written as `"profile raised"`). `seal --profile <lower>` keeps the higher one. Lowering a device's profile means provisioning it again.
- **Set `STROKEPACK_PROFILE` in the device image** as well. It is a floor that a launcher's options can't lower: when both are given, the stricter wins. It also covers the case the files can't: someone restoring pre-seal, unsealed files and running with no binding at all. An unknown value is refused (`key_missing`); an empty one counts as unset.
- **Usage errors.** Combinations that no environment can fix are usage errors (exit 2): `--profile keyfile` or `hardware` with `--counter`, or without `--counter-helper`, and `--profile hardware` without `--device-key-helper`.

The logs of `unpack --manifest`, `slot-install` and `seal` carry `"profile"`. The TypeScript wrapper takes `profile` in its binding, checks it like strokepack does, and refuses a run whose reported profile is below the declared one.

## Converting a device: `strokepack seal`

Run `seal` once per device. It seals the state file and slot record under the device key at the given profile, and creates the counter file if `--counter` is given. A missing state file or slot record is created empty (`"created"`), so the profile holds from the first run. If the counter is already above 0, a missing file means it was deleted, and `seal` refuses it like an older copy. Both files are read before either is written, so they always end at the same profile:

```sh
strokepack seal --profile hardware --device-key-helper /usr/libexec/strokepack-key \
  --counter-helper /usr/libexec/strokepack-counter \
  --state /var/lib/app/device.state --slots /var/lib/app/slots --key-file /etc/app/pack.key
```

To move a device from a key file to a hardware key, give both keys to `seal`. Files sealed under the old key are re-sealed under the hardware key. After that, the old key file opens nothing:

```sh
strokepack seal --device-key-helper /usr/libexec/strokepack-key --device-key /etc/app/device.key ...
```

There is no unseal. Running `seal` again at the same profile changes nothing.

## Writing the helpers

Both helpers are given by absolute path. strokepack runs them without a shell, with fixed arguments, a 30-second limit, and none of strokepack's secrets in the environment. Anything other than exit code 0 and the exact output below fails closed: `key_missing` (exit 11) for the key helper, `rollback_refused` (exit 12) for the counter helper.

### Key helper

```text
<helper> hmac-sha384 <slots|state|counter>
```

- **Input (stdin):** the message, at most a few hundred bytes. It always starts with `strokepack/device-mac/v1`, a zero byte, the purpose and another zero byte.
- **Output (stdout):** the HMAC-SHA-384 of the message under the hardware key, as 96 lowercase hex digits, with one optional line ending.

The hardware key must be:
- a 256-bit (or longer) keyed-hash key for HMAC-SHA-384;
- generated inside the hardware;
- not exportable, and not importable from outside;
- unique to the device.

On a TPM 2.0 that means a keyed-hash object with `fixedTPM`, `fixedParent` and `sensitiveDataOrigin`, kept persistent with `tpm2_evictcontrol`.

A sketch of a TPM helper with `tpm2-tools`. **It is untested here: check it against your hardware and your `tpm2-tools` version before use.**

```sh
#!/bin/sh
# /usr/libexec/strokepack-key: HMAC-SHA-384 with a persistent TPM key.
set -eu
[ "$1" = hmac-sha384 ] || exit 2
case "$2" in slots|state|counter) ;; *) exit 2 ;; esac
exec tpm2_hmac -c 0x81010002 -g sha384 --hex
```

### Counter helper

```text
<helper> read <slots|state>           prints the counter (decimal)
<helper> advance <slots|state> <n>    raises it to at least n, prints the new value
```

The counter must never go down. A TPM 2.0 NV counter (`tpm2_nvincrement`) only counts up by one, so `advance` repeats the increment until the counter reaches `n`. Keep one counter per name (`slots`, `state`).

## Order of writes and power loss

strokepack writes a file first and raises its counter after. If power fails between the two, the file is one generation ahead of the counter, which is accepted, and the next save brings them level. `formal/Formal/Slots.lean` proves this and the other counter rules.
