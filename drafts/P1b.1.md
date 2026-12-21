# Check fixed PKCS#11 key IDs before generation and copy

## Problem

After a user selects a fixed key destination, XCA can ask the token to generate or import a key where a different key already exists. The copy path checks for the source key elsewhere on the token, which does not rule out a different key at the chosen destination.

For example, [YKCS11](https://developers.yubico.com/yubico-piv-tool/YKCS11/) maps YubiKey PIV slot `82` to the single byte `CKA_ID 05`. Both [generation](https://docs.yubico.com/yesdk/yubikey-api/Yubico.YubiKey.Piv.Commands.GenerateKeyPairCommand.html) and [import](https://docs.yubico.com/yesdk/yubikey-api/Yubico.YubiKey.Piv.Commands.ImportAsymmetricKeyCommand.html) can permanently replace the key there.

## Change

- Check the exact binary ID in the selected session before requesting token credentials. Repeat after authorization, including when the session was already authorized.
- Stop on a matching public key, private key or certificate, a detected token change or a lookup error. The copy check precedes both object creation calls.
- Retain cancellation handling from #756. The check is independent of the list labels proposed in #718.

## Compatibility

**This blocks intentional reuse of a detected occupied destination in these two workflows.** There is no overwrite option. A stored certificate alone can block reuse even after the private key is gone. A session certificate also blocks the operation and gets a distinct message when it is the only evidence.

The check applies only where XCA offers fixed key IDs, currently on recognized YubiKey NEO, YK4 and YK5 models. Automatic ID allocation and certificate installation are unchanged. Object visibility depends on the provider and login state. A search cannot reserve the destination or prove it is empty.

## Verification

- Windows x64, Qt 5.15.2. All seven console targets and the offscreen GUI target passed. Mock tests cover both write paths, cancellation, visibility changes, removal, lookup errors and exact ID matching.
- YubiKey 5, firmware 5.7.4, YKCS11 2.7.3. Selecting occupied PIV slot 82 for RSA-3072 stopped before authentication. The public key, metadata and certificate object were unchanged.
- SoftHSM 2.7. Automatic ID allocation, RSA-3072 generation and CSR verification passed. Copy coverage is limited to the mock provider.
- Also ran the same targets on a local merge with #718 at `6f147c9e`. They passed. The mock assertions cover the write decision. They do not validate the status labels in #718.
- [Fork CI](https://github.com/compsec-se/xca/actions/runs/50651474753) passed all four jobs, including the console suite on Windows and Ubuntu with Qt 5.15.2 and on Ubuntu and macOS with Qt 6.10.1.
