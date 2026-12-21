# Verification notes

[Review queue](README.md) · [D1](drafts/D1.md) · [P1b.1](drafts/P1b.1.md) · [P1b.2](drafts/P1b.2.md)

## Local builds

Windows x64, MinGW Release, Qt 5.15.2 and SQLite. The console suite includes `test_token`. QtTest counts include setup and teardown. Each repeat ran the token target in a fresh process. The separate GUI suite ran offscreen.

| Tested commit | Console | GUI | Token entries | Repeat runs |
| --- | ---: | ---: | ---: | ---: |
| D1 `4ce5552f` | 7/7 | 1/1 | 28/28 | 5/5 |
| P1b.1 `8ea40553` | 7/7 | 1/1 | 44/44 | 5/5 |
| P1b.2 `2e0334ac` | 7/7 | 1/1 | 60/60 | 5/5 |

An isolated build of D1 combined with both P1b changes passed all 76 token entries. The P1b.1 build with the reviewed previews of #756 and #718 also passed both CTest suites and all 44 token entries. P1b.2 conflicts with that version of #718. No P1b.2 run with #718 is claimed.

The [fork workflow](https://github.com/compsec-se/xca/blob/4ce5552f2379ef143cae663223bb66b29dcfba0d/.github/workflows/cmake.yaml) runs the console suite. Use the individual [run links](README.md#changes) for CI outcomes. P1a's fork run used the same commit on a temporary branch. The [upstream #756 run](https://github.com/chris2511/xca/actions/runs/50607805484) reported `action_required` at review. Fork results are independent of upstream approval.

## D1 regression evidence

The [D1 tests](https://github.com/compsec-se/xca/blob/4ce5552f2379ef143cae663223bb66b29dcfba0d/test/test_token.cpp#L220) drive the token manager through its deletion button and record the PKCS#11 calls made to a mock provider.

Using the final test file on the #756 merge preview (`a049f8ba`) reproduced **seven failures**. Declining confirmation, cancelling login and finding no matches each dropped a row for both keys and certificates. A mixed selection also lost the declined item. With D1, all seven regressions passed. The other cases check successful operations, login and search errors, and failure on the first or second destruction call.

The [dialog](https://github.com/compsec-se/xca/blob/4ce5552f2379ef143cae663223bb66b29dcfba0d/widgets/ImportMulti.cpp#L210) removes the row only if at least one match was found and all requested calls succeeded. A provider can expose just one key class. A later error can leave earlier changes on the device. Retaining a row neither rolls back changes nor refreshes the inventory.

### Manual check with a physical token

YubiKey 5, firmware 5.7.4, YKCS11 2.7.3. The lab database contained an existing RSA-3072 token reference for PIV slot `82` (Retired Key 1, `CKA_ID 05`). The token manager showed three certificate entries and two key entries.

| Observation | Result |
| --- | --- |
| Declined key deletion | The key stayed visible. All five rows remained. |
| Declined certificate deletion | The certificate and key stayed visible. All five rows remained. |
| Operator cancelled the key's SO login | The list still contained the same five entries. |
| Signed a fresh PKCS#10 request after cancellation | OpenSSL and .NET verified the RSA/SHA-256 signature. The public key matched the one read from slot 82. |
| Compared device readings before and after the session | Public key, slot metadata and certificate object matched. The lab copy contained the original and new requests, one token reference and zero software private keys. |

This was a cancellation test. No SO credential was supplied and no hardware deletion was performed. **An already authorized session can proceed without a login prompt.** The mock is the appropriate way to repeat destructive paths, including partial failure. Certificate login cancellation was tested with the mock only. No hardware call trace was collected.

## Generation, copy and selection

- **P1a.** Cancellation was tested with the mock and in the GUI. Two YubiKey 5 form factors on firmware 5.7.4 were used for RSA-3072 generation and CSR verification. SoftHSM exercised automatic IDs.
- **P1b.1.** Selecting occupied slot 82 stopped generation before authentication. The measured device data stayed unchanged. The mock checked generation and copy decisions, including objects appearing after login and provider errors.
- **P1b.2.** The initial and cleared selections disabled OK. Cancellation left the test database empty. The occupied-slot warning showed both the PIV reference and the PKCS#11 ID. The mock covered duplicate labels, missing IDs and four- and 24-location lists.
- **Provider coverage.** SoftHSM 2.7 exercised automatic IDs, RSA-3072 generation and CSR verification for both P1b commits. Copy tests use a seeded mock key fixture. End-to-end hardware copy, intentional replacement and hardware deletion remain outside this evidence.
