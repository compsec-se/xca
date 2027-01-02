# Show the token and key ID when selecting a key destination

## Problem

A user can select a named key location and then see a conflict expressed only as a PKCS#11 ID. For example, on a YubiKey with YKCS11 the user selects PIV slot `82` but the P1b.1 warning only mentions `05`. The selector in [#760](https://github.com/chris2511/xca/pull/760) preselects the first destination where it finds no public key. An unauthenticated lookup can miss other objects.

## Change

- Show a consistent token name in New Key, token selection and the fixed-ID dialog. Include available model and serial information. Avoid repeating a serial already present as a separate value in the label.
- Require an explicit selection. Keep OK disabled until a location is chosen and reject an empty selection even on programmatic acceptance.
- Store the binary `CKA_ID` with each item. Display the ID in hexadecimal alongside the location and use the same description in generation and copy conflicts.

For example, the selector and the conflict message both identify `82: Retired Key 1 (CKA_ID 05)`.

## Compatibility

Token names can look different for any provider. Only the fixed-ID path adds a selection step. The existing location mappings, automatic ID allocation and authorization behavior are unchanged. This relies on the cancellation handling from [#756](https://github.com/chris2511/xca/pull/756) and the [P1b.1 write checks](P1b.1.md). A detected conflict still blocks replacement.

## Review notes

The original branch `2e0334ac` predates #760. [#718](https://github.com/chris2511/xca/pull/718) closed without merging. Prepare one focused update to the current selector with [P5b](P5b.md). The combined build `eb740799` demonstrates explicit selection and separate status text, but includes unrelated changes. Neither that build nor the original branch is ready to submit as a whole.

## Verification

- Windows x64, Qt 5.15.2. All seven console targets and the offscreen GUI target passed. Mock tests cover four and 24 locations, duplicate display strings, missing IDs, cancellation, token name formatting and conflict text for generation and copy.
- YubiKey 5, firmware 5.7.4, YKCS11 2.7.3. Verified the initial and cleared selections, Cancel and the occupied RSA-3072 slot 82 warning before authentication. The public key, metadata and certificate object were unchanged.
- SoftHSM 2.7. Verified token display, automatic ID allocation, RSA-3072 generation and CSR signing. Hardware copy was not tested.
- [Fork CI](https://github.com/compsec-se/xca/actions/runs/50651474878) passed all four jobs, including the console suite on Windows and Ubuntu with Qt 5.15.2 and on Ubuntu and macOS with Qt 6.10.1.
- In the combined build with #760, a YubiKey preview started with no selection and disabled OK and Refresh buttons. Switching between PIV slots `82` and `83` preserved each location's ID. Cancel returned to an empty key list without a login prompt.
