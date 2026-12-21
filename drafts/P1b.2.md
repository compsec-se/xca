# Show the token and key ID when selecting a key destination

## Problem

A user can select a named key location and then see a conflict expressed only as a PKCS#11 ID. For example, on a YubiKey with YKCS11 the user selects PIV slot `82` but the error only mentions `05`. The previous selector also preselected the first location and looked up the destination by display text.

## Change

- Show a consistent token name in New Key, token selection and the fixed-ID dialog. Include available model and serial information. Avoid repeating a serial already present as a separate value in the label.
- Require an explicit selection. Keep OK disabled until a location is chosen and reject an empty selection even on programmatic acceptance.
- Store the binary `CKA_ID` with each item. Display the ID in hexadecimal alongside the location and use the same description in generation and copy conflicts.

For example, the selector and the conflict message both identify `82: Retired Key 1 (CKA_ID 05)`.

## Compatibility

Token names can look different for any provider. Only the fixed-ID path adds a selection step. The existing location mappings, automatic ID allocation and authorization behavior are unchanged. This relies on the cancellation handling from #756 and the subsequent fixed-ID checks. A detected conflict still blocks replacement. It adds no new provider checks or slot status scan.

The selector conflicts with #718 at `6f147c9e` in `pki_scard::select_id()`. If that change lands first, the list rendering needs to be reconciled while keeping the binary ID separate from status and translated text.

## Verification

- Windows x64, Qt 5.15.2. All seven console targets and the offscreen GUI target passed. Mock tests cover four and 24 locations, duplicate display strings, missing IDs, cancellation, token name formatting and conflict text for generation and copy.
- YubiKey 5, firmware 5.7.4, YKCS11 2.7.3. Verified the initial and cleared selections, Cancel and the occupied RSA-3072 slot 82 warning before authentication. The public key, metadata and certificate object were unchanged.
- SoftHSM 2.7. Verified token display, automatic ID allocation, RSA-3072 generation and CSR signing. Hardware copy was not tested.
- [Fork CI](https://github.com/compsec-se/xca/actions/runs/50651474878) passed all four jobs, including the console suite on Windows and Ubuntu with Qt 5.15.2 and on Ubuntu and macOS with Qt 6.10.1.
