# Show visible keys and certificates when choosing a key destination

## Summary

Show separate key and certificate details for the selected fixed ID. Include the provider and PKCS#11 slot alongside the token name. Preserve the exact bytes of CKA_ID independently of the displayed key reference. Refresh on each selection and when the user requests it.

An unauthenticated search can miss private objects. The dialog distinguishes no visible objects from an unknown result. The preview does not grant permission to overwrite. The existing identity and conflict checks run independently before and after the modification login.

## Compatibility

For fixed IDs, defer the write session until the user accepts the choice. Copy first looks for an existing copy in a read-only session. If the provider refuses that mandatory check, copy stops before selection. Automatic IDs retain the existing allocation path and have no preview.

## Verification

All 8 standalone Windows CTest targets and all 86 token test outcomes passed. The mock covers changing and clearing a selection, refresh after a search error, key and certificate visibility, token substitution, cancellation, generation and copy. A disposable SoftHSM 2.7 token exercised cancellation, automatic ID allocation, RSA-3072 generation and a CSR verified by XCA and OpenSSL.

The original P5b preview and a later build with [#760](https://github.com/chris2511/xca/pull/760) showed the same details on a YubiKey 5 with firmware 5.7.4 and YKCS11 2.7.3.

| PIV reference | Binary `CKA_ID` in hex | Before and after Refresh |
| --- | --- | --- |
| `82` | `05` | Public RSA key, one stored certificate and one session certificate |
| `83` | `06` | No visible keys or certificates |

Switching to `83` cleared the details for `82`. Cancel returned to an empty key list without a login prompt. The token readings and logical database contents were unchanged. The physical checks did not exercise generation, copying or login.

## Submission notes

Commit `815990cc` follows [P5a](P5a.md) and predates #760. Prepare one selector update with [P1b.2](P1b.2.md) against current main. Use the existing list, require an explicit choice and refresh both the overview and selected details. Keep unknown results distinct from a successful search with no visible objects.

The combined build `eb740799` passed 19/19 CTest entries and all 537 functional rows, including seven new overview cases. Use it as a reference for the focused change. Its unrelated history and the original P5b selector should stay out of the submission.
