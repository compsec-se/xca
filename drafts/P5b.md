# Show visible keys and certificates when choosing a key destination

## Summary

Show separate key and certificate details for the selected fixed ID. Include the provider and PKCS#11 slot alongside the token name. Preserve the exact bytes of CKA_ID independently of the displayed key reference. Refresh on each selection and when the user requests it.

An unauthenticated search can miss private objects. The dialog distinguishes no visible objects from an unknown result. The preview does not grant permission to overwrite. The existing identity and conflict checks run independently before and after the modification login.

## Compatibility

For fixed IDs, defer the write session until the user accepts the choice. Copy first looks for an existing copy in a read-only session. If the provider refuses that mandatory check, copy stops before selection. Automatic IDs retain the existing allocation path and have no preview.

## Verification

All 8 standalone Windows CTest targets and all 86 token test outcomes passed. The mock covers changing and clearing a selection, refresh after a search error, key and certificate visibility, token substitution, cancellation, generation and copy. A disposable SoftHSM 2.7 token exercised cancellation, automatic ID allocation, RSA-3072 generation and a CSR verified by XCA and OpenSSL. Fixed destinations were tested with the mock. Physical-device checks remain outstanding.

## Submission notes

Local commit `815990cc` follows P5a `0103fb6f`. Reconcile the selector with [#718](https://github.com/chris2511/xca/pull/718) before submission. The local integration version also retains the independent P3 generation policy validation. This draft has not been submitted.
