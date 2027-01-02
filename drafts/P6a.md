# Check a certificate against its associated token key before storage

## Problem

When XCA stores a certificate using its existing token key reference, it takes the destination ID from that reference. A stale or incorrect association could send a certificate with a different public key to the selected destination.

## Change

In `pki_x509::store_token(false)`, compare the certificate public key with the associated token key reference using `compareRefKey()`. Reject a mismatch or a missing certificate public key before looking for the device or requesting authorization.

This compares the reference stored in XCA. It does not read a fresh public key from the device. Explicit token selection and storage without an associated key keep their current behavior.

## Verification

The regression case uses a temporary database and a synthetic token reference. It checks an unrelated key, a matching key and a certificate without a public key. The mismatch went unreported before the change. The matching key passes the new check.

The Windows topic build passed 8/8 CTest entries and 87/87 token test outcomes. The integration build passed 16/16 CTest entries and 139/139 token outcomes. These checks cover rejection before opening a session. Physical certificate storage remains untested.

## Review notes

Commit `1840ccff` follows the original [P5b](P5b.md) selector in the development history. Extract the certificate check and regression case separately from the selector and adapt the fixture to [#759](https://github.com/chris2511/xca/pull/759). [P6b](P6b.md) addresses duplicates after login.
