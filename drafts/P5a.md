# Inspect visible PKCS#11 objects at a fixed key destination

## Summary

Read the visible public keys, private keys and certificates matching a single binary CKA_ID in a short-lived read-only session. Count each class separately, identify the key type for a single match and distinguish stored certificates from session certificates when the module exposes CKA_TOKEN.

An incomplete search or a change of token gives an unknown result. An unreadable attribute preserves the object count but leaves its type or storage unknown. No observation authorizes a write.

## Verification

The recording module covers exact binary IDs including leading zeroes, another slot with the same ID, duplicates, mixed objects, malformed and inaccessible attributes, an unavailable session, token changes, search failures and recovery. The tests check session flags and closure and count login, random, generation, creation and deletion calls. All 8 standalone Windows CTest targets and all 72 token test outcomes passed.

## Submission notes

The [fork branch](https://github.com/compsec-se/xca/tree/feat/observe-pkcs11-destination) starts at P1b.2. The independent search cleanup commit `7e9d7532` includes the failed-search regression. It calls C_FindObjectsFinal after C_FindObjects fails and keeps the original error. The observation change is `0103fb6f`. Review the cleanup separately and keep the selector UI in P5b. Check the pinned [fork workflow](https://github.com/compsec-se/xca/actions/runs/52715156308) before submission. This draft has not been submitted upstream.
