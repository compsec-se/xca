# Authenticate each PKCS#11 decryption operation when required

## Summary

Honor `CKA_ALWAYS_AUTHENTICATE` for the private-key decryption callback. For a key reporting true, perform `C_DecryptInit`, then `C_Login(CKU_CONTEXT_SPECIFIC)` for that operation, then `C_Decrypt`. Request a fresh context login for each decryption. Keep ordinary keys and an absent optional attribute on their existing path without another PIN prompt.

Reject malformed attribute values and provider errors before initializing decryption. A cancelled prompt, failed context login or `CKR_USER_ALREADY_LOGGED_IN` must stop before `C_Decrypt`, without automatic retry. Close the session to terminate the initialized operation. A protected authentication path passes a null PIN. The prompt names decryption; a database password is never used as the token PIN. The attribute read is refactored for both callbacks while signing behavior remains unchanged.

This introduces an intentional fail-closed boundary for decryption: previously, a malformed `CKA_ALWAYS_AUTHENTICATE` value or provider read error did not prevent XCA from attempting `C_Decrypt`; now it does. An absent optional attribute still defaults to false. A provider returning such an error may require repair before decryption works, rather than allowing a private-key operation without verified authentication requirements.

The [PKCS#11 specification](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html) describes per-operation authentication for private-key operations. This change responds to the attribute reported by the provider and is vendor independent.

## Verification

The PKCS#11 mock covers two decryptions, OpenSSL's RSA private-decrypt callback, ordinary and missing attributes, cancellation, rejected authentication, malformed attributes, the protected path and database-password isolation. The standalone Windows build passed 11/11 CTest targets (ten console and one GUI). A detached P3b.2 integration checkout at `75107861` passed 16/16 CTest targets (fifteen console and one GUI), including context authentication, generation policy and issuance. That checkout is test evidence, not a submission branch. No physical-token or complete GUI/CLI decryption workflow is claimed.

## Dependencies and review notes

The [fork branch](https://github.com/compsec-se/xca/tree/fix/pkcs11-decrypt-context-auth) at `90dfbc895ddde84dc16385e5f003eb20a9f63866` is directly based on P3a `6ea0781b777ccf456d34e216b5dbc47f0a4c13d8`. P3a covers signing and depends on C1 password isolation and the P1a mock infrastructure ([upstream #756](https://github.com/chris2511/xca/pull/756)). P3b.2's PIN Always GUI choice needs this decryption correction because the New Key dialog cannot determine how an RSA key will later be used. Keep P3a.1 separate from that GUI diff. The initial [fork workflow](https://github.com/compsec-se/xca/actions/runs/52715154580) passed Windows and Ubuntu, but its macOS job was cancelled before a runner started. This branch has no upstream PR.
