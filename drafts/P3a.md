# Authenticate each PKCS#11 signature when required

## Summary

For a private key whose `CKA_ALWAYS_AUTHENTICATE` attribute is true, XCA now asks for a fresh PIN for each signing operation and calls `C_Login(CKU_CONTEXT_SPECIFIC)` after `C_SignInit` and before `C_Sign`. The choice follows the key attribute rather than a token vendor or slot number. Keys without the attribute, or with a false value, keep the existing sign path and receive no extra prompt. A missing attribute (`CKR_ATTRIBUTE_TYPE_INVALID`) uses the PKCS#11 default of false. Other attribute errors or malformed values stop the signature before it begins.

An operator cancel or failed context login stops signing without a retry and closes the session to end the initialized operation. A protected authentication path uses a null PIN; its GUI notice is modal, while its non-GUI context-login path does not create a widget. The PIN is not cached for the next signature. This change covers token **signing**; the separate decryption path is outside its scope.

The [PKCS#11 specification](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html) defines this context-login sequence for `CKA_ALWAYS_AUTHENTICATE`. The attribute also represents PIN-per-operation behavior in [YKCS11](https://developers.yubico.com/yubico-piv-tool/YKCS11/), but the implementation makes no YubiKey-specific decision.

## Verification

The mock records two consecutive `C_SignInit → C_Login(CKU_CONTEXT_SPECIFIC) → C_Sign` sequences and one signature through the returned OpenSSL token key. It checks ordinary and missing attributes without extra login; cancellation and rejected PIN without `C_Sign`; malformed attributes and provider errors before `C_SignInit`; a protected authentication path in GUI and non-GUI modes; and isolation of a synthetic database password from the context PIN. The standalone Windows build passed all 11 CTest targets, including the existing GUI suite. A detached integration checkout passed all 15 CTest targets, including the context-authentication, issuance and GUI tests.

The tests do not constitute a complete XCA GUI or CLI signing workflow. The existing initial CKU_USER login for a protected-auth token was not exercised end to end by the P3a mock. No physical token was used. Compatibility with other providers will require hardware or provider-specific integration checks before submission.

## Dependency and submission notes

The [fork branch](https://github.com/compsec-se/xca/tree/fix/pkcs11-always-authenticate) at `6ea0781b777ccf456d34e216b5dbc47f0a4c13d8` directly follows C1 `7fe6f5652135818cf332ec857f255c0273928fff`, which prevents the CLI database password from being consumed by token PIN prompts. The mock infrastructure originates in P1a ([upstream #756](https://github.com/chris2511/xca/pull/756)). The detached integration commit is `f9e02783`; it is test evidence, not a submission branch. [Fork CI](https://github.com/compsec-se/xca/actions/runs/52715154641) needs a fresh result check before submission. No P3a upstream PR has been submitted. Rebase or extract the change against the appropriate upstream base, preserve the C1 prerequisite and review provider compatibility before any future PR.
