# Carry YKCS11 generation policies in private key templates

## Summary

Allow XCA's PKCS#11 generation backend to pass an explicitly requested YKCS11 PIN or touch policy in the private-key template of `C_GenerateKeyPair`. An unspecified policy leaves both vendor attributes out of the template and preserves provider defaults. Supported explicit values are PIN Once or Always and touch Never, Always or Cached. Each value is one byte; neither attribute is added to the public-key template. PIN Never is deliberately unavailable.

Explicit policies require a positively identified YKCS11 PIV module and token firmware version 4.0 or newer; Cached touch requires 4.3 or newer. Unknown firmware and other providers reject explicit requests before key generation. If the provider rejects the template, the error is reported without retrying with defaults. The backend does not set `CKA_ALWAYS_AUTHENTICATE` in the generation template.

This is a backend/template stage. It adds no GUI policy choices or readback. Existing GUI callers request device defaults, so this change does not itself let an operator select or verify a policy. Copy/import and full GUI or CLI generation flows are outside this change.

## Verification

The PKCS#11 mock records `C_GenerateKeyPair` templates. It checks omitted defaults for YKCS11 and other providers, one-byte private-template values for each supported choice and combinations, no vendor attributes on the public template, provider and firmware rejection before session/login, and one attempt after provider rejection. The targeted test passed 1/1. The standalone Windows build passed all 12 CTest targets, including 11 console targets and the existing GUI suite. A detached combined checkout at `35a4c93d` passed all 16 CTest targets, including 15 console targets, the GUI suite, context authentication, generation policy and issuance. The combined checkout is test evidence, not a submission branch.

These are synthetic checks. No physical token was used; no policy readback or effective device behavior has been verified. A complete XCA GUI or CLI generation and signing workflow was not tested.

## Dependency and submission notes

The [fork branch](https://github.com/compsec-se/xca/tree/feat/ykcs11-generation-policy-templates) at `bed76199ea0e20dbeaf779e5e454aae3b0eaa408` directly follows P3a `6ea0781b777ccf456d34e216b5dbc47f0a4c13d8`. P3a handles per-operation authentication for signing only and depends on C1 password isolation and the P1a mock infrastructure ([upstream #756](https://github.com/chris2511/xca/pull/756)). The initial [fork workflow](https://github.com/compsec-se/xca/actions/runs/52715154118) passed Windows and Ubuntu, but its macOS job was cancelled before a runner started. P3b.1 has no upstream PR. Refresh the upstream base and review its dependencies before a future PR.

Before exposing policy controls in P3b.2, fix the disabled remembered-default checkbox when switching from a software key to a token, cover PIN Always on the separate decryption path or restrict that option, and include the P1b.1 occupied-slot guard. GUI labels, reported policy readback and effective hardware behavior need separate verification. The existing provider may reject a policy even after the module and firmware checks.
