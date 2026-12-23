# Offer YubiKey PIV PIN and touch policy choices in New Key

## Summary

Show PIN and touch choices in the New Key dialog when the selected PKCS#11 module is positively identified as YKCS11 PIV and the token reports policy-capable firmware. Both controls start with Device default. PIN Once per session and Always, plus touch Never and Always, are available from firmware 4.0; touch Cached is available from 4.3. PIN Never is deliberately unavailable. Other providers and older or unknown firmware retain the existing default behavior. [Yubico documents the firmware thresholds and slot-dependent defaults](https://docs.yubico.com/yesdk/users-manual/application-piv/pin-touch-policies.html).

The operator chooses the PIV key slot after leaving the New Key dialog. The text therefore says the selected values are requested for that later slot and that Device default is slot dependent. Switching the selected token or algorithm resets the values. A disabled **Remember as default** box no longer changes the saved software-key default after switching to a token.

The backend template change is in P3b.1. Device defaults omit both vendor attributes; explicit choices add only the requested one-byte attributes to the private-key template. An unsupported request fails before generation, and a provider rejection is reported without a fallback retry.

## Verification

The synthetic GUI test covers provider and firmware gates, exact visible choices, defaults, switching, no session/login/generation while the dialog is open, and the disabled remembered-default box. Its targeted run passed 1/1. The standalone Windows build passed 12/12 CTest targets (eleven console and one GUI). A detached combined checkout at `75107861` passed 16/16 CTest targets (fifteen console and one GUI), including context authentication, generation policy and issuance; it is test evidence, not a submission branch. P3b.1 already tests template values and no fallback; P1b.1 tests occupied fixed IDs. No physical-token or effective-policy verification is claimed for this GUI change, and no policy readback is shown.

## Dependencies and review notes

The GUI diff is local commit `0378a63a` over P3b.1 template transport, integrated P1b.1 occupied-slot protection (`02ac3e41`) and a separate [P3a.1 correction](P3a.1.md) for per-operation authentication during decryption (`2c5419d5` in this stack). P3a covers signing. PIN Always should not be exposed for RSA keys until the decryption path is handled, because the dialog does not know how the key will later be used. Review the GUI change as a small upstream diff after its prerequisites are integrated.

The controls reflect a requested policy, not a verified effective hardware state. A future provider-reported readback or physical-token check should label that evidence separately. This branch has not been published or submitted upstream.
