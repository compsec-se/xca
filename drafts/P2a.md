# Clarify YKCS11 management credential prompt

## Summary

When a positively identified YKCS11 PIV module requests SO authorization for object modification, the dialog now asks for the PIV Management Key in hexadecimal form. It explains the PIN-protected Management Key case, explicitly rules out the PUK, and says to leave hexadecimal conversion unchecked. The previous “SO PIN (PUK)” wording could lead users to enter the wrong credential.

This changes guidance only. The supplied bytes, PKCS#11 login role, retry behavior, and protected authentication path are unchanged. Other PKCS#11 providers, including YubiHSM, retain the generic prompt. Direct user and SO login prompts retain their wording.

## Verification

Twenty targeted PKCS#11 mock outcomes passed, including other providers, missing or failed provider metadata, direct logins, cancellation, invalid input, PIN-protected mode, unchanged credential bytes, and no secret in captured Qt output. The standalone build passed 9 CTest targets, including the GUI suite. An integrated local checkout passed 14 targets. No physical device was accessed for this change.

## Dependency and submission notes

[Fork commit `c8e5c639`](https://github.com/compsec-se/xca/commit/c8e5c639fb636d3990091ff543891c7ce5bbfcc7) has direct parent P1a `0f6fecb7df44f4a5f6215f573f9e5e701f328b4c` ([upstream #756](https://github.com/chris2511/xca/pull/756)). This draft has not been submitted. Before a PR, reconcile the P1a base with current upstream, review the final English text for translation, and run a controlled real-token prompt check. Keep credentials, raw device logs and identifying lab details out of the PR.
