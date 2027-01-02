# XCA · PKCS#11 review queue

**2 January 2027** · [Upstream main at `cddad543`](https://github.com/chris2511/xca/commit/cddad543cc656cc541d9b37bbc9f91b62eb2592f) and [fork main](https://github.com/compsec-se/xca/tree/main) matched at review. P1a [#756](https://github.com/chris2511/xca/pull/756) merged on 1 January. It is the only change submitted from this queue.

[Verification](VERIFICATION.md) · [Local work and next steps](LOCAL-WORK.md) · [Submission guide](SUBMISSION.md) · [Commit registry](queue.json) · [Live check](Check-Queue.ps1)

The fork tracks **25 feature and fix branches, one test branch and two CI integrations**. The [16 drafts](drafts) are working notes. A branch can include prerequisites from other changes. The integration builds are for testing only.

## Changes since the previous review

- [#759](https://github.com/chris2511/xca/pull/759) revised the cancellation tests after P1a merged. **Mock759** shares the in-process provider and runs the ten upstream token cases in the console selection. The separate CLI test module still serves child processes.
- [#718](https://github.com/chris2511/xca/pull/718) closed without merging. [#760](https://github.com/chris2511/xca/pull/760) added a public-key overview. Preserve the independent P1b.1 write checks. Rework P1b.2 and P5b as a single update to the current selector. See the [P5 comparison](analysis/P5.md).
- **P3b.2, P5b, P6a and P6b** retain their original development history for comparison. **H2-H3** includes the H2.1 replay. **Combined760** adds the latest selector work to the combined suite, including H1, H4a and H5.

## Changes

Each row identifies a published branch and an exact revision. The CI links open the corresponding CMake run. [Verification notes](VERIFICATION.md) distinguish test failures, missing runners and local GUI evidence.

| Change | Status | Code branch | Commit | Fork CI |
| --- | --- | --- | --- | --- |
| **P1a** · Stop generation and copy on cancellation | [Merged #756](https://github.com/chris2511/xca/pull/756) | [fix/token-key-cancellation](https://github.com/compsec-se/xca/tree/fix/token-key-cancellation) | [`0f6fecb7`](https://github.com/compsec-se/xca/commit/0f6fecb7df44f4a5f6215f573f9e5e701f328b4c) | [Passed](https://github.com/compsec-se/xca/actions/runs/50598861131) |
| **D1** · Keep rows after cancelled deletion | [Draft](drafts/D1.md) | [fix/keep-token-rows-on-cancel](https://github.com/compsec-se/xca/tree/fix/keep-token-rows-on-cancel) | [`4ce5552f`](https://github.com/compsec-se/xca/commit/4ce5552f2379ef143cae663223bb66b29dcfba0d) | [4/4 passed](https://github.com/compsec-se/xca/actions/runs/50651474799) |
| **P1b.1** · Check for objects at fixed key IDs | [Draft](drafts/P1b.1.md) | [fix/check-fixed-key-ids](https://github.com/compsec-se/xca/tree/fix/check-fixed-key-ids) | [`8ea40553`](https://github.com/compsec-se/xca/commit/8ea40553419a5b7def3dd7652ab78a66a73b1e26) | [4/4 passed](https://github.com/compsec-se/xca/actions/runs/50651474753) |
| **P1b.2** · Show the token and key ID in the selector | [Draft](drafts/P1b.2.md) | [feat/show-token-and-key-id](https://github.com/compsec-se/xca/tree/feat/show-token-and-key-id) | [`2e0334ac`](https://github.com/compsec-se/xca/commit/2e0334ac3e6cc82ddb739af53a8c9e5a0f9b4a42) | [4/4 passed](https://github.com/compsec-se/xca/actions/runs/50651474878) |
| **D2.1** · Default to No for token deletion | [Draft](drafts/D2.1.md) | [fix/default-no-token-deletion](https://github.com/compsec-se/xca/tree/fix/default-no-token-deletion) | [`be62599e`](https://github.com/compsec-se/xca/commit/be62599e75838e54a3334f7b79f0072d3f5ecd34) | [4/4 passed after Windows rerun](https://github.com/compsec-se/xca/actions/runs/50677789884) |
| **D2.2** · Clarify key and certificate deletion prompts | [Draft](drafts/D2.2.md) | [fix/clarify-token-deletion](https://github.com/compsec-se/xca/tree/fix/clarify-token-deletion) | [`5d1d056c`](https://github.com/compsec-se/xca/commit/5d1d056c5e99046f5945ba657182cf0dcaa4cb13) | [4/4 passed](https://github.com/compsec-se/xca/actions/runs/50677795186) |
| **P4** · Offer RSA 3072 in the new key dialog | [Draft](drafts/P4.md) | [feat/offer-rsa3072-key-size](https://github.com/compsec-se/xca/tree/feat/offer-rsa3072-key-size) | [`21eec90a`](https://github.com/compsec-se/xca/commit/21eec90a8e061982c01173aef4572b501a3ff33c) | [3/4 passed](https://github.com/compsec-se/xca/actions/runs/51571305219) |
| **P2a** · Clarify the YKCS11 management prompt | [Draft](drafts/P2a.md) | [fix/clarify-piv-management-login](https://github.com/compsec-se/xca/tree/fix/clarify-piv-management-login) | [`c8e5c639`](https://github.com/compsec-se/xca/commit/c8e5c639fb636d3990091ff543891c7ce5bbfcc7) | [3/4 passed](https://github.com/compsec-se/xca/actions/runs/51571305163) |
| **C1** · Scope the database password to database operations | Not submitted | [fix/scope-database-password](https://github.com/compsec-se/xca/tree/fix/scope-database-password) | [`7fe6f565`](https://github.com/compsec-se/xca/commit/7fe6f5652135818cf332ec857f255c0273928fff) | [Run](https://github.com/compsec-se/xca/actions/runs/52715154748) |
| **C2** · Stop automatic console token discovery retries | Not submitted | [fix/stop-console-token-retries](https://github.com/compsec-se/xca/tree/fix/stop-console-token-retries) | [`60f23d15`](https://github.com/compsec-se/xca/commit/60f23d156d83fcb874cd8ba6a2856e75f5013d32) | [Run](https://github.com/compsec-se/xca/actions/runs/52715155552) |
| **C3.1** · Reject unsigned CRLs before state changes | Not submitted | [fix/reject-unsigned-crl](https://github.com/compsec-se/xca/tree/fix/reject-unsigned-crl) | [`26c0a86f`](https://github.com/compsec-se/xca/commit/26c0a86f9e3c06ee54d9678701440e409e3519f7) | [Run](https://github.com/compsec-se/xca/actions/runs/52715156343) |
| **C3.3** · Keep notices out of console PEM output | Not submitted | [fix/isolate-cli-pem-output](https://github.com/compsec-se/xca/tree/fix/isolate-cli-pem-output) | [`d608d628`](https://github.com/compsec-se/xca/commit/d608d628af0e8b1f14e3879b7b654407819e6f44) | [Run](https://github.com/compsec-se/xca/actions/runs/52715154599) |
| **C4** · Commit certificate and request state together | [Draft](drafts/C4.md) | [fix/commit-certificate-and-request](https://github.com/compsec-se/xca/tree/fix/commit-certificate-and-request) | [`501ba521`](https://github.com/compsec-se/xca/commit/501ba5219ba42b1f619a148d71d69b8579990de4) | [Run](https://github.com/compsec-se/xca/actions/runs/52715155481) |
| **P3a** · Authenticate each signature when required | [Draft](drafts/P3a.md) | [fix/pkcs11-always-authenticate](https://github.com/compsec-se/xca/tree/fix/pkcs11-always-authenticate) | [`6ea0781b`](https://github.com/compsec-se/xca/commit/6ea0781b777ccf456d34e216b5dbc47f0a4c13d8) | [Run](https://github.com/compsec-se/xca/actions/runs/52715154641) |
| **P3a.1** · Authenticate each decryption when required | [Draft](drafts/P3a.1.md) | [fix/pkcs11-decrypt-context-auth](https://github.com/compsec-se/xca/tree/fix/pkcs11-decrypt-context-auth) | [`90dfbc89`](https://github.com/compsec-se/xca/commit/90dfbc895ddde84dc16385e5f003eb20a9f63866) | [Run](https://github.com/compsec-se/xca/actions/runs/52715154580) |
| **P3b.1** · Carry YKCS11 generation policy attributes | [Draft](drafts/P3b.1.md) | [feat/ykcs11-generation-policy-templates](https://github.com/compsec-se/xca/tree/feat/ykcs11-generation-policy-templates) | [`bed76199`](https://github.com/compsec-se/xca/commit/bed76199ea0e20dbeaf779e5e454aae3b0eaa408) | [Run](https://github.com/compsec-se/xca/actions/runs/52715154118) |
| **P5a** · Observe a selected destination read-only | [Draft](drafts/P5a.md) | [feat/observe-pkcs11-destination](https://github.com/compsec-se/xca/tree/feat/observe-pkcs11-destination) | [`0103fb6f`](https://github.com/compsec-se/xca/commit/0103fb6f959430fc26e24220939da980dace4dd6) | [Run](https://github.com/compsec-se/xca/actions/runs/52715156308) |
| **S1** · Release the CSR signing key on errors | Not submitted | [fix/release-csr-signing-key](https://github.com/compsec-se/xca/tree/fix/release-csr-signing-key) | [`f32496e2`](https://github.com/compsec-se/xca/commit/f32496e239c424c385abe43695cd50174dea7cc3) | [Run](https://github.com/compsec-se/xca/actions/runs/52715154129) |
| **S2a** · Verify newly signed certificates | Not submitted | [fix/verify-issued-certificate](https://github.com/compsec-se/xca/tree/fix/verify-issued-certificate) | [`6b0a9748`](https://github.com/compsec-se/xca/commit/6b0a9748de5462f3f253a0f233edc00580b40c64) | [Run](https://github.com/compsec-se/xca/actions/runs/52715155510) |
| **S2b** · Verify newly signed CRLs | Not submitted | [fix/verify-signed-crl](https://github.com/compsec-se/xca/tree/fix/verify-signed-crl) | [`88467bdc`](https://github.com/compsec-se/xca/commit/88467bdca1eeaf0a515f4dc5450b352f2dc3d44a) | [Run](https://github.com/compsec-se/xca/actions/runs/52715154883) |
| **S2c** · Verify newly signed requests | Not submitted | [fix/verify-signed-csr](https://github.com/compsec-se/xca/tree/fix/verify-signed-csr) | [`0fd32716`](https://github.com/compsec-se/xca/commit/0fd3271655a282280146b149798e822f0478e8cb) | [Run](https://github.com/compsec-se/xca/actions/runs/52715155934) |
| **Mock759** · Share the mock and include upstream token cases in console CI | Test branch | [test/pkcs11-mock-759](https://github.com/compsec-se/xca/tree/test/pkcs11-mock-759) | [`0324ba82`](https://github.com/compsec-se/xca/commit/0324ba823ea42700fcf369d10016d5820ffcbe0e) | [Run](https://github.com/compsec-se/xca/actions/runs/53171697666) |
| **P3b.2** · Choose YKCS11 generation policies in the GUI | [Draft](drafts/P3b.2.md) | [feat/ykcs11-generation-policy-ui](https://github.com/compsec-se/xca/tree/feat/ykcs11-generation-policy-ui) | [`0378a63a`](https://github.com/compsec-se/xca/commit/0378a63a5060513b38fe2a9d5b3fcdf801c5a98c) | [Run](https://github.com/compsec-se/xca/actions/runs/53171697542) |
| **P5b** · Show destination status and refresh it before selection | [Draft](drafts/P5b.md) | [feat/show-pkcs11-destination-status](https://github.com/compsec-se/xca/tree/feat/show-pkcs11-destination-status) | [`815990cc`](https://github.com/compsec-se/xca/commit/815990cc6f4172932d53361b4bcb0d93a7c852b6) | [Run](https://github.com/compsec-se/xca/actions/runs/53171696993) |
| **P6a** · Match the certificate to the token key before storage | [Draft](drafts/P6a.md) | [fix/verify-token-certificate-key](https://github.com/compsec-se/xca/tree/fix/verify-token-certificate-key) | [`1840ccff`](https://github.com/compsec-se/xca/commit/1840ccfff54b845f086645598a1fc1b6c35c2008) | [Run](https://github.com/compsec-se/xca/actions/runs/53171697652) |
| **P6b** · Recheck certificate duplicates after login | [Draft](drafts/P6b.md) | [fix/recheck-certificate-after-login](https://github.com/compsec-se/xca/tree/fix/recheck-certificate-after-login) | [`11daf90d`](https://github.com/compsec-se/xca/commit/11daf90de19f07b620c0f0a6b298f121681a48a4) | [Run](https://github.com/compsec-se/xca/actions/runs/53171611229) |
| **H2-H3** · Exercise H2, H3 and the H2.1 serial check together | CI only | [integration/h21-h3](https://github.com/compsec-se/xca/tree/integration/h21-h3) | [`72528b05`](https://github.com/compsec-se/xca/commit/72528b0569e6d41c09af3dec1ca1173c8ff47cdf) | [Run](https://github.com/compsec-se/xca/actions/runs/53171697053) |
| **Combined760** · Run the combined suite on main through #760 | CI only | [ci/slot760-eb740799](https://github.com/compsec-se/xca/tree/ci/slot760-eb740799) | [`eb740799`](https://github.com/compsec-se/xca/commit/eb740799ba3543f34d4bbb0d70fe802b0219c1f3) | [Run](https://github.com/compsec-se/xca/actions/runs/53171611374) |

## Dependencies and review scope

- **P4** changes the size list independently. Its GUI case runs locally. **P2a** uses P1a's login mock, now adapted to [#759](https://github.com/chris2511/xca/pull/759) in the combined build.
- **D1 → D2.1 → D2.2** covers cancelled deletion, the default answer and clearer prompts. D2.2 also uses the P1b.2 display formatter. Its [integration parent](https://github.com/compsec-se/xca/commit/ab8c47c296bc4d7c87caabf9e91d5f114aaeea82) contains both lines of work.
- **P1b.1 → P1b.2 → P5a → P5b** covers write checks, explicit selection and read-only previews. A visible conflict also blocks intentional reuse. P6a and P6b follow this history, but certificate checks can be reviewed separately.
- **C1 → C2 → C3.1 → C3.2 → C3.4 → C3.3 → C4** covers console behavior and issuance. C3.2 and C3.4 are commits in C3.3 and C4 without separate fork branches. C3.1 has [known test failures](VERIFICATION.md#follow-up-on-c31-and-p3a1) on its own.
- **C1 → P3a → P3a.1** covers signing and decryption authentication. P3b.1 branches from P3a. P3b.2 adds the policy UI to a stack containing P3b.1 and replays of P1b.1 and P3a.1.
- **S1, S2a, S2b and S2c** are separate topics. S2a and S2b replay the relevant certificate and CRL prerequisites. S2c includes a replay of S1.
- **H2 → H3 → H2.1 replay** is the smallest fully passing signing stack in the local CTest results. [HSM review notes](LOCAL-WORK.md#hsm-development-history) map the individual revisions to the generation changes in Combined760.

## Key destination preview

These are offscreen captures from the P1b.2 mock, with a synthetic token label. In this example, YKCS11 maps YubiKey PIV slot `82` to the one-byte PKCS#11 ID `05`. Other providers may use different IDs.

| Before selection | After selection |
| --- | --- |
| ![No slot selected and OK disabled](images/slot-initial.png) | ![Retired Key 1 selected, showing CKA_ID 05](images/slot-selected.png) |

## Keeping the queue current

Run [Check-Queue.ps1](Check-Queue.ps1) from this branch in PowerShell 7.2 or newer. It reads public GitHub data on demand. See the [submission guide](SUBMISSION.md) for what to recheck when a branch changes. Keep each draft associated with its tested commit until a replacement has been reviewed.
