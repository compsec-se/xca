# XCA · PKCS#11 review queue

**Twenty-one code branches are published on the fork. Only P1a has an upstream PR.** This branch tracks work on [compsec-se/xca](https://github.com/compsec-se/xca) for [chris2511/xca](https://github.com/chris2511/xca). [Seven additional code branches](LOCAL-WORK.md) retain local-only refs, including H2.1. Keep this documentation branch separate from upstream submissions.

[Verification](VERIFICATION.md) · [Preparing a submission](SUBMISSION.md) · [Commit registry](queue.json) · [Check live status](Check-Queue.ps1)

## Changes

Fork refs and upstream [main at `830d3493`](https://github.com/chris2511/xca/commit/830d3493bf511a1af941009620e2217ec2c98917) were checked on 30 December 2026. Most topic branches retain the earlier `3a012485` base; S2c uses the newer main. Each commit link identifies the branch tip, which can include prerequisites. Inspect the individual commit and three-dot diff before a submission.

| Change | Status | Code branch | Commit | Fork CI |
| --- | --- | --- | --- | --- |
| **P1a** · Stop generation and copy on cancellation | [Upstream #756](https://github.com/chris2511/xca/pull/756) | [fix/token-key-cancellation](https://github.com/compsec-se/xca/tree/fix/token-key-cancellation) | [`0f6fecb7`](https://github.com/compsec-se/xca/commit/0f6fecb7df44f4a5f6215f573f9e5e701f328b4c) | [Run](https://github.com/compsec-se/xca/actions/runs/50598861131) |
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

This table and [queue.json](queue.json) contain **published fork branches only**. The thirteen new run links were pinned when the branches were published; [verification notes](VERIFICATION.md#new-fork-runs) distinguish observed test results from queued jobs and runner cancellations. [Local work](LOCAL-WORK.md) records the remaining candidates and local test results.

## Original P1, D and P4 dependency paths

```text
main
 ├── P4
 └── P1a  #756
      ├── P2a
      ├── D1 ───── D2.1 ──┐
      └── P1b.1 ── P1b.2 ─┴── D2.2
```

- **P4** applies directly to the reviewed upstream main. Rerun the local GUI test when preparing a submission because the fork workflow filters for console tests.
- **P2a** uses P1a's mock module. Check the integration of #756 before preparing the prompt change on current upstream.
- **D1** uses the mock module and test target introduced by P1a. Its production changes also apply to the reviewed upstream base. It can proceed independently of P1b.1 and P1b.2 once the test infrastructure is available.
- **P1b.1** builds on cancellation handling in P1a. A visible conflict blocks intentional reuse too. Keep this compatibility change prominent in review.
- **P1b.2** uses the conflict checks from P1b.1. [Upstream #718](https://github.com/chris2511/xca/pull/718) changes the same selector. If it lands first, reconcile the presentation and retest how the selection maps to a binary ID.
- **D2.1** builds on D1. The default button change can proceed independently of the selector and #718.
- **D2.2** uses D2.1’s confirmation handler and P1b.2’s token display formatter. Its [integration parent](https://github.com/compsec-se/xca/commit/ab8c47c296bc4d7c87caabf9e91d5f114aaeea82) contains both branches. The [submission guide](SUBMISSION.md#expected-review-size) explains how to isolate the wording change.
- **Open questions** include intentional reuse of occupied IDs (P1b.3) and how to report a successful provider call when physical key removal cannot be confirmed.

## Newly published dependency paths

- **C1 → C2 → C3.1 → C3.2 → C3.4 → C3.3 → C4** is the CLI and issuance development stack. C3.2 and C3.4 have no separate fork refs; their commits are reachable through C3.3 and C4. C4 also includes its test-only regression base. Extract each reviewable change rather than submitting a stacked branch tip.
- **C1 → P3a → P3a.1** covers context authentication for signing and decryption. **P3b.1** branches from P3a and carries YKCS11 generation policy attributes. The separate P3b.2 GUI branch remains local.
- **P1b.2 → P5 search cleanup → P5a** provides read-only destination observation. The separate P5b GUI branch remains local. Recheck selector overlap with [#718](https://github.com/chris2511/xca/pull/718) before any upstream submission.
- **S1** stands on the old upstream base. **S2a** includes an equivalent C3 certificate-signing prerequisite, **S2b** includes an equivalent C3.1 CRL prerequisite, and **S2c** includes an equivalent S1 prerequisite on the newer upstream main. These are separate topic branches, not one linear stack. [Local review](LOCAL-WORK.md) tracks H2, H3 and H2.1; none has a fork ref.

## Key destination preview

These are offscreen captures from the P1b.2 mock, with a synthetic token label. In this example, YKCS11 maps YubiKey PIV slot `82` to the one-byte PKCS#11 ID `05`. Other providers may use different IDs.

| Before selection | After selection |
| --- | --- |
| ![No slot selected and OK disabled](images/slot-initial.png) | ![Retired Key 1 selected, showing CKA_ID 05](images/slot-selected.png) |

## Keeping the queue current

Run [Check-Queue.ps1](Check-Queue.ps1) from this branch in PowerShell 7.2 or newer. It reads public GitHub data on demand. See the [submission guide](SUBMISSION.md) for what to recheck when a branch changes. Keep each draft associated with its tested commit until a replacement has been reviewed.
