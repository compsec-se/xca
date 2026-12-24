# XCA · PKCS#11 review queue

**Eight code branches are published on the fork. Only P1a has an upstream PR.** This branch tracks work on [compsec-se/xca](https://github.com/compsec-se/xca) for [chris2511/xca](https://github.com/chris2511/xca). The [local candidates](LOCAL-WORK.md) remain unpublished. Keep this documentation branch separate from upstream submissions.

[Verification](VERIFICATION.md) · [Preparing a submission](SUBMISSION.md) · [Commit registry](queue.json) · [Check live status](Check-Queue.ps1)

## Changes

Snapshot of 24 December 2026 against [upstream main at `3a012485`](https://github.com/chris2511/xca/commit/3a012485bbbc583f17bf42ec3f8eec41c6a0a9d3). Each commit link shows the individual change, even where a branch includes prerequisites.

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

This table and [queue.json](queue.json) contain **published fork branches only**. [Local work](LOCAL-WORK.md) records the remaining candidates and local test results.

## What can move independently?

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

## Key destination preview

These are offscreen captures from the P1b.2 mock, with a synthetic token label. In this example, YKCS11 maps YubiKey PIV slot `82` to the one-byte PKCS#11 ID `05`. Other providers may use different IDs.

| Before selection | After selection |
| --- | --- |
| ![No slot selected and OK disabled](images/slot-initial.png) | ![Retired Key 1 selected, showing CKA_ID 05](images/slot-selected.png) |

## Keeping the queue current

Run [Check-Queue.ps1](Check-Queue.ps1) from this branch in PowerShell 7.2 or newer. It reads public GitHub data on demand. See the [submission guide](SUBMISSION.md) for what to recheck when a branch changes. Keep each draft associated with its tested commit until a replacement has been reviewed.
