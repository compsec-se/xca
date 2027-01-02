# Verification notes

[Review queue](README.md) · [Local-only branches](LOCAL-WORK.md) · [D1](drafts/D1.md) · [P1b.1](drafts/P1b.1.md) · [P1b.2](drafts/P1b.2.md) · [D2.1](drafts/D2.1.md) · [D2.2](drafts/D2.2.md) · [P4](drafts/P4.md) · [P2a](drafts/P2a.md)

## January verification

On 2 January 2027 the Windows Release builds below passed their complete CTest selections, including the GUI suite. The P6 build headers initially referred to older revisions. Both checkouts were reconfigured and rebuilt before rerunning the tests. The other five builds already recorded their exact source commits. Each source checkout was clean, and every expected CTest entry ran without failures or skips. These are seven overlapping suites.

| Entry | Revision | Local CTest | Scope |
| --- | --- | ---: | --- |
| Mock759 | `0324ba82` | 8/8 | Shared in-process provider, ten upstream token rows also registered in the console selection |
| P3b.2 | `0378a63a` | 12/12 | Generation policy UI, policy templates and context authentication |
| P5b | `815990cc` | 8/8 | Original fixed-ID preview, status and refresh |
| P6a | `1840ccff` | 8/8 | Certificate and stored token-key reference comparison |
| P6b | `11daf90d` | 8/8 | Duplicate recheck after login |
| H2-H3 | `72528b05` | 8/8 | Authenticated lookup, private key selection and the H2.1 replay |
| Combined760 | `eb740799` | 19/19 | Eighteen console entries and one GUI suite with the revised selector and combined HSM, PIV, CLI and issuance work |

The earlier detailed comparison on the same Combined760 revision counted 537 functional Qt cases, excluding setup, cleanup and duplicate execution of the console subset. This retained all 530 cases from the #759 integration and added seven selector cases. The HSM mock covers 81 signing cases and 19 generation cases. These counts describe test functions and data rows. They do not measure line coverage.

### Fork jobs

| Run | Windows Qt 5 | Ubuntu Qt 5 | Ubuntu Qt 6 | macOS Qt 6 |
| --- | --- | --- | --- | --- |
| [Mock759](https://github.com/compsec-se/xca/actions/runs/53171697666) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171697666/job/164655104689) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171697666/job/164655104754) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171697666/job/164655104745) | [Cancelled before start](https://github.com/compsec-se/xca/actions/runs/53171697666/job/164655104465) |
| [P3b.2](https://github.com/compsec-se/xca/actions/runs/53171697542) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171697542/job/164655104015) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171697542/job/164655104571) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171697542/job/164655104317) | [Cancelled before start](https://github.com/compsec-se/xca/actions/runs/53171697542/job/164655104312) |
| [P5b](https://github.com/compsec-se/xca/actions/runs/53171696993) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171696993/job/164655102955) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171696993/job/164655102664) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171696993/job/164655103063) | [Cancelled before start](https://github.com/compsec-se/xca/actions/runs/53171696993/job/164655102966) |
| [P6a](https://github.com/compsec-se/xca/actions/runs/53171697652) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171697652/job/164655104906) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171697652/job/164655104845) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171697652/job/164655104486) | [Cancelled before start](https://github.com/compsec-se/xca/actions/runs/53171697652/job/164655104814) |
| [P6b](https://github.com/compsec-se/xca/actions/runs/53171611229) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171611229/job/164654835969) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171611229/job/164654835930) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171611229/job/164654836027) | [Cancelled before start](https://github.com/compsec-se/xca/actions/runs/53171611229/job/164654835652) |
| [H2-H3](https://github.com/compsec-se/xca/actions/runs/53171697053) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171697053/job/164655102888) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171697053/job/164655102900) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171697053/job/164655102648) | [Cancelled before start](https://github.com/compsec-se/xca/actions/runs/53171697053/job/164655102896) |
| [Combined760](https://github.com/compsec-se/xca/actions/runs/53171611374) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171611374/job/164654836499) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171611374/job/164654836552) | [Passed](https://github.com/compsec-se/xca/actions/runs/53171611374/job/164654836476) | [Cancelled before start](https://github.com/compsec-se/xca/actions/runs/53171611374/job/164654836162) |

All 21 Windows and Ubuntu jobs passed, including their Test steps. GitHub reported that none of the seven macOS jobs obtained a hosted runner after repeated attempts. Each of those jobs was cancelled with zero steps executed. GitHub marked all seven workflows as failed. macOS remains unverified for these revisions.

GitHub had paused workflows on the fork when Mock759, P3b.2, P5b, P6a and H2-H3 were first pushed. After reactivation, temporary CI branches triggered the unchanged CMake workflow on those exact commits. P6b and Combined760 triggered directly. The five temporary refs were removed after all runs finished and their commits were confirmed on the persistent branches. The [registry](queue.json) records the source branch, commit and run, including the triggering branch where it differed. GitHub selects the console label. The complete GUI tests, including the P3b.2 dialog, ran locally.

### Earlier read-only hardware checks

Prior to this publication, a lab YubiKey with firmware 5.7.4 and YKCS11 2.7.3 was used to check P5b and the combined selector after #760. In the combined build, PIV slot `82` (ID `05`) showed a public RSA key and certificates. Slot `83` (ID `06`) showed no visible keys or certificates. Refresh preserved the correct details, switching slots cleared stale information and Cancel returned to the empty list without a login prompt. The RSA-3072 public key and certificate were unchanged. Selection of the device defaults and RSA-3072 did not exercise policy generation or readback. The publication checks used no hardware.

## Local builds

Windows x64, MinGW Release, Qt 5.15.2 and SQLite. The console suite includes `test_token`. QtTest counts include setup and teardown. Each repeat ran the token target in a fresh process. The separate GUI suite ran offscreen.

| Tested commit | Console | GUI | Token entries | Repeat runs |
| --- | ---: | ---: | ---: | ---: |
| D1 `4ce5552f` | 7/7 | 1/1 | 28/28 | 5/5 |
| P1b.1 `8ea40553` | 7/7 | 1/1 | 44/44 | 5/5 |
| P1b.2 `2e0334ac` | 7/7 | 1/1 | 60/60 | 5/5 |
| D2.1 `be62599e` | 7/7 | 1/1 | 48/48 | 5/5 |
| D2.2 `5d1d056c` | 7/7 | 1/1 | 112/112 | 5/5 |

An isolated build of D1 combined with both P1b changes passed all 76 token entries. The P1b.1 build with the reviewed previews of #756 and #718 also passed both CTest suites and all 44 token entries. P1b.2 conflicts with that version of #718. No P1b.2 run with #718 is claimed.

The [fork workflow](https://github.com/compsec-se/xca/blob/4ce5552f2379ef143cae663223bb66b29dcfba0d/.github/workflows/cmake.yaml) runs the console suite. Use the individual [run links](README.md#changes) for CI outcomes. P1a's fork run used the same commit on a temporary branch. The [original upstream run](https://github.com/chris2511/xca/actions/runs/50607805484) reported `action_required` at the initial review. [PR #756](https://github.com/chris2511/xca/pull/756) subsequently merged on 1 January 2027.

## P4 and P2a

| Published change | Local Windows results | Fork workflow |
| --- | --- | --- |
| P4 `21eec90a` | 7/7 standalone and 14/14 integrated CTest targets. The GUI test selected RSA 3072 and retained manual size entry. | [3/4 passed](https://github.com/compsec-se/xca/actions/runs/51571305219) |
| P2a `c8e5c639` | 20/20 targeted mock outcomes, 9/9 standalone CTest targets and 14/14 on an integrated checkout. | [3/4 passed](https://github.com/compsec-se/xca/actions/runs/51571305163) |

The workflow runs the console suite. P2a's management prompt test belongs to that suite. P4's focused GUI test ran locally. Later hardware checks selected 3072 in the combined dialog. Generating a key with this preset and testing the two P2a management modes remain pending.

| Platform | Qt | P4 | P2a |
| --- | --- | --- | --- |
| Ubuntu | 5.15.2 | [Passed](https://github.com/compsec-se/xca/actions/runs/51571305219/job/159390427240) | [Passed](https://github.com/compsec-se/xca/actions/runs/51571305163/job/159390427499) |
| Ubuntu | 6.10.1 | [Passed](https://github.com/compsec-se/xca/actions/runs/51571305219/job/159390427654) | [Passed](https://github.com/compsec-se/xca/actions/runs/51571305163/job/159390427458) |
| Windows | 5.15.2 | [Passed](https://github.com/compsec-se/xca/actions/runs/51571305219/job/159390427587) | [Passed](https://github.com/compsec-se/xca/actions/runs/51571305163/job/159390427010) |
| macOS | 6.10.1 | [Cancelled](https://github.com/compsec-se/xca/actions/runs/51571305219/job/159400714269) | [Cancelled](https://github.com/compsec-se/xca/actions/runs/51571305163/job/159400730859) |

GitHub cancelled the first macOS jobs on [P4](https://github.com/compsec-se/xca/actions/runs/51571305219/job/159390427492) and [P2a](https://github.com/compsec-se/xca/actions/runs/51571305163/job/159390427487) before any build or test step. The annotations reported insufficient hosted macOS ARM64 capacity. Only those jobs were retried, on the same commits. All six Ubuntu and Windows jobs and their Test steps passed. Neither macOS retry reached a runner. Both workflows ended in failure and macOS remains unverified.

## New fork runs

The thirteen branch tips added to the [published queue](README.md#changes) each triggered a pinned CMake workflow on 30 December 2026. **This is a snapshot checked through 17:34 UTC, not a claim that all runs passed.** The pinned GitHub run and commit for each branch are in the queue.

| Change | Overall run at snapshot | Checked job evidence |
| --- | --- | --- |
| P3a | Completed: failure | Windows and both Ubuntu jobs passed; macOS cancelled before runner |
| P3a.1 | Completed: failure | Windows and both Ubuntu jobs passed; macOS cancelled before runner |
| P3b.1 | Completed: failure | Windows and both Ubuntu jobs passed; macOS cancelled before runner |
| P5a | Completed: failure | Windows and both Ubuntu jobs passed; macOS cancelled before runner |
| C1 | Completed: failure | Windows and both Ubuntu jobs passed; macOS cancelled before runner |
| C2 | Completed: failure | Windows and both Ubuntu jobs passed; macOS cancelled before runner |
| C3.1 | Completed: failure | Windows and both Ubuntu Test steps failed; macOS cancelled before runner |
| C3.3 | Completed: failure | Windows and both Ubuntu jobs passed; macOS cancelled before runner |
| C4 | Completed: failure | Windows and both Ubuntu jobs passed; macOS cancelled before runner |
| S1 | Completed: failure | Windows and both Ubuntu jobs passed; macOS cancelled before runner |
| S2a | Completed: failure | Windows and both Ubuntu jobs passed; macOS cancelled before runner |
| S2b | Completed: failure | Windows and both Ubuntu jobs passed; macOS cancelled before runner |
| S2c | Completed: failure | Windows and both Ubuntu jobs passed; macOS cancelled before runner |

Twelve runs passed Windows Qt 5.15.2 and both Ubuntu jobs. Their overall `failure` came from the macOS Qt 6.10.1 jobs, cancelled before a runner or test step; GitHub reported unavailable hosted macOS ARM64 capacity. macOS remains unverified. C3.1 is an intermediate branch whose local status suite intentionally retained 27 failing cases for later CLI corrections. Do not treat C3.1 as a passing standalone PR candidate or change its test expectations to make the workflow green.

### Follow-up on C3.1 and P3a.1

After access to the detailed job logs was restored, the [C3.1 run](https://github.com/compsec-se/xca/actions/runs/52715156343) showed 10/11 passing CTest targets on [Windows Qt 5](https://github.com/compsec-se/xca/actions/runs/52715156343/job/163146821608), [Ubuntu Qt 5](https://github.com/compsec-se/xca/actions/runs/52715156343/job/163146821559) and [Ubuntu Qt 6](https://github.com/compsec-se/xca/actions/runs/52715156343/job/163146821696). Only `test_cli_status` failed on each platform. Both Ubuntu logs recorded 13 passing and 27 failing QtTest cases; the names of all 27 failures matched the local intermediate C3.1 baseline exactly. The Windows log identified the failing CTest target but did not list individual QtTest cases. This confirms the Ubuntu failures as the recorded intermediate baseline, without making the same case-level claim for Windows.

The [P3a.1 run](https://github.com/compsec-se/xca/actions/runs/52715154580) was retried once on the same commit. In attempt 2, [Windows Qt 5](https://github.com/compsec-se/xca/actions/runs/52715154580/job/163179976412), [Ubuntu Qt 5](https://github.com/compsec-se/xca/actions/runs/52715154580/job/163179975105) and [Ubuntu Qt 6](https://github.com/compsec-se/xca/actions/runs/52715154580/job/163179973857) passed again. The [macOS Qt 6 job](https://github.com/compsec-se/xca/actions/runs/52715154580/job/163179971543) was again cancelled before reaching a runner. The overall run remains failed and macOS remains unverified; no further rerun was requested.

## Additional local verification

The results below came from separate Windows x64 checkouts using synthetic inputs and disposable databases. See [January verification](#january-verification) for the later P3b.2, P5b and HSM integration checks.

| Work | Local result |
| --- | --- |
| C1 and C2 | Frozen PKCS#11 mock cases passed 18/18 and 31/31 respectively. |
| Final C1–C3 stack | All 38 CLI failure-reporting cases and the local GUI/console suite passed. The review still found separate debug-argument redaction and failed-import status work. |
| C4 | Standalone: 13/13 CTest targets and 57/57 Qt issuance outcomes. Integrated checkout: 14/14 CTest targets. Synthetic CLI checks on the integrated executable: PostgreSQL 4/4 and MariaDB via ODBC 3/3. Each injected failure left no partial certificate or CSR update and an explicit retry succeeded. The MariaDB checks confirmed InnoDB for all XCA base tables; only PostgreSQL exercised a deferred commit fault. |
| P3a | 11/11 standalone and 15/15 integrated CTest targets, including the PKCS#11 context-authentication mock, issuance tests and GUI suite. The mock also signs through OpenSSL's token-key callback. No physical-token or complete GUI/CLI signing run. |
| P3b.1 | Targeted generation-policy mock passed 1/1; full standalone CTest passed 12/12 targets (11 console and one GUI). A detached combined checkout at `35a4c93d` passed 16/16 targets (15 console and one GUI), including context authentication, generation policy and issuance. The mock checks omitted defaults, one-byte private-template values, provider and firmware checks, and errors without a silent retry. No GUI policy controls, readback, complete GUI/CLI flow, or physical-token run. |
| P3a.1 | Standalone Windows build passed 11/11 CTest targets (ten console and one GUI) at `90dfbc89`. The mock covers consecutive decryptions, OpenSSL's RSA private-decrypt callback, ordinary and missing attributes, cancellation, rejected authentication, malformed attributes, the protected path and database-password isolation. No physical-token or complete GUI/CLI flow. |
| P3b.2 | Targeted synthetic GUI test passed 1/1; full standalone CTest passed 12/12 targets (eleven console and one GUI) at `0378a63a`. The dialog test checks provider and firmware gates, defaults, switching and no session/login/generation while open. Detached combined checkout at `75107861` passed 16/16 targets (fifteen console and one GUI), including context authentication, generation policy and issuance. Effective policy was only simulated. |
| H2 and H3 | The 68 frozen HSM mock cases and their call traces passed on H3 and the detached combined build. Local console and GUI CTest targets passed. The model also exercised synthetic certificate issuance and CRL signing. No physical HSM result is claimed. |
| H2.1 | Local topic `608f96ce` passed 7/7 predecessor CTest targets and four new placeholder-serial cases. H3 replay `72528b05` passed 8/8 CTest, the original 68 HSM cases with unchanged traces, four new serial cases, and 94/94 extra probes. Its model retained the same 44 known failures with no regressions. The earlier integration `35bad1c0` passed 17/17 CTest including GUI, 94/94 probes and 78/78 model outcomes. The detailed report and replay script remain local to the development workspace. No physical device was used in that check. |

The cross-database checks do not establish crash recovery, power-loss behavior, concurrent issuance or physical-token signing. No raw database, key, credential or device log is included in this branch.

## D1 regression evidence

The [D1 tests](https://github.com/compsec-se/xca/blob/4ce5552f2379ef143cae663223bb66b29dcfba0d/test/test_token.cpp#L220) drive the token manager through its deletion button and record the PKCS#11 calls made to a mock provider.

Using the final test file on the #756 merge preview (`a049f8ba`) reproduced **seven failures**. Declining confirmation, cancelling login and finding no matches each dropped a row for both keys and certificates. A mixed selection also lost the declined item. With D1, all seven regressions passed. The other cases check successful operations, login and search errors, and failure on the first or second destruction call.

The [dialog](https://github.com/compsec-se/xca/blob/4ce5552f2379ef143cae663223bb66b29dcfba0d/widgets/ImportMulti.cpp#L210) removes the row only if at least one match was found and all requested calls succeeded. A provider can expose just one key class. A later error can leave earlier changes on the device. Retaining a row neither rolls back changes nor refreshes the inventory.

### Manual check with a physical token

YubiKey 5, firmware 5.7.4, YKCS11 2.7.3. The lab database contained an existing RSA-3072 token reference for PIV slot `82` (Retired Key 1, `CKA_ID 05`). The token manager showed three certificate entries and two key entries.

| Observation | Result |
| --- | --- |
| Declined key deletion | The key stayed visible. All five rows remained. |
| Declined certificate deletion | The certificate and key stayed visible. All five rows remained. |
| Operator cancelled the key's SO login | The list still contained the same five entries. |
| Signed a fresh PKCS#10 request after cancellation | OpenSSL and .NET verified the RSA/SHA-256 signature. The public key matched the one read from slot 82. |
| Compared device readings before and after the session | Public key, slot metadata and certificate object matched. The lab copy contained the original and new requests, one token reference and zero software private keys. |

This was a cancellation test. No SO credential was supplied and no hardware deletion was performed. **An already authorized session can proceed without a login prompt.** The mock is the appropriate way to repeat destructive paths, including partial failure. Certificate login cancellation was tested with the mock only. No hardware call trace was collected.

## Token deletion confirmations

### Fork CI

The [CMake workflow](https://github.com/compsec-se/xca/blob/5d1d056c5e99046f5945ba657182cf0dcaa4cb13/.github/workflows/cmake.yaml) runs the console suite, including the PKCS#11 mock. Each link below points to the job that ran the Test step. The standalone GUI suite and the hardware checks ran locally.

| Platform | Qt | [D2.1](https://github.com/compsec-se/xca/actions/runs/50677789884) | [D2.2](https://github.com/compsec-se/xca/actions/runs/50677795186) |
| --- | --- | --- | --- |
| Ubuntu | 5.15.2 | [Passed](https://github.com/compsec-se/xca/actions/runs/50677789884/job/156376268250) | [Passed](https://github.com/compsec-se/xca/actions/runs/50677795186/job/156376285091) |
| Ubuntu | 6.10.1 | [Passed](https://github.com/compsec-se/xca/actions/runs/50677789884/job/156376267971) | [Passed](https://github.com/compsec-se/xca/actions/runs/50677795186/job/156376285175) |
| macOS | 6.10.1 | [Passed](https://github.com/compsec-se/xca/actions/runs/50677789884/job/156376268310) | [Passed](https://github.com/compsec-se/xca/actions/runs/50677795186/job/156376285309) |
| Windows | 5.15.2 | [Passed on rerun](https://github.com/compsec-se/xca/actions/runs/50677789884/job/156381330868) | [Passed](https://github.com/compsec-se/xca/actions/runs/50677795186/job/156376285266) |

The [first D2.1 Windows attempt](https://github.com/compsec-se/xca/actions/runs/50677789884/job/156376268251) built successfully. CTest reported a segmentation fault in `test_token` after 0.03 seconds. The other six console targets passed. The log contained no failing Qt Test case or stack trace.

Only the failed Windows job was rerun, with runner diagnostics enabled. All seven targets passed on the same commit, with `test_token` completing in 5.36 seconds. Both attempts used the same Windows runner image version, GNU 16.2.0 and OpenSSL 4.1.1. All seven console targets also passed locally, followed by 20 consecutive successful runs of `test_token` in fresh processes. The cause of the initial crash remains undetermined.

### D2.1 · Default to No

Before the fix, pressing Return in an already authorized mock session triggered two destruction calls for a key pair and one for a certificate. The [dialog tests](https://github.com/compsec-se/xca/blob/be62599e75838e54a3334f7b79f0072d3f5ecd34/test/test_token.cpp#L242) cover focus, the default button, Return, keypad Enter, Escape, window close and deliberate approval. Two additional mixed selections exercise both answer orders. Only Yes authorizes the GUI operation. A separate request to remove a database record can still proceed when token deletion is declined.

On Windows the token suite uses the Windows platform plugin and hides the message boxes. Qt 5.15.2 crashed while displaying a message box with the offscreen plugin on that platform. The token suite uses the offscreen plugin on Linux and macOS.

### D2.2 · Identify the operation, entry and token

The [16 prompt cases](https://github.com/compsec-se/xca/blob/5d1d056c5e99046f5945ba657182cf0dcaa4cb13/test/test_token.cpp#L557) tested keys and certificates with missing fields, similar labels, embedded and distinct serial numbers, multibyte IDs and special characters. The combined test count includes the P1b work. Applying the single D2.2 patch after merging the prerequisites in reverse order reproduced the tested source tree. Both CTest suites and all 112 token entries passed on that independent build.

Supplemental local tests used an already authorized user session on a generic mock provider. It returned two matches per class in separate batches. Initial Return requested no destruction. Explicit Yes requested all four key objects in private-before-public order or both certificate copies. These supplemental cases are outside the published test counts.

### Hardware checks for both revisions

The token manager showed five entries on a YubiKey 5 with firmware 5.7.4 and YKCS11 2.7.3. The selected key and certificate belonged to Retired Key 1 in PIV slot `82`. Both revisions showed **No** as the initial default for each question. On D2.2 the token serial appeared once per prompt. The key prompt displayed `CKA_ID 05` and the certificate prompt omitted the key ID.

Each check explicitly clicked No. The five rows remained visible, and the RSA-3072 public key, slot metadata and certificate object matched the pre-test readings. Keyboard actions and approval were exercised with the mock only. No signing or hardware deletion was attempted during these two sessions.

## Generation, copy and selection

- **P1a.** Cancellation was tested with the mock and in the GUI. Two YubiKey 5 form factors on firmware 5.7.4 were used for RSA-3072 generation and CSR verification. SoftHSM exercised automatic IDs.
- **P1b.1.** Selecting occupied slot 82 stopped generation before authentication. The measured device data stayed unchanged. The mock checked generation and copy decisions, including objects appearing after login and provider errors.
- **P1b.2.** The initial and cleared selections disabled OK. Cancellation left the test database empty. The occupied-slot warning showed both the PIV reference and the PKCS#11 ID. The mock covered duplicate labels, missing IDs and four- and 24-location lists.
- **Provider coverage.** SoftHSM 2.7 exercised automatic IDs, RSA-3072 generation and CSR verification for both P1b commits. Copy tests use a seeded mock key fixture. End-to-end hardware copy, intentional replacement and hardware deletion remain outside this evidence.

## P5 destination observation baseline

| Local build | CTest | Token outcomes |
| --- | --- | --- |
| [P5a](drafts/P5a.md) `0103fb6f` | 8/8 | 72/72 |
| [P5b](drafts/P5b.md) `815990cc` | 8/8 | 86/86 |
| Integrated `0ed461fc` | 16/16 | 138/138 |

All ten original failures pass in P5b and the integrated build. Both P5a and the original P5b have pinned fork runs. The integrated version retains the P3 policy check before opening a session. The Windows tests use a recording module for fixed IDs. A disposable SoftHSM 2.7 token also passed the automatic-ID path in P5b, including cancellation, RSA-3072 generation and a CSR verified with XCA and OpenSSL. The later lab observation is described [above](#earlier-read-only-hardware-checks).

### Original test-only results

The [P5 analysis](analysis/P5.md) describes the local test-only commit `b3ef3087` on P1b.2. The unmodified parent passed 8/8 CTest targets. With the new tests, 7/8 targets pass; `test_token` reports 60 passing and 10 failing Qt cases. Nine preview failures stop at the missing `keyStatus` field after zero session, login, generation and creation checks. Later search and display assertions did not run. One failure exposes missing `C_FindObjectsFinal` cleanup after a `C_FindObjects` error. The detached combined checkout at `44a5552c` passed 15/16 CTest targets; its QtTest XML records 112 passing and 10 failing cases. These original tests used no physical token and did not establish read-only behavior or the absence of random-generator calls.
