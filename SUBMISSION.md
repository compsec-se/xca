# Preparing a single upstream change

[Review queue](README.md) · [Verification](VERIFICATION.md) · [Commit registry](queue.json)

Files under `drafts/` contain proposed PR text and review notes. Use the first heading as a starting title. Remove internal review notes and recheck all claims against the actual submission. The project owner decides when to submit. Keep the existing branches as the reviewed history.

## Check the live state

From the documentation branch, run the following in PowerShell 7.2 or newer. An optional `-Proxy` URI can be supplied for a local network.

```powershell
$status = ./Check-Queue.ps1
$status | ConvertTo-Json -Depth 6
```

The script reads public GitHub endpoints without credentials. It reports the current upstream main commit, branch changes, open PRs from the recorded branches, tracked prerequisites, the status of #759 and #760 and the fork runs pinned to each revision. GitHub rate limits apply. A missing branch or an API error needs investigation. The check is on demand and performs no pushes or submissions.

The registry records the direct Git parent in `parent`. The `dependsOn` field can be null, a change ID or a list of IDs. The checker returns each direct dependency without a tracked merged PR in `PendingPrerequisites`. Check for equivalent changes that may have landed under a different PR.

The registry tracks published branches, including the two entries marked `ciOnly`. Do not submit those integrations. `includedPrerequisites` identifies additional commits in the published history. `runBranch` records a different branch name when a temporary CI ref triggered the workflow at exactly the same commit. The live checker verifies the run ID, event, repository, branch and commit. It checks the persistent fork branch separately. Inspect individual jobs before interpreting an overall failure.

A pinned branch means its commit matches [queue.json](queue.json). Review the actual diff and any maintainer feedback before proceeding. A merged PR may have been squashed, rebased or revised. A closed PR may have been superseded.

## Expected review size

The estimates below describe historical diffs. Recalculate them on current main, which includes [#756](https://github.com/chris2511/xca/pull/756), [#759](https://github.com/chris2511/xca/pull/759) and [#760](https://github.com/chris2511/xca/pull/760).

| Candidate | Compared to main at `3a012485` | Intended parent | Individual scope |
| --- | --- | --- | --- |
| [D1](drafts/D1.md) | 2 commits, 11 files | P1a `0f6fecb7` | 1 commit, 8 files, +213/−18 |
| [P1b.1](drafts/P1b.1.md) | 2 commits, 8 files | P1a `0f6fecb7` | 1 commit, 5 files, +307/−40 |
| [P1b.2](drafts/P1b.2.md) | 3 commits, 9 files | P1b.1 `8ea40553` | 1 commit, 5 files, +232/−51 |
| [D2.1](drafts/D2.1.md) | 3 commits, 14 files | D1 `4ce5552f` | 1 commit, 7 files, +212/−34 |
| [D2.2](drafts/D2.2.md) | 7 commits, 17 files | D2.1 + P1b.2 `ab8c47c2` | 1 commit, 3 files, +127/−10 |
| [P4](drafts/P4.md) | 1 commit, 2 files | main `3a012485` | 1 commit, 2 files, +7/−1 |
| [P2a](drafts/P2a.md) | 2 commits, 8 files | P1a `0f6fecb7` | 1 commit, 4 files, +398/−4 |

Replay the D1 and P1b.1 production changes independently. Adapt their tests to the mock after #759. Keep the P1b.1 checks before and after authentication even when the new selector has displayed the current state.

### Preparing individual changes

- **C1, C2 and C3.1** have dedicated regression baselines in their ancestry. C3.1 is an intermediate CLI branch whose local status suite intentionally retained failing cases for later fixes. Its fork workflow failed only `test_cli_status` on Windows and both Ubuntu jobs; the 27 failing Ubuntu cases matched the local intermediate baseline by name. Windows did not expose case-level details. See the [CI follow-up](VERIFICATION.md#follow-up-on-c31-and-p3a1). **C3.3** includes C3.2 and C3.4 in its published history. **C4** also includes the C4 test baseline. Separate each production change and its relevant regression tests for review.
- **P3a** depends on C1 password isolation and P1a's mock infrastructure. **P3a.1** and **P3b.1** branch from P3a for decryption authentication and policy templates respectively. Extract P3b.2 from `0378a63a` only after confirming the three prerequisites listed in the queue. Keep provider compatibility and physical policy claims separate from mock results.
- **P5a** includes the separate search-cleanup commit on P1b.2. Use [the updated selector analysis](analysis/P5.md) to prepare one focused GUI change against #760 from P1b.2 and P5b. Use the original drafts as historical context.
- **P6a** compares the certificate with its associated key reference. **P6b** rechecks duplicates in the authenticated session. Keep `5a899805` and `11daf90d` together. Both changes can be isolated from the earlier selector history.
- **Mock759** shares a provider fixture and registers a console subset. Retain the separate loadable module for tests that start XCA in another process. Keep [HSM integration details](LOCAL-WORK.md#hsm-development-history) out of a test-only submission.
- **S1** applies to the older main base. **S2a** includes a replay of a C3 certificate-signing prerequisite, **S2b** a replay of C3.1's CRL prerequisite, and **S2c** a replay of S1 on newer main. Compare patch IDs and behavior before replacing any replay with an upstream commit. These are separate branches, not a single linear sequence.

The [verification page](VERIFICATION.md#new-fork-runs) records the first workflow observations. Follow the live pinned run links in [the queue](README.md#changes) because queued jobs and macOS runner cancellations can change the overall conclusion. Do not claim CI success from a local Windows build alone.

### Isolating the deletion changes

1. Prepare D2.1 after D1 and rerun the default-button tests with the current fixture.
2. Prepare D2.2 once the confirmation handler and `tkInfo::displayName()` are available. Verify the formatter separately if the selector changes first.
3. Comparing D2.2 directly to D2.1 includes four commits. Replay only [`5d1d056c`](https://github.com/compsec-se/xca/commit/5d1d056c5e99046f5945ba657182cf0dcaa4cb13) for the wording change. Keep the integration merge out of the PR.

## Before submission

1. Check for an existing PR, including proposals opened under another branch name. Read the upstream review and current contribution guidance.
2. In a separate code checkout, confirm the upstream and fork remote URLs. Refresh the upstream main ref and fetch the chosen fork branch. Verify the full commit and parent recorded in `queue.json`. Inspect the change with `git show <commit>`.
3. Confirm that all prerequisites are integrated. Compare the candidate with the current target using `git log --oneline <target>..<candidate>` and `git diff --stat <target>...<candidate>`. Inspect the full three-dot diff. Exclude prerequisite changes and this documentation branch.
4. If the comparison contains unrelated work, create a fresh submission branch from the current upstream main and cherry-pick the smallest complete set of changes and regression tests. Review any conflicts and compare the resulting patch with the original. Never assume that a clean application proves equivalence.
5. Run `git diff --check <target>...HEAD`, the console tests and the offscreen GUI suite. Recheck relevant hardware evidence if behavior changed. Keep real deletion and replacement out of the cancellation checks.
6. Refresh the draft, dependency notes and test claims for the actual submission commit. Wait for explicit approval before opening an upstream PR. Once submitted, record its number and tested revision in this queue.

## Maintaining the record

When a new fix is ready, keep its code on a dedicated branch and record its tested commit, parent, dependency and verification scope in [local work](LOCAL-WORK.md). Add it to `queue.json` only after a fork branch and its workflow run exist; the live checker treats every registry entry as published. Link the matching run at that point. Retain the original reviewed hashes when later replaying work on another base. Keep private lab paths, credentials, device identifiers, databases, request files and raw logs outside the public record.
