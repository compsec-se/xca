# Preparing a single upstream change

[Review queue](README.md) · [Verification](VERIFICATION.md) · [Commit registry](queue.json)

The files under `drafts/` are proposed PR text only. Each first heading is the title. The rest is the body. The project owner decides when to submit. Keep the existing branches as the reviewed history.

## Check the live state

From the documentation branch, run the following in PowerShell 7.2 or newer. An optional `-Proxy` URI can be supplied for a local network.

```powershell
$status = ./Check-Queue.ps1
$status | ConvertTo-Json -Depth 6
```

The script reads public GitHub endpoints without credentials. It reports the current upstream main commit, branch changes, open PRs from the recorded branches, tracked prerequisites, the status of #718 and the fork runs pinned to the drafts. GitHub rate limits apply. A missing branch or an API error needs investigation. The check is on demand and performs no pushes or submissions.

The registry records the direct Git parent in `parent`. The `dependsOn` field can be null, a change ID or a list of IDs. The checker returns each direct dependency without a tracked merged PR in `PendingPrerequisites`. Check for equivalent changes that may have landed under a different PR.

A pinned branch means its commit matches [queue.json](queue.json). Review the actual diff and any maintainer feedback before proceeding. A merged PR may have been squashed, rebased or revised. A closed PR may have been superseded.

## Expected review size

| Candidate | Compared to main at `3a012485` | Intended parent | Individual scope |
| --- | --- | --- | --- |
| [D1](drafts/D1.md) | 2 commits, 11 files | P1a `0f6fecb7` | 1 commit, 8 files, +213/−18 |
| [P1b.1](drafts/P1b.1.md) | 2 commits, 8 files | P1a `0f6fecb7` | 1 commit, 5 files, +307/−40 |
| [P1b.2](drafts/P1b.2.md) | 3 commits, 9 files | P1b.1 `8ea40553` | 1 commit, 5 files, +232/−51 |
| [D2.1](drafts/D2.1.md) | 3 commits, 14 files | D1 `4ce5552f` | 1 commit, 7 files, +212/−34 |
| [D2.2](drafts/D2.2.md) | 7 commits, 17 files | D2.1 + P1b.2 `ab8c47c2` | 1 commit, 3 files, +127/−10 |
| [P4](drafts/P4.md) | 1 commit, 2 files | main `3a012485` | 1 commit, 2 files, +7/−1 |
| [P2a](drafts/P2a.md) | 2 commits, 8 files | P1a `0f6fecb7` | 1 commit, 4 files, +398/−4 |

D1 and P1b.1 each reduce to one commit against the reviewed [#756](https://github.com/chris2511/xca/pull/756) merge preview. Replaying only D1 on that preview produced the exact tested tree. P1b.2 needs P1b.1 as well. If [#718](https://github.com/chris2511/xca/pull/718) changes or lands, inspect `pki_scard::select_id()` and rerun the selector tests before using the P1b.2 draft.

### Isolating the deletion changes

1. Prepare D2.1 after D1. The #718 merge preview applied cleanly to the reviewed D2.1 tree. If P1b.2 has already landed, the test file may have different context. A three-way application of D2.1 over the reviewed D1 and P1b.2 combination reproduced the tested integration tree.
2. Prepare D2.2 after the confirmation handler and `tkInfo::displayName()` are available. The selector in P1b.2 accounts for the conflict with #718. If the formatter lands separately, verify its behavior against the prompt tests.
3. Comparing D2.2 directly to D2.1 includes four commits. Replay only [`5d1d056c`](https://github.com/compsec-se/xca/commit/5d1d056c5e99046f5945ba657182cf0dcaa4cb13) for the wording change. Keep the integration merge out of the PR.

## Before submission

1. Check for an existing PR, including proposals opened under another branch name. Read the upstream review and current contribution guidance.
2. In a separate code checkout, confirm the upstream and fork remote URLs. Refresh the upstream main ref and fetch the chosen fork branch. Verify the full commit and parent recorded in `queue.json`. Inspect the change with `git show <commit>`.
3. Confirm that all prerequisites are integrated. Compare the candidate with the current target using `git log --oneline <target>..<candidate>` and `git diff --stat <target>...<candidate>`. Inspect the full three-dot diff. Exclude prerequisite changes and this documentation branch.
4. If the comparison contains unrelated work, create a fresh submission branch from the current upstream main and cherry-pick only the recorded candidate commit. Review any conflicts and compare the resulting patch with the original. Never assume that a clean application proves equivalence.
5. Run `git diff --check <target>...HEAD`, the console tests and the offscreen GUI suite. Recheck relevant hardware evidence if behavior changed. Keep real deletion and replacement out of the cancellation checks.
6. Refresh the draft, dependency notes and test claims for the actual submission commit. Wait for explicit approval before opening an upstream PR. Once submitted, record its number and tested revision in this queue.

## Maintaining the record

When a new fix is ready, keep its code on a dedicated branch and record its tested commit, parent, dependency and verification scope in [local work](LOCAL-WORK.md). Add it to `queue.json` only after a fork branch and its workflow run exist; the live checker treats every registry entry as published. Link the matching run at that point. Retain the original reviewed hashes when later replaying work on another base. Keep private lab paths, credentials, device identifiers, databases, request files and raw logs outside the public record.
