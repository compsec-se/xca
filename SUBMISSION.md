# Preparing a single upstream change

[Review queue](README.md) · [Verification](VERIFICATION.md) · [Commit registry](queue.json)

The three files under `drafts/` are proposed PR text only. Each first heading is the title. The rest is the body. The project owner decides when to submit. Keep the existing branches as the reviewed history.

## Check the live state

From the documentation branch, run the following in PowerShell 7.2 or newer. An optional `-Proxy` URI can be supplied for a local network.

```powershell
$status = ./Check-Queue.ps1
$status | ConvertTo-Json -Depth 6
```

The script reads public GitHub endpoints without credentials. It reports the current upstream main commit, branch changes, open PRs from the recorded branches, tracked prerequisites, the status of #718 and the fork runs pinned to the three drafts. GitHub rate limits apply. A missing branch or an API error needs investigation. The check is on demand and performs no pushes or submissions.

A pinned branch means its commit matches [queue.json](queue.json). Review the actual diff and any maintainer feedback before proceeding. A merged PR may have been squashed, rebased or revised. A closed PR may have been superseded.

## Expected review size

| Candidate | Compared to main at `3a012485` | Intended parent | Individual scope |
| --- | --- | --- | --- |
| [D1](drafts/D1.md) | 2 commits, 11 files | P1a `0f6fecb7` | 1 commit, 8 files, +213/−18 |
| [P1b.1](drafts/P1b.1.md) | 2 commits, 8 files | P1a `0f6fecb7` | 1 commit, 5 files, +307/−40 |
| [P1b.2](drafts/P1b.2.md) | 3 commits, 9 files | P1b.1 `8ea40553` | 1 commit, 5 files, +232/−51 |

D1 and P1b.1 each reduce to one commit against the reviewed [#756](https://github.com/chris2511/xca/pull/756) merge preview. Replaying only D1 on that preview produced the exact tested tree. P1b.2 needs P1b.1 as well. If [#718](https://github.com/chris2511/xca/pull/718) changes or lands, inspect `pki_scard::select_id()` and rerun the selector tests before using the P1b.2 draft.

## Before submission

1. Check for an existing PR, including proposals opened under another branch name. Read the upstream review and current contribution guidance.
2. In a separate code checkout, confirm the upstream and fork remote URLs. Refresh the upstream main ref and fetch the chosen fork branch. Verify the full commit and parent recorded in `queue.json`. Inspect the change with `git show <commit>`.
3. Confirm that the prerequisite is integrated. Compare the candidate with the current target using `git log --oneline <target>..<candidate>` and `git diff --stat <target>...<candidate>`. Inspect the full three-dot diff. Exclude prerequisite changes and this documentation branch.
4. If the comparison contains unrelated work, create a fresh submission branch from the current upstream main and cherry-pick only the recorded candidate commit. Review any conflicts and compare the resulting patch with the original. Never assume that a clean application proves equivalence.
5. Run `git diff --check <target>...HEAD`, the console tests and the offscreen GUI suite. Recheck relevant hardware evidence if behavior changed. Keep real deletion and replacement out of the cancellation checks.
6. Refresh the draft, dependency notes and test claims for the actual submission commit. Wait for explicit approval before opening an upstream PR. Once submitted, record its number and tested revision in this queue.

## Maintaining the record

When a new fix is ready, keep its code on a dedicated branch and add a draft, tested commit, parent, dependency and verification scope here. Link the matching fork workflow run. Retain the original reviewed hashes when later replaying work on another base. Keep private lab paths, credentials, device identifiers, databases, request files and raw logs outside the public record.
