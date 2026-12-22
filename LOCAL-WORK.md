# Local candidates awaiting fork publication

[Published branch queue](README.md) · [Submission guide](SUBMISSION.md) · [Verification](VERIFICATION.md)

Snapshot of 23 December 2026. The code branches below are **local Git commits only**. They have not been pushed to the fork or submitted upstream. `queue.json` intentionally contains only published fork branches, so its live checker does not report these local candidates as missing. The direct parents below describe development history; stacked branches and test-only baselines are not ready-made upstream PR branches.

| Change | Local branch tip | Direct parent | Required context | Submission draft |
| --- | --- | --- | --- | --- |
| C1 · Scope the database password | `fix/scope-database-password` `7fe6f565` | C1 regression `b7cef332` | P1a mock infrastructure; pair with a failure-status correction for unattended CLI use | Pending |
| C2 · Stop automatic console token retries | `fix/stop-console-token-retries` `60f23d15` | C2 regression `db94dda7` | C1 in the development stack; production change can be reviewed separately | Pending |
| C3.1 · Reject unsigned CRLs | `fix/reject-unsigned-crl` `26c0a86f` | C3 regression `cff7c293` | C2 development base; isolate the signing change for review | Pending |
| C3.2 · Report CLI failures | `fix/report-cli-failures` `cca5de48` | `a8cf29dd` | C3.1 and its signing-key cleanup; branch tip also includes a follow-up for partial PEM input | Pending |
| C3.4 · Report partial PEM export | `fix/report-partial-pem-export` `8dcf4120` | C3.2 `cca5de48` | C3.2 | Pending |
| C3.3 · Separate PEM and notices | `fix/isolate-cli-pem-output` `d608d628` | C3.4 `8dcf4120` | C3.4 | Pending |
| C4 · Commit certificate and CSR state together | `fix/commit-certificate-and-request` `501ba521` | C4 review `f4e06772` | C1–C3 development stack and C4 test baseline | [Draft](drafts/C4.md) |
| P2a · Clarify YKCS11 management prompt | `fix/clarify-piv-management-login` `c8e5c639` | P1a `0f6fecb7` | P1a | [Draft](drafts/P2a.md) |
| P3a · Authenticate each token signature when required | `fix/pkcs11-always-authenticate` `6ea0781b` | C1 fix `7fe6f565` | C1 prevents database passwords from reaching token PIN prompts; P1a supplies the mock | [Draft](drafts/P3a.md) |
| P3b.1 · Carry YKCS11 generation policy attributes | `feat/ykcs11-generation-policy-templates` `bed76199` | P3a `6ea0781b` | P3a signing support, C1 password isolation and P1a mock infrastructure; no GUI policy controls yet | [Draft](drafts/P3b.1.md) |
| P4 · Offer 3072-bit size | `feat/offer-rsa3072-key-size` `21eec90a` | Upstream `3a012485` | Independent of the token selector and other local fixes | [Draft](drafts/P4.md) |

## Verification boundary

- C1's 18 frozen PKCS#11 mock cases and C2's 31 frozen retry cases passed. The final C1–C3 stack passed its 38 C3 cases and full local GUI/console suite. The development tips must be split and rechecked before upstream submission.
- C4 passed 57 Qt issuance outcomes and 13 CTest targets on its standalone local build. A separate integrated build with P2a passed 14 CTest targets. Synthetic CLI issuance passed four scenarios on PostgreSQL 18.7 and three on MariaDB 11.4 through Connector/ODBC 3.2; failures left no partial certificate or CSR update and an explicit retry succeeded. The MariaDB run does not exercise a deferred commit fault.
- P2a passed 20 targeted mock outcomes and 9 standalone CTest targets. P4 passed 7 standalone CTest targets; each also passed the 14-target integrated suite. P2a and P4 have not been tested on physical hardware.
- P3a passed 11 standalone and 15 combined CTest targets, including the PKCS#11 mock and GUI suite. The mock covers consecutive signatures, the OpenSSL callback, cancellation, rejected authentication, ordinary keys, malformed attributes, a protected authentication path and separation from the database password. No physical token or complete GUI/CLI signing workflow was used for P3a.
- P3b.1 passed its targeted policy mock and all 12 standalone CTest targets (11 console and one GUI). A detached combined checkout at `35a4c93d` passed all 16 CTest targets (15 console and one GUI), including context authentication, generation policy and issuance. The mock covers omitted defaults, private-template byte values, provider and firmware checks, and rejection without a fallback attempt. No GUI policy selection or readback, complete GUI/CLI flow, or physical-token check has been performed for P3b.1.

These are local results, not fork CI runs. The integration checkouts combine several development changes and are evidence only. They are not candidates to push or submit as a single PR. Before any fork publication, confirm the current upstream base and review each branch's actual diff. Keep raw logs, disposable databases, downloaded packages, internal network details and identifying token data out of this public documentation branch.

## Remaining work

Additional CLI follow-ups remain under private review. P2a, P3a and P3b.1 need controlled real-token checks before hardware claims. P3b.2 must address the disabled remembered-default checkbox, per-operation authentication for decryption or a restriction on PIN Always, and the occupied-slot guard before adding GUI choices. P1b.2 and D2.2 require reconciliation with [upstream #718](https://github.com/chris2511/xca/pull/718). The YubiHSM work remains deferred.
