# Local work and next steps

[Published queue](README.md) · [Verification](VERIFICATION.md) · [Submission guide](SUBMISSION.md)

As of 2 January 2027, the fork has four more development branches, the Mock759 test branch and two CI integrations. This page distinguishes original topic commits, equivalent changes replayed on another base and work that is still planned. No new upstream submission accompanies this update.

## HSM development history

The fork's [H2-H3 integration](https://github.com/compsec-se/xca/tree/integration/h21-h3) and [Combined760 build](https://github.com/compsec-se/xca/tree/ci/slot760-eb740799) serve different purposes. Use the first to test the signing changes in isolation and the second to check their interaction with generation, issuance, CLI and the revised selector.

| Change | Original local revision | Where to find the tested change on the fork |
| --- | --- | --- |
| H2 · Authenticate before lookup | `fix/authenticate-hsm-before-lookup` · `2c10bc6f` | Exact commit in H2-H3. Only 50 of the 68 frozen cases passed before H3. |
| H3 · Resolve the correct signing key | `fix/verify-hsm-private-key` · `27e34fee` | Exact commit in H2-H3 with prerequisite cleanup in `7e320268` and `bafa9b5f`. All 68 cases passed together. |
| H2.1 · Reject placeholder serials | `fix/reject-placeholder-hsm-serial` · `608f96ce` | Replayed as `72528b05` after H3. The four added cases pass. The original topic starts on H2 alone. |
| H1 · Select the modification role | `fix/yubihsm-modification-role` · `d5693bc2` | Combined760 includes `f787c4e5` and `a31df11e`. Generation was guarded until H5. |
| H4a · Generate RSA signing keys | `feat/yubihsm-rsa-signing-template` · `5663260b` | Combined760 includes `20bc06e5` and `bef00da4`. Its template depends on later handling of the generated objects. |
| H5 · Bind the returned key objects | `fix/bind-yubihsm-generated-key` · `a0213373` | Combined760 includes `4b7554b5`, `a9b100be` and `8bf4d697`. The last change limits native HSM ID selection to generation and preserves the import path. |

Keep the original H1, H4a and H5 topics out of standalone submissions until their prerequisites and the generation-only correction travel with the relevant changes. The device-specific paths have mock coverage. Creating a key, reopening the database, signing and verifying against a physical HSM remain pending. H4b (EC generation) is planned.

## Other work without a dedicated fork branch

| Area | Revision or decision | Follow-up |
| --- | --- | --- |
| C3.2 and C3.4 | `cca5de48` and `8dcf4120` are already reachable through C3.3 and C4. | Preserve the full CLI regression suite when separating changes. |
| Original P5 regression baseline | `test/pkcs11-destination-visibility` at `b3ef3087` deliberately fails ten cases. | Keep the [baseline](analysis/P5.md#local-test-only-baseline) for comparisons. P5a and P5b have published branches. |
| Selector adaptation | Local `feat/pkcs11-slot-overview-760` and the fork's Combined760 point to the same `eb740799`. | Split write checks, observation and the current selector before upstream review. |
| P1b.3 and D2.3 | Intentional replacement and partial deletion reporting remain separate topics. | Design the replacement flow separately. Exercise partial deletion with the mock first. |
| P2a, P3a, P3a.1 and P3b | Prompt, context authentication and policy tests use synthetic inputs. | Confirm both management modes, repeated operations and the effective PIN and touch policies on disposable devices. |
| P6 | P6a and P6b cover reference matching and duplicate checks. | Verify explicit destination selection, storage, renewal and readback after reconnection. |
| P7 and P8 | A lab issuance protocol is prepared. Attestation is optional. | Complete an isolated issuance and revocation cycle before considering attestation. |

The fork contains source changes, tests and review notes. Keep private lab paths, credentials, device identifiers, databases, request files and raw logs outside the public record. The [submission guide](SUBMISSION.md) describes how to prepare a small diff for review.
