# Code Review: kozane-m10-deploy

Date: 2026-11-14
Review round: 1
Base: e707f47..f65ba85 (Phase 4 slices A–E and the Phase 2 self-check fixes)

## Changes from Previous Round

Initial review. The local LLM was unavailable, so there was no
pre-screen or seed for this round; each expert reviewed the full diff.

## Functionality Findings

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| F1 | Critical | deploy.md omits `install-node`; step 0's `host-check install` runs before install-node and manufacture-tpm | batch 3 (docs), plus a deploy.md conformance check |
| F2 | Major | provision record/nv read ledger, keys-pub, sigs and delete pubs implicitly from NODEDIR's top level | batch 1: explicit `--bundle`, `--record-sigs`; delete pubs taken from beside `--record-keys` |
| F3 | Major | step 7's `--provisioned /var/lib/kozane/provisioned` is refused by nodehost-docker's path guard | batch 3 |
| F4 | Major | `log-release --release` must be `<release>/release` | batch 3 |
| F5 | Major | Re-provisioning section cannot work (clear/record/record-sign, package refusal, envelope install) | batch 3 |
| F6 | Major | slice F incomplete: runbook, client.md and threat model untouched; stale tree-edit and monitor-init text | batch 3 |
| F7 | Major | which checkout nodehost-docker runs from is unstated; the rehearsal does not exercise the documented commands | batch 3: conformance check of every fenced deploy.md command against its tool's argparse and wrapper guards |
| F8 | Major | rehearse-deploy copies host-setup's provisioning swtpm (S1 measured on a twin) | batch 1: host-setup's functions parameterised and called |
| F9 | Major | CLIENT_STATE/CLIENT_UNITS restated in rehearse-deploy | batch 2 |
| F10 | Minor | `<work: peers>` placeholder collides with genesis `--work` | batch 3 |
| F11 | Minor | peers.toml never handed to the gateway host | batch 3 |
| F12 | Minor | deploy.md lacks the rehearsal/clean gate and client prerequisites | batch 3 |

## Security Findings

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| S1 | Major | teardown-rehearsal removes any non-production path and stops any unit the manifest names | batch 1: membership guard, root-owned manifest, fd-relative removal |
| S2 | Major | rehearse-deploy trusts state/manifest/inventory in a user-replaceable LOG for root actions | batch 2 |
| S3 | Major | client-setup export writes and chmods by path, as root, in a user directory | batch 2: dir_fd, O_EXCL, O_NOFOLLOW |
| S4 | Major | install-release replaces the launcher before the release_seq floor | batch 1 |
| S5 | Major | first-install release-keys self-attested; host-check compares the hand-off with itself | batch 1: `--expect-release-pub-sha256` |
| S6 | Minor | check_tree omits build inputs | batch 1 |
| S7 | Minor | pin file name interpolated into sh -c and a make recipe | batch 1 |
| S8 | Minor | D8 tmpfs umount skipped if wipe raises | batch 1 |
| S9 | Minor | provision outputs not passed through handoff | batch 1 |
| S10 | Minor | test seam accepted as root | batches 1 and 2 |
| S11 | Minor | nodehost-docker refuses only descendants of root's node state | batch 1 |
| S12 | Minor, question | pin-firmware admits an equal release_seq | Intended: an equal seq re-pins the same release (`pin.rs` floor is `<`); the plan text is corrected (batch 1) |

## Testing Findings

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| T1 | Major | console fixture lacks seq trailers; an order mutation survives | batch 2 |
| T2 | Major | the Halted deny case covers a clause boot() never reaches | batch 2: one console_verdict |
| T3 | Major | check-evidence never reads the committed REHEARSAL-OK log | batch 2: `--rehearsal-log` |
| T4 | Major | firmware digest and leaf indices untied; host-check evidence form matches no output | batch 2 |
| T5 | Minor | four assertion clauses no case kills | batch 2 |
| T6 | Minor | gateway-manifest client-unit deny, adjacent-path allow | batch 2 |
| T7 | Minor | UNIT-TESTS not raised with UNIT-MKSECRETS | batch 2 |
| T8 | Minor | clean/teardown fixtures use a unit name the producer refuses | batch 1 |
| T9 | Minor | T23 cost unrecorded | batch 2 |
| T10 | Minor | T22 deviation wording | batch 2 |
| T11 | Minor | inside-repo cases leave build/keyhost, build/nodehost | batch 2 |
| T12 | Minor | test_pin denies without needles | batch 2 |

## Adjacent Findings

F8 (functionality, toward security: a duplicated S1 control), T2
(testing, toward implementation). Both are routed above.

## Recurring Issue Check

- **Functionality:**
  - Findings: R1 (F8), R2 (F9), R3 (F6), R16 (F7), R17 (F8), R29 (F4,
    F6), R35 (F7), R40 (F2, F3, F4), R41 (F5).
  - Every other rule was checked clean or is N/A (as filed).
- **Security:**
  - Findings: R3 (S1), R31 (S1), R39 (S8), R41 (S9), R47 (S1), R48 (S1),
    R49 (S5, S6, S9), R50 (S5), R51 (S2, S3, S6), RS3 (S7), RS5 (S5), RS6
    (S7).
  - R1, R2 and R4 are OK (forbidden patterns clean); the rest are N/A or
    none.
- **Testing:**
  - Findings: R36/R50 (T3), R57 (T5, T6), RT1 (T7), RT5 (T3, T4, B-9),
    RT7 (T1, T2, T5), RT8 (T1, T2, T4, T8), RT10 (T5, T6), RT11 (T11).
  - The Carried-Forward items T14–T28 were verified as settled, except
    T24 and T26 (now T3 and T4) and the wording of T22 and T23 (T9,
    T10).

## Environment Verification Report

| Path | Class | Basis |
|---|---|---|
| C1, C2, C7 suites | verified-local | pins: HOST-CHECK 138, HOST-SETUP 53, CLIENT-SETUP 35 |
| C3–C6 suites | verified-local | transparency and pins: PROVISION 46, NODEHOST 36, KEYHOST 47, HANDOFF 39, PIN 20, POLICY 92, SUBMIT 22, MONITOR 103 |
| C8 assertions and guards | verified-local | REHEARSE 101 |
| C1/C2 on gx10 | blocked-deferred | VE31 |
| keyhost-docker and nodehost-docker on hosts | blocked-deferred | VE31/VE32; argv stub covers the mounts locally |
| C7 on ul9c | blocked-deferred | VE34 |
| C8 rehearsal run | blocked-deferred | VE31/VE34 |
| C9 | blocked-deferred | VE31–VE34 |
| C10 tie gate | verifiable-local after C9 | — |

## Resolution Status

Every finding is resolved; the fixes and their tests are in the deviation
log's "Code review round 1" batches.

| Batch | Commit | Findings |
|---|---|---|
| 1 | 79064b9 | S1, S4–S9, S10 (host-setup), S11, S12 (plan text), F2, F8, T8 |
| 2 | 9080022 | S2, S3, S10 (client-setup, rehearse-deploy), F9, T1–T7, T9–T12 |
| 3 | 039266f | F1, F3–F7, F10–F12, and S5's key-host side (`keyhost log-release` prints the list) |

# Round 2

Base: f65ba85..039266f (the three batches of round 1). Round 1's findings
are resolved except F5 (re-provisioning, continuing as R2-F1/F2) and S5
and S6 (continuing as R2-S1, R2-S4).

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| R2-F1 | Major | Re-provisioning: `cp -r` into an existing `provisioned` nests the new outputs; package reads the old SRK and seals to a cleared one, refused nowhere | deploy.md replaces the copy; nodehost package checks srk.pub against the record (if the record binds it) |
| R2-S1 | Major | install-release runs the hand-off's kozane-vm `--build-info` as root before release-pub is compared with the out-of-band sums | compare release-pub first, before verify and before anything of the release runs |
| R2-S2 | Major | client-setup teardown-rehearsal lacks S1's guards; client.md told operators to run it directly | S1's guards shared through hostspec; client.md points at rehearse-deploy client-teardown |
| R2-F2 | Minor | Re-provisioning omits the head's bundle, fresh `--out`s, the kept slots | deploy.md |
| R2-F3 | Minor | provision does not refuse while kozane-vm (same TPM state) runs | refused |
| R2-F4 | Minor | record-keys' hand-off never sent to the gateway host | deploy.md step 1 |
| R2-F5 | Minor | log-release's sums mixed into its output, no way to make the file | `keyhost release-pub-sums` prints only the lines |
| R2-S6 | Minor | wrapper guards miss `--flag=value` and abbreviations (also R2-F6, R2-T14) | wrappers refuse `--*=*`; keyhost and nodehost `allow_abbrev=False` |
| R2-S3 | Minor | rehearsal `--prefix` parents unchecked | the log-parents rule applied |
| R2-S4 | Minor | check_tree omits `.cargo/` and the cargo target trees | added |
| R2-S5 | Minor | tools/provision takes its `--policy-bin` seam as root | refused as root |
| R2-S7 | Minor | D8 pipe unstated and against "never leave their hosts"; record-keys.sha256 inside its own hand-off | deploy.md names the exception and the pipe; record-keys prints the sha256 and stops writing the file |
| R2-T13 | Minor | keyhost-docker-outside mutation keeps the refusal | re-anchored to admit the path |
| R2-T15 | Minor | check_args' form clauses (`--node`, the sha256's form) untested | denies and self-test cases |
| R2-T16 | Minor | inline commands in deploy.md unchecked | moved into fenced blocks; pipes and redirects handled |
| R2-T17 | Minor | sums case read only three lines | moot: release-pub-sums' whole stdout is parsed |

# Round 3

Base: 039266f..ad11e97. One reviewer, all three perspectives, on the
round-2 fixes. R2-S1, R2-S2 and R2-F1 are confirmed fixed (the anchor
before anything of the release is verified or run; one manifest reader
and descriptor walk for both hosts, no bypass; the srk.pub Name is the
one tools/provision binds, read only after the regular-files check).

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| R3-1 | Minor | host-setup teardown-rehearsal does not apply rehearse-deploy's prefix rule, though client-setup does and the round-2 note says all three do | applied after the production-path check; deny `/home/alice`; self-test `host-setup-teardown-prefix-rule` |

No Critical or Major finding is open: the review ends here.
