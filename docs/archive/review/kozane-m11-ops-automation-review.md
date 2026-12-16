# Plan Review: kozane-m11-ops-automation
Date: 2026-12-17
Review round: 1

## Changes from Previous Round

Initial review of the plan's first contract form. Local pre-screen
(gpt-oss) raised exchange bounds and client timeouts, refusal-alert
dedupe, verify-tag atomicity and C17's acceptance; all four were folded
in before the experts ran.

## Functionality Findings

| ID | Sev | Finding | Disposition (round-2 plan) |
|---|---|---|---|
| F1 | Critical | inputs saved before `package` are the previous release's; retire unreachable | C11: inputs of the new package saved after `package`; prepare refuses if the current package's inputs are missing (K6) |
| F2 | Major | prepare omits D11's set-aside and the retire-first precondition | C11: refuses while `.old` exists; resumable set-aside |
| F3 | Major | gateway-ops as root vs nodehost-docker's session checkout, D4, unverified image | C11: accounts per step (runuser), session checkout cloned from the verified one, KOZANE_IMAGE passed |
| F4 | Major | root-owned checkout breaks git in keyhost-docker on z1mn | C13: z1mn and mrx33 bases owned by the owner |
| F5 | Major | rename onto an existing base; moving units unspecified | C13: per-tag directories; installers re-run to move units |
| F6 | Major | tag order puts rc.3 after v0.4.0 | C13: semver, pre-release below release |
| F7 | Major | a killed `make verified` cannot resume | C13: this oid's volumes and builder removed when unused |
| F8 | Major | refused-for-good vs transient undistinguished; order undefined | C9: `--ingest` exits 0/3/2; fixed order; exit 1 ingested |
| F9 | Major | ledger replacement not atomic | C9: new per-version dir, verify, re-point, remove old |
| F10 | Major | a bundle leaf seen first leaves an unaccounted finding | C9: `ledger` clears findings the new ledger accounts |
| F11 | Major | inbox artifacts: ownership and sizing | C8: own account, filesystem, modes, bounded rejected/ |
| F12 | Major | install refuses a changed key file | C8: `install-link` with its own key file |
| F13 | Major | walkthrough shapes the consumers refuse | C7 kinds table; C10 puts `status.json.sig`; C11 names every input |
| F14 | Major | floor lacks its inputs; fleet.toml not carried | C10 config; kind `fleet` |
| F15 | Major | N1 unsupported by today's tools | N1 restated; step tables; put-existing defined; upgrade selection by installed manifest |
| F16 | Major | seq IDs collide | C7: IDs are the verified field (manifest sha256, commit, version, time) |
| F17 | Major | C5 refuses the checkout trust-policy path | C5: node-file keys named; policy path left |
| F18 | Major | C3 member set wrong | C3: predicate `#!/`; four members, two excepted with reason; check-pins rule |
| F19 | Minor | hostcheck collides with host-check | C14 renamed `tools/preflight` |
| F20 | Minor | prune order undefined | C7: arrival counter, consumer-pending kept |
| F21 | Minor | rebuild-ops deterministic refusal | C12: `failed/<id>`; `unrebuilt` alerts |
| F22 | Minor | sign-status timing | C10: refuses until accepted and counted |
| F23 | Minor | prose: key lines, red-proof counts | rewritten |
| A1-A4 | Adjacent | (merged with S9, S12, S18, SC9) | see Security |

## Security Findings

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| S1 | Critical (escalate) | auto-ack/ledger lets KEYDIR alone account a release or bundle | C9: ack only at a commit ul9c's verify-tag recorded (owner's tag signature); bundle needs the owner's FIDO `bundle.sig`. Authorisation stays with the owner (N4). Surfaced to the owner with the round-2 result |
| S2 | Major | sign-status signs gx10-chosen bytes | C8: monitor signs status; C10 verifies, shows more fields, time window |
| S3 | Major | key host parses gx10 tar/list | C7a: one validator on get; extraction outside KEYDIR; SC8 residual |
| S4 | Major | KEYDIR-path rule is surface-form | C10: puts only `handed_on`-passed `--out`, re-checked |
| S5 | Major | nonexistent SECRET list | C5: handoff.check with BLOBS' mksecrets spans |
| S6 | Major | link reuses kozane-inbox | C8: own account; inbox untouched |
| S7 | Major | tick follows links in artifacts | C9: copy_in first |
| S8 | Major | prepare as root vs D4 | C11: runuser for nodehost steps |
| S9 | Major | `--latest` drops the reviewed commit | C13: declared changed control, RM11-11 for the owner |
| S10 | Major | unattended `--build` vs RM11-10 | N6 lock; C16 restates RM11-10 |
| S11 | Minor | one validator? | C7a |
| S12 | Minor | render "no key read" unbacked | C6: new mount mode |
| S13 | Minor | ledger rollback by order | C9: must extend; equal no-op |
| S14 | Minor | select by writer-chosen ID | C7: ID equals verified field |
| S15 | Minor | tag order; withheld tag | C13 |
| S16 | Minor | install details | C7: check_tree, SSHD_TEXT parity, copy_in bounds |
| S17 | Minor | read ACL, unattended set | C7 table; S1 scenario names timers |
| S18 | Minor | sums when release-keys absent | C11 refuses |

## Testing Findings

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| T1 | Critical | C7/C8 controls without acceptance | C7, C8 acceptance matrices; real sshd (R) |
| T2 | Major | C2 red-proof by timing; cert, SSLEOFError unpinned | C2 acceptance rewritten (Phase 2 adds the cases) |
| T3 | Major | C1 HTTPError unpinned | C1: 503 case and red-proof |
| T4 | Major | twins as oracle | C5 removes the twin; deny cases from BLOBS; C6 cases |
| T5 | Major | no environment classes | Go/No-Go Env column |
| T6 | Major | N1 untestable | N1 at step boundaries; C15 kill per boundary |
| T7 | Major | C15 verdicts; teardown | C15 verdicts and teardown checks |
| T8 | Major | C9 only release | C9 acceptance per branch |
| T9 | Major | C10-C14 no acceptance | step tables; C13, C14 acceptance; rest in Phase 2 tables |
| T10 | Major | Forbidden unmapped | C7 maps each to a check-pins rule or a unit case |
| T11 | Minor | suite wiring | Testing strategy names the suites and gate |
| T12 | Minor | A3 undefined | C3 names the check-pins rule |
| T13 | Minor | doc pinning | C4: test_deploy_doc |
| T14 | Major (adj.) | prune order | C7 |

## Adjacent Findings

Merged into the tables above (A1 = S9, A2 = S12, A3 = S18, A4 = SC9).

## Quality Warnings

None flagged.

## Recurring Issue Check

Each expert's full R1-R57 (and RS1-RS6, RT1-RT11) statuses were filed
with their round-1 output. Fired rules: Functionality R3, R4, R12, R16,
R18, R25, R29, R38, R40, R41, R42, R44, R52, R53, R56, R57; Security R1,
R3, R17, R18, R25, R38, R40, R41, R42, R43, R47, R48, R49, R51, R52, R56,
R57, RS3, RS5; Testing R3, R18, R19, R29, R31, R32, R34, R35, R42, R47,
R48, R50, R53, R55, R57, RT1, RT2, RT4-RT11. All others N/A or checked
with no issue.

# Review round 2 (2026-12-17)

## Changes from Previous Round

The plan was rewritten in contract form against round 1: per-step
accounts on gx10, the monitor link as its own account and filesystem,
ingest authorised by the owner's tag and bundle signatures, the
monitor-signed status, C7a as the one validator, step tables, the
environment column.

## Findings and dispositions (round-3 plan)

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| R2-1 | Major | K6 refusal has no first-run path | C11 prepare saves the current package's inputs first when absent |
| R2-2 | Major | per-tag paths vs pinned key lines | C7 re-pin rule (only the command's checkout path may change); C13 uses it |
| R2-3 / N3 / U6 | Major | "commit not yet verified" refused for good | C9: wait (2) up to 7 days, then 3; C13 records every newer tag; receive-attestation and ledger get `--ingest` |
| R2-4 | Major | status never pruned | C7: pending defined by observables; status consumed by a newer one; owner prune; list newest-first |
| R2-5 | Major | step rows resume into refusals | C10: rows for a pending draft and an attached proof |
| R2-6 | Major | kozane-bundle namespace missing | C4 adds it; C9 names /etc/kozane/allowed_signers |
| R2-7 | Minor | copy_in has no owner check; unpack modes | C9 `owner=`; C7a modes 2770/0640 |
| R2-8 | Minor | host-setup build has no image flag | C11 `--image sha256:<64 hex>` validated |
| R2-9 | Minor | two signers named status.json.sig | C8 `status.json.monitor-sig`, namespace `kozane-monitor-status` |
| R2-10 | Minor | "installed manifest" does not exist | C11 compares the launcher sha256 and media digests |
| R2-11 | Minor | clone of a root-owned checkout | C11 `git -c safe.directory=… clone --no-local`, R case |
| N1 | Major | ack at any ever-verified commit | C9 (a)-(c): not older than the last acked tag, seq equals the tree's, one manifest per commit; C11 upgrade candidates by C13's commit, more than one refuses; D17 declared as content trust |
| N2 | Major | bundle.sig not bound to the ledger | C9: statement with fleet, version, message; recompute; head+1 only; byte-equal prefix |
| N4 | Minor | sign-status details | C10: max age two periods, one private copy, monitor namespace; C8 status key DA |
| N5 | Minor | SC8 not an RM | SC8 → RM11-12; z1mn is macOS |
| N6 | Minor | handoff only for release; root NODEDIR reads; fleet choice | C10 every put re-checked; C11 puts as NODEDIR owner; floor takes the one fleet |
| U1 | Major | rerun-equals-uninterrupted unsatisfiable | N1 defines "finished"; C15 adds rename-debris and second-run verdicts, real transcripts |
| U2 | Major | C10-C13 acceptance deferred | C8, C10, C11, C12, C13 acceptance written |
| U3 | Major | lock acceptance, stale lock | N6: flock, overlap-proven cases, SIGKILL case |
| U4 | Major | ID check, prune, reader ACL | C7: consumer checks the ID; prune cases; both ACL columns |
| U5 | Major | unlisted exits; fixture | C9: every other outcome is 2; verified-tags from verify-tag's writer; ownership case |
| U7 | Major | render mount untested | C6: argv case, red-proof, rehearsal mount listing |
| U8 | Minor | C5 gaps | C5: missing file, mksecrets, FIFO sentinel |
| U9 | Major | P observables; Env letters | Go/No-Go table: P observable column; letters corrected |
| U10 | Minor | rejected/ 17th; ssh 255 | C8 oldest removed; C7a forced commands never exit 255 |

Fired rules, round 2: Functionality R2, R3, R6, R12, R17, R18, R25, R29,
R38, R41, R44, R49, R52, R56, R57; Security R3, R17, R18, R38, R42, R43,
R47, R49, R51, R56, R57, RS5; Testing R18, R19, R25, R34, R35, R38, R40,
R41, R49, R50, R57, RT1, RT2, RT4, RT6, RT7, RT10. Others N/A or checked.

# Review round 3 (2026-12-17)

## Findings and dispositions (round-4 plan)

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| V1 | Major | "put trees equal" vs re-logged proofs | N1: equality over verified, ID-bearing parts; proofs verify; byte-identical only for a clean second run |
| V2 | Major | floor and C11 resume rows lack cases | C10 floor cases; C11 state order (i)-(iii), removal-guard deny, retire/fence cases |
| V3 | Major | re-pin deny cases | C7 re-pin completed: unverified/non-root/quote paths, added or removed lines, kill during rewrite |
| V4 | Minor | clock seam | C9: clock seam, instant and ±1 s |
| V5 | Minor | arrival time source | C9: assigned by the receiver; 2001-mtime case |
| V6 | Minor | P observables are absences | C1/C2 log each recovered retry |
| V7 | Minor | ssh 255 retries host-key/auth failures | C7a: those are final, by stderr; cases |
| V8 | Minor | prune, C13 stop, step table, FIFO | C7 prune cases; C13 failure classes and step table; C5 bounded FIFO check |
| V9 | Minor | failing transcripts' source | C15: named mutant runs, re-record rule with a source digest |
| Sec R3-1 / Func R3-4 | Major | a failing newer tag wedges every host | C13 failure classes: junk tags skipped (never recorded); signed deterministic failure blocks until the owner deletes the remote tag |
| Sec R3-2 | Minor | re-pin charset, render compare | C7: shared charset rule; render(old) equality |
| Sec R3-3 | Minor | several tags per commit; seq parser | C9: newest verified tag naming the commit; seq recorded by release.py's `release_seq()` |
| Sec R3-4 | Minor | reach of FIDO authorisation | N4 states it; statement printed beside the typed digest |
| Sec R3-5 / Func R3-3 | Major | NODEDIR-owner puts | C7: peer `gx10-node` (pkg-public, inputs, fleet) through the forced command; ACL rows |
| Func R3-1 | Major | `.old` refusal blocks resume and rerun | C11 prepare state order |
| Func R3-2 | Major | upgrade done-marker | C11: envelopes and a post-restart marker; cases |
| Func R3-5 | Minor | no keyhost mode to finish from the ledger | C10: `log-bundle --phase finish --from-ledger` (key-reaching) |
| Func R3-6 | Minor | release 2 path; migrated acks | C10 `release --existing`; C9 check order, migrated acks carry no tag bound |
| Func R3-7 | Minor | checkout retention for (b) | C9/C13: seq recorded at verification |

Fired rules, round 3: R3, R6, R18, R25, R31, R34, R38, R41, R43, R47, R48,
R49, R50, R52, R56, R57, RS3, RS6, RT1, RT2, RT6, RT7, RT8, RT10. Others
N/A or checked.

# Review round 4 (2026-12-17)

Testing: V1-V9 resolved; W1-W7, all Minor (W1, W2, W4, W7 prose; W3,
W5, W6 design-small). Security: R3-1..R3-5 resolved; R4-1..R4-4, all
Minor. No Critical, no Major from either. All eleven folded in:

| ID | Disposition |
|---|---|
| W1 | C15 cites N1's definition |
| W2 | C11 acceptance names state (iii); upgrade row carries the marker |
| W3 | C1/C2 retry-line cases and red-proof; P observables are counts |
| W4 | kinds table: gx10-node, root for status |
| W5 | OpenSSH wording in units; real ssh at R |
| W6 | stale-transcript rule's digest files, fixtures, red-proof; C13 report channel (verify-tag.log, tick alert on ul9c) |
| W7 | cases for `release --existing`, migrated acks, two tags per commit, no-op first |
| R4-1 | C9 (d): seq at least the highest acked, migrated included |
| R4-2 | `keyhost finish-from-ledger`, a separate entry point; finish's binding unchanged |
| R4-3 | C13: a verifier that cannot run is transient |
| R4-4 | root's status put as kozane-xchg with dir fds, O_NOFOLLOW, O_EXCL |

Functionality round 4: R3-2..R3-7 resolved; R4-1 Major (design: state (i)
skipped the post-package puts) → C11 state (i) runs the remaining steps
by their own markers, with a kill-after-package case; R4-2 Minor → root
reads NODEDIR only through copy_in, envelope comparison included; R4-3
Minor (question) → `finish-from-ledger` skips `log-attach` (C10); R4-4
Minor (prose) → C11 acceptance, step table, C13 and C15 lines aligned.

# Review round 5 (2026-12-17)

Testing: W1-W7 resolved; X1-X4 Minor (X3 prose, others design-small):
X1 → cause `tag-refused` with once/no-repeat/next cases; X2 → a failing
`policy verify` deny case; X3 → equal seq at another commit refuses (3);
X4 → a daily `verify-tag.log` line for transient failures.

Security round 5: R4-1..R4-4 resolved; R5-1 Minor (design) → C13
verifier health check before any tag (known-good kozane-tags signature),
then any non-zero verify is a definite refusal, no stderr read; R5-2
Minor → `tag-refused` cause (already folded with X1). Testing X3 was
first folded as "equal seq refuses"; security's note on rc.3 and the
final release at one seq corrected it: equal seq is decided by (a) and
(c), both sides cased.

Functionality round 5: R4-1..R4-4 resolved; R5-1 Major (design: ack
entries hold no seq or tag) → C9 "Ack fields" with a one-time backfill
of migrated acks (seq 2, no tag) and missing-field-waits; R5-2 Major
(design: a misconfigured signer refuses the owner's tag as junk) → C13
health check re-verifies the newest tag under `git`, and refusals are
classed by the signature's own key (owner's key failing is transient);
R5-3, R5-4 Minor prose → C11 bullet points at the done-marker; (d)'s
equal-seq rule stated with both sides cased.

# Review round 6 (2026-12-17)

Security: R5-1, R5-2, the ack fields and (d) resolved; R6-1 Major
(design): classing an owner-key verify failure as transient let a
forged SSHSIG blob (the owner's public key, a garbage signature) wedge
every host. Fixed: the health check proves the `git` line by verifying
the running checkout's own tag object (first run included); after it, any
verify failure is a definite refusal whatever key the blob claims.

Functionality round 6: R5-1..R5-4 resolved; R6-1, R6-2, A6-1 (Minor)
were raised against the text before security's R6-1 fix and are closed
by it (the health check verifies the running checkout's own tag object,
first run included; every post-check failure is a definite refusal).
Testing round 6: X1-X4 resolved; Y2, Y3 closed by the same fix; Y1
(equal-seq cases listed) and Y4 (backfill-acks cases) folded in.
Security round 7: R6-1 resolved; R7-1 Minor prose → C13 transient wording limited to the health check.
Functionality round 7: R6-1, R6-2, A6-1 closed; R7-1 = security R7-1 (fixed); R7-2 Minor question → C13 install records <base>/installed-from (tag and object id), the health check verifies that object, with a junk-tag-at-HEAD case.
Testing round 7: Y1-Y4 closed; Z1 Minor = security R7-1 (already fixed);
Z2 Minor prose → C13 names the post-signature D18 checks that block, and
the blocking case uses the pre-M11 list signature.

## Saturation call (round 7)

Rounds: 7. Round 7's findings, as the experts labelled them: security
R7-1 Minor prose; functionality R7-1 Minor prose, R7-2 Minor design
(question); testing Z1 Minor design, Z2 Minor prose. No Critical or
Major is open in any category. Z1 and the two R7-1s are one wording
contradiction, R7-2 asks for one stated rule, Z2 asks for named checks:
each was resolved in the plan text without changing a contract, control
class or invariant. Exit by saturation; nothing is carried forward.
