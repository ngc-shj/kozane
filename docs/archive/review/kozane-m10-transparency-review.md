# Plan review: kozane-m10-transparency

## Round 1 (2026-11-07)

Three reviewers (functionality, security, testing) read the first draft.
Totals: Critical 1, Major 26, Minor 13 (one Adjacent per reviewer).
Every finding was applied to the plan; none was rejected. Where findings
from different reviewers named one defect, they are merged below.

### Functionality

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| F1 | Major | A format bump inside the signed body wedges deployed gateways: a re-signed head N is PrevMismatch, and the ledger forbids re-issue | D3: `format` stays 1; the proof goes in the zero tail after `sig_mldsa65`; an existing head is logged afterwards |
| F2 | Major | Existing ledgers become unverifiable | F1's design keeps every M8 slot valid (`proof_len = 0`) |
| F3 | Major | Proof-less intermediates (sign, diff, provision staging) have no structure | C3: walk accepts `proof_len = 0` with a zero rest; presence required in `judge`, log-attach, `verify --slot`, provision |
| F4 | Major | An "unlogged" outcome is unreachable with the current `SlotView` | C3: classifies as `BadSignature` (same rank, I5.3 unchanged) with reason `PolicyUnlogged` beside it; reason count 13, below the `0x0340` assert |
| F5 | Major | An audit Record cannot carry a 32-byte log id and u64 size | C3: `PolicyLogged` (log index, size in `a`/`b`) plus four `PolicyLoggedRoot` records, block `0x03b0`; `Accepted.log` is an index |
| F6 | Major | `release.py make` cannot require a proof offline | C5: `make` offline, `attach-proof` added; submit tool covers both messages |
| F7 | Major | Nothing selects the test or production trust policy | D6: gateway takes it from compiled config, release make pins the production text; host tools by test-seams only (merged with T1, S4) |
| F8 | Major | Two release adjudicators | C5: one `verify_release(…, proof, submitter, policy)`; submitter key read from `/etc/kozane/release-keys` via checked fds (also closes S9) |
| F9 | Major | The R42 member set is under-derived | C3: derived from `walk(|header(|contents(|open(|split(` over crates, host, tools, tests; members named |
| F10 | Minor | The signed byte range is not named | D2: `slot[..sig_end]`, `sig_end = sig_start + 64 + 3309` |
| F11 | Minor | Does the monitor scan both logs and re-read everything? | C6: per log, from its stored checkpoint |

### Security

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| S1 | Major | C1 counts a duplicate cosignature once; sigsum-go v1.0.0 refuses the parse | C1 step 1: parse `Reject`; C7 variant with its allow pair |
| S2 | Major | The monitor trusts the ledger and the log's answers and is co-located with the signers | C6 raised to Major: quorum, consistency from its own checkpoint, root recomputation, ledger verified on its host; exit 2 for "could not examine"; D9 host separation |
| S3 | Major | D5 assumes witnesses independent of the logs; all share one parent | Threat model, D5, RM10-1/3 restated; accepted root in the audit line; monitor checks it (C6 step 5) |
| S4 | Major | Policy switch unspecified; test keys public; symbol check vacuous; host tools unguarded | D6, C2 leak check by key bytes with positive control, C5 test-seams only (merged with F7, T1, T11) |
| S5 | Major | Revocation now depends on log, witness and quota availability | RM10-6, scenario 4, C10 runbook (operational eviction, token rotation), P7 latency probe |
| S6 | Minor | Tree head and cosignature messages and unknown/bad cosignature handling unspecified | C1 steps 4–5 written out; C7 variants |
| S7 | Minor | `PROOF_MAX` from one sample; slot proof not canonical | C1: analytic bound with `COSIG_MAX`; C4: log-attach keeps policy witnesses only (merged with T7) |
| S8 | Minor | Submitter key custody, token key, rotation order | D4, C10 |
| S9 | Minor | Where does the launcher read the submitter key? | C5: `/etc/kozane/release-keys/sigsum-submitter.pub`, checked fds |
| S10 | Minor | Proof-less v1 entries in the ledger under `verify --ledger` | C4: valid history that cannot reach a gateway; the PD is the control |
| S11 | Minor | Two citations stronger than their sources | D6 "should not change"; RM10-5 cites seasalp.md, per domain suffix, per log |
| A1 | Minor (Adjacent) | PCR 9 varies with a re-attached proof; slot migration order | D3 notes PCR 9; P5 and C3's migration case; C10 runbook order |

### Testing

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| T1 | Critical | `make test` boots the shipped image, which could never accept a test-log proof | D6: trust policy from compiled config; run.py renders the test policy (merged with F7, S4) |
| T2 | Major | The oracle passes when both verifiers refuse everything | D8 / C7: expected verdicts; DIFF-ACCEPT and DIFF-REFUSE; test policy text from the generator's seed; loud tool errors; corrupted policy self-test |
| T3 | Major | Variants and P1 classes not enumerated | C7 lists them; malleable encodings by scalar arithmetic and fixed encodings |
| T4 | Major | The proof check takes over `half_bad` and release negatives and their needles | C3/C5: check order stated; negatives log their own tampered prefix; every `policy-*` case re-run |
| T5 | Major | D2 has one source; domain separation untested | C7: independent Python KAT self-test; cross-domain fixtures in C3, C5, C7 |
| T6 | Major | No production-policy accept test before the owner's fixture | P3's public proof committed now with derived negatives; Go/No-Go row OWN |
| T7 | Major | `PROOF_MAX` from one sample; no boundary allow cases | C1 bound and boundaries; C3 render headroom (merged with S7) |
| T8 | Major | Monitor tested only on its deny case | C6 acceptance: exit 0/1/2 cases (merged with S2) |
| T9 | Major | C9's red-proof hits the harness's copy | C9: production `step` and `with_handle` from a library; positive control; partition |
| T10 | Major | Gate wiring incomplete | C11 rewritten: make target, MIR via `kani_crates`, counts, check-pins rules, partition, bolero corpus and `render` |
| T11 | Major | A symbol check passes for a `const` table | C2 leak check by key bytes (merged with S4) |
| T12 | Major | `sigsum-verify` dependency and the submit wrapper untested | C4 acceptance |
| T13 | Minor | C8 validation conditional; can libvirt run `kozane-vm`? | P6 decides C8; validator required; negative fixture |
| T14 | Minor | No Go in the image; worker parity; raw-hash input mode | P2 |
| T15 | Minor | C2 has two clauses and one mutation | C2: a mutation per clause; parser fixtures |
| T16 | Minor | The allow case does not assert the new audit fields | C3 allow case; C11 AUDIT-VERIFY-FIXTURES |
| T17 | Minor | M9 environment lessons not carried | C11 M9 lessons |

### Recurring Issue Check

- **Functionality:** R3 checked (F9); R38 checked (F1, ledger re-issue wedge); R42 checked (F9); R48 checked (F8); R50 checked (F4); others N/A or no finding.
- **Security:** R29 checked (S11; D7's sigsum-rs claim unverified, not load-bearing); R38 checked (S8); R41, R51 checked, no finding; R42 checked (S10); R48 checked (S1, S6); R49 checked (S2, S3, S4, S8); R50 checked (S4); R53 checked (S7); RS5 checked, no finding (pinned by content).
- **Testing:** R3 checked (T10); R16 checked (T14); R42 checked, no finding beyond F9; R50 checked (T2, T8, T12, T13); R53 checked (T7); RT5 checked (T9); RT7 checked (T10, T11, T15); RT8 checked (T4); RT9 checked (T2, T5); RT10 checked (T7, T8, T12); RT1, RT4, RT11 not triggered.

## Round 2 (2026-11-07)

Totals: Major 19, Minor 7. All applied; none rejected. Round-1 items
reopened by round 2: F3, F4, F5, F7/T1/S4, F9, T3, T7, T8, T9, T11, S2
(partly), S7 — each closed by the round-2 resolution named below.

### Functionality

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| F2-1 | Major | Audit payload in `Record.b`, the producer's lost count | C3: values in `a` only; size lo/hi plus eight root records; one line per record; audit-verify assembles consecutive groups (merged with S2-1) |
| F2-2 | Major | The 8-record policy log page overflows; `Ready` dropped | C3: `log::SLOTS` 24, const assert on the worst case, push boundary test, `Ready` needle |
| F2-3 | Major | `Unlogged` needs a `Reject` variant; `Unavailable{PolicyUnlogged}` unreachable; arithmetic and check order wrong | C3: `Reject::Unlogged` at 12 with BadSignature's rank; deny cases via the per-slot line; tie case; `0x033c`; judge order |
| F2-4 | Major | Provision reads proof-less ledger entries | C4: `log-attach` stores the proof; `policy slot` composes; provision writes and checks the composed slot |
| F2-5 | Major | `release.py` never sees the config | D6, C2: the check is on `published.img` from public files (merged with T2-1, S2-2) |
| F2-6 | Minor | R42 member set mislocated and incomplete | C3: grep widened; members classed |
| F2-7 | Minor | What does an absent `[transparency]` render? | C3: empty policy and zero key, refused before C1 |

### Security

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| S2-1 | Major | Same as F2-1 | C3 |
| S2-2 | Major | The guard is on a path node images never take; test keys public | D6: marker plus NodeConfig digest; C2 image check in make, verify and `verify_release` |
| S2-3 | Major | The seams release verifier shares `RELEASE_BIN`; SEAMS=0 unchecked | C5: own target dir; `SEAMS=0` required; `--release-bin` only with SEAMS=1 and a signed `seams=1` that production refuses (merged with T2-2) |
| S2-4 | Major | Monitor: missing state, out-of-view sizes, no freshness, roots from unverified captures | C6: `init`, exit 2 on missing state; size rules; 24 h freshness; roots only from an audit-verify pass; incomplete group or lost → exit 2 |
| S2-5 | Major | The release list has no provenance | C6: signed `v*` tags against the pinned owner tag key |
| S2-6 | Major | Downgrade to a pre-M10 image bypasses the proof | Threat model, RM10-7, `RELEASE_SEQ` 2, monitor flags old-release acceptances, runbook retires old envelopes |
| S2-7 | Minor | Asymmetry list incomplete; 63-bit and 63-node limits | C1 limits; D8 lists stricter-side asymmetries; `sigsum-verify -p --raw-hash` |
| S2-8 | Minor | Monitor looks up messages, not checksums; leaf undefined | C6 step 4, C1 step 7, D2 |
| S2-9 | Minor | One watched key across rotation | C6 state: every pinned key until retired; fixture |

### Testing

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| T2-1 | Major | `release.py make` has no config input; would break run.py's release steps | C2 image check; C5 run.py release steps via the seams verifier |
| T2-2 | Major | C5's allow side cannot run | C5 `release-seams` target, `--release-bin`, allow under seams, deny under shipped |
| T2-3 | Major | Leak check subject unresolved | C2: `published.img`, and the `repro` image after `repro`; stale/absent refused |
| T2-4 | Major | Positive control proves one encoding | C2: raw, lower/upper hex, base64; a case per embedding |
| T2-5 | Major | `PROOF_MAX` exact case unbuildable; 64 nodes unbuildable | C1 `L_MAX` from C7's synthetic path; `PROOF_MAX + 1` refused before parse |
| T2-6 | Major | Some P1 classes unbuildable; verdict-only comparison | P1 buildable classes, observed verdicts; expected `Reject` per refusal |
| T2-7 | Major | C7 cannot supply C6's fixtures | C7 forked tree, consistency proofs, responses; C6 transport seam; checkpoint byte-identical |
| T2-8 | Major | C9 named frames without scrubs | C9: `kz_client_on_datagram` and a public `net::session` step; P39 lock |
| T2-9 | Minor | P5's M9 half outside run.py | P5 recorded once from v0.2.0; C3 both-proof-less deny |
| T2-10 | Minor | OWN gate and manifest keys missing | Go/No-Go OWN; C11 keys |

### Recurring Issue Check

- **Functionality:** R3, R29 (F2-3), R38, R40 (F2-1), R42 (F2-6), R48 no finding, R50 (F2-5), R53 (F2-2), RT8/RT10 folded.
- **Security:** R3 (S2-2), R29 (S2-7, S2-8), R38 (S2-6), R41/R49 (S2-2, S2-3, S2-6), R42 no finding, R48 (S2-7), R50 (S2-3, S2-4), R51 no finding, R55 (S2-4), R56/R57 (S2-4), RS5 no finding, RT9 (S2-8).
- **Testing:** R3 (T2-1), R16 and R42 no finding, R50 (T2-3), R53 (T2-5), R56 (T2-7), RT5 (T2-8), RT7 (T2-4, T2-8), RT8 (T2-6), RT9 (T2-2), RT10 (T2-2, T2-5, T2-7); RT1, RT4, RT11 not triggered.

## Round 3 (2026-11-07)

Totals: Major 17, Minor 11. All applied; none rejected. Most findings hit
round 2's image check and seams design, which was rebuilt around one
fixed-layout trust blob and one Rust check whose expectation comes from
the verifier binary's own build.

### Functionality

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| F3-1 | Major | No byte form of "the production table"; marker unproven | C2: `KZTP` trust blob as one `#[used] static` the PD decodes; magic exactly once, byte-equal; marker dropped |
| F3-2 | Major | `pin-firmware` cannot run the image check; Python/Rust twin | C2/C5: one Rust `check_image`; `verify_release` takes image and desc (merged with S3-1, T3-3) |
| F3-3 | Major | Seams path does not reach the image check | C5: expected blob from the binary's compiled policy (merged with T3-2, S3-7) |
| F3-4 | Major | `tools/policy` and provision have no test-policy source | C4: `policy-seams`; provision's SEAMS rules (merged with T3-4) |
| F3-5 | Minor | `seams` must be a required manifest key | C5: required 13th key; `Missing(seams)` case |
| F3-6 | Minor | Kani unwind at `SLOTS` 24 | C11 |
| F3-7 | Minor | Test asserting StateRefused is last | C11 |
| F3-8 | Minor | Default config lacks `[transparency]` | C2: default config carries the production policy and a placeholder key (merged with T3-9) |
| F3-9 | Minor | Policy digest in `node.sha256` needs a fleet format bump | D6: dropped; the pin binding the media is the control |

### Security

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| S3-1 | Major | No image subject in `pin-firmware`; booted media not bound | C5: pin gains media digests; launcher refuses others; M9 pin needs re-pin |
| S3-2 | Major | Signed tags give no release message | C6: `sigsum-monitor ack` list on the monitor host |
| S3-3 | Major | Old-size roots wedge the monitor at exit 2 | C6: consistency proof from the old size with the gateway's root |
| S3-4 | Major | Failed, withheld or stale captures unspecified | C6: per-gateway anchor, `audit-verify --after`, 24 h staleness |
| S3-5 | Major | RM10-7 inaccurate on pin and sealing | RM10-7 restated; C10 migration rotates the audit key |
| S3-6 | Minor | Control class against modified builds; submitter key unbound | C2: class stated (SC55); submitter key inside the blob |
| S3-7 | Minor | `make`'s image check under `--release-bin` | C5 (with F3-3) |
| S3-8 | Minor | Freshness has no upper bound | C6: `[now − 24 h, now + 5 min]`, both inclusive |
| S3-9 | Minor | Downgrade vs incomplete-group precedence | C6: `ReleaseSeq` < 2 first; exit 1 wins (merged with T3-7) |

Also from S3's resolution check: `sigsum-verify` needs `-k`; P2 and C7 now pass it.

### Testing

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| T3-1 | Major | Image check cannot run inside check-pins | C11: `image-check` step between `repro` and `test` on a digest-pinned copy |
| T3-2 | Major | run.py and test_release.py steps cannot pass | C5: blob from the binary; synthetic images carry the test blob; `manifest_fields` via seams; target deps |
| T3-3 | Major | `pin-firmware` deny case has no subject; feature propagation | C5 (with S3-1); `kozane-vm/test-seams` enables `release/test-seams` |
| T3-4 | Major | No trust-policy source for tools/policy | C4 (with F3-4) |
| T3-5 | Major | Leak search clauses untested; binary check lacks deny case and target | C2: raw, hex, base64 each a case; seams binary refused; `make leak-check` |
| T3-6 | Major | C6 causes not constructible | C6: `--now`, ack fixtures from C5, captures from the audit-verify builder, changing-response seam |
| T3-7 | Major | Downgrade fixture shape and precedence | C6 (with S3-9): M9-shape fixture; order red-proof |
| T3-8 | Major | C9 vacuous path; frames and mutation target | C9: install-record assertion; seqpacket peer off the scanned stack; wrapper called by `session` |
| T3-9 | Minor | Default config before OWN | C2 (with F3-8) |

### Recurring Issue Check

- **Functionality:** R3 (F3-4, F3-9), R40 (F3-5), R41 (F3-2, F3-4), R42 (F3-9), R48 (F3-2), R49/R50 (F3-1), RT7 (F3-1), RT9 (F3-2); R29, R38, R53 no finding.
- **Security:** R29 (S3-5), R38 (S3-3), R41 (S3-1), R47 (S3-6), R48/RT9 (S3-1), R49 (S3-1, S3-2, S3-5, S3-6), R50 (S3-2, S3-4), R56 (S3-3), R57 (S3-8), RT1 (S3-9); R51, R55, RS5 no finding.
- **Testing:** R50 (T3-1, T3-6), RT1 (T3-7), RT5 (T3-2, T3-3, T3-4, T3-8), RT7 (T3-1, T3-5), RT8 (T3-8), RT9 (T3-3), RT10 (T3-2, T3-4, T3-6); R3, R16, R42, R53 no finding.

## Round 4 (2026-11-07)

Totals: Major 14, Minor 10. All applied; none rejected. No finding
changed the design; they closed the M9-pin upgrade path, the monitor's
state model, the PD-reads-`TRUST` gate, and fixture construction.

### Functionality

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| F4-1 | Major | An M9 pin blocks the migration's re-pin | C5: `pin-firmware` reads an M9 pin for its floor; launcher refuses it by name (merged with T4-2, S4-8) |
| F4-2 | Major | Monitor `ack` and ledger accounting have no seams path | C6: `--release-bin`/`--policy-bin` under the SEAMS rule (merged with T4-4) |
| F4-3 | Major | Audit-key rotation wedges the monitor | C6: `enrol` with the provisioning record and the gap rule; C10 step (merged with S4-4) |
| F4-4 | Minor | Unlisted fixtures broken by the pin and manifest keys | C5: fixtures listed and rebuilt (merged with T4-3) |
| F4-5 | Minor | `TRUST` in `config` would land in eleven PDs | C2: `pub const` in config, the one `#[used]` static in `pd-policy`; check-pins rule; deny case |
| F4-6 | Minor | Placeholder check does not check keys; gate key unstated | C2: zero placeholder key file; byte compare; zero key refused by make/verify (merged with T4-1) |
| F4-7 | Minor | Two shipped-verifier denies unbuildable through `pin-firmware` | C5: non-seams `tools/release` unit tests; check-pins rule on the call |

### Security

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| S4-1 | Major | One non-zero run freezes every anchor | C6: per-subject state; persisted findings file; captures concatenated since the anchor |
| S4-2 | Major | A fork above the public head is exit 2 forever | C6: head quorum timed at or after receipt makes it exit 1 |
| S4-3 | Major | No gate catches the PD reading something other than `TRUST` | C2: `decode` requires magic at offset 0; check-pins rule; red-proofs |
| S4-4 | Major | No first run or new-key path for anchors | C6: provisioning record; `enrol` with srk/reset gap rule (with F4-3) |
| S4-5 | Major | RM10-7 claims detection a host admin defeats | RM10-7 and the threat model restated |
| S4-6 | Minor | FAILED capture hides exit-1 findings | C6: `verified=yes` acceptances still examined |
| S4-7 | Minor | What does an ack check beyond keys the attacker has? | C6: custodian-only ack; manifest commit reachable from an owner-signed tag; scenario 3 "requests an ack" |
| S4-8 | Minor | Does `pin-firmware` read an M9 pin as the floor? | C5 (with F4-1) |

### Testing

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| T4-1 | Major | `image-check` has no submitter key | C2 (with F4-6) |
| T4-2 | Major | No test replaces an M9 pin | C5 (with F4-1) |
| T4-3 | Major | Existing pin and launcher fixtures go vacuous | C5 (with F4-4) |
| T4-4 | Major | `ack` has no seam | C6 (with F4-2) |
| T4-5 | Major | Seams-at-default cases overwrite shared outputs | C11: temporary tree copy, `finally`, post-suite `SEAMS=0` check |
| T4-6 | Minor | Genesis-pinned tool builds lack `test-seams`; `policy-seams` consumer | C4: `build_binary(pin)` adds it; consumers named; C3 kzc and kvm suites attach proofs |
| T4-7 | Major | Group reader tested only on hand-typed lines | C6: run.py's allow capture through `audit-verify --events` and the reader |

### Recurring Issue Check

- **Functionality:** R3 (F4-4), R29 (F4-6), R38 (F4-1, F4-3), R41 (F4-2), R49 (F4-5), RT2/RT10 (F4-2, F4-7); R40, R42, R48, R50, R51, R53 no finding.
- **Security:** R38 (S4-1, S4-4), R49 (S4-2, S4-3, S4-5), R50 (S4-6), R55 (S4-4), R56 (S4-1), R57 (S4-2), RT7 (S4-3); R3, R29, R41, R47, R48, R51, RS5 no finding.
- **Testing:** R3 (T4-3), R38 (T4-2), R41 (T4-4), R50 (T4-1), RT1 (T4-7), RT5/RT8 (T4-3), RT10 (T4-1, T4-2, T4-4), RT11 (T4-5); R16, R42, R53 no finding.

## Round 5 (2026-11-07)

Reviewers were asked for Critical and Major findings only. Totals:
Major 6 (two shared between reviewers, so four defects), Minor 6. All
applied; none rejected.

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| S5-1 / F5-1 | Major | `enrol`'s gap rule can never be met: provision records carry reset 0 and a new SRK, anchors reset ≥ 1 | C6: `enrol` split into new gateway, `--rotate` (anchor kept, `--anchor-pub OLD`, successor rule) and `--reprovision` (two record signatures, srk differs, discontinuity finding); fixtures from real `provision record` |
| S5-2 | Major | The ack's tag check binds only the attacker-written `commit` | C6: owner ack key signs the built release's checksum (`ssh-keygen -Y`, namespace `kozane-release-ack`), held apart (C10); tag check dropped |
| T5-1 | Major | ack trust inputs absent from state and seams | C6: release keys dir and the ack allowed-signers in monitor state; per-clause denies (with S5-2) |
| F5-2 | Major | No production allow can be built for the shipped release path or the shipped policy tool before OWN | C4, C5: claims withdrawn; OWN widened to bundle and release under the shipped tools, with flipped-byte denies |
| F5-3 | Major | P3's proof cannot verify without its message | P3: an entry with a public message, committed with provenance, or the pre-OWN claim withdrawn |
| T5-2 | Minor | Temporary-tree recipe misses `release.py`'s ROOT inputs | C11: build-info checked before other ROOT inputs; allow carries them |
| T5-3 | Minor | Dropping record 7 from a raw capture is a FAILED, not an incomplete group | C6: drop the event line from `--events` output; counted in the integration cases |
| T5-4 | Minor | No case for a pin of neither shape; floor red-proofs | C5: 3-key and unknown-key pins; floor red-proved per shape |
| T5-5 | Minor | No build for the pinned shipped binary | C4: own pinned non-seams target directory |
| F5-m1 | Minor | `decode`'s magic constant may duplicate `KZTP` in rodata | C2 note; the magic-count check shows it |
| F5-m2 | Minor | `check_launch.py` not listed | C5 fixture list |

### Recurring Issue Check

- **Functionality:** R3, R29 (F5-3), R38 (F5-1), R41 (F5-2), R50 (F5-1); R42, R48, R49, R53 no finding.
- **Security:** R29, R38, R49, RT1 (S5-1); R49 (S5-2); R47 Minor at most, not raised; others no finding.
- **Testing:** RT2, RT7, RT8, RT10, R41 (T5-1); RT8 (T5-3); RT10/RT7 (T5-4); RT11 (T5-5); R3, R16, R42, R50, R53, RT1, RT5 no finding.

## Round 6 (2026-11-07)

Critical and Major only were asked for. Security: no Critical or Major.
Totals: Major 5 (functionality 3, testing 2; F6-1 and T6-1 are one defect),
Minor 14. All applied; none rejected.

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| F6-1 / T6-1 | Major | OWN's shipped-tool acceptances cannot run (fixed-path launcher; zero genesis pin; only proofs committed; `release_seq` equality) | OWN row: commit the composed slot, `keys-pub` and the whole release dir; gate `verify --slot` and the non-seams `verify_release` unit test; `pin-firmware`, `log-attach`, `slot` under production become recorded owner steps; C4's deny uses the genesis-pinned non-seams binary |
| T6-2 | Major | OWN's flipped-byte deny stops at the signature check | C5, OWN: proof-byte and short-quorum denies with C1's text; signed-byte deny kept separately |
| F6-2 | Major | `ack` needs `ssh-keygen`, absent from the dev image | P2: `openssh-client` from the pinned snapshot; C6: missing-`ssh-keygen` PATH case |
| F6-3 | Major | C10's migration still enrols with the provisioning record | C10: `enrol --rotate` after the anchor is current; C6 allow line reworded |
| S6-1 | Minor | `audit.pub` integrity | C6: second-channel digest compare; otherwise packager trust (RM10-7 class), stated |
| S6-2 | Minor | New-gateway `enrol` may replace an anchor | C6: refused for an enrolled gateway; case |
| S6-3 / T6-3 / F6-4 | Minor | Which record keys; record fleet and node; signature inputs; twin | C6: per-fleet record keys and per-gateway fleet/node in state; `--record-sigs`; imports `verify_record`; denies incl. reset 1 |
| S6-4 | Minor | Unexamined captures at rotate/reprovision | C6: refused until the anchor is current |
| T6-4 | Minor | Same-boot resume across a key change untested | C6 case and red-proof |
| T6-5 | Minor | Missing `ssh-keygen`, wrong namespace | C6 cases and red-proof |
| T6-6 | Minor | P3's condition not carried into C1, C7, C11 | each now conditional |
| T6-7 | Minor | No way to clear a finding | C6: `clear <finding>` and its case |
| T6-8 | Minor | C4's shipped deny refuses on the zero genesis pin | C4 (with F6-1) |
| F6-5 | Minor | OWN release turns red at the next `RELEASE_SEQ` | C5: the unit test does not compare against the current seq |
| F6-6 | Minor | P3 does not commit the submitter key | P3 |

### Recurring Issue Check

- **Functionality:** R3 (F6-3), R16/R50 (F6-2), R29 (F6-5), R38 (F6-3), R41/RT10 (F6-1); R42, R48, R49, R53 no finding.
- **Security:** R3, R38, R41, R49, R50 Minor only (S6-1..S6-4); R29, R47, R48, R51, R55, R56, R57, RS5, RT1 no finding.
- **Testing:** R41/R50/RT10 (T6-1), RT8 (T6-2, T6-8), R3/RT9 (T6-3), RT7 (T6-4), R50 (T6-5), R29 (T6-6); RT1, RT4, RT5, RT11, R16, R42, R53 no finding.

## Round 7 (2026-11-07)

Critical and Major only were asked for. Totals: Major 6 (four defects),
Minor 2. All applied; none rejected.

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| S7-1 | Major | Every legitimate release becomes a persisted finding whose only exit is a `clear` the owner ack does not control; bundle ledger-copy timing | C6: `ack` removes its checksum's findings atomically on a verified `ack.sig`; `clear` needs a reason and appends to a reported cleared log; C10: ledger copy to the monitor before bundle submission |
| F7-1 / T7-1 | Major | `tools/policy` has no submitter-key source; shipped `verify --slot` runs no C1 | C3, C4: `--keys-pub/sigsum-submitter.pub` for every C1-running command; `verify --slot` requires a proof and runs C1; zero or missing key a named refusal |
| F7-3 / T7-2 | Major | OWN release commits no verifying keys | OWN: the owner's release public-key directory committed; key-swap deny via the blob check |
| F7-2 | Major | `--reprovision` blocked forever by failing captures | C6: "examined" = run over and outcome persisted; `--rotate` needs a current anchor, `--reprovision` only examined captures (FAILED ones become findings) |
| F7-m1 | Minor | Does `verify --slot` run C1? | Yes (C3, C4) |
| F7-m2 | Minor | Runbook demands reset + 1 only | C10 aligned with `successor()` |

### Recurring Issue Check

- **Functionality:** R3 (F7-3), R29 (F7-m2), R38 (F7-2), R41/R50 (F7-1); R42, R48, R49, R53 no finding.
- **Security:** R38/R49 (S7-1), R3 (S7-1 sibling); R29 cosmetic; R41, R47, R48, R50, R51, R55, R56, R57, RS5, RT1 no finding.
- **Testing:** R3, R29, R41, RT8, RT10 (T7-1); R41 (T7-2); RT1, RT5, RT7, RT11, R16, R50, R53 no finding.

## Round 8 (2026-11-07)

Critical and Major only were asked for. Security: no Critical or Major.
Totals: Major 5, Minor 7. All applied; none rejected.

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| F8-1 | Major | `verify --ledger` stops verifying after a submitter rotation | C4: retired keys in `keys-pub` for history; current key only for `slot`, `verify --slot`, `log-attach`, provision; ambiguity refused; C10 rotation step |
| F8-2 | Major | Monitor has no bundle `keys-pub` for its `verify --ledger` call | C6 state: per-fleet policy `keys-pub`; deny with the copy's own keys |
| F8-3 | Major | `ledger restore` drops `proofs/`; not in the member set | C4: `copy_ledger_tree` copies `proofs/`, `restore` re-checks; C3 member set |
| T8-1 / F8-m1 | Major | Round-7 instruction turned `verify --slot` allow callers into refusals; no pre-OWN test of its C1 | C4: allow callers use a proofed slot via seams; check order after fleet/package-node; no-proof, structural and spliced denies; red-proofs |
| T8-2 | Major | Absent/zero/unreadable submitter key has no test | C4: per command, each case with no write; one-byte boundary; red-proofs |
| T8-3 | Minor | Who copies `sigsum-submitter.pub` into key dirs; ledger with no proofs | C3 member set (fixtures copy the test key), C10 (operator copies the real one); key always required |
| T8-4 | Minor | `clear` without a reason has no deny | C6 case and red-proof |
| F8-m2 | Minor | `log-attach`/`slot` argv; OWN key file names | C4 argv; OWN `.pub` names |
| F8-m3 | Minor | Examined outcome; cross-file atomicity; `delete_keys` | C6 state: per-capture outcome; one directory replaced by rename; `verify_record` with no delete keys |

### Recurring Issue Check

- **Functionality:** R3 (F8-2), R29 (F8-m2), R38 (F8-1), R41/RT10 (F8-m1), R42 (F8-3); R48, R49, R50, R53 no finding.
- **Security:** R3, R38, R49 checked (S7-1 closed); R41/R50 Minor (monitor `keys-pub`, fixed as F8-2); others no finding.
- **Testing:** R41/RT10 (T8-1), R50/RT8 (T8-2), R3/R42 (T8-3), RT10 (T8-4); RT1, RT5, RT7, RT11, R16, R53 no finding.

## Round 9 (2026-11-07)

Critical and Major only were asked for. Functionality and security: no
Critical or Major. Totals: Major 1, Minor 9. All applied; none rejected,
except three security Minors deferred to Phase 2 as implementation detail
(below).

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| T9-1 | Major | The S5-1 deny goes vacuous once its copy carries a proof; no binary rule for ledger-level calls on proofed ledgers | C4: C3's targeted-check rule carried to `test_policy.py`; ledger-level calls on proofed ledgers run the seams binary; S5-1 copy drops `proofs/`, narrowed needle, allow pair, red-proof |
| T9-2 / F9-m2 | Minor | `restore`, `approve-restore` missing from the C1-running list and key cases | C4 list and key matrix |
| T9-3 | Minor | Ambiguous, zero and unreadable retired keys have no case | C4 cases and red-proofs |
| T9-4 | Minor | Absent-key case may use a proofed ledger | C4: run on a ledger with no proofs; lazy-load red-proof |
| F9-m1 | Minor | `approve-restore` copies no tree | C3, C4 wording |
| F9-m3 | Minor | `restore` checks the source, then reads it again to copy | C4: staging directory, re-check there, rename |
| S9-m1 | Minor | `rename(2)` cannot replace a non-empty directory | Phase 2: symlink swap or `RENAME_EXCHANGE`, with crash recovery |
| S9-m2 | Minor | Concurrent monitor runs | Phase 2: a state lock |
| S9-m3 | Minor | Who updates long-lived monitor state | Phase 2: custodian-only atomic commands, keeping D9's custody claim |

### Recurring Issue Check

- **Functionality:** R3 (F9-m2), R29 (F9-m1), R51 (F9-m3); R38, R41, R42, R48, R49, R50, R53 no finding.
- **Security:** R3, R25/R48, R38, R49, R51, R56 no finding; R41/R50 Minor (S9-m1..m3).
- **Testing:** R42/RT10 (T9-1), R3 (T9-2), R50/RT8 (T9-3, T9-4); RT1, RT5, RT7, RT11, R16, R29, R53 no finding.

## Round 10 (2026-11-07, verification)

Functionality and testing re-checked the round-9 edits.

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| F10-m1 | Minor | C4 control class omits `restore`, `approve-restore` | C4 |
| F10-m2 | Minor | Rename onto a `--dir` created after the check | C4: `RENAME_NOREPLACE`, refused rename is a refusal |
| F10-m3 | Minor | Does the staging re-check include the chain and signatures? | C4: the full `verify --ledger` check on the copied bytes |
| T10-1 | Minor | `approve-restore`'s absent-key case may run on a proofed copy | C4: on a copy with no proofs, in the lazy-load red-proof |
| T10-2 | Minor | S5-1 allow pair differs from the deny in two ways | C4: the allow copy also drops `proofs/` |

Round 10: no Critical or Major from either reviewer; security had none
since round 8. The plan is locked (Go/No-Go C1–C11 locked; OWN stays
pending as M10's closing condition).
