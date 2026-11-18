# Plan Review: kozane-m11-operate

## Round 1

Date: 2026-11-18. Initial review. Local LLM pre-screen skipped (Ollama unavailable).
Merge: by hand (Ollama unavailable), joined on the experts' json indexes.

**Convergence.** These findings were raised by two experts each:

| Topic | Findings |
|---|---|
| byte-offset segments vs the anchor rule | F1, S10 |
| kozane-mon running docker | F19, S3 |
| copytruncate | F3, T4 |
| tick notification and OnFailure | T2, S9 |
| health gate | F10, S11 |
| attestation accounting | F14, S7 |
| reinstall refusal | F6 (adjacent to testing) |

### Functionality findings

| ID | Sev | Label | Finding | Disposition |
|---|---|---|---|---|
| F1 | Critical | design | Byte-offset segments cannot pass `run`'s anchor contract; hourly segments often hold no signed checkpoint | D5: the monitor reassembles and waits for a checkpoint. P2 is rewritten around `run` |
| F2 | Major | design | Re-ship and an interrupted tick are not idempotent | D4 (gen, offset) dedup; C2 removes an inbox file only after receive succeeds |
| F3 | Major | design | (inode, offset) cannot see copytruncate; rotation loses bytes | D3: lossless rotation by kozane-vm; logrotate withdrawn |
| F4 | Major | prose | A FAILED or gapped capture is an exit-2 cause, not `failed-capture` | D2 wording |
| F5 | Major | design | The C8 upgrade leg is infeasible (no prefix seam; one RELEASE_SEQ per commit; N unbootable under the pin) | D8, C4 seam, C5 boots N outside the launcher |
| F6 | Major | design | The reinstall refusal comes from release.py's source check, not the pin | D8: refusal shown at the pin and at the install seq check |
| F7 | Major | design | Old package not recoverable; lower-min_release recovery blocked by the pin | D9: fix-forward only; pkg moved aside |
| F8 | Major | design | Fencing has no slot write or reboot | D11: `write-slot`; the fence is claimed on `status` |
| F9 | Major | design | The monitor never sees BelowFloor | D7: `unavailable` finding |
| F10 | Major | design | Health gate has no anchor and breaks "root never parses" | D9: health judged by monitor `status` |
| F11 | Major | design | Rebuild inputs incomplete; boot.desc needs secrets; kozane_vm from z1mn | D12, D13; P3's reference fixed |
| F12 | Major | design | dev_image is a Dockerfile hash | D12 |
| F13 | Major | design | `unrebuilt` has no time base; release 2 would alarm | D15: ack times; release 2 rebuilt in C9 |
| F14 | Major | design | Rebuilder keys, clearing and delivery unspecified | D15 |
| F15 | Minor | prose | Release 3 commit is not the closing build | D8: release commit X |
| F16 | Minor | prose | User vs system unit; tick timeout | D6 |
| F17 | Minor | question | Runbook zeroizes a blob reseal needs | D10, P4, C11 |
| F18 | Minor | design | load_state already migrates implicitly | D7, forbidden pattern |
| F19 | Minor | adjacent | Docker as kozane-mon is root-equivalent | D6, P6 |

### Security findings

| ID | Sev | Label | Finding | Disposition |
|---|---|---|---|---|
| S1 | Critical (escalate) | design | The session's ssh to ul9c and mrx33 voids the off-gx10 checks | Open as O2, the owner's decision. Project context restated |
| S2 | Critical (escalate) | design | A boot's tail can be withheld silently (a note, not FAIL) | D2: standing reboot cause plus `lagging`; RM11-1 and SC67 for the rest. Decided under the owner's "security first" rule; the alert cost is the owner's reboots only |
| S3 | Major | design | kozane-mon conflates forced-command login, untrusted parsing, its own units and docker | D1, D6: kozane-inbox split, a system unit, no docker |
| S4 | Major | design | Notifier credential missing from R1 | R1; payload limited to ids |
| S5 | Major | prose | Fencing claimed as prevention against gx10 root | D11 control class; RM10-7 extended |
| S6 | Major | design | Floor judged without a total order | D7 |
| S7 | Major | design | Attestation counted without log inclusion or key-bound identity | D15: four conditions; D13: input origin |
| S8 | Minor | design | Forced-command input contract | C2 `receive` |
| S9 | Minor | design | Tick failure paths, standing alerts | D6, C2 |
| S10 | Minor | adjacent | Byte segments vs the anchor rule | D5 (with F1) |
| S11 | Minor | prose | Health check labelled a gate; D8 proxy | D9 |
| S12 | Minor | design | Leaf encoding needs a fixed-length sig | D14 |
| S13 | Minor | prose | Source of the host-key pin | R2, C1 |

### Testing findings

| ID | Sev | Label | Finding | Disposition |
|---|---|---|---|---|
| T1 | Critical | design | Missed-heartbeat alarm untested; the acceptance is vacuous | C2 unit-text acceptance; C9 step 3 missed-heartbeat alarm |
| T2 | Major | design | "Exactly one notification" untestable as specified | D6 exit semantics; C2 matrix |
| T3 | Major | design | The file notifier never fails or hangs | D6 timeout; C2 cases |
| T4 | Major | design | Truncate-then-regrow; owner and mode pairs | C1 acceptance |
| T5 | Major | design | Only forgery tested end to end | C3 and C8 (D5 continuity cases) |
| T6 | Major | design | No deny tests for the forced command | C2, C8 step 5, C9 step 1 |
| T7 | Major | design | migrate never rehearsed | C3, C8 step 6, C9 step 1 |
| T8 | Major | design | C3 rules tested on the deny side only | C3 paired cases |
| T9 | Major | design | Health check binding, timeout and recoverability untested | Health moved to `status` (D9); C4 acceptance |
| T10 | Major | design | Fence shown on the deny side only | C5 allow case |
| T11 | Major | design | The oracle covers a Rust builder no production path uses | C7 Python-vs-oracle case |
| T12 | Major | design | Per-field match; shim fidelity | C6 |
| T13 | Major | design | Count keys, allowlists, manifest; guard table | Testing strategy table |
| T14 | Major | design | C8 coverage; loopback teardown | C8 |
| T15 | Minor | question | test_deploy_doc covers only deploy.md | C11 |
| T16 | Minor | question | Quiet gateway vs stale; repeated segment | D4 (quiet = no ship; liveness by heartbeat lines) |
| T17 | Minor | prose | C9 observations | C9 preamble |

## Recurring Issue Check

### Functionality expert
- R1: rebuild and boot.desc must reuse tools/package and measure.py (F11).
- R2: grace, window and period need single constants.
- R3: rebuilder keys must join watched_keys, accounted and clearing (F14).
- R4: every tick reaches the notifier; the steady exit 2 defeats it (F1).
- R5: receive-then-move and the offset commit are not atomic (F2).
- R6–R8: n/a.
- R9: ship acknowledgement vs durable write (F2).
- R10–R11: n/a.
- R12: the monitor's event coverage omits `unavailable` (F9).
- R13–R14: n/a.
- R15: image.toml carries gx10 absolute paths into the rebuild (F11).
- R16: rehearsal vs production install path (F5); dev image on mrx33 (F12).
- R17: rehearsal cannot adopt install-release or upgrade (F5).
- R18–R21: n/a.
- R22: P2 asks about receive; the constraint is in run (F1).
- R23: n/a.
- R24: implicit setdefault path remains (F18).
- R25: ack time not persisted (F13).
- R26–R28: n/a.
- R29: false `failed-capture` claims (F4); P3 premise wrong for kozane_vm (F11).
- R30: n/a.
- R31: drop-capture would become routine (F1, F2).
- R32: timer service needs a real boot smoke (P1, C9).
- R33: n/a.
- R34: runbook zeroize vs re-package (F17).
- R35: fencing reboot step missing (F8).
- R36–R37: n/a.
- R38: FAILED/NOT_RESUMED wedge per occurrence (F1–F3).
- R39: zeroized blob vs reseal (F17).
- R40: segment shape vs audit-verify's start contract (F1).
- R41: old package recoverability, lower-min_release recovery (F7).
- R42: tick paths (F1, F16); watched-key members (F14); event kinds (F9).
- R43: n/a.
- R44: exit 2 cannot tell "no checkpoint yet" from failure (F1).
- R45–R47: n/a.
- R48: release.py seq equality vs pin `<` (F6).
- R49: fence claimed early (F8); downgrade detection overstated (F9).
- R50: health from console lines with no anchor (F10).
- R51: rotation bound by an inode copytruncate never changes (F3).
- R52: n/a.
- R53: hourly period vs ~64-min checkpoints (F1).
- R54–R55: n/a.
- R56: offset and anchor heal on re-ship (F2).
- R57: inbox ordering key (F2).

### Security expert
- R1: one verifier for rebuild; one acceptance reader for health (S11).
- R2: grace and CAPTURE_MAX vs the receive bound need single sources (S8).
- R3: O_NOFOLLOW and owner checks also for the receiver and KEYDIR (S3, S8).
- R4: S9.
- R5–R8: n/a.
- R9: S9 (spool move before durable receive).
- R10–R13: n/a.
- R14: S3.
- R15: n/a.
- R16: loopback rehearsal vs WSL2 systemd, covered by C9.
- R17–R24: n/a.
- R25: floor and attestations persist through migrate (S6).
- R26–R28: n/a.
- R29: plan :32-35 vs M10 :48-49 (S1).
- R30: n/a.
- R31: drop-capture stays custodian-only. OK.
- R32: C8/C9.
- R33: n/a.
- R34: audit-verify continuity note (S2).
- R35: C9 exists.
- R36: forbidden `|| true`. OK.
- R37: n/a.
- R38: S9; drop-capture as the reset. OK.
- R39: n/a.
- R40: S10.
- R41: S3 (nologin plus forced command).
- R42: compare list supplied, not derived (now D12).
- R43: S3.
- R44: OK without `|| true`.
- R45–R46: n/a.
- R47: S11, S7.
- R48: S10, S11.
- R49: S1, S2, S5, S7.
- R50: S11.
- R51: S7.
- R52: S2.
- R53: 24 h and 7 d unmeasured (not raised).
- R54: n/a.
- R55: OK if seeded explicitly (S6).
- R56: OK as stated; S9.
- R57: S6, S8.
- RS1: n/a.
- RS2: S8.
- RS3: S8.
- RS4: S4.
- RS5: S13.
- RS6: n/a.

### Testing expert
- R1: T11.
- R2: grace and window single source; no finding.
- R3: T13.
- R4: T1, T2, T3.
- R5–R6: n/a.
- R7: T13.
- R8–R11: n/a.
- R12: T12, T8.
- R13: T2.
- R14: n/a.
- R15: T7.
- R16: the table and T6.
- R17: T11.
- R18: T13.
- R19: T3, T12.
- R20–R23: n/a.
- R24: T7.
- R25: T7.
- R26: n/a.
- R27: no issue.
- R28: n/a.
- R29: no issue.
- R30: n/a.
- R31: T9.
- R32: T1, T14.
- R33: n/a.
- R34: T16.
- R35: T17.
- R36: covered.
- R37: n/a.
- R38: T16.
- R39: n/a.
- R40: T11.
- R41: T1.
- R42: T12.
- R43–R46: n/a.
- R47: T6.
- R48: T11.
- R49: T1.
- R50: T14.
- R51: T9.
- R52: T8.
- R53: T8, T9.
- R54: n/a.
- R55: T8.
- R56: T4.
- R57: T5.
- RT1: T3, T12.
- RT2: checked.
- RT3: T11.
- RT4: T4's regrow case needs a positive byte count.
- RT5: T5, T11.
- RT6: T13.
- RT7: T1, T13.
- RT8: T6, T9.
- RT9: T11.
- RT10: T4, T8, T10, T12.
- RT11: T14.

## Round 2

Date: 2026-11-18. Incremental review of the rewrite.

Between rounds, O2 was carried out with the owner. The changes:
- the session's off-gx10 access is narrowed;
- WSL interop is off, and /mnt/c is 077;
- the YubiKey key is now the owner's key and tag signer;
- password ssh is off on all four hosts;
- the old key is refused everywhere;
- P7 passed.

### Dispositions

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| F20 | Critical | Spool capture across a reboot FAILs and wedges | D5 reboot cut + D2 standing cause; C3 cases |
| F21 | Major | Unprivileged reader cannot rotate | D3: root launcher rotates, fd over SCM_RIGHTS |
| F22 | Major | No retention; ENOSPC stops the VM | D3 retention, free-space floor, cap fallback |
| F23 | Major | Shipper before the rotating launcher | D4: gen 0 for release 2's launcher; logrotate refused |
| F24 | Major | status / last version and slot not stored | D8 last_accepted; D12 `--slot` from status |
| F25 | Major | upgrade mixes root and session steps | D10 split; `nodehost retire-package` |
| F26 | Major | Seq refusal unreachable at X; N needs a v0.3.0 tree | D9; C4; C8 leg 1 |
| F27 | Major | Release 2 is at 6d2deba | D9, D14, P3, C9 |
| F28 | Major | boot_desc reason wrong | D13: rebuilt via package's stand-in path |
| F29 | Major | Leaf condition has no stored source | D16: attestation carries its Sigsum proof |
| F30 | Major | Three 24 h rules, undefined clocks | D6 one clock, derived constants |
| F31 | Major | Custodian commands assume capture files | D5 spool terms; alignment; migrate |
| F32 | Major | C9 step 8 heartbeats impossible | C9 clears causes; step 8 starts from a heartbeat |
| F33 | Major | Mismatch demo blocked by refusals | C6: tampered reference manifest under seams |
| F34 | Major | Monitor binaries from the watched host | D7: owner builds on ul9c from a signed tag |
| F35 | Minor | Segment framing; gateway binding | D4 header; D1 per-key gateway |
| F36 | Minor | Which `unavailable` reasons are findings | D8: BelowFloor finding, others causes |
| S14 | Critical | WSL interop and /mnt/c give root | Done: wsl.conf by the owner; P7 shows wsl.exe and /mnt/c denied; C2 install checks it |
| S15 | Critical | Monitor code from the session's build | D7, R2, evidence table |
| S16 | Critical | Old key still trusted for tags | Done: allowed_signers has only the YubiKey key; pre-M11 tags anchored by the signed list; GitHub signing key replaced; the old key is refused on every host |
| S17 | Major | Trust carried over from the old model | R2, C9 step 1, RM11-5 |
| S18 | Major | Rotation privilege; counter fail-open | D3 |
| S19 | Major | Overlap dropped without comparing | D5 conflict; D3 nonce |
| S20 | Major | Reboot clear not bound; thresholds unmeasured | D2 keyed cause; D6 derived thresholds |
| S21 | Major | Tokens in argv | R1; forbidden pattern; C2 case |
| S22 | Minor | Untrusted text in alerts | D7 payload |
| S23 | Minor | `from=` nominal under NAT | D1; P1 records the mode |
| S24 | Minor | Count-cap refusals invisible | C2 |
| T18 | Major | Notification matrix undefined | C2 table |
| T19 | Major | C2 guards untested | C2 acceptance; guard table |
| T20 | Major | OnFailure never exercised | C2; C9 step 3 |
| T21 | Major | C3 cases missing | C3 |
| T22 | Major | C4 recovery vacuous; seq refusal dropped | C4 |
| T23 | Major | Dedup, gen reuse, same-gen shrink | C1, C3 |
| T24 | Major | Rotation test seam | C1 (QEMU-free) |
| T25 | Major | Mid-ship rotation timing-based | C1 deterministic hook |
| T26 | Major | Host python on ul9c untested | P8; C8 leg 8 |
| T27 | Major | VE for O2; classification; C8 executor | VE41, VE45; C8 header |
| T28 | Major | Owner-run evidence undefined | Evidence table; P3 after C6 |
| T29 | Critical | P7 could pass for the wrong reason | Done: P7 with failure text and a positive control |
| T30 | Minor | Stale leg needs a clock seam | C8 leg 7 |
| T31 | Minor | Contract-to-leg map | C8 table |
| T32 | Minor | Deliberate finding mechanism | C9 step 3 |
| T33 | Minor | Waiting boundary pair | C3 |
| T34 | Minor | sshd deny probes unnamed | C8 leg 5, C9 step 1 |

### Recurring Issue Check (round 2, as filed)

#### Functionality
- R1: F28.
- R2: F30, F35.
- R3: F31.
- R4: F32.
- R5: F31.
- R6: F22.
- R9: OK.
- R12: F36.
- R15: OK.
- R16: F26, F23.
- R17: F26.
- R18: OK.
- R25: F24, F29.
- R29: F28, F27.
- R31: F31.
- R32: OK.
- R34: F23.
- R35: F32.
- R38: F20, F22.
- R40: F35, F20.
- R41: F21, F24.
- R42: F24.
- R44: F20.
- R48: F26.
- R49: F24.
- R50: F24.
- R52: F30.
- R53: F30.
- R55: OK.
- R56: OK.
- R57: F24.
- Others n/a.

#### Security
- R1: S15.
- R2: S20.
- R3: S16.
- R4: S21, S24.
- R9: OK.
- R12: OK.
- R14: S14, S21.
- R16: S14.
- R24: OK.
- R25: S17.
- R29: S16.
- R31: OK.
- R32: C9.
- R34: S18.
- R35: OK.
- R36: OK.
- R38: S18.
- R39: S16.
- R40: S19.
- R41: S18.
- R42: S16.
- R43: S18.
- R44: OK.
- R47: S20.
- R48: OK.
- R49: S17, S20, S23.
- R50: S15.
- R51: S20.
- R52: S14.
- R53: S20.
- R55: S18.
- R56: S19.
- R57: OK.
- RS2: S24.
- RS3: S22.
- RS4: S21.
- RS5: S16.
- RS6: S22.
- Others n/a.

#### Testing
- R3: T19, T21.
- R4: T18, T20.
- R9: T23.
- R12: T21.
- R16: T26, T27.
- R18: OK.
- R21: T28.
- R25: T23.
- R29: T18.
- R31: T32.
- R32: T20, T26.
- R35: T28, T34.
- R36: OK.
- R38: T23.
- R41: T22.
- R42: T21.
- R50: T29, T28.
- R53: T33.
- R55: T23.
- R56: T23.
- RT1: T26.
- RT2: checked.
- RT4: T24, T25.
- RT5: T24.
- RT6: T19.
- RT7: T22, T25, T29.
- RT8: T19.
- RT10: T19, T21, T22, T23.
- RT11: OK.
- Others n/a.

## Round 3

Date: 2026-11-18. An incremental review of the round-2 rewrite. The
round-3 changes are folded into the plan's next revision.

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| F37 | Major | gen counter never seeded; gen 0→1 undefined | D3 first rotating start; C1, C4 |
| F38 | Major | write-slot slot choice destroys the anchor | D13 derives the other slot, checks version+1 and prev |
| F39 | Major | missing boot wedges; BelowFloor unreachable | D5 `reanchor`; C5 restated; scenario 5 |
| F40 | Major | `--rotate` precondition unsatisfiable | D5: no signed checkpoint past the anchor |
| F41 | Major | lagging warm-up | D6 window and history |
| F42 | Major | attestation key vs ack store | D9 per-ack manifest sha256 |
| F43 | Major | no rebuild proof tools | D16, D17, C7 |
| F44 | Major | no secret-free descriptor entry point | D14 `--descriptor-only`; CT record |
| F45 | Major | C8 needs production stopped | C8 preamble: the owner stops and restarts it |
| F46 | Minor | cut skips the signed continuation | D5 cut |
| F47 | Minor | mid-line gen never deleted | D3 closing |
| F48 | Minor | migrate member set | D9 |
| F49 | Minor | retire-package input | D11 signed status export |
| F50 | Minor | island hop owned by no step | D1, C1, C9 |
| F51 | Minor | SCM_RIGHTS needs a socketpair; reader blocks | D3 |
| F52 | Minor | RM11-1 overstated | D2, RM11-1 |
| F53 | Minor | release 2 ancestry rule | D18, C6 |
| S25 | Critical (escalate) | owner hosts run branch code before any signed-tag check | D18. Decided under the owner's "as it should be". Cost to the owner: a diff review and a tag signature before each release; the session prepares summaries |
| S26 | Major | per-host trust root; tag-name binding | D18 |
| S27 | Major | the session's shell on the monitor host | ul9c access removed after C8 leg 8 (Project context, C9 step 1); unit hardening D7 |
| S28 | Major | root acts on the reader's request unchecked | D3 channel, checks, order |
| S29 | Major | first unverified arrival pins gen/nonce | D5 candidate streams |
| S30 | Major | evidence signed without a namespace | `kozane-evidence` |
| S31 | Minor | tokens in evidence | evidence preamble |
| S32 | Major | the island hop account | D1 `kozane-hop` |
| S33 | Minor | gen/nonce source | D3 sidecar, getrandom |
| S34 | Minor | inbox hygiene; writable homes | D1, D5, D7 |
| S35 | Minor | parser uid holds the token | D7 kozane-notify |
| S36 | Minor | standing key source; exact clear | D2 |
| S37 | Minor | commit condition; enrolment act | D17, R2 |
| S38 | Minor | upgrade not gated on a match | D11, C9 step 4 |
| S39 | Minor | gh token scopes | RM11-4 |
| S40 | Minor | "without losing a byte" | Objective 1 |
| S41 | Minor | WSL check incomplete | C2 install |
| T35 | Major | two rotations unreachable | D3 ROTATE_AT and seam; C8 leg 4 |
| T36 | Major | launcher half untested | C1 |
| T37 | Major | gen and nonce refusals untested | C3 |
| T38 | Major | custodian commands untested | C3 |
| T39 | Major | clear deny pair | C3 |
| T40 | Major | matrix incomplete | C2 table |
| T41 | Major | file notifier vs the real adapter | C2 stub cases |
| T42 | Major | WSL check untested; loopback | C2 seam; C8 leg 5 |
| T43 | Major | leg 1 not D11 | C8 leg 1 |
| T44 | Major | end-to-end ship chain | C8 leg 4 |
| T45 | Major | evidence rerun not reproducible | evidence table |
| T46 | Major | owner steps without artifacts; probes unclassified | evidence table; probe table |
| T47 | Minor | verify on the wrong systemd; no red-proof | C2; C8 leg 8 |
| T48 | Minor | guard rows missing | guard table; C3 |
| T49 | Minor | forbidden patterns ungated | guard table |

### Recurring Issue Check (round 3, as filed)

#### Functionality
- R1: F44, F43.
- R2: OK.
- R3: F48.
- R4: F41.
- R6: F47.
- R9: OK.
- R12: F39.
- R16: F45.
- R17: F43.
- R25: F42, F48.
- R29: F52, F53.
- R31: F38.
- R32: OK.
- R34: F48.
- R35: OK.
- R38: F39, F40, F47.
- R40: F37.
- R41: F40, F43, F44.
- R42: F48.
- R44: OK.
- R48: OK.
- R49: F39.
- R50: F49.
- R51: F38.
- R53: F41.
- R55: F37.
- R56: F47.
- R57: OK.
- All others n/a.

#### Security
- R1: OK.
- R2: OK.
- R3: S34, S32.
- R4: S35.
- R9: OK.
- R12: OK.
- R14: S35.
- R16: S27.
- R25: S26.
- R29: S25, S26.
- R31: S29.
- R32: OK.
- R34: S25.
- R35: OK.
- R36: OK.
- R38: S29.
- R40: S33.
- R42: S37.
- R43: S28.
- R44: OK.
- R47: S29.
- R48: S29.
- R49: S25, S27, S40.
- R50: S27.
- R51: S26, S28.
- R52: S28.
- R53: OK.
- R55: OK.
- R56: S29.
- R57: OK.
- RS2: S28.
- RS3: S28, S34.
- RS4: S31.
- RS5: S26, S32.
- All others n/a.

#### Testing
- R1: OK.
- R2: T35.
- R3: T48, T49.
- R4: T40, T41.
- R9: T48.
- R12: T40.
- R16: T42, T44, T47.
- R17: T43.
- R18: OK.
- R21: T45, T46.
- R24: OK.
- R25: T48.
- R29: OK.
- R31: T38.
- R32: T35, T47.
- R35: T43, T46.
- R36: OK.
- R38: T37, T39.
- R40: T36.
- R41: T35.
- R42: OK.
- R44: T40.
- R48: OK.
- R50: T45, T46.
- R53: T35.
- R55: OK.
- R56: T37.
- R57: OK.
- RT1: T41, T36, T47.
- RT2: checked.
- RT3: OK.
- RT4: T36.
- RT5: T36.
- RT6: OK.
- RT7: T48, T49, T47.
- RT8: OK.
- RT10: T37, T38, T39, T42.
- RT11: OK.
- All others n/a.

## Round 4

Date: 2026-11-18. Incremental review. No Critical findings: 12 Major and 20 Minor.

| ID | Sev | Disposition |
|---|---|---|
| F54 | Major | D3: rotation at a line boundary; start-time cut marker; C1 audit-verify across rotation |
| F55 | Major | D5 `reanchor` verifies from seq 0 (`audit-verify --fresh-boot`); pre-checkpoint lines feed D8; C3 |
| F56 | Major | D9 `migrate --release DIR...`; C3 |
| F57 | Minor | D3 counter: seed only when empty; sidecar names the generation; `reseed-gen`; C1 crash points |
| F58 | Minor | D3: ROTATE_AT 48 MiB; CAPTURE_MAX in crates/layout; const assert |
| F59 | Minor | D8 status carries per-release match state |
| F60 | Minor | D13 prev against the `last_accepted` slot; keys-pub and fleet named |
| F61 | Minor | D14: descriptor-only skips the CT check |
| F62 | Minor | D14: which tools; C6 refusal |
| S42 | Major | D18: fresh clone, `--no-cache` image by ID, fresh volume, hooks off |
| S43 | Major | D14 containment; C6 inspect check; RM11-5 |
| S44 | Minor | D5 candidate cap and spool quota; log-side accounting independent; C3 |
| S45 | Minor | D7 socket permissions, SO_PEERCRED, validation; C2 |
| S46 | Minor | C9 step 1: the owner deletes the account and sweeps the uid |
| S47 | Minor | D3 order with sidecar and dir fsync; C1 crash points |
| S48 | Minor | D18 base, list check, single oid; RM11-5 |
| T50 | Major | D7 reply after delivery; C2 socket path cases; C8 leg 5 |
| T51 | Major | C8 legs 1 and 3 reordered; rehearsal test signer |
| T52 | Major | D5 both arrival orders; neither/both verify; C3 |
| T53 | Major | D17 verifier disagreement; C3 |
| T54 | Major | D13 export verification; C5 both directions |
| T55 | Major | guard row: D18 shell run by test_deploy_doc |
| T56 | Major | evidence: state and spool bytes; C3 replay cases |
| T57 | Minor | C8 leg 8 rerun by the owner |
| T58 | Minor | D5, C3 reanchor denials |
| T59 | Minor | C1 "exactly one"; C3 warm-up lagging; C8 leg 7 and C9 step 3 real OnFailure |
| T60 | Minor | C4 counter kept; C6 ancestor allowed |
| T61 | Minor | evidence rows: D18 transcripts, step 6, P1, P5 |
| T62 | Minor | P6 pass criterion |
| T63 | Minor | D16, C7 `--rebuild` check-sig |
| T64 | Minor | guard table: unit gate |

### Recurring Issue Check (round 4, as filed)

#### Functionality
- R2: F58.
- R3: F59.
- R12: F55.
- R16: F62.
- R25: F56.
- R29: F58.
- R38: F57.
- R40: F54.
- R41: F56.
- R42: F56, F59.
- R49: F54.
- R55: F57.
- R56: F57.
- Others OK or n/a.

#### Security
- R3: S42, S43.
- R4: S45.
- R9: S47.
- R14: S45.
- R16: S42.
- R29: S48, S43.
- R38: S44, S47.
- R40: S47.
- R49: S43, S48.
- R50: S46.
- R51: S48.
- RS2: S44.
- RS3: S45.
- Others OK or n/a.

#### Testing
- R3: T54, T63.
- R4: T50.
- R12: T52.
- R14: T50.
- R16: T57, T62.
- R21: T56, T61.
- R25: T56.
- R29: T64.
- R31: T54.
- R32: T59.
- R35: T51, T61.
- R38: T58.
- R41: T51.
- R44: T50.
- R48: T53.
- R50: T56, T55.
- R51: T54.
- R56: T60.
- RT1: T50, T56.
- RT5: T50.
- RT6: T63.
- RT7: T52-T56, T59.
- RT10: T54, T58, T60, T63.
- Others OK or n/a.

## Round 5

Date: 2026-11-18. Incremental. No Critical findings: 6 Major and 25 Minor.

**Major:**

| ID | Disposition |
|---|---|
| F63 | D14: tool-equality set is measure.py, crates/limits and the Dockerfile; X's `package --descriptor-only` runs over the release worktree; C6 accepts release 2's shape |
| S49 | D18: `clone --no-checkout`, checks in that clone, detached checkout of the verified commit, HEAD and clean-tree asserts; guard case for a differing default branch |
| S50 | D14 containment: read-only `git archive` source, only the output directory writable, no checkout or git directory mounted; C6 checks the mounts |
| T65 | C1 crash-point table with fixed outcomes; the D3 refusal states paired with a counter-ahead resume; `reseed-gen` refusal |
| T66 | C3 reanchor refusals (forged line, other key, flipped byte, other srk, reset not above); `--fresh-boot` suite case |
| T67 | D18 guard row: tampered list and wrong namespace; the "non-descendant" case replaced by the build-HEAD case |

**Minor:**

| Finding | Disposition |
|---|---|
| F64 | defer bounded by ROTATE_AT + MAX_LINE; MAX_LINE moved to layout |
| F65 | `reseed-gen` handles a generation without a sidecar |
| F66 | counter kept wording |
| F67 | `--fresh-boot` checks stated |
| F68 | CAPTURE_MAX consumers; header counted |
| F69 | `policy verify --slot` prints prev and body sha256 |
| F70 | per-ack commit |
| S51 | keyhost-docker and docker/Makefile D18 path |
| S52 | accounting first; spool deadline |
| S53 | account deletion first in C9 step 1, with its order |
| S54 | header fsync |
| S55 | OnFailure `User=kozane-mon` |
| S56 | seams-only rehearsal signer |
| S57 | fetch phase runs only X's tools |
| S58 | full `-Y verify` command |
| T68 | quota and timeout accounting cases |
| T69 | guard rows extended |
| T70 | seam list, deny case, leg 2 signer |
| T71 | cut-marker allow and idempotence cases |
| T72 | match-state case |
| T73 | prev pinned to the other slot |
| T74 | CT result in the attestation |

### Recurring Issue Check (round 5, as filed)

#### Functionality
- R1: F69.
- R2: F68.
- R3: F63.
- R25: F70.
- R29: F64.
- R38: F64, F65.
- R40: F68.
- R41: F63.
- R42: F63, F70.
- Others OK or n/a.

#### Security
- R3: S51.
- R4: S55, S52.
- R9: S54.
- R14: S55.
- R16: S51.
- R29: S58.
- R31: S53.
- R39: S53.
- R40: S54.
- R41: S51.
- R49: S50, S52.
- R50: S49.
- R51: S49.
- R52: S50.
- R54: S56.
- Others OK or n/a.

#### Testing
- R3: T69.
- R18: T69.
- R29: T67.
- R38: T65.
- R40: T71.
- R41: T74.
- R52: T66.
- R56: T65.
- RT6: T66.
- RT7: T65, T66, T67, T69, T70, T73.
- RT10: T65, T68, T71, T72.
- Others OK or n/a.

## Round 6

Date: 2026-11-18. Incremental. No Critical findings.

Five findings are Major:
- F71: descriptor-only runs in the build container, with an X tools mount.
- S59: the fetch runs in its own container; cargo and rustup config are added to the identity set.
- T77: `--fresh-boot` exclusivity and allow cases.
- T78: keyhost-docker D18 path cases and a forbidden pattern.
- T79: SEAMS=1 gate and per-tool cases.

The Minors are fixed as follows:
- F72: X's crates/limits.
- F73: a freeze and a pins check; Dockerfile.monitor.
- F74, F75, S66, T75: the crash table rewritten, and missing-console.log creation.
- F76: C1 wording.
- F77: `--fresh-boot ANCHOR_LINE`.
- F78: the full const assert.
- S60: the deletion order, sweep, `wsl --shutdown` and explicit uids.
- S61: the writable set.
- S62: control class.
- S63: spool-timeout cause, atomic writes, budget.
- S64: the list taken from the clone.
- S65: an existing volume refused.
- T76: handler-produced crash states.
- T80: dirty-tree case.
- T81: timeout and quota causes asserted.
- T82: defer boundary and remainder.
- T83: guard row.
- T84: `ct-fail`.

### Recurring Issue Check (round 6, as filed)

#### Functionality
- R2: F78.
- R3: F76.
- R16: F71.
- R29: F72, F71.
- R38: F75, F74.
- R41: F71.
- R42: F71, F73.
- R43: F71 (adjacent).
- R50: F73.
- R56: F75.
- Others OK or n/a.

#### Security
- R3: S65.
- R4: S63.
- R12: S63.
- R16: S62.
- R29: S64.
- R31: S60.
- R38: S66.
- R39: S60.
- R41: S62.
- R42: S61.
- R47: S59.
- R49: S59, S62.
- R52: S59.
- R54: S62.
- Others OK or n/a.

#### Testing
- R3: T78.
- R4: T81.
- R29: T75.
- R38: T75.
- R40: T82.
- R41: T84.
- R52: T77.
- R54: T79.
- R56: T76.
- RT1: T76.
- RT2: T79.
- RT5: T76.
- RT7: T77-T81, T83.
- RT10: T77, T82.
- Others OK or n/a.

## Round 7

Date: 2026-11-18. Incremental review. Reviewers were told to class as Minor (build-reachable) any implementation detail that is settled on contact with the code. No Critical findings.

Security had no Major findings and declared its perspective saturated.

Major findings:

| ID | Disposition |
|---|---|
| F79 | Crash row 1 resumes gen g |
| F80 | SEAMS gate reads the root-owned prefixed launcher; under the prefix, install-release verifies the release's launcher and installs the seams one (M10's install_under_prefix) |
| T85 | `--fresh-boot` anchor-line deny and allow cases |
| T86 | Named deadline constants; budget cases on rendered units; guard row |

Minor findings:
- F81: target dir, and the skipped waiver and lock checks.
- F82: fetch scope and shared CARGO_HOME.
- F83: audit-verify guard and exclusive group.
- F84: READ_BUF in layout.
- F85: C6 cites the identity set.
- F86: two more crash rows.
- S67: gate path and control class.
- S68: spool child killed at its deadline; ACCOUNT_DEADLINE.
- S69: per-container allowed sets.
- S70: list taken from the resolved commit.
- S71: atomic sidecar; torn sidecar treated as missing.
- S72 (= F79).
- T87 (= F79).
- T88: row 6 wording.
- T89: state byte-identical after expiry.
- T90: `spool-quota`.
- T91: boundary at exactly ROTATE_AT + MAX_LINE.
- T92: `--no-cache` and existing-volume cases.
- T93: SEAMS gate guard row, real release build.
- T94: dirty-checkout fixture.
- T95: CT pass is the sixth D17 condition.
- Adjacent (a): gate path.
- Adjacent (b): checkout isolated from global git config.
- Adjacent (c): crash hook gated.

### Recurring Issue Check (round 7, as filed)

**Functionality**
- R2: F84
- R3: F83
- R16: F82
- R34: F80
- R38: F79, F86
- R41: F80
- R42: F85
- R56: F79
- All others OK or n/a.

**Security**
- R3: S69
- R4: S68
- R9: S71
- R29: S70
- R38: S71, S72
- R42: S69
- R49: S67
- R51: S67
- R53: S68
- R54: S67
- All others OK or n/a.

**Testing**
- R3: T95
- R4: T90
- R12: T90
- R29: T87
- R38: T87, T89
- R41: T95
- R42: T93
- R50: T93
- R52: T85
- R53: T86
- R54: T93
- RT1: T93
- RT2: T86
- RT7: T85, T86, T89, T92-T95
- RT8: T89
- RT10: T85, T91, T92
- All others OK or n/a.

## Round 8

Date: 2026-11-18. This was a confirmation round. Security had no Major findings and stays saturated.

The Majors were all found in text added in round 7. The fixes simplify that text rather than extend it.

| ID | Disposition |
|---|---|
| F87 | The gate is evaluated before any write, on the launcher already at the prefix. `install-release` takes no prefix; C8 leg 1 uses v0.3.0's rehearse-deploy. `upgrade` installs X's seams launcher, built by `host-setup build`. |
| F88 | The first start writes sidecar 0 first and then rotates as usual. Row 9 is limited to counter > 0, and is an owner restore. |
| T97 | Deny cases for the `--anchor-pub` guard. |
| T98 | Path-ownership cases. |
| T99 | Three CT deny cases. |

Minor findings, by expert:
- **Functionality:**
  - F89: a counter more than one ahead is refused.
  - F90: wording.
  - F91: the prefix predicate is named, and the seams launcher is built.
  - F92: how each table row is produced.
- **Security:**
  - S73: one git environment covers every step.
  - S74: no bootstrap is needed (F87).
  - S75: the child's process group; the parent alone writes state; abnormal exit raises a cause.
  - S76: settled by the atomic sidecar and its exact name. The shipper refuses a generation whose sidecar is missing; this is recorded as build-reachable.
  - S77: wording; the crash hook is compile-time.
- **Testing:**
  - T96: hook placement and the compared set.
  - T100: D16 aligned with D17.
  - T101: upper-bound allow case.
  - T102: exact boundary.
  - T103: quota predicate; causes pass through the notifier.
  - T104: the prefix is unchanged on a deny.
  - T105: build-reachable (fixture injection).

### Recurring Issue Check (round 8, as filed)

**Functionality:**
- R3: F91.
- R12: F89.
- R17: F91.
- R22: F87.
- R38: F88, F89.
- R41: F87, F88.
- R43: F87.
- R48: F91.
- R49: F87.
- R50: F87.
- R52: F87.
- R55: F88.
- R56: F89.
- Others OK or n/a.

**Security:**
- R3: S73.
- R4: S75.
- R6: S76.
- R9: S75.
- R12: S75.
- R29: S74.
- R38: S75, S76.
- R41: S74.
- R43: S74.
- R47: S73.
- R49: S73, S77.
- R52: S74.
- R55: S76.
- Others OK or n/a.

**Testing:**
- R3: T103.
- R4: T103.
- R12: T103.
- R29: T100.
- R38: T96.
- R41: T99.
- R49: T98.
- R52: T97.
- R53: T101.
- R54: T98.
- R55: T99.
- RT1: T105.
- RT2: T96.
- RT7: T96-T99.
- RT8: T104.
- RT10: T99, T101, T102.
- Others OK or n/a.

## Round 9

Date: 2026-11-18. Confirmation round. Security had no Major findings, so it stays saturated for a third round.

**Major findings:**

| ID | Disposition |
|---|---|
| F93 | X's rehearse-deploy owns the whole rehearsal. It installs N with its own `install_under_prefix`, from v0.3.0-built seams artifacts that are pinned. The rehearsal has no client phases and no ul9c step. |
| T106 | Hostile-caller-environment case for D18's git steps. |
| T107 | Grandchild hang case for the process-group kill. |

**Minor findings:**
- **Gate:**
  - F94: `upgrade` under the prefix does what `install_under_prefix` does, seeds the counter itself and starts the rehearsal unit.
  - F95: `parent_problems` moves into hostspec; one `also=` set.
  - F97: `build/host-seams`; ROTATE_AT is a runtime setting.
  - F98 and S78: path checks come before the exec, and a writable path is never executed.
  - S79: refusal at install-release's entry.
- **First rotating start:**
  - F96: an absent console.log becomes an empty gen 0.
  - T114: first-start cases.
  - T115: row 9 fixture.
- **Spool child:**
  - T108: mutant consumes a segment.
  - T109: empty or truncated result raises `other`.
  - T110: non-empty derived cause set.
- **Gate deny cases:**
  - T111: per-tool write targets unchanged on every deny.
  - T112: absent or failing launcher.
  - T113: install-release given a prefix that passes the gate.
- **Not adopted as plan text:** T-ADJ-1 (a duplicate `ct=` key) is build-reachable. Canonical parsing refuses duplicate keys; recorded here.

### Recurring Issue Check (round 9, as filed)
**Functionality**
- R3: F94.
- R10: F95.
- R16: F97.
- R17: F95.
- R22: F94.
- R38: F96.
- R41: F93, F94.
- R48: F95.
- R50: F97.
- R43 and R51: F98 (adjacent).
- Others OK or n/a.

**Security**
- R29: S79.
- R43: S78.
- R51: S78.
- Others OK or n/a.

**Testing**
- R4: T110.
- R12: T110.
- R38: T114, T115.
- R42: T110.
- R47: T106.
- R50: T110.
- R52: T113.
- R55: T114.
- RT1: T107.
- RT7: T106-T110, T112-T115.
- RT8: T108, T111.
- RT10: T109, T112-T114.
- Others OK or n/a.

## Round 10 (loop cap)

Date: 2026-11-18. Final confirmation round. Security reported no Major finding for the fourth round running.

Majors: F99 (N's install is verified by v0.3.0's own tools, not X's), T116 (cases for `upgrade` under the prefix), T117 (the release build ignores `KOZANE_TEST_ROTATE_AT`).

Minors: F100-F104, S80, S81, T118-T122.

All of them were fixed in the plan after the cap, except S80 and S81. S80 is build-reachable and is recorded in the plan. S81 is fixed in Phase 2 under the 30-minute rule. None of these post-cap edits has had an expert review. They are listed in the plan's `## Carried-Forward Plan Findings`, which Phase 2 Step 2-1 reads and Phase 3 reviews.

### Trend across the rounds

| Round | Critical | Major | Character |
|---|---|---|---|
| 1 | 4 | ~30 | design |
| 2 | 4 | ~25 | design |
| 3 | 1 | ~20 | design and session trust |
| 4 | 0 | 12 | design detail |
| 5 | 0 | 6 | design detail |
| 6 | 0 | 5 | detail |
| 7 | 0 | 4 | mostly test cases; security saturated |
| 8 | 0 | 5 | findings against round-7 text |
| 9 | 0 | 3 | findings against round-8 text |
| 10 | 0 | 3 | findings against round-9 text |

### Recurring Issue Check (round 10, as filed)

**Functionality**
- R3: F103.
- R6: F101.
- R12: F100.
- R16: F101.
- R17: F103.
- R22: F99.
- R29: F104.
- R41: F99, F100.
- R48: F103.
- R49: F99.
- R50: F99.
- Others OK or n/a.

**Security**
- R3: S80.
- R38: S81.
- R43: S81.
- R51: S80.
- R56: S81.
- Others OK or n/a.

**Testing**
- R3: T116.
- R16: T118.
- R17: T116, T119.
- R38: T120.
- R41: T122.
- R49: T122.
- R50: T118.
- R52: T119.
- R54: T117.
- R55: T120.
- RT5: T117.
- RT7: T116-T118, T122.
- RT9: T116.
- RT10: T119, T121.
- Others OK or n/a.
