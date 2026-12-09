# Code Review: kozane-m11-operate
Date: 2026-11-21
Review round: 1

## Changes from Previous Round
Initial review, at 3825b26 (slices 0-8b and 10). Slice 9 (86d3b76) landed
while the round ran and is reviewed with the round's fixes in round 2.

Process notes:
- Step 3-2 (local LLM pre-screening and seeds) was skipped: the diff is
  about 19,900 inserted lines. Each expert reviewed without a seed.
- Phase 2's separate self R-check (Step 2-5) was not run; each expert ran
  the Recurring Issue Check in full instead.
- Phase 2's layer-level self-test (Step 2-4) for slices 6-10 runs once,
  after the review's fixes, at the final commit.

Decisions taken on the findings:
- F6: the launcher is kept; the rehearsal harness and the plan's "gen 0
  and gen 1 appear" are corrected.
- F11: D2 stands: every restart whose old boot had unverified lines after
  its last checkpoint leaves a standing `unverified-tail` cause.
- F10 / T8: C3's replay and the tick evidence are built, not deferred.
- Minors are fixed with the Majors unless a fix group shows one does not
  reproduce.

## Functionality Findings

### Kozane M11 code review, round 1 — Functionality (branch feature/kozane-m11-operate @ 3825b26)

Scope read in full: tools/sigsum-monitor, tools/audit-verify, tools/capture-ship, tools/rebuild,
tools/rebuild_attestation.py, host/crates/kozane-vm/src/{rotate,serial}.rs (+ main/resolve/layout diffs),
tools/monitorhost (receive/tick/notify, units), tools/host-setup (seed, install, reseed-gen, upgrade, write-slot,
install-ship, teardown), tools/hostspec.py (gate, status), tools/nodehost and tools/package diffs,
tools/rehearse-deploy (phases, verdict, legs 1-7), docs/operations (host.md, deploy.md §12, runbook monitor section).
The working tree holds uncommitted slice 9 work by others (docker/Makefile, deploy.md, check-pins, …); every
citation here is to 3825b26. Proofs were run in a private copy (scratchpad/review1/func/, scripts/ there); nothing in the repository was touched.
"Proven" below means executed; "derived" means read from the code and not executed.

#### Findings

##### F1 — Major — tools/sigsum-monitor:749-790 (cmd_run), 2081-2197 (clear / drop-spool / reanchor), tools/monitorhost:1170-1201
No mutual exclusion between the hourly `run` and the custodian's commands; `run` overwrites what they wrote.
- Evidence: `cmd_run` loads the state once (l.750), works for up to ACCOUNT_DEADLINE + SPOOL_DEADLINE (45 min) and
  then writes its in-memory copy twice (`save_state`, l.770 and l.786). Every custodian command (`ack`, `clear`,
  `receive-attestation`, `enrol-rebuilder`, `enrol --rotate/--reprovision`, `drop-spool`, `reanchor`) is
  load → change → `save_state` with no lock; the only `flock` in the two tools is the inbox's (monitorhost:963).
  The deviation log records it ("There is no lock between concurrent commands (as in M10)"), but in M10 nobody ran
  the monitor but the custodian; M11 adds a timer, and the custodian acts exactly when a tick has just alerted.
- What goes wrong: a command issued while a tick's `run` is in progress prints its success line and is undone by
  l.786: the ack, the counted attestation, the cleared cause *and its entry in the cleared log* (the record of the
  decision and its reason) are gone. For `drop-spool`, `reanchor`, `clear <stream>` and `--reprovision` the command
  has already unlinked spool files (l.2161, 2194, 2117, 2075); when the run's outcome for that gateway was
  `gap`/`failed`/`wait` (the cases these commands exist for) the restored entry names files that no longer exist,
  and every later run reports `other` ("the spool: [Errno 2]") until the command is repeated.
- Fix: one exclusive `flock` on `DIR/lock`, taken by every command that writes state and held by `run` for its
  whole duration (the spool child runs under the parent's lock and takes none). A custodian command that finds it
  held refuses with a line naming the holder ("a run is in progress, pid N; try again when the tick has ended"),
  exit 2, state untouched — never a silent wait past the tick's budget. Allow side to pin: the same command with no
  run in progress still succeeds, and `receive` then `run` inside one tick still work in turn. Red-prove separately:
  (a) a mutant without the lock in `run` loses an `ack` made during a `--test-hook hang` run; (b) a mutant without
  it in `drop-spool` leaves a dangling piece. Boundary: a lock file that cannot be opened is a refusal, not "no lock".

##### F2 — Major — host/crates/kozane-vm/src/serial.rs:36,147-174; src/rotate.rs:42-45,394; docs/operations/host.md:80,470-484
The free-space floor does not fall back to the cap: a refused rotation leads to a full log filesystem and a stopped VM.
- Plan D3 (F22): "Below a free-space floor the launcher stops rotating and falls back to M10's cap and drop marker,
  which reads as a gap." rotate.rs:43-44 says the same: "a gap the monitor sees, never a full disk."
- Evidence: the launcher refuses when `dir.free()? < floor` with `FREE_FLOOR = 2 * CAPTURE_MAX` = 128 MiB
  (rotate.rs:45, 394). The reader then only moves its next request (`None => self.at = self.len()? + self.base`,
  serial.rs:170) and keeps appending through `Cap::admit`, which drops nothing until the *generation* reaches
  `LOG_MAX - MARK_ROOM`, `LOG_MAX = 1 << 30` (serial.rs:36, 92). A generation that was being rotated at 48 MiB has
  less than 128 MiB of filesystem left and about 976 MiB to go before the cap: `write_all` fails with ENOSPC first
  (serial.rs:152), `reader_main` returns Err, the launcher stops QEMU, and each restart fails again (or `close_cut`
  cannot write its marker). host.md:483-484 states the outcome ("A failed write stops the reader, and with it the
  VM"), which contradicts the bullet above it ("It keeps counting heartbeats, so the VM keeps running") and M10's
  behaviour, where the 1 GiB cap fitted the 2 GiB filesystem.
- Reach: free space returns only when the monitor host acknowledges (retention), so a long outage of the monitor
  host, a blocked inbox (F3) or a guest that prints fast (the guest chooses how much it prints) takes the gateway down.
- Also stale: host.md:80 still sizes HC-log-quota as "at least 2 GiB (the capped log and one rotated copy)".
- Fix: make the cap follow the refusal. On `REFUSED` the reader caps the current generation at a size it can still
  reach (for example its length at the refusal plus half of FREE_FLOOR, markers included) and drops with M10's two
  marker lines past it; a later granted rotation resets the cap. Keep (do not delete) the drop markers and the
  heartbeat counting: the loss must stay visible as a gap. Allow side: with free space above the floor nothing is
  dropped and rotation is unchanged; at exactly the floor (`free == floor`) rotation is still granted (`<` refuses).
  Red-prove separately: a mutant that keeps `LOG_MAX` as the only cap fills a small tmpfs in the launcher test;
  a mutant that drops without the marker is red on the marker assertion. Then reword host.md:80 and 470-484.

##### F3 — Major — tools/monitorhost:1082-1096 (inbox); tools/sigsum-monitor:1586-1613; docs/operations/peer-policy-runbook.md:540
An inbox entry the monitor refuses for a reason that never changes blocks its gateway for good; nothing removes it.
- Evidence: the tick leaves an entry in place whenever `sigsum-monitor receive` exits non-zero and skips the
  gateway's later entries (`blocked.add(gw)`). `receive` exits 2 for causes that the same bytes will meet again
  every hour: a hole ("...does not continue the spool", l.1604-1606), a header the monitor rejects (nonce 0 with
  gen != 0, an offset inside the header line, a generation not beginning with its header, l.1586-1591), and
  `conflict-flood` (l.1607-1613, which also adds 1 to `refused` and to the cause's `count` for the same segment on
  every tick). The shipper has already been acknowledged for that segment (monitorhost:989), so it never resends
  or repairs it. The inbox then fills to INBOX_MAX = 32, `monitorhost receive` refuses the shipper, and the gateway
  accumulates generations (F2). monitorhost has four subcommands (install, receive, tick, notify): none drops or
  quarantines an entry, and the runbook's row says only "the tick's journal names the entry and the reason".
- Holes are reachable without an attacker: F4 and F5 below both produce them.
- Fix: a custodian exit, explicit and recorded: `sigsum-monitor drop-segment GATEWAY ENTRY --reason` (or a
  `monitorhost` subcommand run as kozane-mon) that moves the named entry out of `segments/` into a quarantine
  directory, appends to the cleared log, and lets the later entries flow; the tick keeps alerting `receive-failed`
  until then (do not make the tick delete anything by itself). `conflict-flood` counts a given inbox entry once
  (key the count on the segment's sha256). Allow side: a refusal that can pass later (`spool-quota`, an M10-shaped
  state, a not-yet-enrolled gateway) still keeps the entry and is retried. Red-prove separately: the drop of the
  named entry only (another name refuses, nothing moves); the missing `--reason`; the count-once clause. Document
  the row in the runbook.

##### F4 — Major — tools/sigsum-monitor:2097-2106 (cmd_clear), 1642-1644 (candidate creation), 1469-1474 (fit), 2136 (spool_position)
`clear` of the first stream leaves the kept candidate's `read` at the removed stream's position; a candidate that
lies behind it (the plan's own "regressed gen" case) can then never be read, extended, dropped or re-anchored.
- Proven (scripts/clear_wedge.py, in kozane-dev): stream A holds gen 5, read 5:93; a segment of gen 3 is received:
  `fit` → `('conflict', [3, 0])`, candidate B with `gens [3]`, `read [5, 93]`, `behind True`. `cmd_clear(A)` exits 0
  ("cleared aaaaaaaaaaaaaaaa"); the kept stream is B with `gens: [3] read: [5, 93]`. The next genuine segment
  (gen 5, the next offset) → `('hole', 'generation 5 follows generation 3')`; `drop-spool --to 5:93` and
  `--to 3:0` both refuse ("is not in gateway gw1's spool at or past its read position 5:93"); `reanchor` goes
  through the same `spool_position`.
- Why it matters beyond a custodian's slip: a `behind` candidate is "undecidable" for `run` forever (l.1312-1313),
  so `clear` is the only way out of that conflict, and both choices are bad: clearing B makes the sender's next
  segment a new candidate again; clearing A is the dead end above. A gateway whose log directory was reset (the
  generation counter starts again at 0 on the same TPM — the state host.md:~520 calls "the owner decides what the
  directory should hold") therefore has no monitor-side recovery except hand-editing state.json.
- Fix: when `clear` removes a stream, the kept stream's `read` becomes the first position it actually holds at or
  after the fork (`max(read, fork)` when the kept stream holds `read`; otherwise the fork, i.e. the start of its
  conflicting piece), and `align` is left as it is; the next `run` then reports `gap`, which `reanchor` recovers.
  Allow side: clearing the candidate (the printed key) of an ordinary, not-behind conflict leaves `read` unchanged
  (pin the bytes of the entry). Red-prove separately: the behind case (a mutant keeping `read` is red on "the next
  segment appends"), and the not-behind case (a mutant that always resets to the fork is red on the unchanged
  `read`). Tie: `fork == read` is "not behind" (l.1644 uses `<`); keep that side.

##### F5 — Major — tools/capture-ship:216-235 (open_generation), 286-299; tools/host-setup:1551; docs/operations/host.md (reseed table, row "console.log: missing, and the counter names generation <g>")
After C1 row 8's documented recovery the shipper sends another generation's bytes under the old generation's label.
- `open_generation` takes `console.log` to be generation `state["gen"]` whenever `console.log.<gen>` is absent
  ("console.log is `gen` only while console.log.<gen> is still absent"). Row 8 breaks that premise: the console.log
  of generation g is gone, `reseed-gen` sets the counter to g+1 and the start creates g+1 as console.log, while the
  shipper's state still says gen g.
- Proven (scripts/ship_row8.py, capture-ship's own `run` with `send` replaced): state `{gen 3, offset 10}`, sidecars
  3 and 4, console.log = generation 4. Output: `capture-ship: 1 segment(s) sent; at generation 3 offset 83` and the
  segment `kozane-segment v1 gateway=gw1 gen=3 nonce=3333… offset=10 length=73` whose body is
  ` generation gen=4 nonce=4444…\nboot line seq=0\n` — generation 4's bytes from the middle of its header line,
  under generation 3's number and nonce. Generation 4's first bytes are never sent, generation 3 is never closed,
  and at the next rotation console.log is taken for generation 3 again. (With an offset above the new file's size
  it instead refuses "shipped bytes were replaced" for good; no command resets the shipper's position.)
- Fix: console.log is generation `gen` only when `gen` is the highest sidecar (`gen == max(sides)`); for a lower
  `gen` with no `console.log.<gen>` refuse by name ("generation <g> is gone: neither console.log.<g> nor the
  current generation"), exit 1, state and files untouched. Give that state an explicit, owner-run exit (for
  example `capture-ship skip-generation G --reason`, journaled) and say so in host.md's row 8; the monitor then
  shows the gap, which is the truth. Allow side: the rename-race case (the test hook between the two opens) still
  ships without loss, and the ordinary current generation (`gen == max(sides)`) is unchanged. Red-prove separately:
  the mislabel case above; the allow case; "examined nothing" (no sidecar at all) stays its own refusal.

##### F6 — Major — tools/rehearse-deploy:1735-1744 (generations), 403-415 (assert_generations), 1854-1866 (boot_start), 1907-1909; host/crates/kozane-vm/src/rotate.rs:364-387; plan C4 l.971, C9 l.1108
Legs 1 and 2 of the rehearsal assume that a launcher start makes a new generation. It does not; both checks fail
against the launcher as built, so REHEARSAL-OK is unreachable (a FAIL is sticky in `verdict`).
- The launcher: `first_start` writes sidecar 0 and returns generation 0; nothing rotates until the reader asks at
  ROTATE_AT (48 MiB). rotate/tests.rs `the_first_start_turns_the_headerless_log_into_generation_0` asserts
  `l.counter() == 0` afterwards. `host-setup upgrade --prefix` restarts with no KOZANE_TEST_ROTATE_AT
  (host-setup:1567; only leg 4 sets it, rehearse-deploy:2292).
- Proven (scripts/gen_check.py over that state: console.gen `gen=0\nconsole_log=present\n`, console.side.0):
  `generations()` prints `counter=` (its regex `gen=(\d+)\n` does not take the seeded two-line counter) and
  `sidecars=0`; `assert_generations` → `FAIL: the counter is gen='', not past the seed`; `boot_start()` →
  `Refused: … names no current generation with a sidecar`.
- `boot_start` is also wrong in kind: it returns "the current generation, just past its header line" as the
  position of the boot that followed the unseen N boot. A restart appends to the current generation, so that
  position is the generation's first line (in gen 0 there is no header at all), not a seq-0 line of the last boot;
  `reanchor` would refuse it.
- The plan's text points the same way as the harness (C4: "the next start makes gen 0 and gen 1"; C9 step 5: "gen 0
  and gen 1 appear"), and the deviation log has no entry for the launcher doing otherwise.
- Fix (recommendation first): keep the launcher and correct the harness and the record — (a) `generations()` parses
  the counter with the launcher's own grammar (seeded form included) and `assert_generations` asserts what a first
  start leaves (the seed, sidecar 0 with nonce 0, no generation 1); the gen-1 evidence moves to leg 4, which does
  rotate; (b) `boot_start` records the current generation's size while the launcher is stopped, immediately before
  the N+1 start, and adds the cut marker's length when the file does not end in a newline; (c) a deviation entry
  amends C4/C9's "gen 0 and gen 1 appear". The alternative — a first start that rotates gen 0 at once — makes
  the plan's sentences true and closes release 2's headerless log promptly, but it changes production behaviour
  and adds crash rows to C1's table that have no test today; the deciding axis is whether C9 step 5 must show
  generation 1 on the day of the upgrade. Allow side for (a): a counter past the seed with sidecars 0 and 1 is
  still accepted where it is expected (leg 4). Red-prove (a) and (b) separately, on transcripts produced by the
  real launcher (see A2).

##### F7 — Major — tools/rehearse-deploy:1445-1457 (monitor), 1994-1996, 509-522 (assert_rebuild); tools/sigsum-monitor:1890-1901
Leg 3 cannot pass on the gateway host: `receive-attestation` needs sigsum-go's `sigsum-verify`, which gx10 does not have.
- `sigsum_verify` reads `/opt/sigsum/SOURCE` and runs `/opt/sigsum/bin/sigsum-verify` unless `--sigsum-verify BIN`
  (a SEAMS=1 seam) is given; a missing tool is exit 2. rehearse-deploy's `monitor()` runs X's sigsum-monitor on the
  host and passes `--release-bin --policy-bin --policy --log-url --inbox-uid` only.
- Checked on this host (hostname gx10-a9c0): `ls /opt/sigsum` → "No such file or directory"; the dev image has it
  (`/opt/sigsum/bin/sigsum-verify`, SOURCE `v1.0.0`). deploy.md's rehearsal section (l.114-141 at 3825b26) and
  rehearse-deploy's "Shared, assumed installed" list name no such prerequisite. `assert_rebuild` needs
  `receive_exit=0` and "…: counted" → FAIL rebuild-attested, and `retire-at-3` after it.
- Fix: run that one step where the tool is — the `receive-attestation` call through the dev image (as the `attest`
  step already is), or pass `--sigsum-verify` to a copy of the image's binary placed, with its SOURCE two levels
  up, under the prefix's work/ (teardown already removes it). Do not stub the verifier: the leg's point (D17, T53)
  is both verifiers agreeing. Allow side: the monitor's other steps still run with no `--sigsum-verify`.
  Fail loudly: `prepare` checks the tool is reachable and refuses before production has been stopped for a day.

##### F8 — Major — tools/rehearse-deploy:2166-2168 (boot_seen), 2320-2330, 586-593 (assert_reboot_cut); tools/sigsum-monitor:1123; docs/operations/peer-policy-runbook.md:480
Leg 4's `ship-reboot-cut` compares boot IDs as numbers; `last_accepted.boot` is a 32-hex boot ID.
- sigsum-monitor: `last = {"id": ident, "boot": boot_of(desc), …}` with `boot_of` = `boot=([0-9a-f]{32})`.
  rehearse-deploy: `boot_seen` returns `last["boot"]`; the wait loop ends on `boot_seen(run) > boot` (a string
  comparison of two random IDs: true about half the time, else a 30-minute wait), and `assert_reboot_cut` requires
  `before.isdigit() and after.isdigit() and int(after) > int(before)`.
- Proven (scripts/boot_check.py, in kozane-dev): `floor_pass` gives `'0f0f…0f'` then `'a1a1…a1'`;
  `assert_reboot_cut` → `FAIL: the last acceptance went from boot '0f0f…' to 'a1a1…', not to a later boot`. The
  suite's fixtures use `boot_before=6 boot_after=7`.
- Same misreading in the runbook: l.480 documents `last_accepted: boot=<i>`; `status` prints the ID.
- Fix: decide the "later boot" from what the monitor does order: `last_accepted.receipt` (or `id`) changed *and*
  the boot ID differs from the one before the restart; the loop waits on the same predicate. Allow side: the same
  boot with a new acceptance (a second bundle) is "not a later boot" and still refused. Tie: equal receipt → not
  later. Correct runbook l.480 to `boot=<32 hex>`.

##### F9 — Major (derived, not executed) — tools/rehearse-deploy:2373-2377 (clear_findings), 2390-2395, 2333-2334; tools/sigsum-monitor:1177-1181, 1285-1287
Leg 7's heartbeat tick requires zero items, but standing `unverified-tail` causes from the earlier legs are never cleared.
- A restart whose old boot printed any audit line after the anchor and no further signed checkpoint leaves a
  standing cause (`cut` l.1177-1181, `take` l.1285-1287); the runbook says "every restart leaves one". Before
  `ticks` the rehearsal restarts the VM at least six times (upgrade, write-slot, N twice, N+1 again, leg 4 twice).
  The only clears are `clear_findings`, which walks `state["findings"]` and never `gateways[*].causes`, and leg
  4's single `clear` of the first `CAUSE unverified-tail` the journal prints — the oldest key, not necessarily the
  one its restart left. `assert_tick(…, "heartbeat")` needs `kind=heartbeat exit=0 items=0`; any standing cause
  makes the tick an exit-2 alert → FAIL tick-heartbeat.
- Fix: before the heartbeat tick clear every standing cause by its exact key with a reason (as a custodian would),
  each recorded in the transcript, and have leg 4 clear the key whose BOOT:RESET:RESTART belongs to the boot it
  just started rather than the first printed. Allow side: a cause raised *after* those clears still turns the
  heartbeat into an alert (the check must keep failing then). See also F11: whether a restart leaves the cause is
  timing-dependent, which makes `ship-cleared` itself able to fail for "no standing unverified-tail cause arose".

##### F10 — Major — plan C3 "Replay (T56)" l.912-915, evidence table l.1170; docs/archive/review/kozane-m11-operate-deviation.md:176-177
C3's replay and the VE45 evidence it serves are not in the tree, and no slice carries them.
- The deviation log: "Not in slice 3: replay (T56) needs recorded log responses and a replay mode in `fetch`;
  deferred." Nothing later picks it up (`grep -i replay` over tools/sigsum-monitor, tools/monitorhost and
  tests/tools/test_sigsum_monitor.py: no hit), and it is not among slice 9's items. The file:// `--log-url` seam
  with `--now` can replay, but nothing records what a production tick fetched, its stdout and exit code, or the
  state before and after: the tick prints to the journal only (monitorhost:1113-1114). C9 steps 2-8 cannot hand
  over the artifacts the table lists, so the session cannot verify the owner's ticks (VE45).
- Fix: either build it (the tick, as kozane-mon, writes per run under MON_DIR a bounded evidence directory: each
  fetched response by request path, the run's stdout and exit code, state.json before and after, with token and
  URL never included (S31); the replay is `run --now T --log-url LOG=file://…` on a copy, network blocked) with
  C3's three cases, or record an owner-approved change of the evidence table. Do not close C3/C9 with the row
  silently dropped. Allow/deny, boundary: a recorded response with one byte changed must make the replay refuse;
  the unchanged record must reproduce status.json byte for byte.

##### F11 — Minor (question) — tools/sigsum-monitor:1164-1182 (cut)
A boot's unsigned tail raises `unverified-tail` only when the anchor boot's continuation holds no signed checkpoint.
The same restart, when the old boot's last checkpoint and the new boot arrive in one cut (`signed[0] < zero`), is
passed with no cause at all (audit-verify only notes "N unverified lines"). D2 reads "A boot whose tail never
verified, followed by a later boot, is a standing cause"; D5's cut rule reads as built. Which is meant? If D2:
raise the cause for every boot of a passed cut that is followed by another boot and has lines after its last
verified checkpoint (the `note:` line already says so). If D5: say in the runbook that not every restart leaves
one (it currently says "every restart leaves one"; host.md's upgrade and write-slot sections tell the owner to
expect and clear one).

##### F12 — Minor — tools/capture-ship:259-265, 309-320
A closed generation with at least `CAPTURE_MAX - SEGMENT_HEADER_MAX` bytes and no newline after the offset is
treated as shipped to its end: `segment_for` trims to the last newline, gets nothing, raises only `if not closed`,
returns None, and `run` moves on and deletes the generation with unsent bytes. Reachable only for a generation
that outgrew a segment (a refused rotation, F2) and then met a 64 MiB run without a newline, but then bytes are
deleted without a report (Objective 1, S40). Fix: for a closed generation send the remaining bytes mid-line in
`room`-sized pieces (its end is its end), or refuse by name; never return None while `offset < size`.

##### F13 — Minor — leftovers that nothing reaps (three sites)
- tools/capture-ship:316-319: a crash between `save_state` (next generation) and the two `unlink`s leaves
  `console.log.<g>` and `console.side.<g>` for good (the next run starts from `state["gen"]`, never looks back):
  48 MiB each time on the filesystem F2 depends on. Sweep generations below `state["gen"]` at the start of a run.
- tools/sigsum-monitor:1512-1530 and 786-789: a spool file stored before a `save_state` that never happened, or a
  crash between the final save and the `spent` unlinks, is unreferenced and never removed (and not counted by
  `spool_size`). Sweep unreferenced `*.seg`/`*.new` under the F1 lock at the end of `run`.
- tools/monitorhost:965, 972-982: a `.N.tmp` left by a killed `receive` counts against INBOX_MAX for ever
  (deviation-logged). Reap dot-temps older than the lock holder under the inbox lock.

##### F14 — Minor — tools/host-setup:1523-1534 (reseed-gen from_header)
`console.log.0` (release 2's headerless generation, renamed) whose sidecar was lost cannot be repaired:
`from_header` needs a header naming generation 0, the start refuses "console.log.0 has no sidecar", and host.md's
table promises "writes sidecar g from that file's header line". Either write `gen=0 nonce=0…0` for a headerless
`console.log.0` when sidecar 1 exists and names a header-bearing generation 1, or list the case among the
"no tool recovers" ones.

##### F15 — Minor — tools/sigsum-monitor:1118-1124, 1279, 1363-1365
`last_accepted.group` stays "pending" for an acceptance below the floor: `floor_pass` creates it with
`"group": "pending"`, `take` keeps a `below` acceptance out of `pending`, and only pending entries get their
verdict written back. `status` and the signed export then show `group=pending` indefinitely for the very
acceptance a `downgrade` finding is about. Set it to a value that says so (`downgrade`).

##### F16 — Minor — plan "Implementation Checklist", slice 1 (l.1360) vs `git diff main...HEAD --stat`
`host/crates/kozane-vm/src/files.rs` is listed and is not in the diff (rotate.rs uses its existing `check_meta`
and `read_bounded`). Every other listed file outside slice 9 is present. Record it in the deviation log or drop
it from the list.

##### F17 — Minor — tools/monitorhost:1143-1151 (save_tick_state)
tick.json is replaced without an fsync of its directory (sigsum-monitor's `write_json` and capture-ship's
`save_state` both do it). After a power loss the tick may see the previous `notified` list and mark standing
items "new" again, or re-alert an old `refused` count. Add the directory fsync for parity.

##### [Adjacent] A1 — Minor — host/crates/kozane-vm/src/rotate.rs:435-437 — may overlap with Security
A zero-length datagram on the SEQPACKET pair is read as "the reader exited" (`n == 0` → `Ok(false)`, `rot_open =
false`) rather than as anything but the one request byte. A reader that sends one then never gets a rotation
answered and blocks in `request()`; the console pipe fills and the guest's console stalls, with no boot failure.
D3: "Everything else the reader sends fails the boot." Decide close vs empty datagram by the reader's pidfd/POLLHUP.

##### [Adjacent] A2 — Major — tests/tools/test_rehearse_deploy.py:287-292 (GENERATIONS_OK), 359 (CUT_OK) — may overlap with Testing
F6 and F8 passed their suites because the transcripts are hand-written in a shape the producers never emit
(a one-line counter past the seed; integer boots). For every `assert_*` of rehearse-deploy the allow transcript
should be produced by the real producer once (the launcher's first-start directory, sigsum-monitor's status.json)
and pinned; R40/RT1.

##### [Adjacent] A3 — Minor — tools/host-setup:1338, tools/sigsum-monitor:1391, tools/capture-ship:61, tools/rehearse-deploy:1866 vs rotate.rs:205-224 — may overlap with Testing
The generation header and sidecar formats have four Python twins of rotate.rs and no cross-check against bytes
kozane-vm wrote (the deviation log's RT9 note for slice 1 leaves it open; nothing later closes it).

#### Seed Finding Disposition

Seed unavailable — no dispositions to record.

#### Recurring Issue Check

- R2 (constants in several places): checked. `rg -n '64 << 20|48 << 20|1 << 30|67108864' tools host/crates/kozane-vm/src crates/layout/src/lib.rs`
  → CAPTURE_MAX/ROTATE_AT only in crates/layout (tools read it through hostspec); `LOG_MAX = 1 << 30` stays in
  serial.rs and is the constant F2 is about. `rg -n '"v1\.0\.0"|v1\.0\.0' tools/release.py tools/sigsum-monitor` →
  the sigsum-go version in two tools (same meaning; Minor, not filed). `rg -n 'kozane-vm: generation ' tools host/crates/kozane-vm/src`
  → five sites (A3).
- R3 (pattern propagation): `rg -n 'os\.replace\(|os\.rename\(' tools/sigsum-monitor tools/monitorhost tools/capture-ship tools/nodehost`
  → every state replace is temp + fsync + rename; the directory fsync is missing at monitorhost:1151 only (F17).
  F103's `also=CLIENT_STATE` is passed by all callers (hostspec.prefix_gate, host-setup:1931, rehearse-deploy:1104).
- R25 / D9 (persist-hydrate, no defaults in load_state): clean. `rg -n setdefault tools/sigsum-monitor` → l.2211 only (migrate).
- R29 (citation accuracy): the plan lines, tests and docs cited above were opened; rotate.rs:43-44's own claim
  ("never a full disk") is false (F2); runbook l.480 `boot=<i>` is false (F8).
- R31 (destructive operations): retire-package, teardown-rehearsal, reseed-gen, drop-spool decide before they
  remove and need the export / `--confirm` / `--reason`; capture-ship's delete-after-ack has the two holes F5, F12.
- R36 / forbidden patterns: clean. `rg -n 'StrictHostKeyChecking=no|UserKnownHostsFile=/dev/null|copytruncate|id_ed25519\b' tools docs/operations`
  over the committed tree (`git grep … HEAD -- tools docs/operations`) → no hit; `rg -n -e '--force|--allow-downgrade|--skip-pin|--slot' tools/host-setup`
  → l.1259 `--slot-a` (provision's flag, pre-existing) only; `M10_RELEASE_SEQ` at its definition and the two seeds.
- R38 (persisted state machine, fail-closed wedge with no reset path): findings F3, F4, F5 (shipper's "shipped
  bytes were replaced"/row 8), F14; F1 for the missing exclusion.
- R40 (producer shape vs strict consumer): findings F6 (counter text vs `generations()`), F8 (boot ID vs int), A2.
- R41 (declared capability without a working path): F2 (cap fallback), F7 (leg 3), F10 (replay).
- R44 (exit status through a lossy channel): clean in scope. `rg -n '\|\| true|2>/dev/null|check=False' tools/monitorhost tools/capture-ship`
  → no hit; the tick maps every unexpected monitor exit to `other` and exits non-zero unless `delivered`.
- R48 (two adjudicators for one predicate): `cut()` judges "signed" by audit-verify's own `parse_signed` and
  cross-checks the `anchor:` line (l.1213) — one adjudicator; F11 is the one place the two ticks/one tick paths differ.
- R55 (in-band sentinel): nonce 0 / gen 0 for release 2's log is guarded (`nonce == ZERO_NONCE and gen != 0`
  refused, l.1586); the seeded counter carries its own witness (S81). F14 is the residue.
- R56 (progress-marker heal direction): the shipper's offset and the monitor's `read` only move on an
  acknowledgement / a passed cut or an explicit custodian command; no clamp found. F4 is a marker left *ahead* of
  what the kept stream holds.
- R57 (ordering key): the inbox orders by a 20-digit counter written under the lock before the file (monitorhost:970-972),
  total and not nameable by the sender; clean.
- RT9 (twin drift): A3.

```json
[
  {"id": "F1", "severity": "Major", "title": "No lock between the hourly run and custodian commands: run overwrites their writes, spool references dangle", "file": "tools/sigsum-monitor", "line": 749, "adjacent": false, "escalate": false},
  {"id": "F2", "severity": "Major", "title": "Free-space floor does not fall back to the cap: refused rotation fills the log filesystem and stops the VM", "file": "host/crates/kozane-vm/src/serial.rs", "line": 170, "adjacent": false, "escalate": true},
  {"id": "F3", "severity": "Major", "title": "A permanently refused inbox entry blocks its gateway for good; no command removes it", "file": "tools/monitorhost", "line": 1082, "adjacent": false, "escalate": false},
  {"id": "F4", "severity": "Major", "title": "clear of the first stream keeps its read position: a regressed-generation candidate becomes unreadable and unrecoverable", "file": "tools/sigsum-monitor", "line": 2104, "adjacent": false, "escalate": false},
  {"id": "F5", "severity": "Major", "title": "capture-ship ships the next generation's bytes under the old generation's label after reseed-gen's row 8 recovery", "file": "tools/capture-ship", "line": 229, "adjacent": false, "escalate": false},
  {"id": "F6", "severity": "Major", "title": "rehearse-deploy legs 1-2 assume a start makes a new generation: generations FAILs, boot_start refuses", "file": "tools/rehearse-deploy", "line": 1735, "adjacent": false, "escalate": true},
  {"id": "F7", "severity": "Major", "title": "rehearse-deploy leg 3: receive-attestation needs /opt/sigsum/bin/sigsum-verify, absent on the gateway host", "file": "tools/rehearse-deploy", "line": 1994, "adjacent": false, "escalate": false},
  {"id": "F8", "severity": "Major", "title": "rehearse-deploy leg 4 compares 32-hex boot IDs as integers: ship-reboot-cut always FAILs", "file": "tools/rehearse-deploy", "line": 2166, "adjacent": false, "escalate": false},
  {"id": "F9", "severity": "Major", "title": "rehearse-deploy leg 7 heartbeat needs zero items but standing unverified-tail causes are never cleared", "file": "tools/rehearse-deploy", "line": 2373, "adjacent": false, "escalate": null},
  {"id": "F10", "severity": "Major", "title": "C3 Replay (T56) and the VE45 tick evidence are not implemented and belong to no slice", "file": "docs/archive/review/kozane-m11-operate-deviation.md", "line": 176, "adjacent": false, "escalate": true},
  {"id": "F11", "severity": "Minor", "title": "unverified-tail is raised only when the anchor boot's continuation has no signed checkpoint (D2 vs D5)", "file": "tools/sigsum-monitor", "line": 1177, "adjacent": false, "escalate": null},
  {"id": "F12", "severity": "Minor", "title": "A closed generation with a segment-sized run without newline is deleted unsent", "file": "tools/capture-ship", "line": 259, "adjacent": false, "escalate": false},
  {"id": "F13", "severity": "Minor", "title": "Leftover generations, spool files and inbox temp files are never reaped", "file": "tools/capture-ship", "line": 316, "adjacent": false, "escalate": false},
  {"id": "F14", "severity": "Minor", "title": "reseed-gen cannot restore the sidecar of a renamed headerless generation 0", "file": "tools/host-setup", "line": 1523, "adjacent": false, "escalate": false},
  {"id": "F15", "severity": "Minor", "title": "last_accepted.group stays pending for an acceptance below the floor", "file": "tools/sigsum-monitor", "line": 1123, "adjacent": false, "escalate": false},
  {"id": "F16", "severity": "Minor", "title": "Checklist lists host/crates/kozane-vm/src/files.rs, which the diff does not touch", "file": "docs/archive/review/kozane-m11-operate-plan.md", "line": 1360, "adjacent": false, "escalate": false},
  {"id": "F17", "severity": "Minor", "title": "tick.json is replaced without a directory fsync", "file": "tools/monitorhost", "line": 1151, "adjacent": false, "escalate": false},
  {"id": "A1", "severity": "Minor", "title": "A zero-length rotation datagram is read as the reader's exit, not as a malformed request", "file": "host/crates/kozane-vm/src/rotate.rs", "line": 435, "adjacent": true, "escalate": null},
  {"id": "A2", "severity": "Major", "title": "rehearse-deploy's allow transcripts are hand-written in shapes the producers never emit", "file": "tests/tools/test_rehearse_deploy.py", "line": 287, "adjacent": true, "escalate": null},
  {"id": "A3", "severity": "Minor", "title": "Generation header and sidecar formats have Python twins with no cross-check against kozane-vm's bytes", "file": "tools/host-setup", "line": 1338, "adjacent": true, "escalate": null}
]
```

## Security Findings

### Kozane M11 code review, round 1 — Security

Reviewed at 3825b26 (`git diff main...HEAD`), read-only. The working tree holds someone's uncommitted slice-9 work (tools/check-pins, tools/keyhost-docker, docker/Makefile, deploy.md); none of the files reviewed here is touched by it, and greps below were run against the commit (`git grep ... 3825b26`).
Proof scripts (run, output quoted below): scratchpad/review1/security/proof_s1.py and scratchpad/review1/security/proof_s3.py

No Critical finding. One Major (root-run rehearsal code), ten Minors, one Adjacent.

What was checked and held (no finding): the inbox key→gateway binding (forced command, SSH_ORIGINAL_COMMAND never read, header gateway re-checked in both monitorhost and sigsum-monitor from one regex); notify's SO_PEERCRED check, token file checks (owner, 0400/0600, O_NOFOLLOW), token never in argv/env, no redirect, CR/LF-free URL and token, payload bounds; no `|| true` / swallowed monitor or notifier failure in the tick; both ssh hops pinned (StrictHostKeyChecking=yes, own known_hosts, GlobalKnownHostsFile=/dev/null, HostKeyAlias per hop, -F /dev/null); checkpoint/cosignature/quorum, consistency and leaf recomputation; the floor only rises (`max`) and survives --reprovision/reanchor; audit-verify --fresh-boot (srk equal, reset strictly above, every boot needs a signed checkpoint); the three leaf domains are NUL-terminated distinct prefixes and the attestation's signed bytes begin with its own domain line; rebuild_attestation.parse is exact (order, count, value sets, ASCII, bound); teardown's `user`/`group` lines can name only `kozane-rehearsal-[a-z0-9-]{1,15}` and the manifest must be root's and unwritable, so no production account or path is reachable; every root-run Python tool refuses --root/--trusted-uid as root (monitorhost seam_of, capture-ship main, nodehost retire-package, rehearse-deploy main, host-setup); the prefix gate checks every component and runs the launcher from the checked fd; kozane-vm's seams are cfg(feature) only; rotate.rs opens everything O_NOFOLLOW relative to a checked directory fd.

#### Findings

##### S1 — Major — tools/rehearse-deploy:2112-2117 (log_api), 2155-2156 (mon_state), 2406/2412 (tick.json)
Root deletes, copies, chowns and reads by path inside a directory owned by an unprivileged account that processes guest console bytes.

Evidence. `monitorhost install --prefix` makes the rehearsal monitor's directory the account's own: tools/monitorhost:872 `host.mkdir(pp(MON_DIR), 0o700, REHEARSAL_MON, REHEARSAL_MON)`. From leg 4 on, that account (`kozane-rehearsal-mon`) runs the tick, i.e. sigsum-monitor and audit-verify over the rehearsal guest's console. rehearse-deploy, as root on the production gateway host, then does, on every `ship_round` (dozens of times in `ship` and `ticks`):

    dst = mon_dir(run) / "log-api"
    shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(pathlib.Path(run.state["work"]) / "testlog/api", dst)
    sh(["chown", "-R", "-h", "{}:{}".format(*loop_ids(MH.REHEARSAL_MON)), dst])

and reads `state.json` / `tick.json` there with `read_text()` / `read_bytes()` (links followed, no type or size check). The account owns the parent, so it can rename root's freshly made `log-api` away between copytree's `makedirs` and its file copies and put its own directory there, holding a symlink named like a source file. `copy2` then opens the link's target for writing as root and applies the source's mode. Proven with the swap made deterministic (proof_s1.py; same three calls):

    victim now: 'size=1\n' 0o664      (was 'ROOT SECRET CONFIG\n', 0600)

Impact: a process running as kozane-rehearsal-mon (reached through any bug in the parsers the tick runs on guest output — attacker e) gets a root file overwrite/truncate plus chmod on the production gateway host: /etc/kozane/swtpm.key, /etc/kozane/firmware.pin, /etc/sudoers.d/*, /etc/shadow. Content is the test log's, not the attacker's, so this is destruction/DoS of production trust state rather than code execution. The file's own rule (lines 1109-1117: "the log is root's ... inbox/ alone is the invoking user's, read only through tools/safecopy.py") and the checklist's reuse rule (safecopy for user-writable locations) are not applied to this directory. R51 (decision bound to a name in a namespace another principal writes).

Fix. (a) Root writes nothing under MON_DIR once a unit of the rehearsal accounts has started: keep the test log's API files in a root-owned directory under the prefix that the account can only read (0755 directories, 0644 files) and point `mon_args`' `--log-url file://` there; no chown. (b) Read `state.json` and `tick.json` through one checked descriptor (O_NOFOLLOW|O_NONBLOCK, fstat regular, a size bound — hostspec.read_root_only's shape with the account's uid as owner), or by `as_user(mon, ...)`, and treat the content as data. Remedy floor: (1) allow side — the tick as kozane-rehearsal-mon still reads the log (ship-rotations and tick-heartbeat stay `ok`), and a plain state.json still parses; deny side — a symlink planted at MON_DIR/log-api/<name> or at state.json leaves its target byte- and mode-identical. (2) Two red-proofs: a mutant that copies back into MON_DIR reddens the planted-link case; a mutant that goes back to `read_text()` reddens the linked/oversized state.json case. (3) A state.json that is a link, not regular, foreign-owned or over the bound is a `Refused` naming it, never an empty state. (4) Keep the per-round log refresh and the monitor reading the same log; do not fix by dropping `log_api` from rounds. (5) Boundary: the initial `copytree` of the state into MON_STATE (line 2274) is safe only because it precedes the first `systemctl start` of any rehearsal unit — keep that order explicit; the size bound is inclusive.

##### S2 — Minor — tools/rehearse-deploy:1445-1457 (monitor), 1487-1519 (feed)
Legs 1-3 run sigsum-monitor (`receive`, `run`, hence audit-verify and Ed25519 verification) as root over the rehearsal guest's console: `monitor()` goes through `tool()` → `sh([sys.executable, "-B", ...])` with no setpriv, and `feed()` hands it each segment. The plan's "Patterns every site follows" says "Root never parses guest output", legs 4/5/7 honour it (the monitor runs as kozane-rehearsal-mon), and main's rehearse-deploy had no monitor at all, so this is new in M11 and absent from the deviation log. Fix: run these calls under `as_user(run.owner(), ...)` (as the rebuild leg already does) with `work/monitor` chowned to that user before the first call, and read the status export back with safecopy; allow case: gateway/upgrade/fence legs still reach their `ok` lines.

##### S3 — Minor — tools/rehearse-deploy:2277-2278, STUB at 2061-2074
The notification stub is started with `systemd-run --unit=kozane-rehearsal-notify-stub.service ... python3 -I -c STUB` and no `User=`: an HTTP server running as root on 127.0.0.1 for the length of the rehearsal, reachable by every local user of the gateway host (attacker b). `body = self.rfile.read(int(self.headers.get("Content-Length", "0")))` (2065) has no bound, so a local user can grow a root process without limit, and can append records to work/stub/record (a non-numeric Content-Length raises in the handler). Fix: `--property=DynamicUser=yes` or `--uid=` a rehearsal account with the stub directory handed to it, and a Content-Length cap at monitorhost's PAYLOAD_MAX (4096; larger → 413).

##### S4 — Minor — host/crates/kozane-vm/src/rotate.rs:471 (send), :413 (channel)
The root launcher answers the unprivileged reader with a blocking `sendmsg(..., MSG_NOSIGNAL)` on a blocking SOCK_SEQPACKET pair. A reader that sends valid one-byte requests and never reads the answers parks the launcher's only loop (`supervise`, main.rs:331) in `send()`: no stop signal, no child exit, no heartbeat is handled until the reader dies. The module's contract is "Everything else the reader sends fails the boot"; this input neither rotates nor fails. Kernel behaviour proven (proof_s3.py): `launcher's send blocked after 70 unanswered replies`. Needs a compromised reader (the process that handles guest bytes), and the effect is a hung root supervisor, so Minor. Fix: `MSG_DONTWAIT` in `send`, EAGAIN/EWOULDBLOCK returned as the reader failure that ends the boot; the paired allow case is the existing request→answer→request sequence, where the queue never holds more than one answer.

##### S5 — Minor — tools/monitorhost:965, :1095; tools/sigsum-monitor:1605, :849
One gateway's shipping key can deny monitoring to every other gateway. (i) `INBOX_MAX = 32` is one count for the whole inbox (`len(os.listdir(segs)) >= INBOX_MAX`), not per gateway. (ii) An entry `sigsum-monitor receive` refuses stays for good and blocks that gateway's later ones (`blocked.add(gw)`), and a hole is a permanent refusal (sigsum-monitor:1605: "the segment does not continue the spool"). So gateway A ships one header-valid segment with `gen` far ahead, then 31 more: all 32 stay, and every segment of gateway B is refused from then on. (iii) All gateways are verified in one child (`out = {gw: examine_gateway(...) for gw in ...}`); only `Unexaminable` is caught per gateway, so bytes from A that make the child raise or run past SPOOL_DEADLINE leave B unverified every run. All three are loud (`receive-failed`, `inbox-refused`, `other`/`spool-timeout`, later `waiting`), and production has one gateway today, hence Minor. Fix: a per-gateway share of the cap (count entries whose name carries this gateway), and per-gateway `except Exception` in the child that turns into that gateway's `other` cause; the allow case is a second gateway's segment accepted and verified while the first one's inbox is wedged.

##### S6 — Minor — tools/rebuild:205-206 (sha256), 454-476 (rebuilt_fields), 484-488 (ct_result)
The comparison outside the container follows whatever the rebuilt tree left in WORK/out, which the build container writes as its only read-write bind: `path.read_bytes() if path.is_file()` and `(out / "ct.status").read_text()` follow symlinks and read without a bound, and a non-matching ct.status is echoed (`the CT result {text!r} is not an exit status`). Checked: a link `out/loader.img -> <host file>` is hashed as if it were the artifact and `out/ct.status -> <host file>` is read whole. The plan's containment says "X's tools read the output directory only as data". This does not forge a `match` beyond what a hostile tree can already do by emitting the reference bytes, and the echo goes to the owner's own terminal, so Minor; a multi-GB file is a memory DoS of the rebuilder. Fix: one reader for out/ (O_NOFOLLOW, fstat regular, a size cap per artifact; anything else is "absent", which `first_mismatch` already treats as not equal), and print only the length of a bad ct.status.

##### S7 — Minor — tools/sigsum-monitor:1866-1870 (cmd_enrol_rebuilder)
"A key names one rebuilder in one role" is enforced only against other rebuilders: `enrolled = {k for r in state["rebuilders"].values() ...}`; `if pub == submitter or {pub, submitter} & enrolled`. Nothing refuses a rebuilder signing or submitter key that is the release's or a fleet's own submitter key (DIR/release-keys/sigsum-submitter*.pub, DIR/fleets/*/keys-pub/sigsum-submitter*.pub — the set `watched_keys` already computes) or the release signing key. Enrolled that way, the party that logs releases counts its own `match`. It needs the owner to compare and accept both fingerprints, so it is a missing guard on an owner step, not a bypass. Fix: refuse when either key's hash is in `watched_keys(d, state)` before enrolment or is DIR/release-keys/ed25519.pub; allow case: two fresh keys still enrol.

##### S8 — Minor — tools/capture-ship:141, :182-185, :191-198; tools/host-setup:1830
The root shipper trusts ship.conf and the far end more than it needs to. (i) `conf` values go into a string ssh hands to a shell (`hop = " ".join(["ssh", ..., "-p", conf["island_port"], "-W", ..., f"{conf['hop_user']}@{conf['island']}"])`, `-o ProxyCommand={hop}`), and capture-ship itself checks only `parse_kv` (printable, no blank) plus the gateway name; the user/host/port shapes are checked only when install-ship writes the file. (ii) install-ship's own check admits a scoped IPv6 address: `ipaddress.ip_address("fe80::1%eth0")` is accepted (checked), and `%e` in a ProxyCommand is an ssh token. (iii) `subprocess.run(..., capture_output=True, timeout=600)` buffers whatever the monitor host or the hop sends for ten minutes in a root unit with no memory limit, and up to 300 remote-chosen characters go to the journal unescaped. (iv) `"ssh"` is found by PATH while hostspec pins `SSH_KEYGEN` absolutely. ship.conf is root's 0600 and both hosts are pinned, so each is hardening. Fix: validate island/hop_user/inbox_user/ports in capture-ship with the same expressions as install-ship (shared in hostspec) and refuse `%`; read at most a few hundred bytes of the answer (the valid one is 72) and treat more as no acknowledgement; `MemoryMax=` on the unit; `/usr/bin/ssh`.

##### S9 — Minor — host/crates/kozane-vm/src/rotate.rs:370; tools/host-setup:1369, :1519
The first rotating start decides on bytes the guest wrote. A release-2 console.log is guest output from its first byte (after an M10 copytruncate rotation, whatever the guest printed next). If it begins with the 22 bytes `kozane-vm: generation `, `host-setup upgrade` refuses before anything is written (`read_head(log, 22) == b"kozane-vm: generation "` → "`host-setup reseed-gen` rebuilds the counter"), the launcher's `first_start` refuses the same way, and `reseed-gen` then refuses too ("no generation has a sidecar; restore the generations from the copies the monitor received") although there is nothing to restore. A compromised guest can so hold up the fix-forward upgrade until the owner moves the log aside by hand, and the tool's advice points away from that. Fix: say so in both refusals ("a release-2 log that begins like a header: move it aside, it ships as generation 0 from the copy") or have reseed-gen offer that move when no counter and no sidecar exist; allow case: a headerless release-2 log still becomes generation 0.

##### S10 — Minor — tools/monitorhost:456; tools/host-setup:1790
R3: key files root reads from an operator-supplied path go through `pathlib.Path(path).read_text()` (`--ship-key PUB`, `--island-host-key`, `--monitor-host-key`: links followed, FIFO or huge file read whole), while `--notify-token` in the same tool goes through `safecopy.copy_in` with a bound. The fingerprint comparison binds the content, so only a hang or memory use is left. Fix: the same `safecopy.copy_in(path, tmp, 4096)` for the three flags.

##### S11 — Minor — tools/sigsum-monitor:1020
R3: the spool child is started `python3 -I -B` (line 801) and monitorhost starts the monitor `-I`, but audit-verify, the process that parses the gateway's bytes, is started `[sys.executable, "-B", str(AUDIT_VERIFY)]` without `-I`, so it alone honours PYTHON* variables and the user site directory. Same uid on both sides, so no boundary is crossed today. Fix: add `-I`.

##### S12 — [Adjacent] Minor — tools/sigsum-monitor:527-537 (write_json), every cmd_* — may overlap with the functionality expert
No lock around load_state…save_state (recorded in the deviation log: "There is no lock between concurrent commands (as in M10)"). M11 makes the overlap routine: the hourly tick runs `receive` and `run` while the custodian's `clear`, `drop-spool`, `reanchor`, `ack`, `receive-attestation` are run by hand. A custodian command that loaded before `run` saved and saves after it writes back the older findings list, log checkpoints, anchor and spool positions, while `run` has already unlinked the spent spool files. The log side re-derives its findings; a spool-side finding (downgrade, below-floor, equivocation) was notified once and is then gone from state. Fix: one `flock` on DIR/lock held from load to save in every command, the tick included.

#### Seed Finding Disposition

Seed unavailable — no dispositions to record.

#### Recurring Issue Check

- R3 (incomplete pattern propagation) — findings S10, S11. `git grep -n 'sys.executable' 3825b26 -- tools/sigsum-monitor tools/monitorhost tools/capture-ship tools/host-setup tools/nodehost tools/rebuild`; `git grep -n -F 'pathlib.Path(path).read_text().split()' 3825b26 -- tools/`.
- R31 (destructive operations) — clean. teardown's userdel/groupdel/remove_at read by hand; names bound by `REHEARSAL_ACCOUNT`, `REHEARSAL_UNIT`, `touches_production`, `rehearsal_prefix_problem`; retire-package removes only NODEDIR/pkg.old and pkg-public.old after the signed export.
- R38 (persisted fail-closed wedge) — S5 (inbox entry that never leaves) and S9 (start refusal whose named recovery refuses). `git grep -n 'blocked.add\|entry stays' 3825b26 -- tools/monitorhost`; `git grep -n 'reseed-gen' 3825b26 -- tools/host-setup host/crates/kozane-vm/src/rotate.rs`.
- R47 / R48 (surface-form and parallel adjudicators) — clean. The segment header is one regex (monitorhost reads sigsum-monitor's `SEGMENT` by ast); the attestation has one parser; slot fields come from `policy verify` only; path guards (`rehearsal_prefix_problem`, `touches_production`) are followed by descriptor walks (`open_dir`, `remove_at`, `component_problems`).
- R51 (decision bound to a name) — S1 (Major); S6. `git grep -n 'chown\|rmtree\|copytree\|read_text()\|read_bytes()' 3825b26 -- tools/rehearse-deploy`, then each hit checked for who owns the directory. capture-ship, hostspec.read_manifest/read_root_only, monitorhost receive/read_entry/read_private and sigsum-monitor read_inbox validate the descriptor.
- R55 (in-band sentinel) — clean. ZERO_NONCE with gen != 0 is refused at `receive`; capture-ship's legacy mode (no counter and no sidecar) cannot coexist with a saved state naming another generation ("has no sidecar any more").
- R56 (progress-marker heal direction) — clean. capture-ship's offset moves only on `stored <sha256>` of exactly the segment sent; a lost state restarts from the lowest generation (re-send, counted as a copy); forward moves (`drop-spool`, `reanchor`) are custodian commands with a reason and a cleared-log entry.
- RS1 (timing-safe comparison) — not applicable: no credential is compared in production code (the token is sent, never compared; the only `==` on a token is the rehearsal stub's). `git grep -nE '==|!=' 3825b26 -- tools/monitorhost tools/capture-ship | grep -iE 'token|secret|hmac'` → no hit.
- RS3 (input validation at boundaries) — S8 (ship.conf re-validation, scoped IPv6); otherwise clean: gateway names, segment header, counts, URL, token, payload items, attestation fields and manifest lines are each matched whole at entry.
- RS5 (externally supplied security parameter) — clean. Host keys and rebuilder keys are ssh-ed25519 only, each bound to an out-of-band fingerprint; the quorum and witnesses come from the tree's policy file, the cosignature window is fixed.
- Injection sweep — `git grep -nE 'shell=True|os\.system|os\.popen' 3825b26 -- tools/` → no hit; `git grep -nE 'ProxyCommand|"sh", "-c"' 3825b26 -- tools/` → capture-ship:184 (S8), host-setup:1067 (pre-existing, fixed script), rebuild:353 (fixed script inside the container).
- Plan "Forbidden patterns", grepped at 3825b26:
  - `StrictHostKeyChecking=no|UserKnownHostsFile=/dev/null` in tools/ — no hit.
  - `M10_RELEASE_SEQ` — tools/sigsum-monitor:272 (definition), :1993 (`fresh_gateway`), :2231 (`cmd_migrate`). HIT: the enrolment seed (:1993) is outside "migrate's seed" as the plan words it, and the deviation log as committed at 3825b26 does not mention it (`git show 3825b26:docs/archive/review/kozane-m11-operate-deviation.md | grep M10_RELEASE_SEQ` → nothing; the uncommitted slice-9 edit in the working tree adds the record). Not raised as a finding: D8's floor is per gateway and has to start somewhere for a gateway enrolled from its record, an enrolled gateway cannot be enrolled again, and the floor only rises. Consequence to know: a gateway newly enrolled after the fence starts at floor 2, so its first acceptance under release 2 is not a `downgrade`; the guest's own BelowFloor is what refuses it. Record the seed in the deviation log with slice 9.
  - `--force|--allow-downgrade|--skip-pin|--slot` in tools/host-setup — one textual hit, :1259 `"--slot-a"` (the pre-existing argument to tools/provision), not an option of host-setup. The slice-9 gate needs a word boundary or this line reds it.
  - `result=match` outside the all-fields-equal path in tools/rebuild — :564 is the only writer (`"match" if diff is None`); :594 reads it.
  - `|| true|2>/dev/null` in tools/monitorhost — no hit.
  - `copytruncate` in docs/operations or tools/ — no hit.
  - `setdefault` in `load_state` — none there; :2211 is in `cmd_migrate`.
  - notifier token in argv or `env=` in tools/monitorhost — no hit.
  - `id_ed25519\b` in tools/ or docs/operations — no hit.
  - `kozane-dev:latest` in tools/keyhost-docker or docker/Makefile — tools/keyhost-docker:98 at this commit (slice 9, not yet in the tree; not reported).
- Implementation Checklist vs `git diff main...HEAD --stat` — every changed-file entry is in the diff except slice 9's (tools/check-pins, tools/keyhost-docker, docker/Makefile); docker/Dockerfile (frozen), tools/release.py and tools/safecopy.py are listed as unchanged/reused.

```json
[
  {"id": "S1", "severity": "Major", "title": "rehearse-deploy: root rmtree/copytree/chown and reads inside the directory kozane-rehearsal-mon owns", "file": "tools/rehearse-deploy", "line": 2112, "adjacent": false, "escalate": null},
  {"id": "S2", "severity": "Minor", "title": "rehearse-deploy legs 1-3 run sigsum-monitor/audit-verify as root over guest console", "file": "tools/rehearse-deploy", "line": 1445, "adjacent": false, "escalate": null},
  {"id": "S3", "severity": "Minor", "title": "rehearsal notify stub runs as root on loopback with an unbounded body read", "file": "tools/rehearse-deploy", "line": 2277, "adjacent": false, "escalate": null},
  {"id": "S4", "severity": "Minor", "title": "launcher's blocking sendmsg lets the reader hang the root supervise loop", "file": "host/crates/kozane-vm/src/rotate.rs", "line": 471, "adjacent": false, "escalate": null},
  {"id": "S5", "severity": "Minor", "title": "one gateway can deny the inbox and the spool child to the others", "file": "tools/monitorhost", "line": 965, "adjacent": false, "escalate": null},
  {"id": "S6", "severity": "Minor", "title": "rebuild follows symlinks and reads unbounded from the container-writable output directory", "file": "tools/rebuild", "line": 454, "adjacent": false, "escalate": null},
  {"id": "S7", "severity": "Minor", "title": "enrol-rebuilder does not refuse the release's or a fleet's own keys", "file": "tools/sigsum-monitor", "line": 1869, "adjacent": false, "escalate": null},
  {"id": "S8", "severity": "Minor", "title": "capture-ship: ship.conf into a shell string unvalidated, scoped IPv6 admitted, unbounded remote answer", "file": "tools/capture-ship", "line": 182, "adjacent": false, "escalate": null},
  {"id": "S9", "severity": "Minor", "title": "guest-written first bytes of a release-2 log wedge upgrade and reseed-gen", "file": "tools/host-setup", "line": 1369, "adjacent": false, "escalate": null},
  {"id": "S10", "severity": "Minor", "title": "key files read by root with read_text instead of safecopy", "file": "tools/monitorhost", "line": 456, "adjacent": false, "escalate": null},
  {"id": "S11", "severity": "Minor", "title": "audit-verify started without -I", "file": "tools/sigsum-monitor", "line": 1020, "adjacent": false, "escalate": null},
  {"id": "S12", "severity": "Minor", "title": "no state lock between the hourly tick and custodian commands", "file": "tools/sigsum-monitor", "line": 527, "adjacent": true, "escalate": null}
]
```

## Testing Findings

### Kozane M11 code review, round 1 — Testing (QA) findings

Reviewed at 3825b26 (feature/kozane-m11-operate). All executions were in private rsync copies under
scratchpad/review1/testing/ (prebuilt binaries copied in read-only from the tree's build/), each suite run as
`docker run --rm -v <copy>:/work -w /work kozane-dev python3 -B tests/tools/<suite>.py`. No make gate, no
check-selftest, no cargo build was run, and nothing was written in the repository (its working tree showed
other people's uncommitted edits to docker/Makefile, deploy.md and the deviation log by the end; the review
read tools/ and tests/, which matched 3825b26 in every copy). Baselines in the copy: MONITORHOST 113, CAPTURE-SHIP 23, REBUILD 65,
HOST-SETUP 205, REHEARSE 332, DEPLOY-DOC 151, NODEHOST 60, MONITOR 197, all green.

Method, so the numbers below can be reproduced: (a) every `if COND: raise <Refusal>(...)` in a tool was turned
into `if False:` one at a time (scratchpad/review1/testing/sweep3.py) and the tool's suite run; a mutant that
leaves the suite at exit 0 is a guard no case can fail for. Survivors were then turned off all at once and
every other suite that loads the tool was run (combo.py) to rule out a catcher elsewhere. (b) Each M11
check-selftest case's own `inject` was applied and its suite run alone (needle.py), comparing the needle with
the suite's first FAIL line.

What held up: all 98 assertion guards of tools/rehearse-deploy (lines 281-830) are caught by
test_rehearse_deploy (every leg check has a failing transcript); all retire-package guards in tools/nodehost
are caught; 167 of 168 M11 selftest needles checked (monitorhost-*, capture-ship-*, rebuild-*, package-*,
rehearse-*) are the first FAIL line of their suite; tools/rebuild's check_container accepts what real
`docker create` + `docker inspect` return for both the fetch and build shapes (run against the real daemon),
so the suite's fake docker has the real shape.

#### Findings

##### T1 — Major — check-selftest case `monitorhost-budget` is red at HEAD: its mutant crashes the suite, and a crashed suite prints no FAIL line
- File: tools/check-selftest:3782 (case), tests/tools/test_monitorhost.py:1106 and :918 (crash), :1229-1237 (main).
- Problem: the case's mutant (`TIMEOUT_START = 3540` -> `3600`) makes `install --prefix` refuse on the D5
  budget; case_loopback then calls `i.own_ids()` (line 1106), which writes `P/etc/passwd` in a directory the
  refused install never made (line 918) and raises FileNotFoundError. main() collects every case function's
  results and prints them only after all have returned, so the traceback is the whole output: zero `ok`/`FAIL`
  lines, exit 1. The needle `FAIL T86: the rendered units hold the budget with sigsum-monitor's deadlines`
  is never printed, so by run_case's rule (`out.returncode != 0 and found`) the case is FAIL. I did not run
  check-selftest itself (the brief forbids it); the suite's behaviour under the case's own inject is what was
  run. T86's red-proof does not hold as committed.
- Evidence (reproduced by hand in a fresh copy): `sed -i 's/^TIMEOUT_START = 3540$/TIMEOUT_START = 3600/'
  tools/monitorhost; python3 -B tests/tools/test_monitorhost.py` -> exit 1, `grep -c '^FAIL\|^ok'` = 0,
  traceback `test_monitorhost.py", line 1106, in case_loopback` / `line 918, in own_ids` /
  `FileNotFoundError: .../loop/host/srv/kozane-rehearsal/etc/passwd`.
- Sibling sweep: the same all-or-nothing main() is in test_capture_ship.py, test_rebuild.py,
  test_host_setup.py, test_rehearse_deploy.py and test_nodehost.py; only test_sigsum_monitor.py:2658-2662
  turns a fixture exception into that case's FAIL line. Three of my own rehearse-deploy mutants (lines 319,
  394, 617) also end as a bare traceback. Any later mutant or regression that makes one fixture raise hides
  every other case's verdict of that suite.
- Fix: (1) in case_loopback, stop after the install's own cases when `rc != 0` (append the remaining cases as
  FAIL with the install's text) instead of running the end-to-end block on a prefix that does not exist.
  (2) In each of the six suites' main(), wrap each case function as test_sigsum_monitor does: an exception
  becomes `FAIL <case function>: <type>: <text>`, the results gathered so far are still printed, exit 1.
  The count line must then not be printed (or be printed short), so the manifest still catches the missing
  cases; state that explicitly. Keep the allow side: an unmutated run must still print 113 and exit 0.
  Red-prove both parts separately: the budget mutant must print its needle as the first FAIL line; a
  `raise RuntimeError` planted in one case function must leave the other functions' lines printed.

##### T2 — Major — tools/monitorhost: 22 guards of receive, tick, notify and install can each be removed with all 113 cases green
- File: tools/monitorhost (lines below); tests/tools/test_monitorhost.py has no case for any of them.
- Evidence: each line below turned to `if False:` alone leaves MONITORHOST-CASES 113 at exit 0 (:1198 by
  reordering, :1014 by dropping `not truncated`); 18 of them at once (all but :956, :1014, :1079, :1198) also leave test_monitorhost, test_rehearse_deploy, test_host_setup and test_deploy_doc green.
  - receive (plan row "receive: ... size and count caps, inbox entry hygiene"):
    :944 a segment with no `kozane-segment v1` header line; :948 header `length=` differing from the bytes
    held; :956 a gateway argument that is no gateway name.
  - tick: :1057 an inbox entry larger than CAPTURE_MAX; :1079 a name that is no entry raising
    receive-failed (mutated by hand, survives); :1083 `blocked` — a gateway's later entries waiting behind
    its failed one (the deviation log's "Inbox order" rule; without it later segments are handed over as
    holes); :1128 exit 2 with no CAUSE line mapped to `other`; :1138 tick.json of another shape;
    :1198 the tick state saved only after `delivered` — moving `save_tick_state` above `if not ok` survives,
    so "an undelivered alert stays new" (deviation log, "New vs standing") is asserted only by
    rehearse-deploy's assert_notifier `state_kept`, a phase that has never run.
  - notify: :1014 a truncated (MSG_TRUNC) request becoming an alert; :1224 token/conf size bound;
    :1274 the 0750 socket directory's owner, group and mode (S45); :1279 a non-socket at the socket path.
  - install: :405 another member in kozane-notify-clients; :408 kozane-inbox in the clients group;
    :460 a shipping key that is not a 32-byte ssh-ed25519 blob; :490 the token's charset and length;
    :692 one key or gateway named twice; :711 `--uid-base` range; :725 and :848 install refusing on
    `budget_problem` — T86's budget is asserted on the helper only, never on install's refusal.
  - :1367 the seam options (`--monitor`, `--monitor-arg`, `--notify-timeout`, `--deliver-file`,
    `--adapter-timeout`) refused without `--root/--trusted-uid`; the deviation log says "all are refused
    unless seamed" and no case runs one unseamed. sigsum-monitor has that case ("the shipped builds refuse
    a spool seam"); monitorhost does not.
- Fix: one deny case per line above, each asserting its own refusal text and that nothing was stored,
  handed to the monitor or delivered, each beside the allow case the suite already has (the stored segment,
  the removed entry, the delivered heartbeat). For :1198 add a real-path case: stub 503 with a new finding,
  then stub 200 — the second alert must still say `new`, and with the save moved before the check it says
  `standing`. For :1083 two entries of one gateway with the first failing: the second is not handed over and
  stays; boundary: another gateway's entry in the same tick is still received. Add a check-selftest case for
  at least :948, :1083, :1198, :1274, :1367 and install's budget refusal.

##### T3 — Major — tools/capture-ship: 11 of its 17 refusals have no failing case, the nonce and sidecar ones among them
- File: tools/capture-ship:90, 97, 131, 154, 262, 267, 274, 284, 289, 291, 337; tests/tools/test_capture_ship.py.
- Evidence: each alone survives CAPTURE-SHIP-CASES 23; the 11 together leave test_capture_ship,
  test_monitorhost, test_rehearse_deploy and test_host_setup green. Only owner (:99), mode (:101) and the
  same-generation shrink (:296) are caught. Uncaught: :291 "generation N's nonce is now X, the shipped
  bytes were under Y" (a generation replaced under a held offset); :289 the shipped generation's sidecar
  gone; :284 a counter with no sidecar; :131 a sidecar naming another generation; :262 an unterminated
  run filling a whole segment; :154 a state file of another shape; :274 gateway name; :90 size bound;
  :97 not a regular file; :267 header bound; :337 "run it as root" without the seam.
- Also wrong-reason: the "a log of another owner" case (test_capture_ship.py:213, :226-230) runs with
  `--trusted-uid uid+1`, so ship.conf is refused first by the same check_fd; the needle "not root's" does not
  say which file. It proves check_fd's uid test, not that the log is opened through it.
- Fix: deny cases for :291, :289, :284, :131 and :262 (each: exit 1, its own text, no segment in the fake
  inbox, state file byte-identical), paired with the existing allow run; assert the owner case's text names
  console.log (give the log alone a foreign owner is not possible unprivileged, so assert
  `console.log is owned by` after making ship.conf pass, or call check_fd on the log's fd directly and say so).
  check-selftest cases for :291 and :289; the plan's shipper row also names O_NOFOLLOW and mode, which have
  cases but no mutant (only `capture-ship-owner`).

##### T4 — Major — the monitor's own segment validation and several C3/D9/D17 guards are untested
- File: tools/sigsum-monitor; tests/tools/test_sigsum_monitor.py.
- Evidence (each alone: MONITOR-CASES 197, exit 0; 20 sites tried, 12 survive):
  - cmd_receive: :1557 more than CAPTURE_MAX; :1578 no segment header; :1584 `length=` mismatch;
    :1586 nonce 0 with gen != 0; :1588 an offset inside the generation's header line; :1604 a hole
    (offset past the bytes held, a skipped generation) refused at receive — the deviation log's "K and the
    quota" rule. Together with T2 (:944, :948) the segment header and length are checked twice and proven
    nowhere.
  - :1439 reassemble's hole -> `gap`; :1213 "audit-verify passed the cut, but its anchor is not the cut's
    last line".
  - :518 load_state refusing a state of another version or a gateway with other keys — D9's strictness
    (forbidden pattern "`setdefault` in load_state") has no deny case.
  - :836 the spool child's partial result ("not one whole entry per gateway"): the hooks are hang, crash,
    empty, truncated; none returns a well-formed result missing a gateway (T109's sibling).
  - :1869 enrol-rebuilder: signing key == submitter key, or a key already enrolled; :1900 sigsum-go of
    another version.
  Caught (for the record): 605, 1590, 1850, 2002, 2099, 2136, 2139, 2184.
- Fix: deny cases through the existing `g.send`/`Case.monitor` helpers, each `unchanged(...)` with its own
  text, beside the stored-segment allow cases; a `--test-hook partial` (or a state with two gateways and a
  child result for one) for :836; a state.json with `version: 3` and one with an extra gateway key for :518.
  Boundary to name for :1588: offset == header_len is accepted, header_len - 1 refused.

##### T5 — Major — hostspec's trust-file and status-export checks, and write-slot's production guards, have no failing case
- File: tools/hostspec.py:566, 569, 592, 595, 612, 615; tools/host-setup:1601, 1623, 1690, 1586, 1403, 1832, 1836.
- Evidence: hostspec.py:566 (`read_root_only`: "not a regular file of root's that only root can write",
  S80's "trust files read as read_manifest reads them") removed alone leaves test_rehearse_deploy,
  test_monitorhost, test_nodehost, test_capture_ship, test_host_check, test_host_setup (205) and
  test_client_setup green; so do the six hostspec lines together. This is the read of
  /etc/kozane's allowed_signers, the trust root of every signed status export write-slot and retire-package
  act on, and of ship.conf. :592/:595 the export not a regular file / over STATUS_MAX; :612/:615 an export
  whose time, releases, gateways or last acceptance is malformed.
  host-setup (the seven together leave the full test_host_setup 205, test_rehearse_deploy and
  test_deploy_doc green): :1601 production write-slot refusing a POLICY_BIN that reports SEAMS=1; :1623 "the current slot
  holds version N, the monitor's last acceptance is version M" (deviation log, "write-slot's inputs");
  :1690 upgrade's read-back of the installed launcher; :1586 ship.conf's gateway name; :1403 release-pub
  holding other files; :1832/:1836 install-ship's host and user names.
- Fix: write-slot and retire-package deny cases with a group-writable, a symlinked and (through
  `H.read_root_only` with a foreign trusted uid, as the T98 case does) a foreign-owned allowed_signers and
  ship.conf, slots/pkg unchanged, paired with the existing allow; a malformed export signed by the test
  signer (no `slot`, `version` a string) refused with "is not a monitor status export"; a slot_world whose
  current slot is version 3 while the export says 4; a fake POLICY_BIN reporting SEAMS=1. check-selftest
  cases for :566 and :1623 at least.

##### T6 — Major — tools/rebuild: every "command failed" refusal and 13 input guards are untested
- File: tools/rebuild:163, 201, 301, 303, 324, 433, 445, 449, 496, 508, 511, 513, 515, 549, 590.
- Evidence: each alone leaves REBUILD-CASES 65 green; all 15 together leave test_rebuild,
  test_rehearse_deploy and test_deploy_doc green. :163 is `run()`'s exit-status check — git, openssl,
  `docker create`, `docker inspect`, `volume create` failing are all read as success; :433 "the <role>
  container exited <code>" — no case has a fetch or build container exit non-zero; :201 `git archive`
  failing; :590 `rebuild verify --manifest` whose commit is not the attestation's; :301/:303 a manifest
  commit that is `-dirty` or not in X's repository; :445/:449 `--inputs` without image.toml or with a
  symlink; :511/:513/:515 `--work` existing, inside X, or holding a comma; :496, :508, :324, :549.
- Fix: FAKE_DOCKER variants `build-exit-1`, `fetch-exit-1` and `create-fails` (attestation is None, nothing
  left behind), a `verify --manifest` with the same manifest_sha256 claim but another commit, a dirty-commit
  manifest, an inputs directory with a symlink; each beside the allow run. Mutants for :163 and :433.

##### T7 — Major — consumers are tested against hand-written twins of what producers write, with no cross-check (RT9, RT1)
- (a) Generation counter, sidecar and header. kozane-vm writes them (rotate.rs `sidecar_text`, `header_line`,
  the counter); host-setup seeds and reseeds them (tools/host-setup:1338 GEN_HEADER, :1369), capture-ship
  parses the sidecar (tools/capture-ship:61), sigsum-monitor rebuilds the header (tools/sigsum-monitor:1391).
  Every suite builds its own literals: tests/tools/test_capture_ship.py:104, test_host_setup.py:1337-1343,
  test_rehearse_deploy.py:1389, host/crates/kozane-vm/tests/launcher.rs (`b"gen=0\nconsole_log=absent\n"`
  "as install-release seeds it"), rotate/tests.rs (`l.put(COUNTER, b"gen=3\n")` as "reseed-gen's repair").
  No case feeds bytes one side wrote to the other side's parser. The deviation log's "RT9 note (slice 1)"
  (line 74) left this "open for slice 3's reassembly fixtures, which use the real launcher's output"; slice
  3's fixtures do not use it, and no later entry closes it. The only real pairing is the rehearsal's ship
  and tick phases, which have never run.
- (b) The status export. sigsum-monitor's `status_of` (tools/sigsum-monitor:905) writes it;
  hostspec.verified_status (tools/hostspec.py:578) and nodehost retire-package (`commit`, `match`) read it.
  Readers are tested on tests/tools/gate_fixture.py:121 `export()` and test_rehearse_deploy.py:139
  `status_export()`. The monitor suite asserts only `floor`, `release_seq` and `version` of a real
  status.json (test_sigsum_monitor.py:2065, :1077); nothing asserts `last_accepted.slot`, which write-slot
  derives its target from, or `releases[c].commit`.
- Fix: (a) one committed fixture set (counter seed, sidecar, header, each exact bytes) that rotate.rs's unit
  tests assert their writers produce and their parsers accept, and that the three Python suites read instead
  of their literals; red-prove with a one-byte change on each side. (b) in test_sigsum_monitor (transparency),
  take the status.json of a run with an acceptance and a counted match, sign it with gate_fixture.Signer and
  pass it through `H.verified_status`, asserting slot, version, release_seq, and the retire-package match
  predicate; red-prove by renaming `slot` in status_of's source of `last`.

##### T8 — Major — C3 acceptance "Replay (T56)" has no case and no implementation; one T68 half is unasserted
- File: docs/archive/review/kozane-m11-operate-plan.md:912 (C3 "Replay (T56)": a recorded tick replays to
  an identical status; a one-byte change to a recorded response refuses; the replay completes with the
  network blocked), and the evidence table's row for C9 steps 2-8, which the session verifies by that
  replay. tools/sigsum-monitor and tests/tools/test_sigsum_monitor.py hold no `replay` (grep -i: 0 hits).
  The deviation log (line 176) says "deferred" with no slice; it is not in the brief's not-yet-in-tree list.
  [Adjacent] functionality: C9's evidence check has no tool.
- plan:837 (T68, S52): "log-side accounting reports `unaccounted`, `unrebuilt` and `mismatch` while the
  spool's verification fails, and while it is hung". The hung and crashed cases
  (test_sigsum_monitor.py:1753, :1767) assert `unaccounted: leaf 2` only.
- Fix: either land the three replay cases on the existing `--log-url file://` and `--now` seams (allow:
  identical status.json bytes; deny: one flipped byte in a recorded response -> exit 2, state unchanged;
  the network-blocked run under a `--log-url` that would otherwise be fetched), or record T56 in the
  deviation log with its owner and what replaces it in VE45. Extend spool_hook's fixture with an acked
  release past REBUILD_GRACE and a mismatch attestation, and assert both findings in the hung and crashed runs.

##### T9 — Minor — controls with a case but no check-selftest mutant (the plan: "each guard below gets a self-test case")
- T116 (carried forward, "each listed case red on its mutant"): "a release kozane-vm with the wrong sha256"
  (tools/host-setup:1424) has a case and no mutant; the other four have one.
- receive's CAPTURE_MAX (tools/monitorhost:940, case present); capture-ship's mode and O_NOFOLLOW; the
  launcher's free-space floor (rotate.rs `dir.free()? < floor`, test at rotate/tests.rs:405; `rotate-threshold`
  mutates only the length side); write-slot's own gate (only `host-setup-upgrade-gate-order` and
  `nodehost-retire-gate` exist); kozane-notify's exit normalisation (shares the cause-set case); T121's
  zero-item result.

##### T10 — Minor — wall-clock windows on a loaded host
- tests/tools/test_sigsum_monitor.py:1801 (T107): `--spool-deadline 3`; the stub audit-verify must have
  started (child python start, reassembly, exec) inside 3 s or the pidfile is absent and the case fails as
  "pid is None". The stub sleeps 300 s anyway: a 15 s deadline costs 12 s and removes the window (`t < 30`
  then becomes `t < 45`).
- tests/tools/test_monitorhost.py:182: every tick waits 5 s for kozane-notify's answer (`--notify-timeout`);
  the real-path cases include an HTTP round trip and a 1 s adapter timeout inside that 5 s. Use 30 s except
  in the one hung-notifier case (:391, 1 s).
- tests/tools/test_sigsum_monitor.py:1336: `t < 15` over a whole run with a 2 s account deadline.
- tests/tools/test_monitorhost.py:471 and test_rehearse_deploy.py:681: a port taken from a closed socket
  and reused (connection-refused case; the stub's port).
- XOR siblings of the test_audit_verify fix: none found that can change the refusal text —
  test_rebuild.py:548 flips a raw signature byte and check_rebuild_sig gives one text for an unsound R and
  a bad signature; test_audit_verify.py:406 flips a byte and asserts only "FAIL" (see T11).

##### T11 — Minor — deny cases whose asserted text does not name the control
- tests/tools/test_audit_verify.py:406-407 "fresh-boot deny: one flipped byte" asserts exit 1 and "FAIL":
  any refusal passes, a parse error included. Replace one digit by another of its alphabet, as line 433's
  anchor case does, and assert "the signature does not verify".
- tests/tools/test_rebuild.py:550 `"verif" in text`; assert "does not verify under the rebuilder key".
- tests/tools/test_host_setup.py:1698 (T119): the CLIENT_STATE overlap is refused by SYSTEM_DIRS
  ("touches the system path"); `also=CLIENT_STATE` cannot fail a case (recorded in the deviation log, slice 7
  — noted here only so the T119 row is not read as proven).
- tests/tools/test_sigsum_monitor.py: `unrebuilt` is pinned at GRACE-1 and GRACE+1 while the code is
  `>= REBUILD_GRACE`; the plan asks for +-1 s, so a `>` mutant survives. Add the case at exactly GRACE.

##### T12 — Minor — fixtures outside the run's sandbox (RT11)
- tests/tools/test_monitorhost.py:628-633 checks `/tmp/monitorhost-pwned`, a host-global path: a stale
  file fails the case for ever. Use a path under the case's base directory.
- tests/tools/test_rebuild.py:604 runs `rebuild init <ROOT>/build/rebuilder-keys`: with the guard broken
  (its own mutant `rebuild-init-inside-repo`) key material is generated in the tree's build/ and left there.
- host/crates/kozane-vm/src/rotate/tests.rs: the nine crash-table tests `return` at once in the plain
  (SEAMS=0) run and are counted there as passed (recorded in the deviation log; UNIT-HOST counts both runs,
  so a dropped seams run is caught by the count).

##### T13 — Minor — pre-existing: 18 guards in tools/nodehost (lines 128-409, M9/M10 code) and hostspec.parse_kv (165-175) survive their suites
- tools/nodehost:128, 145, 168, 173, 196, 206, 216, 231, 259, 262, 283, 299, 314, 316, 318, 352, 355, 409
  each survive NODEHOST-CASES 60 (409: HEAD moving during `package`). parse_kv's four refusals survive the
  host-setup M11 cases, nodehost and capture-ship suites (not run against the full pins set). The file is in
  the diff; listed for the next sweep, not as M11 regressions.
- Three pre-M11 selftest needles are the second FAIL line of their suite, not the first: `rehearse-own-gap`,
  `rehearse-host-clean-rc`, `rehearse-log-mode` (check-selftest:2277, 2501).

##### T14 — Minor — Implementation Checklist: `host/crates/kozane-vm/src/files.rs` is listed for slice 1 and is not in the diff
- plan:1360. rotate.rs uses files.rs's existing helpers unchanged, so nothing is missing in code; the
  deviation log has no line for it. [Adjacent] functionality.

#### Seed Finding Disposition

Seed unavailable — no dispositions to record.

#### Recurring Issue Check

- RT7 (guard/test must be proven able to fail): FINDING T1, T2-T6, T9. Ran the per-guard `if False` sweep
  over tools/rehearse-deploy (98 sites, 0 survive), tools/capture-ship (17, 14 survive; :335 is root-only and :227/:233 are race windows, not listed in T3),
  tools/nodehost (41, 18 survive, all pre-M11), tools/rebuild (31, 17), tools/monitorhost (35, 26, plus 7 by
  hand), tools/hostspec.py:459-656 (16, 7), tools/host-setup:1335-1898 (32, 12 on the M11 cases; 7 confirmed on the full suite),
  tools/sigsum-monitor (20 chosen sites, 12); and needle.py over 168 selftest cases.
- RT8 (denial asserts the side effect too): clean in the M11 suites sampled — deny cases compare
  GF.snapshot / slot_bytes / `unchanged()` / fake-inbox contents (`rg -n "snapshot\(|unchanged\(|slot_bytes\(" tests/tools`).
- RT10 (deny paired with allow): clean where a case exists (gate_cases, write-slot, T86/T101 pairs, quota,
  waiting/lagging edges); the gaps are missing denies (T2-T6), not unpaired ones.
- RT9 / RT1 (twin drift, stub shape): FINDING T7. `rg -n "console.side|console_log=|console\.gen" tests/tools`;
  `rg -n "verified_status|status_of|status.json" tests/tools`. Checked clean: fake docker vs real
  `docker inspect` (run), fake `policy verify --slot` line vs the real tool (test_policy.py:1270 uses the
  same pattern as hostspec.slot_fields), rehearse-deploy's assertion texts vs the tools' prints (grep of
  each literal in its producer).
- RT5 (call path includes the production primitive): clean for the gate's SEAMS=0 side (the real release
  launcher, gate_fixture.release_launcher) and the real kozane-notify/adapter; seams that remain unproven
  on the real path are recorded in the deviation log (real ownership, sshd Match, OnFailure under a kill).
- RT4 (race test vacuous pass): clean — capture-ship's rename hook is deterministic and the case asserts
  both generations' bytes; T52's two arrival orders each assert the kept stream.
- RT11: FINDING T12. `rg -n '"/tmp/|ROOT / "build"' tests/tools/test_monitorhost.py tests/tools/test_rebuild.py`.
- RT3 (constants in tests): noted, not raised — test_monitorhost.py:62-63 hard-codes CAPTURE_MAX and
  INBOX_MAX; the exact-size case would fail on a change, so drift is loud.
- R44 (gate status through a pipe): clean — `rg -n "pins.log|transparency.log" Makefile`: each suite is
  `>> log || { cat; exit 1; }`, no pipeline.
- R50 (verdict from a proxy): FINDING T1 (a crashed suite and a failed case share exit 1 and the selftest
  tells them apart only by the needle; here that is what exposed it). systemd-analyze missing is a FAIL,
  not a skip (test_monitorhost.py:554, :1080).
- R53: not applicable (no numeric gate threshold added; manifest counts are exact).

```json
[
  {"id": "T1", "severity": "Major", "title": "check-selftest case monitorhost-budget is red: its mutant crashes test_monitorhost, which then prints no FAIL line", "file": "tools/check-selftest", "line": 3782, "adjacent": false, "escalate": false},
  {"id": "T2", "severity": "Major", "title": "22 monitorhost guards (receive, tick, notify, install) removable with all 113 cases green", "file": "tools/monitorhost", "line": 944, "adjacent": false, "escalate": false},
  {"id": "T3", "severity": "Major", "title": "11 capture-ship refusals untested, nonce change and vanished sidecar among them; owner case refused at ship.conf", "file": "tools/capture-ship", "line": 291, "adjacent": false, "escalate": false},
  {"id": "T4", "severity": "Major", "title": "sigsum-monitor segment validation, hole refusal, D9 state shape, partial child result and rebuilder key guards untested", "file": "tools/sigsum-monitor", "line": 1604, "adjacent": false, "escalate": false},
  {"id": "T5", "severity": "Major", "title": "read_root_only's trust-file check, malformed status exports and write-slot's production guards have no failing case", "file": "tools/hostspec.py", "line": 566, "adjacent": false, "escalate": true},
  {"id": "T6", "severity": "Major", "title": "tools/rebuild: run()'s exit-status check, the container exit code and 13 input guards untested", "file": "tools/rebuild", "line": 163, "adjacent": false, "escalate": false},
  {"id": "T7", "severity": "Major", "title": "Generation-format and status-export consumers tested only against hand-written twins; the RT9 note was never closed", "file": "tests/tools/gate_fixture.py", "line": 121, "adjacent": false, "escalate": false},
  {"id": "T8", "severity": "Major", "title": "C3 Replay (T56) has no case and no implementation; T68's unrebuilt/mismatch half unasserted", "file": "docs/archive/review/kozane-m11-operate-plan.md", "line": 912, "adjacent": true, "escalate": null},
  {"id": "T9", "severity": "Minor", "title": "Controls with a case but no check-selftest mutant (T116 wrong sha256 and others)", "file": "tools/check-selftest", "line": 3925, "adjacent": false, "escalate": false},
  {"id": "T10", "severity": "Minor", "title": "Wall-clock windows: T107's 3 s deadline, 5 s notify timeout, t < 15, reused ports", "file": "tests/tools/test_sigsum_monitor.py", "line": 1801, "adjacent": false, "escalate": false},
  {"id": "T11", "severity": "Minor", "title": "Deny cases whose asserted text does not name the control", "file": "tests/tools/test_audit_verify.py", "line": 406, "adjacent": false, "escalate": false},
  {"id": "T12", "severity": "Minor", "title": "Fixtures outside the run's sandbox; crash-table tests pass vacuously in the plain run", "file": "tests/tools/test_monitorhost.py", "line": 628, "adjacent": false, "escalate": false},
  {"id": "T13", "severity": "Minor", "title": "Pre-existing untested guards in tools/nodehost and parse_kv; three pre-M11 needles not first", "file": "tools/nodehost", "line": 409, "adjacent": false, "escalate": false},
  {"id": "T14", "severity": "Minor", "title": "Implementation Checklist lists files.rs for slice 1; not in the diff, no deviation entry", "file": "docs/archive/review/kozane-m11-operate-plan.md", "line": 1360, "adjacent": true, "escalate": false}
]
```

## Adjacent Findings
- A1 (functionality → security): a zero-length rotation datagram read as
  the reader's exit.
- A2 (functionality → testing): rehearse-deploy's allow transcripts in
  shapes the producers never emit; same root as T7.
- A3 (functionality → testing): the generation formats' Python twins; same
  as T7(a).
- S12 (security → functionality): no state lock; same as F1.
- T8 (testing → functionality): replay; same as F10.
- T14 (testing → functionality): files.rs in the checklist; same as F16.

## Quality Warnings
None: every finding names its file, line, evidence and fix.

## Environment Verification Report
- The rehearsal's phases as root with systemd, sshd, swtpm and QEMU:
  `blocked-deferred` until C8, which the owner runs with production
  stopped (plan C8; deviation log, "(slice 8)" entries). F6-F9 and S1-S3
  are defects in those phases found by reading and by local proof.
- C9 and C10 (the production run and the OWN fixtures): `blocked-deferred`
  to the owner's run (plan C9, C10).
- Every other path: `verified-local` (`make lint unit pins transparency`
  and `check-selftest --dry`, green at 86d3b76).

## Resolution Status
Round 1's findings are fixed in one commit, `review(1)`; each fix carries
deny and allow cases in its counted suite and a check-selftest mutant (260
new cases, 15 entries repointed). The fixes' own deviations are in the
deviation log under "(review 1)".

### Functionality
- **F1 / S12 Major (no state lock) — fixed.** tools/sigsum-monitor: an exclusive non-blocking lock on DIR/lock for every command but `init`, `status`, `replay`; `run` holds it throughout; a held lock is exit 2 with the holder named. tools/monitorhost: the tick reports `busy` / `receive-failed` and retries next tick. Runbook.
- **F2 Major (free-space floor fills the disk) — fixed.** host/crates/kozane-vm serial.rs, rotate.rs: a refused rotation caps the generation at its size plus half the free space; bytes past it are dropped with the M10 marker; a granted rotation lifts the cap. host.md HC-log-quota row.
- **F3 Major (a refused inbox entry blocks its gateway for good) — fixed.** `sigsum-monitor drop-segment` (quarantine, cleared-log entry); `conflict-flood` counts an entry once. Runbook row.
- **F4 Major (`clear` of the first stream wedges) — fixed.** The kept stream is read from where it began to differ.
- **F5 Major (generation mislabelled after reseed-gen row 8) — fixed.** tools/capture-ship sends `console.log` only as the highest sidecar's generation; a lower generation without its file is refused; `capture-ship skip-generation` is the owner's exit.
- **F6 Major (legs 1–2 assume a start makes a generation) — fixed in the harness.** tools/rehearse-deploy asserts what a first start leaves; generation 1 is leg 4's `ship-generations`; the launcher is unchanged and the plan's wording is amended in the deviation log.
- **F7 Major (leg 3 needs sigsum-verify on the host) — fixed.** receive-attestation runs in the dev image; `rehearse-deploy preflight` checks every phase's prerequisites first.
- **F8 Major (boot IDs compared as integers) — fixed.** A later boot is another boot ID under a higher receipt; runbook's `last_accepted` line corrected.
- **F9 Major (leg 7's heartbeat with standing causes) — fixed.** The custodian clears every finding and cause by key before the judged tick.
- **F10 Major / T8 (C3 Replay and VE45 evidence missing) — fixed.** The tick's evidence directory, `run --record`, `sigsum-monitor replay`; T56's cases.
- **F11 Minor — decided for D2:** every restart leaves `unverified-tail`. **F12** closed generations ship mid-line; **F13** sweeps in `run`, `receive` and capture-ship; **F14 / S9** `reseed-gen --as-generation-0` and generation 0's sidecar; **F15** `group=downgrade` below the floor; **F17** tick.json's directory fsync — fixed. **F16** (files.rs listed but untouched) — recorded as a deviation; no code change.
- **A1** an empty datagram is not the reader's exit; **A2** allow transcripts are the producers' own output, re-run every suite run; **A3 / T7** one fixture, tests/fixtures/generation, for the generation formats — fixed.

### Security
- **S1 Major (root follows links in the rehearsal account's directory) — fixed.** Root writes nothing there; reads go through one O_NOFOLLOW, owner- and size-checked reader.
- **S2** legs 1–3's monitor runs as the invoking user; **S3** the notification stub is a DynamicUser unit with a bounded body; **S4** the launcher's answer is MSG_DONTWAIT; **S5** per-gateway inbox share and a spool child per gateway; **S6** tools/rebuild reads its output without following links; **S7** enrol-rebuilder refuses watched keys; **S8** ship.conf checked by the shipper, `%` refused, bounded escaped ssh output, `/usr/bin/ssh`; **S10** key files through safecopy; **S11** audit-verify started with `-I` — fixed.

### Testing
- **T1 Major (a crashed suite prints no FAIL line) — fixed** in all eight suites the fixes touch: a group that raises is a FAIL line and the count is withheld.
- **T2–T6 Major (untested guards in monitorhost, capture-ship, sigsum-monitor, hostspec, rebuild) — fixed:** cases and mutants for each guard listed.
- **T7 Major (hand-written twins) — fixed** by the shared fixture (kozane-vm's unit test, host-setup, capture-ship, sigsum-monitor, rehearse-deploy) and by A2's producer-pinned transcripts.
- **T9–T12 — fixed** (ports chosen by the stub, signature flips that stay parseable, guards whose mutants could not pass by accident). **T13 — fixed:** the three needles named, and seven more found the same way, now name the first failing line.

### Not red-proved
- The lock's non-blocking flag: a blocking lock deadlocks the contended case rather than failing it.
- What only the real rehearsal shows is listed in the groups' reports: leg 4's rotation count under KVM, leg 3 in the image, the stub unit under real systemd, `MemoryMax=512M` against a 64 MiB segment, the half-of-free cap on the real log filesystem.

# Round 2

Base: main...e9d7b78, three experts, on review(1)'s fixes and slice 9
(86d3b76). Round 1 is resolved except F3 (continuing as F202), A2 / T7
(F203, T205), S2 in part (S202) and T2's residue (T202); every other
round-1 finding was confirmed fixed by the reviewer of its perspective.

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| S201 | Major | `sigsum-monitor replay` trusts the names in a record's state: a crafted record deletes and reads files outside the new directory | `load_state` checks every name (`name_problem`) for every command; replay copies the record through safecopy into a private directory and reads only the copy; a NEW_DIR inside monitor state is refused |
| F201 | Major | At the shipper's one-minute cadence the inbox's count cap is reached every hour: no tick is a heartbeat, the shipper's unit fails 28 times an hour | `INBOX_ENTRIES` (120) per gateway derived from host-setup's ship timer and the tick calendar; a per-gateway byte share of `32 * CAPTURE_MAX`; at most 32 gateways; `INBOX_FS` 2413 MiB; `install` refuses when the relation fails; the period is hostspec's `SHIP_PERIOD_S` |
| F202 | Major | A hole after skip-generation is refused forever; the runbook's recovery did not exist | `sigsum-monitor drop-spool GATEWAY --to GEN:OFFSET --from-entry ENTRY --reason`: takes only that gateway's refused hole entry, restarts the stream there, records it in the cleared log; capture-ship, host.md and the runbook point at it |
| F203 | Major | Leg 4's known-hosts check looks for ssh's refusal in the first 256 bytes of stderr, which hold OpenSSH's warning banner | capture-ship keeps the last 256 bytes of ssh's stderr in its refusal; the harness matches capture-ship's own `KNOWN_OK`; transcripts re-pinned from the producer |
| F204 | Major | Leg 7 counts the stub's deliveries without the OnFailure alert its own failed tick triggers | `tick()` waits (bounded, no sleep) for the alert in the stub's records and the OnFailure unit inactive; `assert_notifier` requires the two requests in order |
| S202 | Minor | Legs 1–3's monitor runs with the invoking user's groups and privileges | dedicated account `kozane-rehearsal-legs-mon` (59985); `setpriv --clear-groups --no-new-privs`, a self-check (`CONFINED`) before the monitor runs; leg 3's docker step `--cap-drop ALL`, no-new-privileges |
| S203 | Minor | D18's tag check is weaker than the tag list's | `ssh-keygen -Y verify -I … -n git` over the split tag object, like the list |
| S204 | Minor | P48 matches only `StrictHostKeyChecking=no` and `UserKnownHostsFile=/dev/null`, case-sensitively | case-insensitive, any separator, any value but `yes`; fixtures |
| F205 | Minor | Shipper states with no exit (no state yet, a generation's file gone) | `restart --reason`; `skip-generation` without state |
| F206 | Minor | Leg 7 leaves pending acceptances the tick reports as causes | `standing_keys` clears pending ids the tick reported; one still awaiting its checkpoint is kept |
| F207 | Minor | RECORD_MAX does not bound a record with several spool children | the record is re-counted after each child; a child's `incomplete` mark is adopted |
| F208 | Minor | D18's re-run after a success dies on its own leftovers with no next step | docker/Makefile removes its temporaries; deploy.md names the next step |
| T201 | Major | Five drop-segment refusals and replay's meta.json check survive their removal | deny and allow cases and mutants for each |
| T202 | Minor | review(1) refusals no case fails for; T2's residue | cases and mutants (monitorhost, ledger, rehearse-deploy, capture-ship, host-setup) |
| T203 | Minor | Two needles are a generic crash line (`TimeoutExpired`) | named needles; the cases evaluated |
| T204 | Minor | The launcher's small-filesystem test skips silently | a skip fails unless `KOZANE_TEST_NO_SMALL_FS`; stale floors removed. It exposed a launcher defect (below): fixed |
| T205 | Minor | Three hand-derived transcripts drift | built from their producers (nodehost retire-package, release.py, sigsum-submit) on every regenerate |
| T206 | Minor | The crashed-group rule missing in slice 9's suite and four others | applied |
| T207 | Minor | Needles that are not the first failing line | repointed |
| T208 | Minor | An 8 s wall-clock window | removed |
| R2-L | Major | (from T204) On a log filesystem with less free space than the floor, the launcher writes past it until the next rotation is refused | serial.rs measures free space before every write while uncapped and caps at size + free/2 below the floor; a granted rotation lifts the cap; three unit tests |

Gates at the fix: `make host transparency lint unit pins` green,
`check-selftest --dry` 1370 of 1370; check-selftest gains the round's
mutants (1343 entries). The fixes' deviations are in the deviation log
under "(review 2)".

Not red-proved, owed to the real rehearsal (C8) or production (C9):
- the 2413 MiB inbox image's ext4 overhead on the monitor host;
- `skip-generation` → `drop-spool --from-entry` on a real gateway;
- the dedicated rehearsal account on the real host (ids above SYS_UID_MAX,
  reading the root-owned tree), and `/dev/tty`/stdin under the real `sudo`;
- the tick's OnFailure chain under real systemd;
- capture-ship's line against a real sshd's changed-key refusal;
- D18's split verification against a tag signed by the owner's hardware key;
- the launcher's below-floor cap on the real log filesystem;
- the transcripts still hand-derived: the QEMU console, kozane-vm's
  pin-firmware lines, `provision nv`, v0.3.0's `release.py: verified`,
  `monitorhost install --prefix`;
- round 1's list above, unchanged.

# Round 3

Base: e9d7b78..7830078, three experts, on review(2)'s fixes. Every round-2
finding is confirmed fixed at its cause (S201–S204, the S12 residue,
F201–F208, T201–T208, R2-L); five leave a residue, carried as F301–F304,
S303 and T301–T304 below.

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| F301 | Major | Spool pieces are never merged: one piece, file and state entry a minute per gateway; at 180 days 2.5 s per receive, evidence far under 72 ticks, and state.json past CAPTURE_MAX (~day 281) so replay refuses every record | after each run the pieces of a single stream wholly below `read` are merged into 1 MiB digest-named files aligned to the generation's start (full files never rewritten, so records share them by link); crash-safe by store-then-save-then-sweep; at 180 days 22 pieces, 4 KB state, 1 ms a receive. The runbook's "72 ticks" now names the ledger's share of the evidence |
| F302 | Minor | `drop-spool --from-entry` takes a hole entry that is not the gateway's earliest; earlier entries are then deleted as copies | refused unless no earlier entry of the gateway (unreadable ones included) is outside the spool |
| F303 | Minor | `skip-generation` at offset > 0 promises the monitor reads on when the next generation is not g+1 | that text only for g+1; otherwise the hole and `drop-spool --to <n>:0 --from-entry` |
| F304 | Minor | The launcher's own below-floor cap lifts only after the stale cap is hit, dropping one chunk | while the cap is its own, every append measures free space and lifts it before admitting |
| S301 | Minor | replay's private copy has no record-level byte or depth bound; sparse files fill the filesystem beside NEW_DIR | top-level names outside a record refused before copying; safecopy's optional whole-tree budget (counted as read) and depth; replay passes REPLAY_MAX (RECORD_MAX + 8 spool quotas + 1 GiB) and depth 6 |
| S302 | Minor | receive's byte share stats entries the tick or a custodian may unlink: traceback | a vanished entry counts as 0; other errors a counted refusal; the tick's unlink tolerates the same race |
| S303 / T304 | Minor | P48 misses computed values, `yes-…` and `UserKnownHostsFile=none` | one rule: `StrictHostKeyChecking` must be followed by a literal `yes`; `UserKnownHostsFile` red for `/dev/null` and `none` |
| T301 | Minor | remove_entry's dev/ino re-check has no case | the `replace` hook carried over; deny case and mutant |
| T302 | Minor | ship_timer proven only by a group-crash needle; shared()'s format guard survives removal | six deny cases on edited host-setup copies; the call wrapped; needle and mutant |
| T303 | Minor | The isolation case was narrowed to dodge name_problem, unrecorded | fail-closed kept and pinned by a deny case; recorded in the deviation log |

Gates at the fix: `make host transparency lint unit pins` green,
`check-selftest --dry` 1397 of 1397; check-selftest gains the round's mutants
(1370 entries). The fixes' deviations are in the deviation log under
"(review 3)".

Not red-proved, added to round 2's list: the merge under the real hourly
tick with real evidence links (disk use per tick derived, not measured);
F304's lift on a real filling filesystem; capture-ship's `run` moving past
a whole missing middle generation without a record (the monitor refuses
the hole); the launcher's log directory transcripts (GEN_FIRST,
GEN_ROTATED) are still hand-derived. Known and left: an entry vanishing
between the tick's stat and open gives one tick a false `receive-failed`;
`fit` calls bytes below a stream's start `dup` (drop-spool's earliest-entry
guard covers the case that mattered).

# Round 4

Base: 7830078..21edda4. One reviewer, all three perspectives, on the
round-3 fixes. Every round-3 finding is confirmed fixed. F301's merge was
exercised beyond the suite's cases: twelve recorded and replayed ticks at a
256-byte chunk (every byte held once, in order, chunks aligned, no stray
file), resends of all segments and of a slice across chunk boundaries as
copies, one altered byte as a conflict at its offset, crashes between the
merged stores, before the save and between save and sweep, and the
generation boundary.

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| R4-1 | Minor | drop-spool `--from-entry` passes an earlier copy of an older generation, which after the restart the tick takes as a conflict standing until `clear` | an earlier entry passes only when it is a copy of both the old stream and the stream begun at the entry; otherwise refused, nothing changed ("let the tick take it first"); deny, boundary and mutant; runbook |
| R4-2 | Minor | `monitor-spool-merge-keeps-bytes`'s needle names an unrelated case that fails first | the clear case runs after the merge's cases; the needle is the F301 copy case, proven first |

No Critical or Major finding is open: the review ends here. What stays
unproven until the real rehearsal and production is listed under rounds
1–3.

# Round 5

Base: bca4036..47924ca (13 commits after round 4: the self-test worker,
check-selftest's closing-run fixes, the C8 rehearsal's fixes, and leg 8),
three experts. One Critical (two experts converged on it), six Majors.
Fixed in three slices; the deviation log has one bullet each under
"Review round 5".

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| S1 | Critical | selftest-worker's host side followed links the container can leave under the clone's gitignored build/: `cp` of inputs.tar, `: >`/`>>` of run outputs and `cat` in status/log wrote and read host files (authorized_keys, keys), breaking D18's container exception | every build/ read and write runs inside the container through `docker exec` (stdin carries inputs.tar), the container is restarted before the checkout; one deny case per former host operation, each with a planted link, and a mutant per clause. Owner removed the session key on both workers on the report; no link was found under either clone |
| F1 / T5-4 | Major | check-selftest's `make -i` fallback applied to every preempted case, now and later, though only 13 were reviewed | PREEMPTIBLE lists the 13 with the line that stops each; any other preemption fails and asks for review; unknown names stop the run |
| T5-1 | Major | the P8 walk skipped tools/rebuild_attestation.py (no shebang), which sigsum-monitor loads by path | `.py` modules followed; monitor-py310-module |
| T5-2 | Major | `feature_version=(3, 10)` accepts PEP 701 f-strings; the parse clause had no red-proof | tokenize check (quote, backslash, comment, t-strings); monitor-py310-fstring, -syntax and per-clause cases |
| T5-3 | Major | four rehearse-deploy phase/stand-in controls had no check-selftest case | four cases |
| T5-5 | Major | qemu's load-sensitive cases could run beside rest instances | a per-host load lock: rest shared, qemu exclusive and refusing |
| F2 | Minor | a phase that failed partway could be rerun into what it set aside | `started` recorded before the body; a rerun refused, teardown named |
| F3 | Minor | worker start not atomic; a failed launch blocked later starts | mkdir lock outside the mounts; a failed launch writes its end marker |
| F4 | Minor | the AppArmor preflight read the tree's rules, not the installed include | the installed include read and compared |
| F5 / T5-9 | Minor | `recipe()` read one rule head; composed needles skipped silently; main's call unproven | every head read; LAYER_UNJUDGED_MAX (391, reviewed); main fixture |
| S2 | Minor | hostspec's link exemption never looked where a link leads | a link must lead inside the checked tree, through directories that pass; the tree's parents judged against / (fixed at merge) |
| S3 | Minor | the worker checked only Privileged and the mounts | capabilities, pid/net/ipc modes, user, devices and unconfined options checked |
| S4 | Minor | unbounded stdin; a directory member stopped the next start silently | 256 MiB cap; `rm -rf` of the payload names |
| T5-6, T5-7 | Minor | a decorative anchor; parse_known_args and argparse constants unseen | capture-ship anchor; both seen, proven on fixture sources |
| T5-8 | Minor | worker-noglob red only through the suite's cwd | the worker runs where the glob matches a commit |
| T5-10 | Minor | IGNORED pinned against a hand-written line | pinned against real `make -i` |
| T5-11 | Minor | dev-chain suite without timeouts; a killed run left the pin | every child under a timeout; the pin restored and checked before and after |
| T5-12 | Minor | verify_said dropped another unit's report of our file | kept; the "ours" fixture now names another unit's file, so its case proves the unit clause alone |

Gates at the fix: `make check` green; `check-selftest --dry` 1479 of
1479 after re-anchoring monitor-verify-noise-ours (its fixture named our
unit as both unit and file, so the case could not tell the clauses
apart); the round's 50 new and changed cases run for real, all ok, 9
instances, and verify_said's three cases (monitor-verify-noise-other's
mutant regex now keeps two groups).

Not red-proved: the worker's unconfined-option clause on its own (the
suite's docker stub answers inspect from fixed text; such a container is
refused through the mount comparison).

# Round 6

Base: 47924ca..371051f (review(5)'s fixes), three experts. One Critical,
six Majors. Fixed in three slices, not committed alone: round 7 reviewed
the merged fix, and both rounds land in one commit. The deviation log
has one bullet each under "Review round 6".

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| N1 | Critical | the worker's host git checkout/clean ran while a process the session planted was live in the container (the start's own restart launched it), so a racing link swap redirected host git | the container stopped for the checkout and clean (superseded in round 7 by N4's redesign: host git no longer touches the work tree) |
| F6-1 | Major | a phase refused by its own read-only guards was recorded `started` and could never be rerun | `Run.begin()` records `started` after the guards |
| F6-3 | Major | the link-target check refused the real tree: monitorhost checked all of build/, where containers leave absolute links | monitorhost checks only the cargo target trees the monitor runs from (BUILD_TOPS); the link rule unchanged |
| TQ6-1 | Major | the worker suite's stdin case needed 256 MiB of disk and memory on every pins run | the suite runs the bound on a copy whose cap is 64 KiB (cap+1 refused, cap accepted) and pins the shipped cap |
| TQ6-2 | Major | dev-chain steps escaped check-selftest's timeout kill (own sessions) | steps stay in the caller's process group under a subreaper; one chain deadline |
| TQ6-4 | Major | preemptible_problems' wiring into main() unproven | main() fixtures for it and for space_problems |
| TQ6-5 | Major | "a link above the tree" had only an allow side | deny fixtures for a parent link leading to a writable directory |
| F6-2 | Minor | prepare never recorded `started` | recorded in start() |
| F6-4 | Minor | a foreign installed AppArmor include could crash the preflight | unreadable and unbalanced includes reported as problems |
| F6-5 | Minor | a failed exec-failed marker write lost die's message | the message is printed first |
| F6-6 / TQ6-10 | Minor | LAYER_UNJUDGED_MAX bounded a count, not the reviewed set | tests/selftest-unjudged.txt names the reviewed set; new and stale names both refused |
| N2 | Minor | writable_by_others did not check a link's intermediate hops | the hop-by-hop walk (link_problem), capped at 40 |
| N3 | Minor | the container check left residual flags and a SecurityOpt denylist | UTS, user and cgroup namespaces, device rules and groups checked; SecurityOpt must be exactly the seccomp profile, compared by sha256 with a pinned digest (an allowlist, not a denylist) |
| TQ6-3, TQ6-6, TQ6-7, TQ6-8, TQ6-9, TQ6-11, TQ6-12 | Minor | the pre-chain restore unproven; umask-dependent fixtures; the st-<commit> deny not pinned; no ZERO_OR_MORE deny fixture; f-string lines vacuous before 3.12; the load lock's wait side untested; a misnamed fixture | each fixed as the deviation log says |

Also fixed: a self-test split of 66 GB filled gx10's disk during round
5's sweep; check-selftest now refuses to start below 16 GiB free, a run
that hit ENOSPC gets no verdict, and the split bounds its instances.

Gates at the fix: `make check` green; `check-selftest --dry` 1515 of
1515. The round's cases ran for real with round 7's (below).

# Round 7

Base: the round 6 fix (371051f plus the uncommitted round 6 diff), three
experts. One Critical, five Majors. Fixed in two slices (worker; tree,
split and dev chain) and by the main session (check-selftest); bullets
under "Review round 7".

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| N4 | Critical | host git ran container-planted config through a gitlink: `status` spawned a submodule's filter, `fetch` recursed into a planted repository, as the owner | third Critical at this boundary, so a redesign: host git touches the git directory only; a commit with a gitlink or .gitmodules refused; checkout and clean run in the container after a restart, and a tree unlike the commit is refused |
| S3 / F7-1 | Major | narrowing the tops left build/ and the directories between the tree and each top unchecked | check_tree walks each top's parents inside the tree |
| TQ7-1 | Major | link_problem's clauses and its hop cap had no red-proof; a relative `..` escape survived a mutant | fixtures and cases per clause, the cap at 40 and 41 |
| F7-2 | Major | after a chain timeout the pin was never restored | the restore bounded by the step timeout alone |
| TQ7-2 | Major | main() fixtures read the host's free space | each stubs space_problems |
| S4 | Minor | directories a link leaves with `..` were not checked | checked |
| F7-3 | Minor | the step kill needed /proc's children files | the step killed first; a kernel without them refused |
| F7-4 | Minor | ENOSPC not judged on the `make -i` rerun; copied counts logs read | judged on both runs, from what the run wrote |
| F7-5 | Minor | the split's disk bound counted one invocation | held instance locks counted; 5 GiB each |
| F7-6 | Minor | no remedy for a seccomp digest mismatch | the doc gives the command and the report; the refusal prints the digest |
| F7-7 / TQ7-9 | Minor | the unjudged list untracked; its absence a traceback | a problem line; committed |
| TQ7-3, TQ7-4, TQ7-5, TQ7-6, TQ7-7, TQ7-8, TQ7-10 | Minor | a fixture counted twice; a stale count; a fixture red only where an import works; a vacuous reaper fixture; a factor ignored; pre-3.12 lines mislabelled; crash needles | each fixed as the deviation log says |

# Round 8

Base: round 7's fixes (round 6's fix state to round 7's), three experts.
No Critical, no Major: every round 7 finding resolved, no widening
against round 6's state (hostspec only adds refusals; the worker's host
side is narrower). The review rounds stop here. The Minors were fixed in
the same commit; bullets under "Review round 8".

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| S8-1 / F8-1 | Minor | the in-container tree check ran `git` from PATH, where dev's writable ~/.cargo/bin comes first, and a run's own .gitignore hid its files from clean and status | PATH /usr/bin:/bin for the checkout; clean `-x` keeping build/ and the cargo targets; the doc and comment say the check covers the tree, not the container |
| S8-2 | Minor | the split's lock files opened through links, and a FIFO hung every later run | open_lock (no link, a regular file) for the split's three opens; swept to check-selftest's WORK/.lock and proof-lock |
| F8-2 | Minor | the split's disk bound over-reserves | by design, commented |
| TQ8-1 | Minor | the tree-check fixture fired on an empty index | the index alone set; " M README" asserted |
| TQ8-2 | Minor | fixtures crashed past a dropped control | reads guarded |
| TQ8-3 | Minor | INSTANCE_BYTES unpinned | pin and case |
| TQ8-4 | Minor | .gitmodules' case-insensitive match unproven | deny row and case |
| TQ8-5 | Minor | pin_problem's chain=False had no case | case added |

# Round 9

Base: the signed v0.3.0 (42a9db0) to the working tree, the D18 split
uncommitted on d7383d8; the owner's standard is that nothing half-done is
released, so the whole release candidate, three experts. 9a: the split,
what reaches a key, and the three commits after round 8 (01b19c2,
4a9bdf8, d7383d8); 9b: the rest, where 9a did not reach.

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| F1 | Critical | tests/integration/run.py ran `release.py make` without the now required `--launcher-record`: `make test` failed in setup | the launcher recorded first, then make |
| S1 | Major | KEYDIR or the submitter key inside the checkout passed (keyhost's D4 check sees /work in the container); the launcher's unreviewed build mounts the checkout | refused, both directions, for KEYDIR, the key, every path argument and the cwd |
| S2 | Major | the networked submit mounted the cwd read-write | cwd read-only, --out alone writable; a cwd holding the checkout refused |
| F2 | Major | "a failed submit may run again" unreachable through keyhost-docker | a failed run starts again with a new --out; a second check says so |
| T9-1, T9-2 | Major | finish's binding untested; launcher-record's environment fields never written under test | cases and mutations |
| S3–S8, F3–F9, T9-3…T9-11 | Minor | carried record, stand-in flags, launcher containers' privileges, image bound to the oid, mount sources, key host as a worker; finish wedge, log-bundle's pin after submit, stale texts, `/`, traps; mutation and stub gaps | fixed (deviation log, "Review round 9") |
| T9b-1…T9b-5 | Major | rebuild_attestation's branches, identity R, the worker's inspect template, /dev/shm floor test, https untested | cases, a lock, a TLS stub, mutations |
| S9b-1, F-9b-1, F-9b-2, T9b-6, T9b-A1 | Minor | prefix charset in one place; skip-generation names `failed`; torn header recovery; wall time; a prefix needle | fixed; T9b-6: the assumption recorded in the case (round 10) |

# Round 10

Base: round 9's fixes and the files no round had covered, six experts
(three on each). Round 9's findings verified resolved; no widening.

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| N1 | Major | the check's record carried in one environment string: E2BIG past about 300 ledger versions | carried as a file beside --out, which submit sees read-only (KOZANE_CHECKED_FILE) |
| F10-1 / S10-1 | Major | self-test workers were z1mn and mrx33, both holding keys; the docs said a key host never is one | owner, 2026-12-08: both retired; docs and the worker's header say no host with a Kozane key; removing their `command=` lines and `kozane-st` is the owner's |
| TA10-1, TA10-2 | Major | `set -e` proven only where another guard also stops; image inspect stubs answered any subject | a submit failure case; stubs answer kozane-dev:<oid> alone, argv asserted |
| T10-1…T10-4 | Major | write-slot's --fleet and --keys-pub ignored by the stub; Dockerfile.monitor under no gate (P50); custodian refusals and WSL branches untested | stub honours them; P1, P2 and P50 over Dockerfile.monitor; denies and mutations |
| N2, N3, SN1, SN3–SN5, TA10-3…TA10-8, TA10-10, TA10-11, F10-2…F10-6, S10-2…S10-5, T10-5…T10-9 | Minor | log-bundle's attach and a ledger already holding the proof; KEYDIR made before the guards; launcher taken through links the build made; the config's key read by sed; pin and public/ links; clause and stub gaps; stale O1 texts; inbox image; P47's synthetic trees; status-seen durability; ship unit confinement; rebuild containers' privileges; an equal-time export overwriting an accepted slot; a standing mismatch beside a match; check_url, no-verdict, link and FIFO cases; rehearse clauses; selftest-workers.md's commands | fixed (deviation log, "Review round 10") |
| TA10-9 (= T9b-6) | Minor | the two-gateway deadline case depends on wall time | kept: the run takes each gateway's anchor and status from audit-verify's whole report, so a stub cannot stand in without forging it; the case states its load assumption; a red there is rerun alone before it is read as load: at worst a false red, never a false green |

# Round 11

Base: round 10's fixes and what no round had yet covered
(rehearse-deploy's legs, sigsum-monitor's spool internals, rotate.rs's
serve and request, the rest of the operations docs), six experts. Round
10's findings verified resolved; no widening.

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| TA11-1 | Major | the "no key container after a failed launcher build" assertion still named the pre-round-10 record path, so it could not fail | judged by what each run runs, with the run count; a mutation that runs the key container after the failure |
| T11-1 | Major | spool_position's refusals (a `--to` before the read position, a generation the spool lacks) untested for drop-spool and reanchor | denies, the boundary allow at the read position, a mutation per clause |
| S11-1, S11-2 | Minor | the config read by sed and by tomllib could name two keys; the worker retirement read as done | only init's and add-operators' lines, each once; keyhost-docker refuses while `kozane-st` exists; the owner's check before a tag in deploy.md |
| S11-3, S11-4, S11-5, RD-1…RD-3 | Minor | the ship unit could read /etc/ssh and shadow; rebuild's inspect allowed other namespaces and security options; `make release` took the launcher through directories its build wrote; the rehearsal left the shipped policy pinned to its throwaway roster and write-slot checked no pin; an unbounded root copy; `_dev`/`_standin` reachable through sudo | InaccessiblePaths and native syscalls; exact SecurityOpt and namespace modes; `launcher-record --dir` and a walk with no link at any level, the pair always given together; teardown removes build/host-setup/commit and write-slot takes `--expect-pin`; bounded copy; a marker only the dev container carries |
| F11-1…F11-3, FB11-1…FB11-4 | Minor | the moved-aside proof; undocumented refusals; review-log labels; the N pins judged in the process that took them; leg 4's drop that dropped nothing; a gap before the first anchor; guards the rehearsal's prose overstated | docs and messages name the recovery; pins judged before each install; a forward drop judged; re-provision named for that gap; every phase from prepare through seams0 refuses while production runs |
| TA11-2…TA11-9, T11-2…T11-7, T11-9…T11-11 | Minor | clause, stub and sibling gaps | cases and mutations; the runbook's ack block run and verified; deploy.md's inline spans checked; verdict fails on any judged FAIL |
| T11-8 | Minor | about 40 rehearse-deploy judge clauses with exact deny rows and no check-selftest mutation | decided (2026-12-08, the owner gave no other instruction): for these pure judges an exact-needle deny row per clause is the proof; removing a clause fails its row deterministically. The audit found every clause with its row; mutations stay where a judge had none |
| TA11-10 / S11-3 (R35) | Minor | the confined ship unit only pinned as text | the owner asked for a real run: C8 is rehearsed at the new X, the ship leg under the confined unit, before the tag |

# Round 12

Base: round 11's fixes, and the last uncovered slices (sigsum-monitor's
log side, init, ack, enrol and the rebuilder; the rest of the operations
prose), four reviews. Round 11's findings verified resolved; no widening.

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| S12-1 | Major | the ship unit hid three paths by name: uid 0 still read /etc/kozane/swtpm.key, and AF_UNIX reached D-Bus and docker.sock | allow-list: /etc/kozane and /var/lib/kozane are empty read-only tmpfs with ship.conf, ship/ and the state bound back; no AF_UNIX; the rehearsal's unit also hides production's logs; the real run is C8 at X |
| FB12-1 | Major | `enrol --reprovision` discarded a new TPM's first boot already received, which only another re-provisioning recovered | the stream is kept from that boot (seq 0, the record's srk and reset, signed under the new key); an unreadable spool or a conflict refuses, discarding nothing; docs: enrol before the first start |
| TB12-1 | Major (pre-existing) | the log signature, cosignature, rollback and recorded-root checks had no deny row or mutation | rows with unchanged state, the quorum boundary, mutations |
| TR12-2 | Major | keyhost-docker's config check never ran over a config with its genesis_pin | allow for record-keys and log-release over it; deny twice; mutations |
| F12-1…F12-6, S12-2…S12-6, FB12-2…FB12-4, FS12-1, TB12-2…TB12-4, TR12-1, TR12-3…TR12-7 | Minor | keyhost's defaulted launcher pair; teardown and config wording; a stop that hid the phase's error; leg 4's timing; the two-step release in one checkout; production states not listed; the dev marker under a wider grant; the worker's default name; init's checkpoint and keys; a sibling "aside"; an unexamined signature check read as a refusal; one manifest acked twice; read bounds, the WAIT edge, init and rebuilder refusals; the pair rule; an fd leak in the reader on two or three fds; a crash without a supplementary group; reanchor at the read position | fixed: the pair required at keyhost and together at release.py; inactive or failed alone proceed; SUDO_UID refused beside the marker and the grant's shape documented; rows and mutations throughout |

# Round 13

Base: round 12's fixes and the last unread prose, four reviews. Round
12's findings verified resolved; no widening.

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| FT13-3 | Major | test_deploy_doc skipped `tools/provision` and `policy` spans, so wrong runbook commands passed | provision parsed with its own rules (`--expect-pin`, the record-keys pair), policy against its usage block; an unknown `tools/` span fails by name; what stays unchecked is named in the header |
| T13-1 | Major | the ship unit's deny side was proven only on its text | C8 leg 4 probes the installed unit's sandbox from inside (swtpm.key unreadable, no AF_UNIX; ship.conf readable, state writable); a probe that cannot run fails by name |
| S13-1, F13-2, F13-3, F13-5…F13-7, FB13-1, FB13-2, FS13-4, FS13-5, S13-2, S13-3, T13-3…T13-9, FA13-6 | Minor | the rehearsal unit's in-unit gate saw the sandbox's view; re-provisioning wedged on an unreadable spool or a boot whose first checkpoint had not arrived; migrate took two acks of one manifest; empty launcher names; the runbook's provision lines; keyhost-docker's hints and the volumes read as proof; no check that the checkout is the tag's; the separate-custodian path and D18; rows, mutations and comments | the bind sources checked outside before every start; `--discard-spool --reason` on purpose, the other cases refused naming what to do; migrate refuses; keyhost-docker refuses a checkout not at the tag's commit or with changes (the owner, 2026-12-08: an accident guard); docs corrected |

# Round 14

Base: round 13's fixes, three reviews. Round 13's findings verified
resolved; no widening.

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| F14-1 | Major | re-provisioning waited for a signed first checkpoint, so an old boot whose auditkey failed (only unsigned checkpoints) wedged it | the wait ends on a signed checkpoint or one unsigned for an auditkey boot error (reason 128 and up, auditkey-core's `CODE_BASE`); a pending one still waits, so a new TPM's first boot is not discarded; the refusal names both ways on |
| T14-1 | Major | keyhost-docker's checkout guard was proven only through git stubs that ignore its hardening | rows against real git in a throwaway repository: clean and second run allowed; past the tag, untracked, modified, ignored, no object, a commit's id, `GIT_DIR` exported, a repo-local fsmonitor, no git — each refused before docker; mutations for `env -i` and `core.fsmonitor=false` |
| S14-1…S14-3, F14-2, F14-4, T14-2…T14-10, T14-A1 | Minor | the probe left production's `swtpm.key` unasked; a fragment or drop-in could change the unit started; ignored files and a commit id passed the guard; an unreadable non-gap stream in a conflict reached the discard path; an SCM_PIDFD fd was not owned; the island could be a host name; single-clause rows and mutations missing | the probe requires production's key present and unreadable; `systemctl show` must give the `/run` file alone, no drop-in, no pending reload; `--ignored` and a tag-type check; any unreadable stream beside another is a conflict; every received fd owned; `--island` an IP address in install-ship and the shipper (T13-2 closed; F13-1 and F13-4 were fixed in round 13's docs); the rows and mutations added |

# Round 15

Base: round 14's fixes, three reviews. Round 14's findings verified
resolved, including the narrowed first-checkpoint rule against
audit-core's and auditkey-core's reason codes; no widening.

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| T15-1 | Major | `hostspec-ship-island-name-shipper` could never pass: its mutant breaks test_host_setup, which stops make before test_capture_ship prints the needle | removed; `hostspec-ship-island-name` and `capture-ship-conf-check` prove what it claimed |
| S15-1, F15-1…F15-3, T15-2…T15-6 | Minor | the key container's git ran with the checkout's own config; a host-wide drop-in could block the ship start; the boot-error boundary was a hand copy, reasons 2 and 3 unpinned; git missing reported as HEAD unreadable; status failure unproven; the fixture read the runner's git config; the pidfd test could pass vacuously; two island injections were dead | config keys outside what a D18 clone writes, and info/attributes, refused by name; gx10 has no host-wide drop-in (fail-closed if one appears); `CODE_BASE` read from source, refused by name if absent, rows for 2, 3 and `CODE_BASE - 1`; `git is not on PATH` by name; rows and mutations added; the fixture isolated; the answer asserted; the injections pass the name on |

# Round 16

Base: round 15's fixes, three reviews. Round 15's findings verified
resolved; a real D18 clone (git 2.56) checked against the allow-list;
no widening.

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| T16-1 | Major | `deploy-doc-image-subject` wrote `kozane-dev:latest`, which check-pins (P48, first in pins) refuses before test_deploy_doc prints the needle | the mutant names `kozane-dev:v$oid`, which the stub refuses and P48 does not name; every case changed since v0.3.0 swept against the layers' suite order, no other |
| S16-1…S16-3, F16-1…F16-4, T16-2 | Minor | a replace ref, an index mark or a cached stat let the guard call an edited tree clean; allowed config names with any value; a linked worktree's attributes read from the wrong directory; deploy.md named `remote.origin.*`; PREREQ_READ lacked auditkey-core; two cases share a mutant | replace refs off and refused; status against a fresh index; values pinned; the git directory must be the checkout's own `.git`; the doc and the list corrected; the shared mutants kept, each proving its own row |

# Round 17

Base: round 16's fixes, three reviews. A real D18 clone (git 2.43 on
D18's `PATH`, 2.56, reftable) passes the guard; no widening. S16-3 was
only partly resolved in round 16 (a `commondir` inside a real `.git`).

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| T17-1 | Major | the test's git stub signalled the outermost process naming keyhost-docker, which can be outside the test (a gate's runner) | the stub signals only the test's own child, refuses otherwise with exit 125; a mutant proves it |
| S17-1/F17-3, S17-2/F17-2, F17-1, S17-3, F17-4, T17-2…T17-4 | Minor | a `commondir` redirected config and attributes; a partial clone's lazy fetch ran its configured program before the config check; a subsection holding `=` passed as an allowed name; the fresh index could be left on a hangup; signal rows depended on the runner's dispositions; missing rows | `.git` judged on the file system, config and attributes read as files before any git opens the repository, names whole, values per line, `GIT_NO_LAZY_FETCH=1`; traps before the index, HUP added and cleared after; SIGINT restored and SIGHUP reset in the child; rows and mutations added |

# Round 18

Base: round 17's fixes, three reviews. A real D18 clone passes the
guard under git 2.43 (D18's `PATH`) and 2.56, from a toy repository and
from v0.3.0; value parsing and the traps checked by experiment. No
Critical or Major. The owner closed the review rounds here (2026-12-08:
Minor findings only) and fixed the guard's scope as an accident guard
(plan RM11-8).

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| T18-1…T18-4, F18-1 | Minor | the stub's stop-at-test and exit-125 paths have no row (round 17's "a mutant proves it" covers the walk only); SIGTERM's disposition is not reset in the child; the trailing-newline count and the `extensions.*` pins have no row; the online step makes its temporary directory before its traps | accepted as they stand: the stub signals no process outside the test today, an ignored SIGTERM fails rows loudly, the pins fail closed, and the online window leaves only a copy of `checked` in the run directory |
| S18-1…S18-3 | Minor, Info | a link at `.git/config` or `info/attributes` lets the host and the key container read different files; `.git`-named paths and empty directories are invisible to status; the online step's and the fresh index's temporary directories can outlive a signal in a narrow window | S18-1 needs a checkout written to on purpose: out of scope (RM11-8); S18-2: deploy.md now says what status does not list; S18-3 accepted with T18-4 |
