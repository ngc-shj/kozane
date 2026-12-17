# Code Review: kozane-m11-ops-automation
Date: 2026-12-18
Review rounds: 5 (round 5 found no Critical or Major; the rounds stop there)

## Process notes
- The change was reviewed uncommitted (Phase 2 batches A-H plus the
  self R-check fixes). Each round's input is a private snapshot ref
  (refs/review/r2 .. r5, never pushed); rounds 2-5 reviewed only the
  previous round's fixes, `git diff refs/review/rN refs/review/rN+1`.
- Step 3-2 (local LLM pre-screening and seeds) was skipped: the hook
  reads `git diff main...HEAD`, which does not hold uncommitted work.
  Every expert reviewed without a seed.
- Each round had three experts (functionality, security, testing),
  read-only, file by file, with a coverage list. Fixes ran as parallel
  batches on disjoint files; the orchestrator integrated mutants,
  manifest counts and the unjudged list, red-proved re-anchored mutants
  on tree copies, and ran every touched suite sequentially.
- The decisions and residuals of each fix round are in
  kozane-m11-ops-automation-deviation.md, sections "Phase 2 self
  R-check — fixes" and "Phase 3 round 1 .. 5 — fixes". Resolution
  Status below points there instead of repeating them.
- Twice (2026-12-17 21:40, 2026-12-18 01:57) a fix agent's anchor
  check called check-selftest's case functions with the repository as
  the tree and rewrote files outside tools/ and tests/; both times the
  files were restored from HEAD and tools/ and tests/ scanned clean.

## Owner items (for review X)
- Round 1 security F5: `gateway-ops upgrade` installs before a rebuild
  match; the rebuild stays detection (D17), now with mismatches logged.
- S2-4: a tag blocked only on gx10 is not visible off-host.
- Retire residuals (deviation, rounds 3-5): each moves only when N's
  package (the rollback copy) is removed, never what is installed.
- The key host's release high-water mark is written once by the owner
  (deploy.md 14.7).

## Round 1

### func

    Functionality expert — round 1 (summary; full report in session transcript)
    
    F1 Critical tools/verify-tag:398-407 health(): reads <base>/installed-from (written only by `verify-tag install`) and requires its tag object's commit == HEAD of ROOT. host-setup repin (tools/host-setup repin_units ~2535, cmd_repin ~2552) and monitorhost repin (repin_units ~1259) move kozane-verify-tag.service to /opt/kozane/<new TAG>/tools/verify-tag but never update installed-from -> Transient (exit 2) forever: OnSuccess chain (verify-tag -> repin -> retire -> prepare) stops; monitor never records new tags; ack --ingest waits then refuses after INGEST_WAIT. Orchestrator verified health() code. Fix: repin writes installed-from {tag, oid=KOZANE_TAG_OID} from verified.env, decided before any write, written last; or health() derives from the verified-tags row whose commit == HEAD. Allow: install X, --latest Y, repin, --latest from Y exits 0. Deny: HEAD with no row stays transient.
    F2 Major tools/rebuild-ops:247-249 — authentic mismatch/ct=fail attestation treated as Failed, never submitted or put (same as security F1). Runbook :1221 "a mismatch is the finding the rebuild exists to make"; C9 ingests receive-attestation exit 1.
    F3 Major tools/gateway-ops:543-550 (+ nodehost retire_package 497-512, keyhost-ops 579-584) — unattended retire decides "N+1 accepted" by last_accepted.release_seq == record's RELEASE_SEQ + match row; with equal-seq releases (C9 (d): rc.3 then final at one seq), a status signed before the upgrade lets retire delete .old (the running gateway's package). Fix: require upgrade evidence (root-owned upgraded-<id> marker for a release at pkg-public's commit, with time) and status-sig time strictly after the marker's time; tie waits.
    F4 Major tools/gateway-ops:543, 361-363, 435; keyhost-ops:579 — a tag Y with a new release_seq signed while X is prepared-but-not-retired deadlocks: retire waits for Y's seq, prepare(Y) refuses "retire first", upgrade has no candidate at the record's commit, sign-status refuses non-Y seq. Fix: judge retire/upgrade against the package actually prepared (pkg-public's commit, its verified-tags row's seq); sign-status uses the accepted release's seq.
    F5 Major tools/sigsum-monitor:581-599 fetch; tools/monitorhost:2330-2343 deliver_http — plan C1/C2 (plan lines ~109-117) require one `retried <url> after <n>` line per recovered retry (none on first-try success) and `notify retried`; not printed, no case, no mutant.
    F6 Minor tools/host-setup:2343/2309 — link-ship pull_status: subprocess.TimeoutExpired escapes as a traceback.
    F7 Minor tools/keyhost-ops:615 — docker lock taken for every subcommand incl. sign-status (blocks owner ~90 min during D18). Take it only for release and floor.
    F8 Minor docs/operations/deploy.md (~959, after the step-14 table) — "Every driver runs tools/preflight <role> first" but verify-tag, repin, link-ship, the tick do not.
    F9 Minor tools/preflight:295-298 — vm-disk and credentials (Docker Desktop) checks run on any OS; C14 scopes them to macOS builders.
    F10 Minor tools/rebuild-ops:130, 230-232 — always rebuilds with the newest verified tag/image; a release superseded by a tag that changed the Dockerfile fails twice -> failed for good. Prefer the verified checkout/image of the row naming the manifest's commit.
    F11 Minor [Adjacent] tools/rehearse-deploy:1083 — C15_SOURCES omits imported deps (= testing T1).
    F12 Minor docs/operations/host.md:229-234 — says gateway-ops upgrade builds (prepare does) and writes upgraded-<sha256> (host-setup upgrade does).
    F13 Minor deploy.md 14.6 / verify-tag exit codes — any verify-tag non-zero (GitHub down: 2; a blocked tag: 1) skips repin/retire/prepare; a blocked junk tag stalls retire indefinitely.
    
    Recurring: R3 F5; R17 ok; R38 F1, F4; R41 F1, F5; R49 F8, F12; R52 F3; R32/R35 gateway-ops/verify-tag/repin have no rehearsal run.
    Seed Finding Disposition: Seed unavailable — no dispositions to record.

### sec

    Security expert — round 1 (full report in session transcript; summary)
    
    F1 Major tools/rebuild-ops:247 — rebuild verify refuses result!=match/ct!=pass, so a correctly signed mismatch attestation is recorded failed/<id> and never submitted/put: D17 mismatch never reaches Sigsum or the monitor (only `unrebuilt` after grace); gateway-ops:547 relies on a mismatch that cannot arrive. Orchestrator verified premise (rebuild:651-653, rebuild-ops:247-249).
    F2 Minor tools/oplock.py:29 — lock in /run/lock (1777): any local user can hold or pre-create it (availability only).
    F3 Minor tools/verify-tag:215 — verified.env fields not shape-validated before use as path/docker arg/image ref; gateway-ops reads /opt/kozane/verified.env without check_base.
    F4 Minor (question) tools/keyhost-ops:587 — one routine sign-status touch clears all standing unverified-tail alarms on all gateways.
    F5 Minor (question) tools/gateway-ops:421 — upgrade installs before any rebuild match.
    F6 Minor (question) tools/gateway-ops:390 — fleet.toml put from session-writable NODEDIR rather than root's conf["fleet"].
    
    Recurring Issue Check: R36 Fail (F1); R49 Fail (F1); R51 Pass; R47 Pass; R48 Pass; R38 Pass; RS3 Fail Minor (F3); RS5 Pass; R43 Pass.
    Seed Finding Disposition: Seed unavailable — no dispositions to record.
    Coverage: full — keyhost-ops, xfer.py, exchange, gateway-ops, rebuild-ops, verify-tag, oplock.py, diffs of keyhost, keyhost-docker, release.py, safecopy.py, hostspec.py, host-setup, nodehost; partial — preflight, monitorhost, sigsum-monitor, rebuild, deploy.md; not — rehearse-deploy, check-pins, check-selftest, other docs, Makefile, tests.
    
    [{"id":"F1","severity":"Major","file":"tools/rebuild-ops","line":247},{"id":"F2","severity":"Minor","file":"tools/oplock.py","line":29},{"id":"F3","severity":"Minor","file":"tools/verify-tag","line":215},{"id":"F4","severity":"Minor","file":"tools/keyhost-ops","line":587},{"id":"F5","severity":"Minor","file":"tools/gateway-ops","line":421},{"id":"F6","severity":"Minor","file":"tools/gateway-ops","line":390}]

### test

    Testing expert — round 1 (full report in session transcript; summary)
    
    T1 Major tools/rehearse-deploy:1083 — C15_SOURCES omits tools the drivers import/load/run (hostspec.py, oplock.py, safecopy.py, keyhost, verify-tag, handoff.py, rebuild, nodehost): a stale transcript passes c15_problems. Fix: digest the closure (all of tools/) or pin the list by an import walk; deny case editing tools/safecopy.py; mutants.
    T2 Major tests/tools/test_preflight.py:30 — "every driver calls preflight" checks a hand list; link-ship (host-setup) and verify-tag are unattended drivers not in it and do not call preflight. Fix: derive the set; add preflight or record exemptions in the test.
    T3 Minor tools/safecopy.py:53 — _open_below has no case in test_safecopy; ".."/"."/"/" refusal has no case or mutant.
    T4 Minor tests/tools/test_rehearse_deploy.py:1007 — absent c15 transcripts give zero cases; only the REHEARSE-CASES count catches it.
    T5 Minor [Adjacent] tools/keyhost-ops:503 — monitor_problem: a signal reads as a bad signature; timeout/OSError uncaught; untested (sweep miss).
    
    Recurring Issue Check: R3 found T5; R42 found T1, T2; R50 found T1, T4; R12 clean.
    Seed Finding Disposition: Seed unavailable — no dispositions to record.
    Coverage: see transcript (Makefile, manifest, unjudged, check-selftest registration + c15, safecopy, rehearse C15, preflight tests, xfer/verify-tag/monitorhost/sigsum tests partial; not: exchange, xfer.py, oplock.py, preflight, host-setup, monitorhost, docs).
    
    [{"id":"T1","severity":"Major","file":"tools/rehearse-deploy","line":1083,"escalate":true},{"id":"T2","severity":"Major","file":"tests/tools/test_preflight.py","line":30},{"id":"T3","severity":"Minor","file":"tools/safecopy.py","line":53},{"id":"T4","severity":"Minor","file":"tests/tools/test_rehearse_deploy.py","line":1007},{"id":"T5","severity":"Minor","file":"tools/keyhost-ops","line":503,"adjacent":true}]

## Round 2

### func

    Functionality expert — round 2 (summary; full report in the session transcript)
    
    F14 Critical tools/keyhost-ops:304 (commit = self.env["COMMIT"]), :224 checkout = verified/env["TAG"] — release only follows verified.env's newest tag; keyhost release refuses a package whose commit != checkout HEAD (keyhost:632-635). X prepared on gateway, Y signed before key host releases X -> release waits for pkg-public/Y, prepare(Y) refuses "retire first", retire(X) needs X upgraded which needs release X: deadlock. Fix: release each pkg-public/<commit> that is a verified-tags row's commit and not yet put, from that row's checkout + image (x_for pairing, never mixed). Allow: X released while verified.env names Y. Deny: pkg-public at an unverified commit; a row whose checkout/image is missing refuses (no fallback to Y's pair).
    F15 Major tools/gateway-ops:590/599 cmd_retire, tools/nodehost:491-493 — half set-aside (set_aside's two mv, killed between: pkg.old present, no pkg-public.old, pkg-public at N): at_package() reads N, newest status (that retired N-1) shows N accepted/matched after N's marker -> retire deletes pkg.old = running N's package (envelopes). nodehost guard skipped when pkg-public.old absent. Fix: retire only on full pair (pkg.old + complete pkg-public.old whose commit != pkg-public's, and pkg); gateway-ops waits on a half set-aside; nodehost refuses when either is missing or commit unreadable.
    F16 Major tools/verify-tag:417-426 health max(at, key=order) — two tags on one commit: older clone lacks the newer tag object -> cat-file fails -> transient forever on non-repinned hosts (launchd jobs at fixed <tag>). Fix: health selects the row whose tag is ROOT's own directory name under base (ROOT.resolve() == base/<tag>); outside base or no own row -> Transient.
    F17 Minor gateway-ops:616-627, nodehost:519-524 — equal-seq: status after marker may still carry rc.3's pre-restart last_accepted; compares two hosts' clocks. Fix: bind to acceptance (boot) or record as residual.
    F18 Minor keyhost-ops:564-565, 582-584 — sign-status match check spans every commit at the accepted seq; print matched commit(s), refuse when commits at that seq differ in match.
    F19 Minor gateway-ops:409-411 prepare exits 1 in normal mid-release wait; verify-tag:681-686 Busy exits 1 not 2.
    F20 Minor deploy.md:979-980 — run gateway-ops upgrade from /opt/kozane/<TAG of verified.env>, not the install checkout.
    F21 Minor verify-tag:591 — installed tag's image built only when todo empty; a blocking newer tag starves it.
    Round-1: F1 resolved (F16 regression); F2 resolved; F3 resolved for running package (F17 residual, F15 regression); F4 continues as F14; F5-F13 resolved (F10 small gap: .image-<oid> not a regular file -> ValueError -> Later forever instead of fallback).
    Recurring: R43 Fail (F15, F16); R52 Fail (F15); R38 Fail (F14); R41 Pass; R49 Minor (F20); R3 Fail (F14).
    Seed Finding Disposition: Seed unavailable — no dispositions to record.

### sec

    Security expert — round 2 (summary; full report in the session transcript)
    
    S2-1 Major tools/gateway-ops:205-225 at_package (from cmd_upgrade :505, root runs host-setup at :528) — commit taken from session-writable NODEDIR/pkg-public/commit picks the verified-tags row (rows[-1]), the checkout whose host-setup root runs, and the release candidates. The session account can choose any verified tag: with an rc and its release at one release_seq, host-setup's pin (seq < pinned refused, host-setup:1560) allows reinstalling the rc. Fix: prepare writes a root-owned record (e.g. /var/lib/kozane/prepared: tag oid commit) after building/checking the package; upgrade and retire take tag/commit/seq from it and refuse when pkg-public's commit differs. Deny: rewritten pkg-public/commit -> refuse, host-setup not run. Allow: a tag recorded mid-release still upgrades/retires the prepared package. Missing/unreadable record refuses (no fallback).
    S2-2 Minor gateway-ops:609-628, nodehost:534 — marker mtime < status time does not prove the status reflects the post-upgrade acceptance (ingest lag; cross-host clocks). Fix: bind to last_accepted.boot later than the boot recorded at upgrade (host-setup stores pre-upgrade boot in the marker); strict >, equal waits; marker without boot refuses.
    S2-3 Minor keyhost-ops:587-605 — sign-status match gate counts a yes on any commit at the accepted seq; refuse when any release of those commits is mismatch; print the matched commit.
    S2-4 Minor host-setup:2501 SuccessExitStatus=3 — a gx10-only blocked tag (make verified failing twice) no longer leaves a failed unit; ul9c without --build never sees it. Make the blocked entry visible off-host (ship to monitor's tag-refused, or a notifier on exit 3).
    S2-5 Minor [Adjacent] verify-tag:417-426 — health binds HEAD to a verified commit but not ROOT to <base>/<tag> nor a clean tree (not a regression).
    Round-1: F1, F2, F3, F4, F6 resolved; F5 continuing (owner at X).
    Recurring: R43 Fail (S2-1, S2-3); R52 Fail Minor (S2-3, S2-4); R51 Pass; R36/R49 Pass (S2-4 partial); RS3 Pass; RS5 Pass.
    Seed Finding Disposition: Seed unavailable — no dispositions to record.

### test

    Testing expert — round 2 (summary; full report in the session transcript)
    
    T2-1 Major [Adjacent, escalate] test_verify_tag.py:498 / verify-tag:417-424 — health picks max(at) row at HEAD; an older clone lacks the newer same-commit tag object -> transient wedge; the fixture fetches the tag into ROOT and hides it. (= func F16)
    T2-2 Major host-setup:2501, monitorhost:1240 — SuccessExitStatus=3 unpinned (no case/mutant; doc==render passes when both drop it); BLOCKED twin unpinned. Fix: case per unit asserting SuccessExitStatus={VT.BLOCKED} (or render from it) + mutant per tool.
    T2-3 Major test_rebuild_ops.py:97 FakeTools, :276 CHECKOUT_REBUILD — stand-ins exit 3 on --authentic regardless of --manifest (real refuses without it); dropping --manifest at rebuild-ops:289 passes all cases. rebuild exit 3 vs rebuild-ops NOT_COUNTED twin unpinned. Fix: stand-ins honour --manifest; deny mutant dropping it; twin assertion.
    T2-4 Minor rehearse-deploy:4103-4122 tool() stand-in: no -I; signal -> negative rc -> Failed (real: Later); unknown tool -> 1 (real: Later).
    T2-5 Minor test_gateway_ops.py:874 — "from X's checkout" cases assert only --expect-commit; stand-ins log no tree.
    T2-6 Minor test_keyhost_ops.py:779-783 — lock deny only for floor; add release + mutant.
    T2-7 Minor keyhost-ops:587 — sign-status any commit at the accepted seq (= sec S2-3, func F18).
    T2-8 Minor test_check_selftest.py:37-82 — closure walk boundary (tools/ top level only; tools/policy, mksecrets crates; NAME / "x"; f-strings) unrecorded; fixture for a subdir dependency.
    T2-9 Minor test_preflight.py:37, 334-345 — ExecStart not matching COMMAND silently dropped; calls_preflight orders only vs subprocess.*.
    T2-10 Major [Adjacent, escalate] nodehost:518-526, gateway-ops:616-627 — status-after-marker does not prove acceptance after upgrade (= sec S2-2, func F17).
    Round-1: T1-T5 resolved (T4 by c15_problems in selftest); F13 continuing (T2-2).
    Recurring: R42 T2-2, T2-3, T2-8, T2-9; R43 T2-1, T2-7, T2-10; R52 ok; R50 none; R3 T2-3, T2-5.
    Seed Finding Disposition: Seed unavailable — no dispositions to record.

## Round 3

### func

    Functionality expert — round 3 (summary; full report in the session transcript)
    
    F22 Critical gateway-ops:583 accepted_before -> newest_status; keyhost-ops:654,670 — upgrade needs a status-sig before the first host-setup upgrade; sign-status signs only when the accepted release_seq is some key-host verified-tags row's seq; production runs release 2 (v0.3.0, seq 2) and no tag before rc.3 has tools/verify-tag, so the key host never holds a seq-2 row -> no status-sig -> no upgrade -> deadlock of the first automated upgrade (C9 4-8). Regression of the S2-2 fix. Suggested: boot binding only when the package's seq equals the installed/pinned seq (before_seq in the marker).
    F23 Major gateway-ops:504 record_prepared after package; :702 -> :259 — prepare killed after pkg-public complete at Y but before record_prepared: retire refuses (pkg-public != prepared), OnSuccess chain never reaches prepare again; a .old pair with no record likewise. Fix: write PREPARED as soon as resume_point returns True, before build; or retire waits (exit 0) when pkg-public != prepared while .old pair present.
    F24 Major gateway-ops:583, 738; nodehost:552 — fence (write-slot) restarts the gateway after the status it used; nothing requires a signed status after; the next equal-seq upgrade's "before" boot is pre-fence B1, a post-fence pre-upgrade status shows B2 != B1 and retires early.
    F25 Major keyhost-ops:654,678 — sign-status waits forever behind any release at the accepted seq that never matches (abandoned rc acked, status_of exports every acked release forever). Fix: mismatch refuses; a `no` printed and passable by typing the status sha256; or judge only the newest put per seq.
    F26 Minor gateway-ops:483 — record_prepared drops boot/status_time when a same-commit tag is recorded mid-upgrade.
    F27 Minor gateway-ops:738 — None boot treated as another boot; nodehost then refuses (exit 1) stopping the chain; wait instead.
    F28 Minor deploy.md:1416-1417 — says keyhost-ops release refuses until pkg-public exists; it now exits 0.
    Round 2: F14, F15, F16, F18-F21, F10 gap, S2-1, S2-3, S2-5 resolved; F17/S2-2 partially (F24); S2-1 wedge regression F23; F18 liveness F25.
    Recurring: R43 Fail (F22, F25, F23); R52 Pass with note; R38/R3 Pass; R41 Pass; R49 Minor (F28).
    Seed Finding Disposition: Seed unavailable — no dispositions to record.

### sec

    Security expert — round 3 (summary; full report in the session transcript)
    
    S3-1 Major tools/keyhost-ops:343-367 release (offered = client.list("pkg-public") :354, todo :361, pair_for :319) — release set widened from verified.env's COMMIT to any offered verified commit without a put marker (marker new in r3; pre-r3/hand releases lack it). gx10-node (session account) can make z1mn run an older tag's keyhost/keyhost-docker with KEYDIR's release keys, sign a release at that old row's seq (an rc at the pinned seq still installs: host-setup accepts seq >= pinned), and write an irrevocable Sigsum entry; also on the first r3 run any older spool pkg-public gets re-released. Fix: key-host high-water mark (newest tag whose release was put, seeded from verified.env's tag at first run); release only commits whose newest row is above the mark and <= verified.env's tag; an offer at or below the mark is ignored/refused before keyhost runs. Deny: old verified commit offered -> nothing signed/logged, old checkout/image not started. Allow: X released after Y signed mid-release.
    S3-2 Minor keyhost-ops:357-360 — one unverified offer refuses every release (stray put or lag: gx10 verified Y before z1mn). Skip and name on stderr; refuse only when it is the commit being released.
    S3-3 Minor gateway-ops:574-591 accepted_before — the before-boot is captured once and reused across failed upgrade reruns until the package changes; the residual window is first attempt -> successful restart, not "capture -> upgrade". Fix: host-setup writes a root-only "restarting" note before restart; reuse the stored boot only when it exists; else recapture. Or correct the residual wording.
    S3-4 Minor host-setup:1758 — --accepted-boot/--accepted-time accepted on format alone (host.md documents manual runs). Verify a status-sig of exactly that time under /etc/kozane/allowed_signers and its last_accepted.boot == the argument; refuse before any write.
    Round 2: S2-1, S2-2, S2-3, S2-5 resolved; S2-4 owner; round-1 F5 owner.
    Recurring: R43 Fail (S3-1); R52 Fail Minor (S3-2); R51, RS3, RS5 Pass.
    Seed Finding Disposition: Seed unavailable — no dispositions to record.

### test

    Testing expert — round 3 (summary; full report in the session transcript)
    
    T3-1 Major [Adjacent] keyhost-ops:252 run_docker env (KOZANE_IMAGE/KOZANE_TAG_OID) unpinned; FakeDocker replaces run_docker; reverting to self.env["KOZANE_TAG_OID"] passes all 77. Fix: case with a stand-in tools/keyhost-docker per checkout logging tree/IMAGE/OID; mutant.
    T3-2 Major gateway-ops:584-587, 236-237; test_gateway_ops.py:143 — accepted_before's no-boot refusal and read_prepared's malformed boot/status_time have no case/mutant; host-setup stand-in accepts any --accepted-*.
    T3-3 Minor test_keyhost_ops.py:402 vs keyhost-ops pair_for — no two-rows-at-one-commit / .image link-or-dir cases (x_for siblings).
    T3-4 Minor test_rebuild_ops.py:481 — --authentic without --manifest deny passes via OSError; assert the message.
    T3-5 Minor rehearse-deploy:4020, 4473-4474, 4124-4135, 2913-2918 — C15_TAG orderable, C15.prepared row, runner tool via run_tool, cmd_upgrade args: no fast-suite pin.
    T3-6 Minor test_check_selftest.py:58-60 — C15_OUTSIDE walk exclusion unpinned.
    T3-7 Minor host-setup:237-238, nodehost:125-128, gateway-ops:163/236 — boot/status-time grammar triplicated, no twin pin.
    Static: anchors all match once; unjudged set exact; gates registered; manifest deltas match.
    Round 2: T2-1..T2-10 resolved (residuals T3-2, T3-4, T3-5).
    Recurring: R3 T3-1, T3-2; R42 T3-2, T3-6; R43 not widened; R52 ok; R50 none; sweep T3-3.
    Seed Finding Disposition: Seed unavailable — no dispositions to record.

## Round 4

### func

    Functionality expert — round 4 (summary)
    F29 Major gateway-ops:722-731, nodehost:542-549 — no time bound: a status signed before the upgrade, whose boot B1 predates before_boot B2 (fence/host restart between), retires before B3 is accepted; residual (2) reasoning wrong (= sec S4-1). Fix: upgrade records the newest verified status-sig time (or none) before its first host-setup upgrade, kept per manifest sha256; retire needs a strictly later status (monitor clock only); none keeps release 2 live. Alt: console position.
    F30 Major keyhost-ops:405-410 — first-run seed = newest row below TAG; if Y recorded before the first run while X pending, X refused forever and gx10 prepare(Y) waits on X: deadlock. Fix: seed from what was logged (releases in the exchange naming the commit, or local put), else '-'.
    F31 Minor keyhost-ops:439-440 — kill between high-water move and put marker: offer named "not released" forever. Fix: when offer's tag == mark and its release is in the exchange, write the put marker.
    F32 Minor host-setup:1812-1814 — log dir owner/mode unchecked; listdir errors uncaught (= sec S4-2).
    F33 Minor gateway-ops:262-265, 467-471 — pkg-public rewritten to a third commit: retire and prepare both wait silently; prepare should refuse naming the three commits.
    F34 Minor peer-policy-runbook.md:1122-1130 — retire step omits nodehost's marker/boot refusals; "only way back to N" contradicts host.md "no rollback".
    Round 3: F22, F23, F25, F27, F28, S3-1..S3-4 resolved; F24 reverse = F29; F26 void.
    Recurring: R43 Fail (F29); R52 Pass note; R49 Minor (F32, F34).
    Seed Finding Disposition: Seed unavailable — no dispositions to record.

### sec

    Security expert — round 4 (summary): no Critical/Major.
    S4-1 Minor gateway-ops:722-727, nodehost:542-547 — time guard removed; an older signed status (pre-fence boot B1) passes when before_boot=B2 (fence restart without a new status); residual (2) understated. Fix: record every boot ID in the held console generations at note_before; retire waits/refuses when the status's boot is any of them.
    S4-2 Minor host-setup:1812 console_boot — no owner/mode/mount check on the log dir (doc says it refuses); unmounted dir gives none. Fix: lstat uid 0/trusted, mode&0o022==0, mount present (findmnt).
    S4-3 Minor host-setup:1788 recorded_before — reuses an existing marker's before_boot on a re-upgrade of the same release. Fix: only the note is reused; with a marker but install re-running, recapture and replace the marker after restart.
    S4-4 Minor keyhost-ops:390-411, 367 — (a) seed below TAG re-releases a TAG released by hand; (b) empty high-water file reseeds (fails open) -> refuse.
    S4-A1 Minor [Adjacent] keyhost-ops:367 — per-commit put marker blocks a final tag on an already-released rc's commit.
    Round 3: S3-1..S3-4 resolved (edges S4-4, S4-3). Recurring: R43 Fail Minor (S4-1); R52 Pass note; R51/RS3/RS5 Pass.
    Seed Finding Disposition: Seed unavailable — no dispositions to record.

### test

    Testing expert — round 4 (summary)
    T4-1 Major host-setup:1812-1813, 1836 — console_boot dir link/not-dir and last_checkpoint_boot S_ISREG/uid guards: no case/mutant (add dir symlink, console.log FIFO, foreign uid).
    T4-2 Major test_gateway_ops.py:127-129 — gateway-ops→host-setup upgrade argv pinned only by the stand-in's hand list; tie to host-setup's real parser; RD.upgrade_argv same flags; mutant renaming a flag.
    T4-3 Major rehearse-deploy:495-510 assert_upgrade, 2918-2923 — real-host rehearsal does not judge before_boot (must equal exports/n.json gateways[NODE].last_accepted.boot, never none); REAL pins none; no leg "status still showing N's boot waits".
    T4-4 Minor check-selftest duplicates: host-setup-marker-boot/-marker-text, gateway-ops-retire-before-boot/-retire-boot-same, nodehost-retire-boot/nodehost-boot, nodehost-retire-boot-form/nodehost-boot-form.
    T4-5 Minor test_host_setup.py:1976-2001, test_rehearse_deploy.py:1005-1096 — twin/contract pins lack mutants; line 1999 crashes on regex miss.
    T4-6 Minor test_gateway_ops.py:149-156, 718-723 — stand-in rewrites an existing marker on rerun (real keeps it); up-nostatus asserts the stand-in's own text.
    T4-7 Minor [Adjacent, escalate] test_host_setup.py:1711 — synthetic console fixtures; no unsigned checkpoint after a signed one, no interleaved PD output, inconsistent console.gen; interleaving can hide the running boot's checkpoint -> before_boot older/none (unlisted residual cause).
    T4-8 Minor host-setup:1788-1798, 1830 — no writable-marker case; no O_NOFOLLOW mutant; midline case/mutant names crossed.
    T4-9 Minor [Adjacent] deviation log claims a writable log dir refuses; code checks none (= S4-2, F32).
    Round 3: T3-1, T3-3, T3-4, T3-6 resolved; T3-2 -> T4-2; T3-5/T3-7 -> T4-5.
    Seed Finding Disposition: Seed unavailable — no dispositions to record.

## Round 5

### func

    Functionality expert — round 5 (summary): no Critical/Major.
    F35 Minor host-setup:1834-1870 — held_boots is empty in steady state (capture-ship ships and removes rotated generations); a status exported before the upgrade but signed after (newest export E showing an intermediate boot B1) still retires early; residual understated. Fix: (a) gateway-ops passes the newest signed status's last_accepted boot to host-setup, added to held; (b) positive identity via console position; (c) document + "sign only a status exported after the upgrade" in deploy.md step 4/5.
    F36 Minor [Adjacent] deploy.md:1447-1453, keyhost-ops:371-380 — a hand-released rc's commit later final-tagged would be released again (no per-commit put marker for hand releases); 14.7 should tell the owner to write the newest tag at that commit.
    Round 4: F29/S4-1, F30/S4-4, F31, F32/S4-2, S4-3, F33, F34 resolved.
    Seed Finding Disposition: Seed unavailable — no dispositions to record.

### sec

    Security expert — round 5 (summary): no Critical/Major.
    S5-1 Minor host-setup:1868-1898 checkpoint_boots, 1845-1850 — held-boot set grows unbounded before the HELD_MAX refusal (forged guest checkpoints in a 4G log -> GBs in root's memory). Fix: refuse inside the read loop once len(union) > HELD_MAX + 1.
    S5-2 Minor host-setup:1327-1329, host.md:244-248 — --status-before accepted on format alone; a manual run with none/0/stale weakens retire's time guard. Fix: host-setup derives/verifies the newest status-sig time in the spool itself (or drops the flag).
    Round 4: S4-1..S4-4, S4-A1 resolved. Recurring: R43 Fail Minor (S5-2); R52 Fail Minor (S5-1); R51/RS3/RS5 Pass.
    Seed Finding Disposition: Seed unavailable — no dispositions to record.

### test

    Testing expert — round 5 (summary): no Critical/Major; T4-1..T4-9 resolved; anchors 2590/2590 once; unjudged exact; manifest deltas match.
    T5-1 Minor check-selftest:10941 — the real-parser tie's only mutant is killed by the stand-in; add a host-setup mutant renaming --status-before (dest kept).
    T5-2 Minor test_host_setup.py:2042-2059, host-setup:1840 — log-dir link case passes on the mode clause; S_ISDIR unproven: add a regular-file-at-dir case + mutant.
    T5-3 Minor test_rehearse_deploy.py:1290 — "boot read is none" deny uses a line host-setup never prints; drop or relabel.
    T5-4 Minor [Adjacent, escalate] test_host_setup.py:1969 vs 1977, host-setup:1900 — a checkpoint in a >4 KiB line crossing a piece boundary is neither before_boot nor held; hold boots in the dropped carry, or list the residual.
    T5-5 Minor [Adjacent] rehearse-deploy:495-508 — leg-1 boot judge fails if N's checkpoint is interleaved into another PD's line; document.
    Seed Finding Disposition: Seed unavailable — no dispositions to record.

## Recurring Issue Check
Each expert's per-round Recurring Issue Check is kept in the round
sections above (the "Recurring:" line of each summary). Rules that
failed across rounds: R43 (fix-induced boundary widening: rounds 2-5),
R52 (control reach grown: rounds 2, 4, 5), R42 (hand-listed member
sets: rounds 1-2), R3 (sibling sweep: rounds 1-3), R38 (wedge without
reset: rounds 1, 3).

## Environment Verification Report
- verified-local: every touched suite run in the dev container after
  each fix round (tests/manifest.txt counts); every new and re-anchored
  mutant dry-run and red-proved by execution on tree copies.
- blocked-deferred: the C15 drivers transcripts (tests/rehearsal/c15)
  are recorded on gx10 after the code commit (plan C15; deviation
  "Batch G1"); check-selftest refuses a non-dry run until then.

## Resolution Status
All Critical and Major findings of rounds 1-4 were fixed; the fixes,
their decisions and the residuals are recorded per round in the
deviation log. Round 5's Minor findings were fixed in one last batch
(deviation "Phase 3 round 5 — fixes").
