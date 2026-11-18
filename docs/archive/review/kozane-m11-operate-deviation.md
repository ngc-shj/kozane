# Coding Deviation Log: kozane-m11-operate

## Carried-forward plan findings (Phase 2 Step 2-1, 2026-11-18)

Provenance: every ID below appears in the plan-review record's round 10
(F99, T116, T117 by name; F100-F104, S80, S81 and T118-T122 by range).
Each is fixed in Phase 2 by the slice named; none is deferred.

| ID | Disposition | Slice |
|---|---|---|
| F99 | Fix. Code check confirmed the defect (X's `release.py verify` refuses N by its tree's `crates/release-seq`). Deviation: the v0.3.0 worktree builds and runs the whole M10 prepare/package dev steps, not only three artifacts, because N's verify also needs that tree's mksecrets and measure. | 8 |
| T116 | Fix: the five `upgrade`-under-prefix cases, each red on its mutant. | 7 |
| T117 | Fix: `KOZANE_TEST_ROTATE_AT` read only under `cfg(feature = "test-seams")`; release-build case plus cfg mutant. | 1 |
| F100 | Fix: verdict/finish without client phases. | 8 |
| F101 | Fix: worktree under the prefix's `work/`, `.git` mounted, `git worktree prune` at teardown. | 8 |
| F102 | Fix: the transient unit's name is already in the manifest before boot; `upgrade` restarts that unit. | 7, 8 |
| F103 | Fix. Code check confirmed a live gap: host-setup teardown-rehearsal omits `also=`. One predicate in hostspec, every caller passes `CLIENT_STATE`. | 7 |
| F104 | Fix: VE43 text names REHEARSAL-OK and P8. | 10 |
| S80 | Fix: trust files under the prefix read like `hostspec.read_manifest`; launcher executed from the checked fd. | 7 |
| S81 | Fix: the seed record notes whether console.log was present; the start refuses present-but-absent. `TODO(kozane-m11-operate): S81 seed-witness` until it lands. | 1 |
| T118 | Fix: check_tree refuses a stale `build/host-seams` artifact; `build` fails on a SEAMS=0 artifact there. | 7 |
| T119 | Fix: install-release with a gate-passing prefix refused, no marker; CLIENT_STATE overlap refused. | 7 |
| T120 | Fix: crash after the O_EXCL create, before sidecar 0, then a start that makes gen 0; F75-path mutant red. | 1 |
| T121 | Fix: a complete zero-item child result sends a heartbeat. | 3 |
| T122 | Fix: N's artifacts' sha256 pinned in run state and checked before install. | 8 |

## Implementation deviations

(none yet)
