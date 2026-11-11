# Code Review: kozane-m10-transparency
Date: 2026-11-11T09:00:00+09:00
Review round: 1

## Changes from Previous Round
Initial review (HEAD 5bc9f06, after make check and the split self-test).
Local LLM unavailable (llama-server stopped for the gates): no pre-screen
or seeds; each expert read the diff; merged by hand. Duplicates: S1 = F5
(log-attach replaces a proof), S7 = F9 (stale image-check comment).

## Functionality Findings
### F1 [Major] The monitor concatenates overlapping SIEM captures; a FAILED capture wedges the gateway
- tools/sigsum-monitor `examine_gateway` joins every capture since the
  monitor's anchor; on any hold the anchor stays and the captures are kept.
  Each SIEM capture starts after the SIEM's own anchor (runbook "SIEM
  operations"), so the next capture repeats the held one's tail; the joined
  bytes fail audit-verify, every later run fails the same way, `--rotate`
  is refused while captures exist, and `clear` cannot remove a capture.
- Fix: verify each capture on its own against a chain anchor that
  advances whenever audit-verify passes; persist undecided acceptances
  and re-judge them each run; a capture that does not resume at the chain
  anchor is refused at `run` without touching state; a custodian
  `drop-capture` with a reason, logged like `clear`.

### F2 [Major] No enrolment for a node already running (M10 migration step 1)
- `enrol` for a new gateway needs `--from-provisioning`, whose first
  capture must start at the first boot after provisioning. A running M8/M9
  node would need its whole console history. Plan C6's state allows "its
  last `anchor:` line".
- Fix: `enrol GW --pub P --from-anchor '<anchor line>'`, accepted only when
  the line's signature verifies under P; recorded as custodian-attested.

### F3 [Major] An uncaught exception exits 1, D9's "findings" code
- `run_tool`/audit-verify `subprocess.run(timeout=600)` raise
  `TimeoutExpired`; `fetch` lets `http.client.HTTPException` through;
  `main` catches only `Unexaminable`.
- Fix: convert those at their call sites; `main` turns any other exception
  into a named internal error, exit 2.

### F4 [Minor] Each run re-verifies the whole ledger once per version (quadratic)
### F5 [Minor] = S1
### F6 [Minor] Migration re-pins every host before the per-node rollout (outage window); re-pin per node
### F7 [Minor] The rotation procedure does not say the first new-key capture starts at the new boot
### F8 [Minor] `release check-image`/`trust-blob` read their inputs unbounded (missed by D-24)
### F9 [Minor] = S7

## Security Findings
No Critical or Major. The trust core (sigsum-wire C1, the PD's proof
check, `verify_release`, the launcher's sealed media, ledger tooling, the
monitor's consistency/window/downgrade logic) was confirmed fail-closed.

### S1 [Minor] `policy log-attach` replaces an attached proof; runbook and D-22 say it never does
- Fix: refuse an existing `proofs/<v>.proof` (link / RENAME_NOREPLACE).
### S2 [Minor] The monitor watches only the current release submitter key, not retired ones (runbook says both)
### S3 [Minor] New-gateway `enrol --from-provisioning` trusts an unsigned record, including its fleet_id
- Fix: require the record's two signatures as `--reprovision` does.
### S4 [Minor] `ledger restore` staging is a predictable name opened with `create_dir_all` (R51)
### S5 [Minor] `ack`: TOCTOU between `release verify` and re-reading the manifest (R51)
### S6 [Minor] `sigsum-submit`: `--policy-bin` and `KOZANE_SIGSUM_SUBMIT` unchecked in production; `--release` logs unverified pairs
### S7 [Minor] Stale Makefile comment: image-check "for the placeholder submitter key"
### S8 [Adjacent, testing] rp-residue measures only the on-datagram entry points, not `on_timer`/`Client::new`

## Testing Findings
### T1 [Major] C1's per-check red-proofs (and C3's audit clauses, D2's message) are one-off scratch runs; one sigsum-wire case in check-selftest
- Fix: a `transparency` CASES entry per C1 check, needle the oracle's
  mismatch line; the C3 clauses and a D2-message mutant likewise.
### T2 [Major] The absent-key cases never run on a ledger with no proofs
- Mutation green: load the submitter key only when `proofs/` exists.
### T3 [Major] Nested groups, a witness as the quorum and `any`/`all` are never exercised by verify or the oracle
- Mutations green: count every subgroup as met; `all` → 1.
### T4 [Minor] The cosignature window's future edge (+5 min, inclusive) has no allow case
### T5 [Minor] The monitor's default-path build check has no SEAMS=0 allow pair

## Adjacent Findings
- S8 (security → testing): on_timer/Client::new scrub depth unmeasured.

## Quality Warnings
None.

## Recurring Issue Check
Lines not OK or N/A (every other R/RS/RT line was OK or N/A in each
expert's report):
### Functionality expert
- R2: F9. R3: F8. R38: F1. R41: F2. R44: F3. R45: F4.
### Security expert
- R3: S2, S6. R29: S1, S7. R34: S4. R39: S8. R49: S1, S2. R51: S4, S5.
- RS1–RS6: OK or N/A.
### Testing expert
- R3: T1. R41: T3. RT6: T3. RT7: T1. RT8: T2. RT10: T4, T5.

## Environment Verification Report
N/A — no environment constraints declared in Phase 1 beyond the plan's
VE items; VE29 (first real seasalp submission) remains the owner's OWN.

## Resolution Status
Round 1 fixes: deviation D-27. Every Major and Minor is resolved except
the residuals named there.

| Finding | Status |
|---|---|
| F1 | Resolved: each capture verified alone from a chain anchor; `pending`; `drop-capture` |
| F2 | Resolved: `--from-anchor` as a modifier of a signed `--from-provisioning` (D-27 says why) |
| F3 | Resolved: call-site conversions; any other exception is an internal error, exit 2 |
| F4 | Resolved: `policy verify --ledger --messages`, one call per fleet |
| F5 / S1 | Resolved: rename-no-replace; refused by name |
| F6 | Resolved: re-pin per node in the runbook and host.md |
| F7 | Resolved: rotation and SIEM passages |
| F8 | Resolved: `read_bounded` for check-image, trust-blob, key files, sign --manifest |
| F9 / S7 | Resolved |
| S2 | Resolved: retired release submitter keys watched |
| S3 | Resolved: `--from-provisioning` needs the record's two signatures |
| S4 | Resolved (exclusive `create_dir`); no test (residual) |
| S5 | Resolved: one private copy verified and checksummed |
| S6 | Resolved: stand-ins all or none with build checks; `release check-sig` first |
| S8 | Residual (D-27) |
| T1 | Resolved: c1-*, unit, d2-* and audit-verify cases; PD-level C3 runs residual |
| T2 | Resolved: proof-less ledger cases |
| T3 | Resolved: nested/any/all/witness-quorum oracle cases; c1-subgroup-counted, c1-all-threshold |
| T4, T5 | Resolved: allow cases plus self-test cases |

Found while fixing: audit-verify FAILed a `policy logged` group cut by
the capture's end in the last boot's unsigned tail; now a note (D-27).
