# Coding Deviation Log: kozane-m10-deploy

## Carried-forward plan findings (Phase 2 dispositions)

Each entry below is settled in the slice named. None is dropped.

| Finding | Slice | Disposition |
|---|---|---|
| T15 | C | seam declared (root path and trusted uid); smoke run asserts absolute paths; `root=/` line |
| T16 | C | synthetic fixtures labelled; real outputs added after C9 step 0 |
| T17, N13 (security) | C/F | host.md requirement IDs; drift guard both ways and on values |
| T18, A1 | B | HANDOFF-CASES per form, alignment, case, 15/16-byte boundary, unreadable secret |
| T19 | A | per-consumer pin cases plus one real pinned build |
| T20 | B | keyhost-docker under a docker argv stub |
| T21 | B/D | throwaway `git init` repositories, `make` shimmed |
| T22 | A | `policy_target` in the test's temp dir; shared target unchanged |
| T23 | A | malformed-pin `cargo check` in `transparency`, persistent target, cost recorded |
| T24, T26 | E/C10 | tie gate and parseable evidence; assertion functions red-proved on transcripts |
| T25 | C | host-setup guard cases |
| T27 | all | gate names as corrected |
| T28 | E | `wsl --shutdown` as a named owner act |
| F17 rest | B | `genesis` over an existing `--work` refuses without `--restart` |
| N14f (functionality) | C | swtpm transient unit with InvocationID |
| N12 (security) | C10 | privacy list derived by a gate; MAC rationale re-asked |
| T14 | C | shared fixture tree or recorded reason |
