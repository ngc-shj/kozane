# Plan Review: kozane-m10-deploy

## Round 1

Date: 2026-11-12

Three experts reviewed the first draft (functionality, security, testing).
The local LLM pre-screen was unavailable (Ollama down). Deduplication was
done by hand from each expert's JSON index; findings raised by two experts
are merged and noted.

### Owner decisions taken in this round

- **S2:** the session on gx10 is in `sudo` and `docker`, so it is
  root-equivalent there (`id` confirms it).
  - The owner was offered two options: (a) make a real boundary for the
    deployment window, or (b) declare the session inside H1, honestly.
  - The owner answered "as it should be" (あるべき姿で).
  - The orchestrator chose (b). It is consistent with the owner's earlier
    statement that the session reaches whatever the owner reaches, and
    with D-29.
  - The tripwire is a rule plus a local hook. The residual is RM10-P6.
- **F13:** delete keys on gx10 only for a re-provisioning (D8).

### Findings and resolution

Severity is as filed. Every finding is a design finding unless marked
prose.

**Functionality**

| ID | Sev | Finding | Resolution (plan section) |
|---|---|---|---|
| F1 | Major | `--build-info` gaining the pin breaks three exact-match consumers | D6/C6: separate `--genesis-pin`; `--build-info` unchanged (merged with T1, S6) |
| F2 | Major | The pinned build shares the default path with unpinned rebuilds; gx10 has no pin input | D6: the pin is checked before every use against `roster.sha256`; keyhost-docker passes the pin |
| F3 | Major | No build.rs; a malformed pin does not fail the build | C6: a const fn compile-time check, with a boundary table (merged with T2) |
| F4 | Major | An existing KEYDIR cannot gain operator keys; record-keys need the fleet ID | C5 `add-operators`, `record-keys --fleet-id`; C9 steps 1–2 |
| F5 | Major | keygen needs the users that client-setup creates later | C7 install/configure split; C9 step 3 |
| F6 | Major | No walkthrough of the handed-on artifacts | "Handed-on artifacts" table |
| F7 | Major | `check_public`'s private-set rule cannot apply to NODEDIR | C4 handoff with a per-caller secret set |
| F8 | Major | provision's inputs are missing (intermediates, TCTI, node, policy path) | D3, C2 provision, C4 template (fixed policy path) |
| F9 | Major | host-check would have to pass before its files exist | C1 phases install, start, clean |
| F10 | Major | Step 9 omits the root install of the release | C2 `install-release` |
| F11 | Major | No backend | C2 install: a backend netns on `br-kozane-in` only |
| F12 | Major | The rehearsal consumes the production TPM state and pin | D10 and C8 under their own prefix; `host-check clean` (merged with S3, T9) |
| F13 | Major | Delete keys must be on gx10; scenario 3 misstated | D8; scenario 3 |
| F14 | Major | The release may name a commit other than the package's | D11 |
| F15 | Major | The 32 MiB fallback cannot pass `verify_release` | C10: fallback removed, the size measured (merged with T12) |
| F16 | Major | Hand-edited template and peers.toml | C4 `template`, C5 `peers`; R2 names the owner's acts |
| F17 | Minor | genesis's state between its two calls | C5: the persisted `--work` |
| F18 | Minor | swtpm lifetime, ctrl socket, .lock | C2 provision |
| F19 | Minor, prose | `client-ship` does not exist; the ingress does answer ARP | C7, D2 |
| F20 | Minor | package needs `make ct`; client-conf needs the endpoints | C4 |
| F21 | Minor, prose | Tree-edit instructions remain | C11 |
| F22 | Minor | The monitor is not in C9; C1 does not check the cpuset | C9 step 11; C1 install |
| F23 | Minor | The WSL2 NAT return path | C8 (with P2) |
| F24 | Minor | The default-file deny case is vacuous | C3: a populated fixture |

**Security**

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| S1 | Critical | The swtpm control socket returns the decrypted state (measured: 1321 B at 4.62 bits/byte, against 7.86 on disk) | D4: sockets in a 0700 `kozane-swtpm` directory; provisioning as root on the host; C8 asserts EACCES. escalate: answered by the owner's (b) and D4 |
| S2 | Critical | The session is root-equivalent on gx10 | owner decision (b): the trust section, RM10-P6, D11 tripwire |
| S3 | Critical | Rehearsal state is inherited by production | D10, C1 `clean`/`start`, C2 `install-release` |
| S4 | Major | The EK CA has two private keys; custody and class unstated | D3 (both keys on a tmpfs, the certificates in /etc/kozane), C1 install checks |
| S5 | Major | `--record-keys` makes the trust anchor a runtime path | C3 (sha256, path rules, tripwire class), C5 `record-keys`, the monitor from the key host |
| S6 | Major | Out-of-tree pin: the builder can swap it; four build-info gates | D6, C6 |
| S7 | Major | The public-only check misses re-encoded secrets | C4 handoff (allowlist and encodings) |
| S8 | Major | D6 omitted the other collapsed separations | D7 (RM10-P1 lists each; the monitor on ul9c) |
| S9 | Major | C1 incomplete against host.md | C1: the check set derived from host.md, with a drift guard |
| S10 | Minor | Forbidden patterns too narrow | Forbidden patterns extended |
| S11 | Minor | Backend placement; the key host on the outside segment | C2 backend netns. The z1mn placement is a question for the owner (RM10-P5, below) |
| S12 | Minor, prose | Privacy of the committed fixtures | C10 privacy list |
| S13 | Minor, prose | Citations (build.rs, D-4, monitor, ARP) | D5, D2, C3 corrected |

**Testing**

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| T1 | Major | Stub suites mask the build-info break | D6/C6 (merged with F1) |
| T2 | Major | No mechanism or cheap test for a malformed pin | C6 |
| T3 | Major | The pinned build overwrites the shipped target; make plumbing untested | C6 suite cases; D6 check |
| T4 | Major | Root installer guards judged by eye | C2/C7 seam suites (a)–(d) |
| T5 | Major | The host-check seam misses command checks; unevaluable cases | C1 PATH shims, unevaluable cases, `checks=`, smoke run |
| T6 | Major | Key custody proved once; mounts ungated | C4 docker argv stub, C8 EACCES assertion |
| T7 | Major | A shared check loses per-call-site proofs and substring leaks | C4 per-call-site self-test cases, HANDOFF-CASES |
| T8 | Major | The release allow case depends on a clean checkout | C5 git worktree |
| T9 | Major | Rehearsal uncommitted, undefined, colliding | C8 |
| T10 | Major | P2 could slip past the public release | C8 |
| T11 | Major | C9 evidence and scenarios 2–4 | C9 evidence and tie gate; C8 scenarios 3–4 |
| T12 | Minor | The 32 MiB fallback is dead | C10 |
| T13 | Major, prose | No VE classification or gate names | Testing strategy table and keys |
| T14 | Minor | host-check and kozane-vm both judge modes | carried into Phase 2 (Open items) |

### Open question for the owner (from S11)

- **RM10-P5:** the key host z1mn shares the gateway's outside L2 segment.
  It can stay there as a recorded residual, or be moved off the wired
  segment. Asked at the end of round 2.

### Recurring Issue Check (as filed)

- **Functionality**
  - Findings: R1 (F7), R3 (F1, F21), R16 (F2, F12), R17 (F7), R25 (F6),
    R29 (F3, F19), R31 (F12), R34 (F21), R38 (F18), R41 (F2, F15), R42
    (F6, F21), R43 (F13, adjacent), R50 (F2), R51 (F14), R52 (F7), R53
    (F15).
  - Checked, no issue: R2, R10, R12, R22, R32, R35, R36, R39, R44, R47,
    R48, R49, R55.
  - Every other rule N/A.
- **Security**
  - Applies: R1 (S7), R3 (S3, S6), R16 (S3), R17 (S6), R18 (S10), R22
    (S7), R29 (S5, S13), R31, R34, R38 (S3), R39 (S4, S3), R40 (S6), R41
    (S1), R42 (S4, S6–S9), R43 (S1, S2), R47 (S6, S7), R48 (S6), R49 (S1,
    S2, S4, S5, S8), R50 (S1), R51 (S2), R52 (S5), RS3 (S5, S6), RS4
    (S12), RS5 (S5).
  - Every other rule N/A or no issue.
- **Testing**
  - Findings: R3 (T4, T7), R29 (T2), R31 (T4, adjacent), R35 (T11), R41
    (T12), R42 (T5), R48 (T14), R50 (T5, T3), RT1 (T1), RT5 (T3, T6, T8),
    RT7 (T2, T4, T6, T7), RT8 (T4, T8), RT10 (T4, T7, T8), RT11 (T3, T8,
    T9).
  - R1 OK; R16 checked; R32 partial (resolved by C8's SEAMS=0 leg); RT2
    checked.
  - Every other rule N/A.

## Round 2

Date: 2026-11-13

### Round 1 resolutions

| Expert | Resolved | Partially or not resolved |
|---|---|---|
| Functionality | 19 | F2, F6, F12, F18, F20 |
| Security | S1, S5, S8, S13 | S2 wording, S3, S4, S6, S7, S9, S10, S12 |
| Testing | T1, T2, T9, T12 | T3–T8, T10, T11, T13 (T14 carried) |

### New findings

Severities are as filed.

- **Functionality (N1–N14 and A1):** 9 Major, 5 Minor and 1 Minor
  adjacent. They are wiring gaps across hosts, users and the
  rehearsal/production split:
  - the pin and the fleet ID arrive late;
  - provision's inputs, the root build, the provisioned outputs and the
    ledger have no hand-off;
  - the rehearsal's system and client state;
  - the cpuset;
  - repeated values;
  - the transparency key;
  - the monitor's inputs;
  - record-sign's ledger;
  - swtpm's lifetime.
- **Security (N1–N14):** 8 Major, 6 Minor; no Critical:
  - pin and release-key checks are not boundaries against the session;
  - the pin floor and release-key re-anchoring;
  - rehearsal inventory;
  - handoff spans;
  - EK CA swap;
  - delete-key lifecycle;
  - root on a writable NODEDIR;
  - backend confinement;
  - D11 dirty tree;
  - script seams;
  - wording;
  - privacy list;
  - drift guard;
  - plaintext blobs.
- **Testing (T15–T28, T18a):** 10 Major, 5 Minor:
  - seam scope;
  - synthetic fixtures;
  - the drift guard's reach;
  - handoff encodings;
  - per-consumer pin cases;
  - keyhost-docker;
  - the git worktree under self-test;
  - the pinned target;
  - the C8 tie;
  - the host-setup guards;
  - costs, names and `wsl --shutdown`.

Security probe: `swtpm_setup --create-ek-cert --config DIR` with
localca's statedir in DIR wrote every CA file inside DIR and nothing under
`/var/lib/swtpm-localca`, so D3 is buildable with the stock tool.

### Exit decision (owner, 2026-11-13)

The orchestrator offered two options: further plan rounds, or folding the
security findings into the plan and carrying the wiring findings into
Phase 2. The owner chose the latter ("あるべきで進める", after the
orchestrator recommended it).

This is not the saturation exit: Major findings were open. The owner made
it as a cost decision, recorded here:

- **Folded into the plan:**
  - Security: N1, N2, N4–N8, N9–N11, N14.
  - Functionality: N1–N11 and N13 (D4, D6, D8, D10, D11, the handed-on
    table, C2, C4, C5, C7, C9).
- **Carried into the plan's "Carried-Forward Plan Findings":**
  - Testing: T14–T28, each with an Anti-Deferral line.
  - Functionality: F17's rest, N14f.
  - Security: N12, N13.
- **Contract design** (D1–D11 and the control classes) did not change
  between rounds 1 and 2 except where a finding restated a class
  honestly.

### Recurring Issue Check (round 2, as filed)

- **Functionality findings:** R2, R3, R16, R25, R38, R41, R42, R49.
  Checked: R18, R29, R31, R32, R34, R35, R44, R48, R50, R52, R53, R55.
  Others N/A.
- **Security findings:** R3, R16, R18, R25, R31, R38, R39, R42, R43, R47,
  R49, R50, R51, R52, RS3, RS4, RS5. Checked: R1, R29, R35, R36, R40,
  R41, R44, R48, R53, R55, RS1. Others N/A.
- **Testing findings:** R3, R18, R19, R29, R31, R35, R42, R45, R50, RT1,
  RT2, RT5, RT7, RT8, RT9, RT10, RT11. Checked: R1, R16, R17, R32, R38,
  R41, R44, R49. Others N/A.
