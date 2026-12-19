# Riskweir Editions

<img src="assets/logo.svg" width="120" height="120" alt="Riskweir">

| Edition | Distribution | Use it to |
|---|---|---|
| **Free** | `riskweir`; [MIT open surface](LICENSE) and [Free Edition terms](LICENSE-BINARY) | Run anytime-valid sequential statistical gates (`28 · ALPHA`, `bernoulli_lr_v1`), preview rough sample sizes (`estimate`), manage append-only hash-chained ledgers, anchor checkpoints, verify native verdicts, and export/verify local **unsigned advisory** `evidence/1` receipts (`custody: "none"`, `advisory: true`) offline. |
| **Pro** | `riskweir-pro`; proprietary, builds on Free | Coordinate multi-family sweeps with pre-registered $\alpha$-spending (`batch`, supporting disjunctive `any_of` and conjunctive `all_of` intersection-union gates), calculate exact finite-horizon power with futility and cost (`power-plan`), run paired bounded bets (`paired`), and score paired multi-agent causal authority ablations (`quorum`, `21 · QUORUM`). |
| **Enterprise** | `riskweir-enterprise`; proprietary, includes Pro | Attest `evidence/1` receipts (`riskweir.sequential@1`) with detached OpenSSH `sshsig` signatures, bind anti-fork `head-cas` custody metadata, and sign policies/checkpoints for regulated multi-system CI custody chains. |

The standalone Free integration includes `SKILL.md`, `references/`, `schemas/`,
`examples/`, `assets/`, `docs/validation-report.md`, and `install.sh`. It needs no
`.drift/` directory and zero external Python runtime dependencies. Run
`sh install.sh` to install Free from the checkout, or `sh install.sh --help`
for SHA-256-verified offline archive installation. Evidence never authorizes a
release or deploy: `owner_decision: null`, `action_authority: "none"`.

## Command matrix

| Command or capability | Free | Pro | Enterprise | What it does |
|---|:---:|:---:|:---:|---|
| `evaluate` | Yes | Yes | Yes | Deterministically evaluate an append-only ledger against a pinned policy (`--checkpoint`, `--require-checkpoint`, `--format brief\|md\|json\|both`). |
| `validate-policy` | Yes | Yes | Yes | Validate `riskweir.policy/1`, immutable digests, `policy_digest`, `min_zero_failure_trials`, and zero-drift break-even $p^*$. |
| `estimate` | Yes | Yes | Yes | Rough pre-run preview of minimum zero-failure units, Wald trials to cross, and estimated inconclusive probability (`approximate: true`; exact futility/cost DP stays in Pro `power-plan`). |
| `ingest` | Yes | Yes | Yes | `flock`-locked transactional append-only ingest for `neutral`, `promptfoo`, `inspect`, and `pytest` (`--dry-run`, zero fabricated seeds). |
| `checkpoint` | Yes | Yes | Yes | Verify hash-chain integrity (including after retroactive `invalidation`) and emit an anchorable `riskweir.checkpoint/1` JSON. |
| `record-event` | Yes | Yes | Yes | Append a pre-validated non-positive `stop` or retroactive `invalidation` entry without mutating history. |
| `verify` | Yes | Yes | Yes | Recompute and verify native `riskweir.verdict/1` reports from **all three editions** offline, without requiring a commercial runtime. |
| `export-evidence` (unsigned advisory) | Yes | Yes | Yes | Export deterministic RFC 8785 `evidence/1` (`riskweir.sequential@1`) local advisory receipts (`custody: "none"`, `advisory: true`) with structured R1 claim-scope and missingness-sensitivity fields. |
| `verify-evidence` (unsigned offline) | Yes | Yes | Yes | Verify unsigned `evidence/1` receipts offline against native artifacts without requiring a DRIFT, Assertide, or commercial runtime. |
| `doctor` | Yes | Yes | Yes | Inspect active edition, Python 3.11+ runtime, `ssh-keygen`, and enabled capabilities. |
| `batch` | — | Yes | Yes | Evaluate a bounded manifest of families under pre-registered $\alpha$-allocation (`any_of` FWER union bound or conjunctive `all_of` intersection-union with valid scope checks) with `owner_decision: null`. |
| `power-plan` | — | Yes | Yes | Exact pre-registration power, futility-aware stopping time, cost-per-trial, `p*` budget guidance, and fixed-grid/mixture sensitivity. |
| `quorum` | — | Yes | Yes | `21 · QUORUM` paired multi-agent causal authority ablation at the sink with optional cross-arm matching proof; orthogonal to `n`, $\alpha$, and ALPHA verdicts. |
| `paired` | — | Yes | Yes | Paired per-task bounded-difference betting e-process (`paired_bounded_bet_v1`) with group/replica aggregation (no fictitious independent units). |
| `export-evidence` (`--ssh-key` / `--custody-record`) | — | — | Yes | Attach detached OpenSSH `sshsig` attestations and verified `head-cas` anti-fork custody metadata (`advisory: false`). |
| `verify-evidence` (`--signature` / `--custody-record`) | — | — | Yes | Verify detached OpenSSH `sshsig` attestations and `head-cas` custody records on `evidence/1` receipts. |
| `sign-policy` | — | — | Yes | Sign pre-registered `eval-policy.json` and `riskweir.checkpoint/1` anchors with OpenSSH `sshsig`. |
| `head-cas` | — | — | Yes | Offline Compare-And-Swap external head custody registry rejecting divergent forks and non-monotonic rollbacks. |

Free builds and public exports omit both proprietary packages. Invoking a Pro
or Enterprise command on Free returns `RW-E004` on stderr with exit code `2`;
Enterprise-only commands are rejected the same way on Pro. Check your active
edition with `riskweir doctor --json` or `riskweir --version`.
`RISKWEIR_EDITION=free|pro|enterprise` can restrict installed capabilities,
never elevate them. Native `verify` and Enterprise `verify-evidence` check
different artifacts; one is not a substitute for the other.

Install the matching commercial distributions from your licensed source into
the same Python environment as Free. Enterprise requires Pro; the checkout
discovers both automatically when present. Signing and signature verification
only require the system `ssh-keygen` executable. For inputs and safeguards,
see the [command conventions](references/method-and-invariants.md#6-commercial-input-and-custody-conventions).

## Complimentary Open-Source Maintainer Grant

Owners and maintainers of public repositories under an OSI-approved license
may email `rad-ox@users.noreply.github.com` with the repository URL to request a
complimentary Enterprise license for that repository. See Part III of
[LICENSE-BINARY](LICENSE-BINARY) for eligibility and terms.
