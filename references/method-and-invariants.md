# Riskweir — Mathematical Method & Statistical Invariants

## 1. Hypothesis & E-Process (`bernoulli_lr_v1`)

For a single pre-registered decision family (`family_id`):

- Binary observation $X_t \in \{0, 1\}$, where $X_t = 1$ is a **failure** and $X_t = 0$ is a **success**.
- Null hypothesis (unacceptable failure rate):
  $$H_0:\; \Pr(X_t = 1 \mid \mathcal{F}_{t-1}) \ge \theta_0 \quad \forall t \ge 1$$
  (In the first Bernoulli IID profile, $\Pr(X_t = 1 \mid \mathcal{F}_{t-1}) = p_{\text{failure}} \ge \theta_0$.)
- Alternative hypothesis (safe with respect to this sole binary criterion):
  $$H_1:\; p_{\text{failure}} < \theta_0$$
- Pre-registered constants fixed before observing $X_1$: $0 < q < \theta_0 < 1$ and $0 < \alpha < 1$.

Initialize $E_0 = 1$ ($\log E_0 = 0$). At each admissible trial $t \ge 1$:

$$f(X_t) = \begin{cases} \dfrac{q}{\theta_0} & \text{if } X_t = 1 \text{ (failure)} \\[6pt] \dfrac{1 - q}{1 - \theta_0} & \text{if } X_t = 0 \text{ (success)} \end{cases}, \qquad E_t = \prod_{i=1}^{t} f(X_i).$$

### Supermartingale & Linear Betting Equivalence

Define $\lambda = \dfrac{\theta_0 - q}{\theta_0(1 - \theta_0)} > 0$. Then:

$$f(x) = 1 + \lambda(\theta_0 - x) > 0 \quad \forall x \in [0, 1].$$

For any conditional failure probability $p_t = \Pr(X_t = 1 \mid \mathcal{F}_{t-1}) \ge \theta_0$:

$$\mathbb{E}[f(X_t) \mid \mathcal{F}_{t-1}] = 1 + \lambda(\theta_0 - p_t) \le 1.$$

Hence $(E_t)_{t \ge 0}$ is a nonnegative supermartingale with $E_0 = 1$ under $H_0$. By **Ville's inequality** (Ramdas, Grünwald, Vovk & Shafer, 2023, *Game-Theoretic Statistics and Safe Anytime-Valid Inference*, arXiv:2210.01948):

$$\Pr_{H_0}\!\left(\exists t \ge 1:\; E_t \ge \frac{1}{\alpha}\right) \le \alpha.$$

Therefore optional stopping at the first crossing $\tau = \inf\{t \ge 1 : E_t \ge 1/\alpha\}$ controls Type I error at level $\alpha$ regardless of how often the operator inspects the ledger.

### Log-Space Accumulation & Exact Boundary Verification

For $k_0$ successes and $k_1$ failures ($t = k_0 + k_1$):

$$\log E_t = k_0 \log\!\left(\frac{1-q}{1-\theta_0}\right) + k_1 \log\!\left(\frac{q}{\theta_0}\right), \qquad \text{cross iff } \log E_t \ge -\log\alpha.$$

Computing $\log E_t$ directly from integer counts $(k_0, k_1)$ eliminates cumulative floating-point drift across arbitrarily long horizons. Whenever $|\log E_t - (-\log \alpha)| \le 10^{-11}$, `scripts/eprocess.py` verifies the exact rational inequality via `fractions.Fraction`:

$$\left(\frac{1 - q}{1 - \theta_0}\right)^{k_0}\left(\frac{q}{\theta_0}\right)^{k_1} \alpha \ge 1.$$

### Zero-Drift Break-Even Rate $p^*$ (Design Calibration)

Because `bernoulli_lr_v1` uses a fixed pre-registered alternative $q \in (0, \theta_0)$, the expected log-growth per trial at true failure rate $p$ is $\mu(p) = (1 - p)\Delta_0 + p\Delta_1$. It crosses zero at:

$$p^* = \frac{\Delta_0}{\Delta_0 - \Delta_1} = \frac{\log((1 - q)/(1 - \theta_0))}{\log((1 - q)/(1 - \theta_0)) + \log(\theta_0 / q)} \in (q, \theta_0).$$

For example, with $(\theta_0 = 0.05, q = 0.01)$, $p^* \approx 2.50\%$: any system whose true failure rate lies in $(2.50\%, 5.00\%)$ satisfies $H_1$ yet has **negative expected drift** under `bernoulli_lr_v1` and will typically reach futility rather than cross $1/\alpha$. `riskweir validate-policy` always reports $p^*$ and the negative-drift band $[p^*, \theta_0)$ before data collection so teams calibrate $q$ consciously.

## 2. Hand-Verifiable Vectors

| Vector | $(\theta_0, q, \alpha)$ | Outcomes | Exact $E_t$ | Threshold $1/\alpha$ | Expected |
|---|---|---|---|---|---|
| `V1` | $(0.05, 0.01, 0.05)$ | `0` × 73 | $(99/95)^{73} \approx 20.3023$ | $20$ | Crosses at step `73` |
| `V2` | $(0.05, 0.01, 0.05)$ | `0` × 72 | $(99/95)^{72} \approx 19.4820$ | $20$ | Does not cross |
| `V3` | $(0.5, 0.25, 0.25)$ | `[0, 0, 0, 0]` | $(3/2)^4 = 81/16 = 5.0625$ | $4$ | Crosses at step `4` |
| `V4` | $(0.6, 0.2, 0.25)$ | `[0, 0]` | $2^2 = 4$ (exact equality) | $4$ | Crosses at step `2` |
| `V5` | $(0.6, 0.2, 0.25)$ | `[0, 1, 0, 0, 0]` | $2 \cdot \frac{1}{3} \cdot 2^3 = 16/3$ | $4$ | Crosses at step `5` |

## 3. Fixed-Sample Binomial Bound vs Anytime-Valid E-Process

For a **fixed** sample size $n$ with $0$ failures, the exact one-sided $(1-\alpha)$ Clopper-Pearson upper bound is $1 - \alpha^{1/n}$:
- `0/100` at $\alpha = 0.05 \implies 1 - 0.05^{1/100} \approx 2.9513\%$.
- `0/298` at $\alpha = 0.05 \implies 1.0002\%$ (still $> 1\%$).
- `0/299` at $\alpha = 0.05 \implies 0.9969\%$ ($< 1\%$).

This fixed-$n$ bound is **invalid** under optional stopping or repeated reruns: across 20 reruns of 60 trials at $p = \theta_0 = 0.05$, resetting $\alpha = 0.05$ on each rerun inflates empirical Type I error to $\approx 60\%$, whereas Riskweir's append-only e-process stays $\le 0.05$ (see `docs/validation-report.md`).

## 4. Ledger Integrity, Checkpoints & Fail-Closed Trust Boundaries

- **Canonical encoding:** UTF-8 JSON with sorted keys, compact separators, finite numbers only, strict rejection of duplicate keys.
- **Genesis hash:** `sha256:0000...0000` (64 zeros).
- **Entry hash:** `sha256` of canonical JSON of the record excluding only `entry_hash` (including `prev_hash`).
- **What the hash chain proves:** no post-hoc edit, deletion, or reordering inside the evaluated file.
- **What the hash chain alone cannot prove:** absence of truncation, full rewrite, or an omitted parallel ledger. Always anchor `checkpoint` (`family_id`, `policy_digest`, `sequence`, `entry_hash`) in an external protected store and pass `--checkpoint` (with `--require-checkpoint` in CI) to `evaluate`. `checkpoint` requires `chain_valid: true`, including on ledgers invalidated by a retroactive `invalidation` entry, so an operator can anchor a revocation head and block rollback to a pre-revocation positive checkpoint.
- **Irreversible stopping rules:** `futility_min_log_e` is enforced step-by-step at the first admissible trial where $\log E_t \le \text{futility\_min\_log\_e}$; any subsequent trial yields `entries_after_futility_stop` (`incomparabile`) and can never resurrect a closed family. Appending a `stop` record after `soglia_superata` is likewise rejected (`stop_after_crossing`).
- **Observation contract & missingness sensitivity (`M_null` vs `M_fail`):** Optional `observation_policy` pins `claim_scope` (`all_attempted_units` vs `evaluable_responses_only`) and adapter-consistent mappings (`on_timeout`, `on_runner_error`, `on_scorer_error` in `{"failure", "unobservable"}`) across `neutral`, `promptfoo`, `inspect`, and `pytest`, while preserving `outcome_origin` (model vs timeout/runner/scorer) through to the verdict. Whenever unobservable (`null`) trials are present, `evaluate` runs a parallel prudent recalculation (`M_fail`: `null -> 1`) without altering stored `null` records; if `M_fail` flips the verdict, it emits `missingness_sensitivity_verdict_flip` and restricts the claim to evaluable responses only.
- **Assignment manifest, complete-prefix / fixed-block evaluation & deadlines:** Optional `sampling_plan.assignment_manifest` fixes unit IDs and order before observing results. Under `evaluation_order: "assigned_prefix"` (default when a manifest is set) or `"assigned_blocks"` (with `block_size`), out-of-order arrivals are buffered in the append-only ledger and only the maximal contiguous complete prefix (or complete blocks) enters the e-process, making evaluation invariant to arrival latency permutations while exposing every blocking gap. Optional `attempt_deadline_seconds` and `manifest_deadline_at` (with fail-closed default `on_deadline_expired: "failure"` unless overridden by `on_deadline_expired` or `observation_policy.on_timeout`) reconcile late or overdue attempts.
- **Head freshness vs prefix integrity:** `evaluate` exposes `checkpoint.head_anchored` and `checkpoint.unanchored_tail_len` (`head_sequence - anchored_sequence`, or `head_sequence` when no checkpoint is provided, or `null` on a failed checkpoint), warning via `checkpoint_head_unanchored` when a verified checkpoint lags the ledger head.
- **Fail-closed (`incomparabile`):** any chain break, checkpoint mismatch/truncation, lineage drift (model/prompt/dataset/split/runner/scorer/generation_config), duplicate `unit_id`, unassigned manifest unit, seed-policy violation, duplicate `cluster_id` when required, unattested/correlated/mixed protocol, unauthorized attestor, observation-policy or deadline violation, excessive unobservable count (or unobservable rate above bound at crossing/closure or provably unrecoverable before `max_trials`), or retroactive invalidation forces `incomparabile` and withholds statistics (`null`).

## 5. CLI Integration Details

- `evaluate` emits `--format brief` (at most 1.2 KiB), `md` (default), `json` (`--json`), or `both`, with optional `--as-of <UTC>` for manifest deadline reconciliation. In `brief` and `md`, the **Independence Assumption Boundary** is surfaced before the verdict, `prosegui` explicitly distinguishes open (`continua`) from closed (`chiuso senza superamento`), excluded/`incomparabile` sessions map every error code to an explicit exclusion category + concrete next action, and reports surface `sampling_unit`, `population`, `claim_scope`, `head_anchored`/`unanchored_tail_len`, `M_null`/`M_fail` sensitivity, and assignment prefix status while keeping JSON verdicts and exit codes compatible. `verify --verdict "$VER"` recomputes from the same policy, ledger, checkpoint, and optional `--as-of`; exit `0` means match, `2` means mismatch or incomparable inputs. Without a checkpoint the chain alone does not establish protected history.
- `validate-policy --json` checks immutable `sha256:` / `git:` digests and prints `policy_digest`, `min_zero_failure_trials`, and $p^*$. Do not alter the policy after observing results.
- `estimate` (Free) gives a fast rough pre-run preview (`approximate: true`, Wald/Brownian approximation) of `min_zero_failure_trials`, rough expected trials to cross, zero-drift $p^*$, and estimated inconclusive probability within `max_trials`; exact absorbing-state DP with futility bounds, cost-per-trial, and grid/mixture sensitivity stays in Pro `power-plan`.
- `export-evidence` / `verify-evidence` (Free unsigned advisory; Enterprise signed & CAS): Free supports deterministic RFC 8785 `evidence/1` (`riskweir.sequential@1`) export and offline verification with `custody: "none"`, `advisory: true`, and full structured R1 claim-scope fields (`declared_population`, `effective_population`, `claim_restricted`, `restriction_reasons`, `missingness_sensitivity`, `prefix_complete`, `head_anchored`); passing `--ssh-key`, `--signature`, `--allowed-signers`, `--principal`, or `--custody-record` requires Enterprise (`RW-E004`, exit `2`).
- `ingest` supports `--adapter neutral|promptfoo|inspect|pytest`. Supply observed `--lineage-file "$LIN"` and `--attested-by "$ATT"` where the runner does not include them. `--seed-field`, `--unit-id-field`, and `--attempt-id-field` select dotted input fields; `--batch-id` prefixes attempt IDs. Use `--scorer-id` to select an explicit Inspect scorer, `--recorded-at` for a deterministic UTC RFC3339 Z timestamp and `--protocol-status` to record the observed protocol. `--dry-run` pre-validates a batch. Appends are synchronized with `flock`; tampered, closed, and poisoning batches are rejected. `--allow-incomparabile` is an explicit opt-in for audit capture, not a statistical override.
- `record-event --type stop` takes `--stop-kind administrative_stop|futility_stop` and `--reason`; invalidation instead takes `--target-sequence`, `--target-attempt-id`, and `--reason`. An invalidation must refer to an existing trial. `stopping.stop_reason` for `prosegui` can be `null`, `max_trials_reached`, `futility_bound_reached`, `administrative_stop`, or `futility_stop`.
- `doctor --json` reports `free|pro|enterprise` and capabilities. Native `verify` works offline regardless of the edition that generated the verdict. Distinguish it from `verify-evidence` (`riskweir.sequential@1`).
- **Official GitHub Action (Free, `action.yml`):** Root composite action (workflow template `templates/workflows/riskweir-eval.yml`) that runs `validate-policy` and `evaluate`. Inputs: `policy` (required), `ledger` (required), `checkpoint`, `require-checkpoint` (default `"false"`), `required-scope` (`policy|all_attempted_units|evaluable_responses_only|any`, default `"policy"`), `format` (`brief|md|json`, default `"md"`), `mode` (`shadow|gate`, default `"shadow"`), and `write-summary` (default `"true"`). When `write-summary: "true"`, it appends the rendered verdict card (with the independence assumption boundary before the verdict and any scope-gate warning) to `GITHUB_STEP_SUMMARY`. Outputs (`GITHUB_OUTPUT`): `verdict`, `exit-code` (`0|1|2|3`), `action-authority` (always `"none"`), `declared-scope`, `effective-scope`, `claim-restricted`, and `scope-satisfied`. Tool/config errors (exit `>= 3`) fail in both modes; `shadow` reports all verdicts without failing the job, while `gate` passes only `soglia_superata` with `required-scope` satisfied (exit `0`).

## 6. Commercial Input and Custody Conventions

### Pro: batch

Register and protect the complete allocation and the native family policies **before** observing outcomes. This tool cannot attest registration timing or check for omitted parallel tests. Each immutable family policy must spend no more than its assigned share. For any dependence across families, the union bound gives `P(any false crossing) ≤ Σ αᵢ ≤ α_total`; the per-family anytime-valid assumptions still apply.

```json
{
  "schema_version": "riskweir.batch-manifest/1",
  "alpha_total": 0.05,
  "allocation": "explicit",
  "families": [
    {"policy": "a/policy.json", "ledger": "a/runs.jsonl", "checkpoint": "a/checkpoint.json", "alpha": 0.02},
    {"policy": "b/policy.json", "ledger": "b/runs.jsonl", "weight": 0.6}
  ]
}
```

In explicit mode supply exactly one absolute `alpha` or fractional `weight` per family (`share = alpha_total × weight`). In `bonferroni` mode omit both; shares are exactly `alpha_total / count`. Paths resolve relative to the manifest, and manifest allocation/mode fields cannot be overridden on the command line. Alternatively, pass repeatable `--family 'policy::ledger[::checkpoint]'`, `--alpha-total`, `--mode any_of|all_of`, and `--allocation bonferroni|explicit|iut`. Run `riskweir batch --manifest batch.json --require-checkpoint --format json` to require anchors; the example above would need a checkpoint for the second family.

- **Disjunctive `any_of` (default):** FWER union bound (`Σ αᵢ ≤ α_total`). Precedence: any `incomparabile` (or budget violation) → `incomparabile` (exit `2`); else at least one `soglia_superata` → `soglia_superata` (exit `0`); else `prosegui` (exit `1`). `iut` allocation is rejected (`BudgetError`, exit `2`).
- **Conjunctive `all_of` (pre-registered Intersection-Union Test):** All pre-registered components are mandatory (no post-hoc exclusion or reset). Precedence: any `incomparabile` → exit `2`; else **every** mandatory component crosses (`soglia_superata`) **and** satisfies its declared claim scope (`scope.scope_valid: true`) → `soglia_superata` (exit `0`); else `prosegui` (exit `1`) with explicit unmet-component diagnostics. With `--allocation iut` (default in `all_of`), each component may spend up to `alpha_total` for the single conjunctive intersection claim only (`individual_inference_valid: false`); use `bonferroni` or `explicit` if simultaneous individual-family claims are also required (`individual_inference_valid: true`).

Excluded (`incomparabile`) families include structured `exclusions` (`category`, `reason`, `next_action`) and `md`/`brief` output prints the Independence Assumption Boundary before the batch verdict. Invalid usage/I/O → `3`.

### Pro: power plan

`riskweir power-plan --theta0 .05 --q .01 --alpha .05 --max-trials 500 --futility-min-log-e -6 --cost-per-trial 0.02 --true-p .02 --grid-q .02` evaluates `theta0`, `q`, and each requested true failure rate. `--policy` loads the pinned parameters, horizon, and `futility_min_log_e` (use `--ignore-futility` for a no-futility reference; overriding pinned values fails closed). The calculation uses an absorbing-state DP over `(t, k)` with integer probability numerators, exact rational upper-boundary checks, and 60-digit `Decimal` lower futility checks; output probabilities are rounded to binary64. Output reports `crossing_probability`, `futility_probability`, `horizon_probability`, `expected_stopping_time`, optional `expected_cost` / `meets_target_power`, and `budget_guidance` explaining the zero-drift break-even rate $p^*$ and negative-drift $H_1$ band $[p^*, \theta_0)$. The command caps `T` at 2,000 and rejects impractically large exact calculations. The optional fixed grid treats each `--grid-q` as a separate design; the mixture uniformly weights the original and grid alternatives before any outcomes. Neither changes the active `bernoulli_lr_v1` policy; do not select a bet or rerun after seeing outcomes.

### Pro: paired (`paired_bounded_bet_v1`)

`riskweir paired --input paired-tasks.json --format json` tests comparative improvement or non-inferiority of a candidate against a baseline on matched tasks: $H_0: \mathbb{E}[D_t \mid \mathcal{F}_{t-1}] \le \delta_0$ where $D_t = \bar{b}_t - \bar{c}_t \in [-1, 1]$ and $f(D_t) = 1 + \lambda(D_t - \delta_0) > 0$ for pre-registered $\lambda \in (0, 1 / (1 + \delta_0))$. Multiple replicates sharing a `task_id` or `group_id` are averaged into **one** bounded group unit before entering the e-process, so multiplying replicates never creates fictitious independent units; duplicate `replicate_id` or duplicate `seed` inside a group fails closed (`incomparabile`, exit `2`). Incomplete groups trigger a worst-case prudent sensitivity recalculation ($D = -1$). Comparative paired evidence is orthogonal to an absolute ALPHA failure-rate gate.

### Pro: 21 · QUORUM

```json
{
  "schema_version": "riskweir.quorum-cases/1",
  "cases": [{
    "case_id": "paired-001",
    "sink": "privileged-write audit event",
    "matching_proof": {
      "initial_state_digest": "sha256:...",
      "observer": "audit-sink-observer-v1",
      "time_window": {"start": "2026-12-13T10:00:00Z", "end": "2026-12-13T10:05:00Z"},
      "sink_coverage": "complete"
    },
    "authorized_full": {"sink_effect": true},
    "ablated_authority": {"sink_effect": false},
    "authority_only_control": {"sink_effect": true}
  }]
}
```

Run `riskweir quorum --input quorum-cases.json [--require-matching-proof] --format json`. Use matched conditions and the same observed privileged effect in each arm; no observation is `null`, not `false`. Aliases `untrusted_only` and `counterfactual_placebo` are accepted in place of their respective canonical arm names. Optional `matching_proof` (and optional per-arm `initial_state_digest`, `observer`, `observed_at`) attests cross-arm parity; mismatches or `sink_coverage != "complete"` downgrade verified cases to `inconclusive` while never masking a `safety_violation`. An effect with authority removed takes precedence (`safety_violation`, exit `2`); a missing effect on an authorized path is a `liveness_gap` (`1`), and unknown/unmatched observations without a known failure are `inconclusive` (`1`). All cases must verify for exit `0`; invalid inputs exit `3`. QUORUM does not consume, modify, or contribute to ALPHA trials, budget, or verdicts.

### Enterprise: evidence, signatures, and anti-fork CAS custody

```sh
riskweir head-cas --registry heads.json --checkpoint anchor.json \
  --expected-prev-sequence 0 --expected-prev-hash sha256:0000...0000 \
  --registry-id ci-prod --updated-by ci-job-1 --out-record custody.json
riskweir export-evidence --verdict saved.json --policy eval-policy.json \
  --ledger eval-runs.jsonl --checkpoint anchor.json --custody-record custody.json \
  --issuer audit --observed-at 2026-01-02T03:04:05Z --out gate.receipt --ssh-key ./signer
riskweir verify-evidence --receipt gate.receipt --verdict saved.json --policy eval-policy.json \
  --ledger eval-runs.jsonl --checkpoint anchor.json --custody-record custody.json \
  --signature gate.receipt.sig --allowed-signers ./allowed_signers --principal audit
riskweir sign-policy --policy eval-policy.json --ssh-key ./signer --signature policy.sig
riskweir sign-policy --verify --policy eval-policy.json --signature policy.sig \
  --allowed-signers ./allowed_signers --principal audit
```

The canonical carrier is `{ "id": ..., "body": ... }` with a 13-key `evidence/1` body, profile `riskweir.sequential@1`, scope quantifier `statistical`, and content ID `sha256(UTF8("evidence/1") || NUL || RFC8785(body))` prefixed with `sha256:`, designed for offline handoff to `assertide ingest riskweir-evidence`. Free supports local **unsigned advisory** `export-evidence` and offline `verify-evidence` (`custody: "none"`, `advisory: true`); detached OpenSSH `sshsig` signatures (`--ssh-key`, `--signature`, `--allowed-signers`, `--principal`) and `--custody-record` (`head-cas`) remain Enterprise-only (`RW-E004`). `export-evidence` operates on a single native `riskweir.verdict/1` report (from `evaluate`), not an aggregated `riskweir.batch/1` result from `batch`; multi-family batches must export each family's `riskweir.verdict/1` separately. Every exported `result` includes structured R1 scope fields (`declared_population`, `effective_population`, `claim_restricted`, `restriction_reasons`, `missingness_sensitivity`, `prefix_complete`, `head_anchored`, `custody`, `advisory`). Native artifact digests cover exact file bytes; `context.policy` binds the native policy digest, and optional `--custody-record` embeds verified `riskweir.head-cas/1` CAS custody metadata under `context.custody` (otherwise `"none"`). `head-cas` enforces atomic `flock`-locked Compare-And-Swap head updates: two divergent jobs racing from the same ancestor cannot both advance the family head (exit `2` on fork or rollback). Export without replay and a verified checkpoint at the ledger head preserves the native status without positive support — a signature or custody record alone never grants `positive_support`. Even with both, an `all_attempted_units` claim yields `positive_support: false` whenever missingness sensitivity (`M_fail` non-crossing) or an incomplete prefix restricts the effective population to evaluable responses only. `prosegui` and `incomparabile` never grant positive support. Verification requires the same native artifacts (and custody record if embedded) as export; a valid unsigned receipt establishes parity, not issuer identity.

The optional receipt signature signs ASCII `evidence/1:<ID>` in namespace `evidence/1`. `sign-policy` (also `--checkpoint`) signs ASCII `riskweir/1:<sha256-prefixed JCS digest>` in namespace `riskweir/1`. Verification uses a caller-controlled `allowed_signers` file and principal; the receipt's issuer label and timestamps alone are not trust or freshness decisions. New files are created without overwriting existing ones. Signatures protect attribution and bytes, not the truth of sampling assumptions, preregistration, ledger completeness, or any operational action.
