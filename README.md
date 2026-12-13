<p align="center">
  <img src="assets/banner.svg" alt="Riskweir — Sequential Statistical Gate for LLM &amp; Stochastic Evals" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/rad-ox/riskweir/actions/workflows/ci.yml"><img src="https://github.com/rad-ox/riskweir/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/open%20surface-MIT-59E1BE" alt="MIT Open Surface" /></a>
  <img src="https://img.shields.io/badge/python-3.11%2B%20stdlib%20only-38BDF8" alt="Python 3.11+ stdlib only" />
  <a href="EDITIONS.md"><img src="https://img.shields.io/badge/editions-Free%20%2F%20Pro%20%2F%20Enterprise-7DD3FC" alt="Editions" /></a>
  <img src="https://img.shields.io/badge/authority-read--only-F59E0B" alt="Read-only" />
</p>

> **The eval finally passed on rerun #14. Did quality improve, or did luck win?**  
> **Riskweir** tracks LLM and stochastic evaluations across reruns using an anytime-valid statistical gate, so you know when evidence genuinely crosses your threshold without leaking false passes through peeking or budget resets.  
> *Not a deterministic test runner or deploy approver — Riskweir delivers statistical verdicts only.*

<p align="center">
  <a href="#5-second-demo">5-Second Demo</a> ·
  <a href="#caught-in-the-act">Caught in the Act</a> ·
  <a href="#how-it-works">How It Works</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#editions">Editions</a> ·
  <a href="#local-verification">Verification</a> ·
  <a href="#explore-the-rad-ox-assurance-suite">Suite</a>
</p>

---

## 5-Second Demo

Run all three statistical outcomes offline with Python 3.11+ standard library only:

```sh
python3 -B scripts/riskweir_demo.py
```

Accepting the first clean run across 20 reruns of 60 trials raises the real false-pass risk from **5%** to **61.07%**. Riskweir keeps one cumulative budget across every rerun:

| Exit | Verdict | Evidence |
|---:|---|---|
| `0` | Threshold crossed (`soglia_superata`) | Step 73: `E_t = 20.30 >= 20`; no deploy approval |
| `1` | Continue / Closed without crossing (`prosegui`) | Step 40: `E_t = 5.21 < 20`; `brief`/`md` distinguish open (`continua`) vs closed (`chiuso senza superamento`) |
| `2` | Incomparable (`incomparabile`) | Prompt digest changed at trial 60; stats refused |

---

## Caught in the Act

| Shortcut | Why it misleads | What Riskweir does |
|---|---|---|
| Peeking at a fixed-sample `0/100` run | Fixed-sample bounds break once results decide when you stop. | Applies an anytime-valid e-process with threshold `1/α`. |
| Resetting α across 20 reruns | One decision gets 20 chances to pass by luck. | Enforces one `family_id`, one α budget, and one append-only ledger. |
| Changing the prompt or model silently | Trials are no longer comparable. | Checks observed digests against preregistered lineage. |
| Truncating the ledger | A truncated file can still have a valid hash chain. | Detects rollback against a protected external checkpoint. |
| Running correlated trials | Different seeds do not prove independence. | Rejects declared correlated/unattested protocols and policy-barred duplicates. |

---

## How It Works

<p align="center">
  <img src="assets/workflow.svg" alt="Riskweir 4-Stage Anytime-Valid Statistical Pipeline" width="100%" />
</p>

1. **Preregister once:** Lock your decision family, model/prompt digests, and α budget before collecting runs.
2. **Append trials:** Write each trial to a hash-chained ledger anchored by an external checkpoint.
3. **Evaluate anytime:** Check cumulative likelihood-ratio evidence (`bernoulli_lr_v1`) as trials arrive without invalidating Type I error bounds.
4. **Decide outside the tool:** Riskweir reports statistical verdicts (`owner_decision: null`); release decisions stay human-owned.

---

## Quick Start

Install the self-contained Agent Skill + Python 3.11+ stdlib CLI in one command:

```sh
npx skills add rad-ox/riskweir
```

Or run directly from a clone (`sh install.sh` / `make install` for local CLI links):

```sh
POL=examples/standalone-alpha/eval-policy.json
LED=examples/standalone-alpha/runs-soglia-superata.jsonl
CP=examples/standalone-alpha/checkpoint-soglia-superata.json
./scripts/riskweir validate-policy --policy "$POL" --json
./scripts/riskweir evaluate --policy "$POL" --ledger "$LED" \
  --checkpoint "$CP" --require-checkpoint --format brief
```

Keep checkpoints in protected storage outside the ledger. See [SKILL.md](skills/riskweir/SKILL.md), the [standalone examples](examples/standalone-alpha/README.md), and the [method &amp; invariants](references/method-and-invariants.md) for full CLI reference.

---

## Add to GitHub Actions (5 Lines)

Zero external dependencies — validates the policy, evaluates the ledger, and writes the verdict card to `$GITHUB_STEP_SUMMARY` ([workflow template](templates/workflows/riskweir-eval.yml)):

```yaml
- uses: rad-ox/riskweir@<release-sha>
  with:
    policy: evals/eval-policy.json
    ledger: evals/eval-runs.jsonl
    checkpoint: protected/checkpoint.json
    require-checkpoint: "true"
    mode: shadow       # switch to "gate" to require soglia_superata
```

---

## Editions &amp; Monte Carlo Validation

- **Editions ([EDITIONS.md](EDITIONS.md)):** **Free** (`sh install.sh` or `./scripts/riskweir`) provides core sequential evaluation; **Pro** adds family-wise `batch`, exact `power-plan`, and paired sink authority ablation (`quorum`); **Enterprise** adds signed offline `evidence/1` receipts. See [custody conventions](references/method-and-invariants.md#6-commercial-input-and-custody-conventions).
- **Validation ([report](docs/validation-report.md)):** Across 20,000 null-boundary simulations (`α = 0.05`), empirical Type I error was **4.69%** (95% CI: 4.40–4.99%). In 20-rerun peeking stress tests, false passes dropped from **59.91%** (α reset) and **23.68%** (fixed-sample peeking) to **4.47%**.

---

## Local Verification &amp; Limits

```sh
make ci
```

Runs secret checks, SVG/skill validation, the demo, installer checks, unit tests, examples, and simulations. Riskweir cannot prove trial independence or ledger completeness without an external checkpoint, and a threshold crossing applies strictly to the preregistered binary criterion.

---

## Explore the `rad-ox` Assurance Suite

Each tool works standalone with zero cross-dependencies:

<table>
  <tr>
    <td align="center" valign="top" width="16.6%"><a href="https://github.com/rad-ox/drift"><img src="https://raw.githubusercontent.com/rad-ox/drift/main/assets/icon.svg" width="36" height="36" alt="DRIFT" /><br /><strong>DRIFT</strong></a><br /><sub>Contract gate</sub></td>
    <td align="center" valign="top" width="16.6%"><a href="https://github.com/rad-ox/countergreen"><img src="https://raw.githubusercontent.com/rad-ox/countergreen/main/assets/icon.svg" width="36" height="36" alt="Countergreen" /><br /><strong>Countergreen</strong></a><br /><sub>Green-PR review</sub></td>
    <td align="center" valign="top" width="16.6%"><a href="https://github.com/rad-ox/assertide"><img src="https://raw.githubusercontent.com/rad-ox/assertide/main/assets/icon.svg" width="36" height="36" alt="Assertide" /><br /><strong>Assertide</strong></a><br /><sub>Claim checks</sub></td>
    <td align="center" valign="top" width="16.6%"><a href="https://github.com/rad-ox/keelpin"><img src="https://raw.githubusercontent.com/rad-ox/keelpin/main/assets/icon.svg" width="36" height="36" alt="Keelpin" /><br /><strong>Keelpin</strong></a><br /><sub>Upgrade locks</sub></td>
    <td align="center" valign="top" width="16.6%"><img src="assets/icon.svg" width="36" height="36" alt="Riskweir" /><br /><strong>Riskweir</strong><br /><sub><em>You are here</em></sub></td>
    <td align="center" valign="top" width="16.6%"><a href="https://github.com/rad-ox/tarebeam"><img src="https://raw.githubusercontent.com/rad-ox/tarebeam/main/assets/icon.svg" width="36" height="36" alt="Tarebeam" /><br /><strong>Tarebeam</strong></a><br /><sub>Skill evals</sub></td>
  </tr>
</table>

[MIT License](LICENSE) · [Free Edition terms](LICENSE-BINARY) · [Changelog](docs/CHANGELOG.md) · [Editions](EDITIONS.md) · [Security](.github/SECURITY.md) · [Contributing](.github/CONTRIBUTING.md) · [Code of Conduct](.github/CODE_OF_CONDUCT.md)
