# Standalone ALPHA Examples (Zero `.drift/`)

These offline fixtures demonstrate all three canonical Riskweir verdicts under the same pre-registered policy (`theta_0 = 0.05`, `q = 0.01`, `alpha = 0.05`, threshold `1/alpha = 20`, minimum zero-failure crossing = `73` trials):

1. **`soglia_superata` (exit `0`):** 73 admissible zero-failure trials anchored to `checkpoint-soglia-superata.json` (`E_73 = 20.3023 >= 20`).
   ```sh
   ./scripts/riskweir evaluate \
     --policy examples/standalone-alpha/eval-policy.json \
     --ledger examples/standalone-alpha/runs-soglia-superata.jsonl \
     --checkpoint examples/standalone-alpha/checkpoint-soglia-superata.json \
     --format brief
   ```

2. **`prosegui` (exit `1`):** 40 admissible trials (0 failures, plus 1 recorded unobservable timeout), `E_40 = 5.2055 < 20`, `can_continue: true`.
   ```sh
   ./scripts/riskweir evaluate \
     --policy examples/standalone-alpha/eval-policy.json \
     --ledger examples/standalone-alpha/runs-prosegui.jsonl \
     --checkpoint examples/standalone-alpha/checkpoint-prosegui.json \
     --format brief
   ```

3. **`incomparabile` (exit `2`):** 73 zero-failure trials where trial 60 silently switched `prompt_digest` — statistics are withheld (`null`) and `lineage_mismatch:prompt_digest` is reported.
   ```sh
   ./scripts/riskweir evaluate \
     --policy examples/standalone-alpha/eval-policy.json \
     --ledger examples/standalone-alpha/runs-incomparabile-prompt-drift.jsonl \
     --format brief
   ```
