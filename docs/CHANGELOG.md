# Changelog

## v0.3.0 (2026-12-19)

- **R1 scope fix, Free advisory export & Pro `batch all_of`:** Fixed R1 evidence/Action scope boundaries, added Free local unsigned advisory `export-evidence` and rough `estimate` preview, and added Pro conjunctive `batch` `all_of` evaluation.
- **Policy-pinned `allowed_source_adapters` (`riskweir.policy/1`):** Added optional fail-closed `allowed_source_adapters` declaration in policy (preserving the default `neutral|promptfoo|inspect|pytest` set when omitted) so new runner adapters can be admitted via policy without patching engine code.
- **Modular core & routing hygiene:** Split `riskweir_core` into cohesive stdlib modules behind a compatibility facade, added exact 1200-trial theory notes and 6-tool selector, and tightened `SKILL.md` cross-exclusions and public export guards.

## v0.2.0 (2026-12-14)

- **Free statistical & operational hardening (P0):** Aligned pre-registered `observation_policy` and `claim_scope` across neutral, promptfoo, Inspect, and pytest adapters with `outcome_origin` preserved; added prudent missingness sensitivity recalculation (`M_null` vs `M_fail`) with explicit claim limitations; exposed readable closure labels (`chiuso senza superamento` vs `continua`) and sampling unit/population in `brief`/`md` reports; added `assignment_manifest` with out-of-order queue, `assigned_prefix`/`assigned_blocks` evaluation, and deadlines; exposed `head_anchored` and `unanchored_tail_len` in `evaluate`.
- **Pro planning, paired betting & QUORUM (P1):** Added futility-aware and cost-aware `power-plan` with `p*` budget guidance; added paired bounded-difference betting e-process (`paired_bounded_bet_v1`) with task/group replicate aggregation; added optional QUORUM `matching_proof` preserving `owner_decision: null` and ALPHA orthogonality.
- **Enterprise head custody (P1):** Added offline anti-fork CAS head custody registry (`head-cas`) and optional custody metadata in `riskweir.sequential@1`.
- **GitHub Action & isolated skill bundle:** Exposed root composite `action.yml` with `templates/workflows/riskweir-eval.yml` and isolated the public Agent Skill bundle under `skills/riskweir/` in `scripts/export_public.py`.

## v0.1.0 (2026-12-12) — ALPHA (Free, Pro, Enterprise)

- Slice 0: Bernoulli e-process `bernoulli_lr_v1`, hand-checkable test vectors, and Monte Carlo validation.
- Slice 1: preregistered policy, append-only ledger with checkpoints, ingest, and deterministic offline verification. No operational authority.
- Free CLI: lightweight startup for help and version, and `RW-E004` for restricted commands. Includes an offline demo, validated SVGs, and a checked MIT/Free export.
- Pro: pre-registered family budgets, exact finite-horizon power and stopping-time design, and `21 · QUORUM` paired sink observations orthogonal to `28 · ALPHA`.
- Enterprise: RFC 8785 `evidence/1` carriers for `riskweir.sequential@1`, offline replay and artifact verification, and detached OpenSSH policy, checkpoint, and evidence signatures.
- Independent exact-arithmetic audit of the Ville and family-wise bounds, with end-to-end commercial and isolated Free export coverage. A prospective shadow pilot remains open.
