# Security

`soglia_superata` means the preregistered statistical threshold was crossed under the stated assumptions. It is not a deploy mandate. Operational decisions stay outside Riskweir.

## Trust boundary

- Treat policies, ledgers, and checkpoints as untrusted input. Verify them against independently controlled records before relying on a verdict. A hash chain alone does not establish provenance or completeness.
- Keep checkpoints in protected storage outside the ledger. An attacker who can replace both the ledger and its checkpoint can defeat rollback detection.
- Do not infer trial independence from distinct seeds or accepted input alone. The operator is responsible for the sampling protocol and its attestations.

## Private reporting

Report concerns privately to `rad-ox@users.noreply.github.com`. Include the Riskweir version, affected boundary, impact, and a minimal sanitized reproduction. Do not send credentials, keys, or private artifacts; coordinate disclosure before publishing details.
