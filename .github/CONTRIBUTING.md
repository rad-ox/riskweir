# Contributing

- Keep the CLI standard-library-only on Python 3.11+. Use local, sanitized fixtures; never commit secrets or private evaluation data.
- Preserve the [`bernoulli_lr_v1` and Ville invariants](../references/method-and-invariants.md): pin the policy and α budget before collecting data, and do not reset α on a rerun in the same family. Include a check that distinguishes the intended behavior from a plausible regression.
- Preserve `owner_decision: null` and `action_authority: "none"`. Crossing the statistical threshold does not authorize promotion or deployment.
- Keep [`SKILL.md`](../SKILL.md) at or below 5,600 characters.

Run `make ci` with Python 3.11+ and GNU Make. No installation is required. In the source checkout, `make export-check` verifies the allowlisted Free export locally without publishing it.

Contributions to the public tree are licensed under the [MIT License](../LICENSE). Follow the [Code of Conduct](CODE_OF_CONDUCT.md), report vulnerabilities through the [private reporting process](SECURITY.md), and use the [issue tracker](https://github.com/rad-ox/riskweir/issues) for other issues.
