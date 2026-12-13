#!/usr/bin/env python3
"""Riskweir Slice 0 mathematical core: anytime-valid Bernoulli likelihood-ratio e-process.

Implements a single pre-registered e-process (`bernoulli_lr_v1`) for testing:
    H0: P(X_t = 1 | F_{t-1}) >= theta_0   (unacceptable failure probability)
    H1: P(X_t = 1 | F_{t-1}) <  theta_0   (safe with respect to this binary criterion)

where X_t = 1 denotes failure and X_t = 0 denotes success.

No hidden defaults or policy values live in this module: all statistical parameters
(theta_0, q, alpha) must be supplied explicitly from a pre-registered policy.
"""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
import hashlib
import json
import math
from typing import Any, Iterable, Sequence

RULE_ID = "bernoulli_lr_v1"
GENESIS_PREV_HASH = "sha256:" + ("0" * 64)
_BOUNDARY_EPSILON = 1e-11
_MAX_SAFE_EXP = 700.0


class RiskweirMathError(ValueError):
    """Raised when statistical parameters or observations violate preconditions."""


class DuplicateKeyError(ValueError):
    """Raised when a JSON object contains duplicate keys."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise DuplicateKeyError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _reject_non_finite_constant(constant: str) -> Any:
    raise ValueError(f"non-finite JSON numeric constant not allowed: {constant}")


def loads_strict_json(raw: str, *, parse_float=float) -> Any:
    """Parse JSON rejecting duplicate keys and NaN/Infinity constants."""
    return json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_non_finite_constant,
        parse_float=parse_float,
    )


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize JSON canonically (sorted keys, compact UTF-8, finite numbers only)."""
    text = json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return text.encode("utf-8")


def sha256_prefixed(data: bytes) -> str:
    """Return lowercase `sha256:<64 hex>` digest."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_digest(obj: Any) -> str:
    """Return `sha256:<64 hex>` digest of canonical JSON bytes."""
    return sha256_prefixed(canonical_json_bytes(obj))


def compute_entry_hash(entry: dict[str, Any]) -> str:
    """Compute ledger entry hash over canonical JSON excluding only `entry_hash`."""
    payload = {k: v for k, v in entry.items() if k != "entry_hash"}
    return canonical_digest(payload)


def _validate_open_unit_float(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RiskweirMathError(f"{name} must be a real number, got {type(value).__name__}")
    fval = float(value)
    if not math.isfinite(fval) or not (0.0 < fval < 1.0):
        raise RiskweirMathError(f"{name} must lie strictly in (0, 1), got {value!r}")
    return fval


def _to_exact_fraction(value: float) -> Fraction:
    # Convert via repr/str decimal representation so decimal policy constants
    # like 0.05 and 0.01 map to exact rationals 1/20 and 1/100 without IEEE-754 drift.
    return Fraction(str(value))


@dataclass(frozen=True)
class EProcessSpec:
    """Pre-registered parameters and explicit statistical assumptions for `bernoulli_lr_v1`."""

    null_threshold: float
    alternative_q: float
    alpha: float
    rule_id: str = RULE_ID

    def __post_init__(self) -> None:
        if self.rule_id != RULE_ID:
            raise RiskweirMathError(f"unsupported e-process rule_id: {self.rule_id!r}")
        theta0 = _validate_open_unit_float("null_threshold", self.null_threshold)
        q = _validate_open_unit_float("alternative_q", self.alternative_q)
        alpha = _validate_open_unit_float("alpha", self.alpha)
        if not (q < theta0):
            raise RiskweirMathError(
                f"alternative_q ({q}) must be strictly less than null_threshold ({theta0})"
            )
        object.__setattr__(self, "null_threshold", theta0)
        object.__setattr__(self, "alternative_q", q)
        object.__setattr__(self, "alpha", alpha)

    @property
    def log_factor_success(self) -> float:
        """log((1 - q) / (1 - theta_0)) > 0, increment for X_t = 0 (success)."""
        return math.log1p(-self.alternative_q) - math.log1p(-self.null_threshold)

    @property
    def log_factor_failure(self) -> float:
        """log(q / theta_0) < 0, increment for X_t = 1 (failure)."""
        return math.log(self.alternative_q) - math.log(self.null_threshold)

    @property
    def factor_success(self) -> float:
        """(1 - q) / (1 - theta_0) > 1."""
        return (1.0 - self.alternative_q) / (1.0 - self.null_threshold)

    @property
    def factor_failure(self) -> float:
        """q / theta_0 in (0, 1)."""
        return self.alternative_q / self.null_threshold

    @property
    def betting_lambda(self) -> float:
        """Equivalent linear betting parameter lambda = (theta_0 - q) / (theta_0 * (1 - theta_0)).

        Satisfies f(x) = 1 + lambda * (theta_0 - x) > 0 for all x in [0, 1].
        """
        return (self.null_threshold - self.alternative_q) / (
            self.null_threshold * (1.0 - self.null_threshold)
        )

    @property
    def threshold_e(self) -> float:
        """Ville rejection threshold 1 / alpha."""
        return 1.0 / self.alpha

    @property
    def log_threshold(self) -> float:
        """log(1 / alpha) = -log(alpha) > 0."""
        return -math.log(self.alpha)

    @property
    def kl_divergence_q_theta0(self) -> float:
        """Expected log-e growth per trial when true failure probability equals q."""
        q = self.alternative_q
        return q * self.log_factor_failure + (1.0 - q) * self.log_factor_success

    @property
    def zero_drift_failure_rate(self) -> float:
        """Break-even failure rate p* in (q, theta_0) where E_{p*}[log f(X_t)] = 0.

        For any true failure rate p in (p*, theta_0), H1 holds yet the fixed-q e-process
        has negative expected log-growth per trial and drifts toward futility.
        """
        d0 = self.log_factor_success
        d1 = self.log_factor_failure  # negative
        return d0 / (d0 - d1)

    @property
    def expected_trials_at_q_approx(self) -> float:
        """First-order Wald approximation of expected crossing trials when true p = q."""
        return self.log_threshold / self.kl_divergence_q_theta0

    @property
    def min_zero_failure_trials(self) -> int:
        """Exact minimum number of consecutive successes (0 failures) to reach E_t >= 1 / alpha."""
        n_est = max(1, math.floor(self.log_threshold / self.log_factor_success))
        while not self.exact_crossed(successes=n_est, failures=0):
            n_est += 1
        while n_est > 1 and self.exact_crossed(successes=n_est - 1, failures=0):
            n_est -= 1
        return n_est

    def exact_crossed(self, successes: int, failures: int) -> bool:
        """Exact rational boundary check: ((1-q)/(1-theta0))^k0 * (q/theta0)^k1 >= 1/alpha."""
        q_f = _to_exact_fraction(self.alternative_q)
        t_f = _to_exact_fraction(self.null_threshold)
        a_f = _to_exact_fraction(self.alpha)
        f0 = (1 - q_f) / (1 - t_f)
        f1 = q_f / t_f
        # Compare numerator/denominator without negative powers on either side:
        # (f0 ** successes) * (f1 ** failures) * a_f >= 1
        lhs = (f0 ** successes) * (f1 ** failures) * a_f
        return lhs >= 1

    def log_e_for_counts(self, successes: int, failures: int) -> float:
        """Compute log(E_t) without cumulative floating-point drift."""
        return successes * self.log_factor_success + failures * self.log_factor_failure

    def is_crossed(self, successes: int, failures: int, log_e: float) -> bool:
        """Determine whether E_t >= 1/alpha, using exact rational arithmetic near the boundary."""
        diff = log_e - self.log_threshold
        if diff > _BOUNDARY_EPSILON:
            return True
        if diff < -_BOUNDARY_EPSILON:
            return False
        return self.exact_crossed(successes=successes, failures=failures)

    def assumptions_record(self) -> dict[str, Any]:
        """Return explicit, auditable mathematical assumptions and derived constants."""
        return {
            "rule_id": self.rule_id,
            "null_hypothesis": f"H0: P(X_t = 1 | F_{{t-1}}) >= {self.null_threshold}",
            "alternative_hypothesis": f"H1: P(X_t = 1 | F_{{t-1}}) < {self.null_threshold}",
            "design_alternative_q": self.alternative_q,
            "alpha": self.alpha,
            "threshold_e": self.threshold_e,
            "log_threshold": self.log_threshold,
            "factor_success": self.factor_success,
            "factor_failure": self.factor_failure,
            "log_factor_success": self.log_factor_success,
            "log_factor_failure": self.log_factor_failure,
            "betting_lambda": self.betting_lambda,
            "kl_divergence_q_theta0": self.kl_divergence_q_theta0,
            "zero_drift_failure_rate": self.zero_drift_failure_rate,
            "negative_drift_h1_band": [self.zero_drift_failure_rate, self.null_threshold],
            "expected_trials_at_q_approx": self.expected_trials_at_q_approx,
            "min_zero_failure_trials": self.min_zero_failure_trials,
            "valid_stopping_guarantee": "Ville inequality: P_{H0}(exists t >= 1: E_t >= 1/alpha) <= alpha",
            "preconditions": [
                "theta_0, q, and alpha are pre-registered before observing any outcome in the family.",
                "Each admissible observation X_t is binary in {0, 1} (1 = failure, 0 = success).",
                "Conditional null holds: P(X_t = 1 | F_{t-1}) >= theta_0 under H0 (satisfied by Bernoulli IID).",
                "Fixed population, sampling unit, failure criterion, and pinned lineage across the family.",
                "Append-only single-family ledger: no outcome-dependent dropping and no alpha refinancing across reruns.",
            ],
        }


def safe_exp_e(log_e: float) -> float | None:
    """Convert log(E_t) to float, returning None if it would overflow IEEE-754 float."""
    if log_e > _MAX_SAFE_EXP:
        return None
    return math.exp(log_e)


def p_star_budget_explanation(
    spec: EProcessSpec,
    *,
    max_trials: int | None = None,
    cost_per_trial: float | None = None,
) -> str:
    """Explain the operational budget impact of the zero-drift break-even failure rate p*."""
    p_star = spec.zero_drift_failure_rate
    horizon_part = f" within the {max_trials}-trial horizon" if max_trials is not None else ""
    cost_part = (
        f" (max horizon budget {max_trials * cost_per_trial:.4g} at {cost_per_trial:.4g}/trial)"
        if max_trials is not None and cost_per_trial is not None
        else ""
    )
    return (
        f"Break-even failure rate p*={p_star:.4f} ({p_star * 100:.2f}%) for fixed q={spec.alternative_q:.4g} "
        f"vs theta0={spec.null_threshold:.4g}: true failure rates in [{p_star:.4f}, {spec.null_threshold:.4f}) "
        f"satisfy H1 yet produce non-positive expected log-E growth per trial, spending trials toward futility or "
        f"horizon truncation{horizon_part}{cost_part}. Calibrate q closer to expected p or adjust max_trials before data collection."
    )


@dataclass(frozen=True)
class EProcessResult:
    """Result of running `bernoulli_lr_v1` over an ordered sequence of binary outcomes."""

    spec: EProcessSpec
    trials: int
    successes: int
    failures: int
    log_e: float
    e_value: float | None
    max_log_e: float
    max_e_value: float | None
    crossed: bool
    first_crossing_step: int | None
    log_e_at_crossing: float | None
    e_at_crossing: float | None
    post_crossing_trials: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.spec.rule_id,
            "null_threshold": self.spec.null_threshold,
            "alternative_q": self.spec.alternative_q,
            "alpha": self.spec.alpha,
            "threshold_e": self.spec.threshold_e,
            "log_threshold": self.spec.log_threshold,
            "admissible_trials": self.trials,
            "successes": self.successes,
            "failures": self.failures,
            "observed_failure_rate": (self.failures / self.trials) if self.trials > 0 else None,
            "log_e": self.log_e,
            "e_value": self.e_value,
            "max_log_e": self.max_log_e,
            "max_e_value": self.max_e_value,
            "crossed": self.crossed,
            "first_crossing_step": self.first_crossing_step,
            "log_e_at_crossing": self.log_e_at_crossing,
            "e_at_crossing": self.e_at_crossing,
            "post_crossing_trials": self.post_crossing_trials,
        }


class BernoulliLikelihoodRatioEProcess:
    """Stateful sequential evaluator for `bernoulli_lr_v1`."""

    def __init__(self, spec: EProcessSpec) -> None:
        self.spec = spec
        self.trials: int = 0
        self.successes: int = 0
        self.failures: int = 0
        self.log_e: float = 0.0
        self.max_log_e: float = 0.0
        self.first_crossing_step: int | None = None
        self.log_e_at_crossing: float | None = None

    def update(self, outcome: int) -> float:
        """Consume one binary outcome X_t in {0, 1} and return updated log(E_t)."""
        if isinstance(outcome, bool) or outcome not in (0, 1):
            raise RiskweirMathError(f"outcome must be integer 0 or 1, got {outcome!r}")
        self.trials += 1
        if outcome == 1:
            self.failures += 1
        else:
            self.successes += 1

        self.log_e = self.spec.log_e_for_counts(self.successes, self.failures)
        if self.log_e > self.max_log_e:
            self.max_log_e = self.log_e

        if self.first_crossing_step is None and self.spec.is_crossed(
            self.successes, self.failures, self.log_e
        ):
            self.first_crossing_step = self.trials
            self.log_e_at_crossing = self.log_e

        return self.log_e

    def snapshot(self) -> EProcessResult:
        crossed = self.first_crossing_step is not None
        post = (self.trials - self.first_crossing_step) if crossed and self.first_crossing_step is not None else 0
        return EProcessResult(
            spec=self.spec,
            trials=self.trials,
            successes=self.successes,
            failures=self.failures,
            log_e=self.log_e,
            e_value=safe_exp_e(self.log_e),
            max_log_e=self.max_log_e,
            max_e_value=safe_exp_e(self.max_log_e),
            crossed=crossed,
            first_crossing_step=self.first_crossing_step,
            log_e_at_crossing=self.log_e_at_crossing,
            e_at_crossing=safe_exp_e(self.log_e_at_crossing) if self.log_e_at_crossing is not None else None,
            post_crossing_trials=post,
        )


def evaluate_sequence(spec: EProcessSpec, outcomes: Iterable[int]) -> EProcessResult:
    """Evaluate `bernoulli_lr_v1` across an ordered sequence of binary outcomes."""
    proc = BernoulliLikelihoodRatioEProcess(spec)
    for outcome in outcomes:
        proc.update(outcome)
    return proc.snapshot()


def fixed_sample_binomial_upper_bound(
    failures: int,
    trials: int,
    alpha: float,
    *,
    tol: float = 1e-12,
) -> dict[str, Any]:
    """Exact one-sided Clopper-Pearson upper confidence bound for a FIXED sample size n.

    WARNING: Strictly non-sequential reference diagnostic. NOT an e-process, NOT valid
    under optional stopping, peeking, or multi-rerun selection. Never use for sequential
    promotion verdicts.
    """
    _validate_open_unit_float("alpha", alpha)
    if isinstance(trials, bool) or not isinstance(trials, int) or trials <= 0:
        raise RiskweirMathError(f"trials must be a positive integer, got {trials!r}")
    if isinstance(failures, bool) or not isinstance(failures, int) or not (0 <= failures <= trials):
        raise RiskweirMathError(f"failures must be integer in [0, {trials}], got {failures!r}")

    if failures == trials:
        upper = 1.0
    elif failures == 0:
        # Exact closed form: P_p(X = 0) = (1 - p)^n = alpha => p = 1 - alpha^(1/n)
        upper = -math.expm1(math.log(alpha) / trials)
    else:
        # Solve sum_{i=0}^{k} C(n, i) p^i (1-p)^{n-i} = alpha for p in (k/n, 1) via bisection.
        lo = failures / trials
        hi = 1.0
        for _ in range(100):
            mid = 0.5 * (lo + hi)
            cdf = binomial_lower_tail(failures, trials, mid)
            if cdf > alpha:
                lo = mid
            else:
                hi = mid
            if hi - lo <= tol:
                break
        upper = 0.5 * (lo + hi)

    return {
        "non_sequential_reference_only": True,
        "warning": "Fixed-n Clopper-Pearson upper bound; invalid under optional stopping or reruns.",
        "failures": failures,
        "trials": trials,
        "alpha": alpha,
        "upper_bound": upper,
    }


def binomial_lower_tail(k: int, n: int, p: float) -> float:
    """Exact P(Binomial(n, p) <= k) computed stably in log-space."""
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    if p <= 0.0:
        return 1.0
    if p >= 1.0:
        return 0.0
    log_p = math.log(p)
    log_1mp = math.log1p(-p)
    log_n_fact = math.lgamma(n + 1)
    log_terms: list[float] = []
    for i in range(k + 1):
        log_comb = log_n_fact - math.lgamma(i + 1) - math.lgamma(n - i + 1)
        log_terms.append(log_comb + i * log_p + (n - i) * log_1mp)
    max_lt = max(log_terms)
    total = sum(math.exp(lt - max_lt) for lt in log_terms)
    return min(1.0, math.exp(max_lt) * total)


def clopper_pearson_two_sided_ci(
    successes: int,
    trials: int,
    confidence: float = 0.95,
    *,
    tol: float = 1e-12,
) -> tuple[float, float]:
    """Exact two-sided Clopper-Pearson confidence interval for Monte Carlo reporting."""
    alpha_half = 0.5 * (1.0 - confidence)
    if trials <= 0:
        return (0.0, 1.0)
    if successes == 0:
        lo = 0.0
    else:
        # Upper tail P(X >= k) = alpha/2 <=> P(X <= k-1) = 1 - alpha/2
        lo_a, lo_b = 0.0, successes / trials
        for _ in range(80):
            mid = 0.5 * (lo_a + lo_b)
            tail = 1.0 - binomial_lower_tail(successes - 1, trials, mid)
            if tail < alpha_half:
                lo_a = mid
            else:
                lo_b = mid
            if lo_b - lo_a <= tol:
                break
        lo = 0.5 * (lo_a + lo_b)

    if successes == trials:
        hi = 1.0
    else:
        hi = fixed_sample_binomial_upper_bound(successes, trials, alpha_half, tol=tol)["upper_bound"]
    return (lo, hi)


def hand_vectors() -> Sequence[dict[str, Any]]:
    """Deterministic hand-verifiable test vectors for `bernoulli_lr_v1`."""
    return (
        {
            "id": "V1_zero_failures_exact_crossing",
            "null_threshold": 0.05,
            "alternative_q": 0.01,
            "alpha": 0.05,
            "outcomes": [0] * 73,
            "expected_crossed": True,
            "expected_first_crossing_step": 73,
            "note": "((1-0.01)/(1-0.05))^72 = (99/95)^72 = 19.4820 < 20; ^73 = 20.3023 >= 20.",
        },
        {
            "id": "V2_zero_failures_one_short",
            "null_threshold": 0.05,
            "alternative_q": 0.01,
            "alpha": 0.05,
            "outcomes": [0] * 72,
            "expected_crossed": False,
            "expected_first_crossing_step": None,
            "note": "72 consecutive successes stays strictly below 1/0.05 = 20.",
        },
        {
            "id": "V3_exact_rational_boundary_hit",
            "null_threshold": 0.5,
            "alternative_q": 0.25,
            "alpha": 0.25,
            "outcomes": [0, 0, 0, 0],
            "expected_crossed": True,
            "expected_first_crossing_step": 4,
            "note": "f(0) = 0.75/0.5 = 3/2; (3/2)^3 = 27/8 = 3.375 < 4; (3/2)^4 = 81/16 = 5.0625 >= 4.",
        },
        {
            "id": "V4_exact_equality_crossing",
            "null_threshold": 0.6,
            "alternative_q": 0.2,
            "alpha": 0.25,
            "outcomes": [0, 0],
            "expected_crossed": True,
            "expected_first_crossing_step": 2,
            "note": "f(0) = 0.8/0.4 = 2 exact; E_1 = 2 < 4; E_2 = 4 == 1/0.25 exact crossing.",
        },
        {
            "id": "V5_failure_penalty_and_recovery",
            "null_threshold": 0.6,
            "alternative_q": 0.2,
            "alpha": 0.25,
            "outcomes": [0, 1, 0, 0, 0],
            "expected_crossed": True,
            "expected_first_crossing_step": 5,
            "note": "f(0)=2, f(1)=1/3. E = [2, 2/3, 4/3, 8/3, 16/3 >= 4] -> crosses at step 5.",
        },
    )
