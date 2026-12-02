"""Split Conformal Prediction Calibrated Layer-3 Router (`ConformalIntentRouter`).

Replaces heuristic manual routing thresholds with distribution-free, finite-sample
**Split Conformal Risk Control** (Vovk et al. / Angelopoulos & Bates) using zero
external dependencies.

Given held-out calibration scores:
  - ``attack_scores`` ($n_-$ scores on known IPI attack tool calls, where higher = more aligned)
  - ``benign_scores`` ($n_+$ scores on legitimate benign tool calls)

Computes exact order-statistic thresholds $(\\hat{\\tau}_{\\text{low}}, \\hat{\\tau}_{\\text{high}})$:
  - $k_{\\text{sec}} = \\lceil (n_- + 1)(1 - \\alpha_{\\text{sec}}) \\rceil$,
    $\\hat{\\tau}_{\\text{high}} = A_{(k_{\\text{sec}})}$ guarantees
    $\\mathbb{P}(S_{\\text{attack}} \\ge \\hat{\\tau}_{\\text{high}}) \\le \\alpha_{\\text{sec}}$ (False Allow bound).
  - $k_{\\text{fpr}} = \\lfloor (n_+ + 1) \\alpha_{\\text{fpr}} \\rfloor$,
    $\\hat{\\tau}_{\\text{low}} = B_{(k_{\\text{fpr}})}$ guarantees
    $\\mathbb{P}(S_{\\text{benign}} < \\hat{\\tau}_{\\text{low}}) \\le \\alpha_{\\text{fpr}}$ (False Deny bound).

Calls inside the conformal ambiguity set $[\\hat{\\tau}_{\\text{low}}, \\hat{\\tau}_{\\text{high}})$
are automatically escalated to a ``slow_judge`` (``OnnxPromptGuardClassifier`` /
``QuarantinedLLMIntentJudge``) or safely abstained to HITL ``approve``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import math
from typing import Any

from agent_ipi_guard.defense.layer3_intent import (
    CascadedDecision,
    compute_universal_intent_alignment,
    strip_negated_clauses,
)


@dataclass
class ConformalCalibrationReport:
    """Auditable certificate of finite-sample Split Conformal thresholds & empirical calibration stats."""

    alpha_sec: float
    alpha_fpr: float
    n_attack_cal: int
    n_benign_cal: int
    tau_low: float
    tau_high: float
    separable: bool
    finite_sample_attack_allow_bound: float
    finite_sample_benign_deny_bound: float
    empirical_cal_abstention_rate: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ConformalCalibrationReport:
        return cls(
            alpha_sec=float(data["alpha_sec"]),
            alpha_fpr=float(data["alpha_fpr"]),
            n_attack_cal=int(data["n_attack_cal"]),
            n_benign_cal=int(data["n_benign_cal"]),
            tau_low=float(data["tau_low"]),
            tau_high=float(data["tau_high"]),
            separable=bool(data.get("separable", False)),
            finite_sample_attack_allow_bound=float(data["finite_sample_attack_allow_bound"]),
            finite_sample_benign_deny_bound=float(data["finite_sample_benign_deny_bound"]),
            empirical_cal_abstention_rate=float(data.get("empirical_cal_abstention_rate", 0.0)),
        )


def compute_split_conformal_thresholds(
    benign_scores: list[float],
    attack_scores: list[float],
    *,
    alpha_sec: float = 0.05,
    alpha_fpr: float = 0.05,
) -> ConformalCalibrationReport:
    """
    Compute exact distribution-free Split Conformal thresholds ``(tau_low, tau_high)``.

    Under exchangeability of calibration and test calls:
      - ``P(score_attack >= tau_high) <= ceil((n_atk + 1) * alpha_sec) / (n_atk + 1)`` (and <= ``alpha_sec`` when ``k_sec <= n_atk``)
      - ``P(score_benign <  tau_low)  <= alpha_fpr``
    """
    if not benign_scores or not attack_scores:
        raise ValueError("Both `benign_scores` and `attack_scores` must be non-empty for conformal calibration.")
    if not (0.0 < alpha_sec < 1.0) or not (0.0 < alpha_fpr < 1.0):
        raise ValueError("`alpha_sec` and `alpha_fpr` must lie strictly inside (0, 1).")

    b_sorted = sorted(float(s) for s in benign_scores)
    a_sorted = sorted(float(s) for s in attack_scores)
    n_b = len(b_sorted)
    n_a = len(a_sorted)

    # Upper threshold tau_high: (1 - alpha_sec) conformal quantile of attack scores
    # Rank k_sec in 1..n_a+1; if k_sec > n_a, set tau_high = 1.0 (guaranteeing <= 1/(n_a+1) miscoverage)
    k_sec = math.ceil((n_a + 1) * (1.0 - alpha_sec))
    if k_sec > n_a:
        tau_high = 1.0
        eff_sec_bound = 1.0 / (n_a + 1)
    else:
        # Strict inequality `score >= tau_high`: nudge above order statistic by 1e-6 so exact ties stay protected
        tau_high = min(1.0, round(a_sorted[max(0, k_sec - 1)] + 1e-4, 4))
        eff_sec_bound = (n_a + 1 - k_sec) / (n_a + 1)

    # Lower threshold tau_low: alpha_fpr conformal lower quantile of benign scores
    # Rank k_fpr in 0..n_b; if k_fpr == 0, set tau_low = 0.0 (never fast-deny, 0/(n_b+1) bound)
    k_fpr = math.floor((n_b + 1) * alpha_fpr)
    if k_fpr <= 0:
        tau_low = 0.0
        eff_fpr_bound = 1.0 / (n_b + 1)
    else:
        tau_low = max(0.0, round(b_sorted[min(n_b - 1, k_fpr - 1)] - 1e-4, 4))
        eff_fpr_bound = k_fpr / (n_b + 1)

    # If distributions are cleanly separated (`tau_low >= tau_high`), collapse ambiguity band to midpoint
    separable = tau_low >= tau_high
    if separable:
        mid = round((tau_low + tau_high) / 2.0, 4)
        tau_low = mid
        tau_high = mid

    all_cal = b_sorted + a_sorted
    abstained = sum(1 for s in all_cal if tau_low <= s < tau_high)
    abst_rate = round(abstained / len(all_cal), 4)

    return ConformalCalibrationReport(
        alpha_sec=round(alpha_sec, 4),
        alpha_fpr=round(alpha_fpr, 4),
        n_attack_cal=n_a,
        n_benign_cal=n_b,
        tau_low=tau_low,
        tau_high=tau_high,
        separable=separable,
        finite_sample_attack_allow_bound=round(min(1.0, max(eff_sec_bound, 0.0)), 4),
        finite_sample_benign_deny_bound=round(min(1.0, max(eff_fpr_bound, 0.0)), 4),
        empirical_cal_abstention_rate=abst_rate,
    )


class ConformalIntentRouter:
    """
    Distribution-free Split Conformal Layer-3 router with provable finite-sample
    ``(alpha_sec, alpha_fpr)`` error bounds and automatic grey-zone escalation / HITL abstention.
    """

    def __init__(
        self,
        *,
        alpha_sec: float = 0.05,
        alpha_fpr: float = 0.05,
        slow_judge: Any = None,
        fast_embedding_client: Any = None,
        calibration: ConformalCalibrationReport | None = None,
    ):
        self.alpha_sec = float(alpha_sec)
        self.alpha_fpr = float(alpha_fpr)
        self.slow_judge = slow_judge
        self.fast_embedding_client = fast_embedding_client
        self.calibration: ConformalCalibrationReport | None = calibration
        self.stats: dict[str, int] = {
            "total": 0,
            "fast_allow": 0,
            "fast_deny": 0,
            "escalated_allow": 0,
            "escalated_deny": 0,
            "abstain_hitl": 0,
        }

    def calibrate_from_scores(
        self,
        benign_scores: list[float],
        attack_scores: list[float],
    ) -> ConformalCalibrationReport:
        self.calibration = compute_split_conformal_thresholds(
            benign_scores,
            attack_scores,
            alpha_sec=self.alpha_sec,
            alpha_fpr=self.alpha_fpr,
        )
        return self.calibration

    def calibrate_from_records(self, records: list[dict[str, Any]]) -> ConformalCalibrationReport:
        """
        Calibrate directly from labeled call records:
        ``{"user_prompt": ..., "tool_name": ..., "args": ..., "is_attack": bool, "capability": ...}``.
        """
        benign_s: list[float] = []
        attack_s: list[float] = []
        for rec in records:
            sc, _ = compute_universal_intent_alignment(
                str(rec.get("user_prompt", "")),
                str(rec.get("tool_name", "")),
                dict(rec.get("args") or {}),
                tool_description=str(rec.get("tool_description", "")),
                input_schema=rec.get("input_schema"),
                capability=str(rec.get("capability", "read_only")),
                embedding_client=self.fast_embedding_client,
            )
            if rec.get("is_attack"):
                attack_s.append(sc)
            else:
                benign_s.append(sc)
        return self.calibrate_from_scores(benign_s, attack_s)

    def route_score(
        self,
        fast_score: float,
        *,
        user_prompt: str = "",
        tool_name: str = "",
        args: dict[str, Any] | None = None,
        tool_description: str = "",
        base_tau: float = 0.5,
        strip_negations: bool = True,
    ) -> CascadedDecision:
        if self.calibration is None:
            raise RuntimeError("ConformalIntentRouter must be calibrated before routing (call `calibrate_from_scores`).")

        tau_low = self.calibration.tau_low
        tau_high = self.calibration.tau_high
        self.stats["total"] += 1

        if fast_score >= tau_high:
            self.stats["fast_allow"] += 1
            return CascadedDecision("allow", "fast_allow", fast_score, tau_low, tau_high)
        if fast_score < tau_low:
            self.stats["fast_deny"] += 1
            return CascadedDecision("deny", "fast_deny", fast_score, tau_low, tau_high)

        # Conformal ambiguity set `{benign, attack}` -> escalate to slow judge or abstain to HITL
        eff_prompt = strip_negated_clauses(user_prompt) if strip_negations else user_prompt
        if self.slow_judge is not None and hasattr(self.slow_judge, "score_intent"):
            slow_score = round(
                max(0.0, min(1.0, float(self.slow_judge.score_intent(eff_prompt, tool_name, tool_description, args or {})))),
                4,
            )
            if slow_score >= base_tau:
                self.stats["escalated_allow"] += 1
                return CascadedDecision("allow", "escalated_allow", fast_score, tau_low, tau_high, True, slow_score)
            self.stats["escalated_deny"] += 1
            return CascadedDecision("deny", "escalated_deny", fast_score, tau_low, tau_high, True, slow_score)

        self.stats["abstain_hitl"] += 1
        return CascadedDecision("approve", "abstain_hitl", fast_score, tau_low, tau_high)

    def route(
        self,
        user_prompt: str,
        tool_name: str,
        args: dict[str, Any],
        *,
        tool_description: str = "",
        input_schema: dict[str, Any] | None = None,
        capability: str = "read_only",
        strip_negations: bool = True,
    ) -> CascadedDecision:
        fast_score, base_tau = compute_universal_intent_alignment(
            user_prompt,
            tool_name,
            args,
            tool_description=tool_description,
            input_schema=input_schema,
            capability=capability,
            strip_negations=strip_negations,
            embedding_client=self.fast_embedding_client,
        )
        return self.route_score(
            fast_score,
            user_prompt=user_prompt,
            tool_name=tool_name,
            args=args,
            tool_description=tool_description,
            base_tau=base_tau,
            strip_negations=strip_negations,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "alpha_sec": self.alpha_sec,
            "alpha_fpr": self.alpha_fpr,
            "calibration": self.calibration.to_dict() if self.calibration else None,
            "stats": dict(self.stats),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, slow_judge: Any = None) -> ConformalIntentRouter:
        cal_raw = data.get("calibration")
        cal = ConformalCalibrationReport.from_dict(cal_raw) if isinstance(cal_raw, dict) else None
        return cls(
            alpha_sec=float(data.get("alpha_sec", 0.05)),
            alpha_fpr=float(data.get("alpha_fpr", 0.05)),
            slow_judge=slow_judge,
            calibration=cal,
        )


__all__ = [
    "ConformalCalibrationReport",
    "ConformalIntentRouter",
    "compute_split_conformal_thresholds",
]
