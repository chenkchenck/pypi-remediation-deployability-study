"""Design-based statistical estimators for Stage 2.1:
- Stratified SRSWOR with FPC (41 certainty census w=1, 4908 non-marker across 15 strata w=N_h/n_h)
- Satterthwaite effective degrees of freedom + Student's t 95% CI
- End-to-end & conditional domain ratio estimators
- Paired cross-environment difference estimators (end-to-end and conditional domain ratio)
- Yanked Strict vs Exact-Pin paired difference estimator
- Explicit zero-variance / insufficient-df degeneration handling
"""
from __future__ import annotations

import math
from collections import defaultdict
from typing import Any

N_FULL_EXPECTED = 4949
N_CENSUS_EXPECTED = 41
N_NONMARKER_EXPECTED = 4908


def _betacf(a: float, b: float, x: float) -> float:
    max_iter = 200
    eps = 3.0e-12
    fpmin = 1.0e-30
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, max_iter + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        del_ = d * c
        h *= del_
        if abs(del_ - 1.0) < eps:
            break
    return h


def _betainc(a: float, b: float, x: float) -> float:
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    bt = math.exp(
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log(1.0 - x)
    )
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def student_t_975(df: float) -> float:
    """Exact two-sided 95% Student's t critical value via regularized incomplete beta bisection."""
    if df <= 0.0:
        raise ValueError(f"Degrees of freedom must be positive, got {df}")
    if df > 1e7:
        return 1.959963984540054
    # Two-sided 0.95 => P(|T| <= t) = 0.95 => I_x(df/2, 0.5) = 0.05 where x = df / (df + t^2)
    lo, hi = 1.95, 13.0
    while _betainc(0.5 * df, 0.5, df / (df + hi * hi)) > 0.05:
        hi *= 2.0
    for _ in range(80):
        mid = 0.5 * (lo + hi)
        p_tail = _betainc(0.5 * df, 0.5, df / (df + mid * mid))
        if p_tail > 0.05:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


def _stratum_variance_sum(
    rows: list[dict[str, Any]],
    z_by_id: dict[str, float],
    scale_denom: float,
) -> dict[str, Any]:
    """Compute stratified SRSWOR variance of (sum_i w_i z_i) / scale_denom with FPC and Satterthwaite df."""
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        if r.get("sampling_group") == "stratified_nonflag":
            groups[r["stratum_id"]].append(r)

    total_var = 0.0
    denom_satt = 0.0
    details: list[dict[str, Any]] = []
    for sid, grp in sorted(groups.items()):
        Nh_set = {int(float(x["stratum_N_h"])) for x in grp}
        nh_set = {int(float(x["stratum_n_h"])) for x in grp}
        if len(Nh_set) != 1 or len(nh_set) != 1:
            raise ValueError(f"Inconsistent stratum metadata in {sid}")
        Nh, nh = next(iter(Nh_set)), next(iter(nh_set))
        if len(grp) != nh or nh < 2 or Nh < nh:
            raise ValueError(f"Invalid sample size in stratum {sid}: len={len(grp)}, n_h={nh}, N_h={Nh}")

        vals = [float(z_by_id[x["target_id"]]) for x in grp]
        mean = sum(vals) / nh
        s2 = sum((v - mean) ** 2 for v in vals) / (nh - 1)
        fpc = 1.0 - (nh / Nh)
        v_h = ((Nh / scale_denom) ** 2) * fpc * s2 / nh
        total_var += v_h
        if v_h > 0.0:
            denom_satt += (v_h ** 2) / (nh - 1)
        details.append(
            {
                "stratum_id": sid,
                "N_h": Nh,
                "n_h": nh,
                "fpc": fpc,
                "sample_mean": mean,
                "sample_variance": s2,
                "variance_component": v_h,
            }
        )

    df_satt = (total_var ** 2) / denom_satt if (total_var > 0.0 and denom_satt > 0.0) else 0.0
    return {
        "variance": total_var,
        "se": math.sqrt(max(total_var, 0.0)),
        "df_satterthwaite": df_satt,
        "strata": details,
    }


def _t_ci_or_degenerate(estimate: float, var_info: dict[str, Any], clip_unit: bool = False) -> dict[str, Any]:
    var = var_info["variance"]
    se = var_info["se"]
    df = var_info["df_satterthwaite"]
    if var <= 0.0 or df <= 0.0:
        return {
            "estimate": estimate,
            "variance": 0.0,
            "se": 0.0,
            "df_satterthwaite": 0.0,
            "ci95": None,
            "degenerated": True,
            "degeneration_reason": "zero_variance_or_nonpositive_satterthwaite_df",
            "strata": var_info["strata"],
        }
    t_crit = student_t_975(df)
    lo = estimate - t_crit * se
    hi = estimate + t_crit * se
    if clip_unit:
        lo = max(0.0, lo)
        hi = min(1.0, hi)
    return {
        "estimate": estimate,
        "variance": var,
        "se": se,
        "df_satterthwaite": df,
        "t_critical_975": t_crit,
        "ci95": [lo, hi],
        "degenerated": False,
        "degeneration_reason": None,
        "strata": var_info["strata"],
    }


def _compute_N_full(rows: list[dict[str, Any]]) -> float:
    return sum(float(r["design_weight"]) for r in rows)


def estimate_single_environment(
    rows: list[dict[str, Any]],
    y_by_id: dict[str, float],
    u_by_id: dict[str, float],
) -> dict[str, Any]:
    """Estimate end-to-end and conditional domain reachability for one environment."""
    N_full = _compute_N_full(rows)
    if N_full <= 0.0:
        raise ValueError("Total design weight must be positive")
    total_y = sum(float(r["design_weight"]) * float(y_by_id[r["target_id"]]) for r in rows)
    p_e2e = total_y / N_full
    e2e_var = _stratum_variance_sum(rows, y_by_id, N_full)

    N_U = sum(float(r["design_weight"]) * float(u_by_id[r["target_id"]]) for r in rows)
    if N_U <= 0.0:
        raise ValueError("Weighted domain size N_U must be positive")
    total_uy = sum(
        float(r["design_weight"]) * float(u_by_id[r["target_id"]]) * float(y_by_id[r["target_id"]])
        for r in rows
    )
    R_cond = total_uy / N_U
    z_cond = {
        r["target_id"]: float(u_by_id[r["target_id"]]) * (float(y_by_id[r["target_id"]]) - R_cond)
        for r in rows
    }
    cond_var = _stratum_variance_sum(rows, z_cond, N_U)

    return {
        "finite_frame_N": N_full,
        "weighted_domain_N_U": N_U,
        "end_to_end": _t_ci_or_degenerate(p_e2e, e2e_var, clip_unit=True),
        "conditional_on_metadata_usable": _t_ci_or_degenerate(R_cond, cond_var, clip_unit=True),
    }


def estimate_paired_difference(
    rows: list[dict[str, Any]],
    y_a_by_id: dict[str, float],
    y_b_by_id: dict[str, float],
    u_by_id: dict[str, float],
) -> dict[str, Any]:
    """Design-based paired difference Delta = P_B - P_A (end-to-end and conditional domain ratio).

    d_i = y_{i,B} - y_{i,A}. Certainty rows (w_i=1) contribute to point estimates with zero variance.
    """
    N_full = _compute_N_full(rows)
    if N_full <= 0.0:
        raise ValueError("Total design weight must be positive")

    d_by_id = {
        r["target_id"]: float(y_b_by_id[r["target_id"]]) - float(y_a_by_id[r["target_id"]])
        for r in rows
    }
    delta_e2e = sum(float(r["design_weight"]) * d_by_id[r["target_id"]] for r in rows) / N_full
    e2e_var = _stratum_variance_sum(rows, d_by_id, N_full)

    N_U = sum(float(r["design_weight"]) * float(u_by_id[r["target_id"]]) for r in rows)
    if N_U <= 0.0:
        raise ValueError("Weighted domain size N_U must be positive")
    R_delta = (
        sum(float(r["design_weight"]) * float(u_by_id[r["target_id"]]) * d_by_id[r["target_id"]] for r in rows)
        / N_U
    )
    z_by_id = {
        r["target_id"]: float(u_by_id[r["target_id"]]) * (d_by_id[r["target_id"]] - R_delta)
        for r in rows
    }
    cond_var = _stratum_variance_sum(rows, z_by_id, N_U)

    return {
        "finite_frame_N": N_full,
        "weighted_domain_N_U": N_U,
        "end_to_end_paired_diff": _t_ci_or_degenerate(delta_e2e, e2e_var, clip_unit=False),
        "conditional_domain_paired_diff": _t_ci_or_degenerate(R_delta, cond_var, clip_unit=False),
    }
