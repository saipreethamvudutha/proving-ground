"""Uncertainty for repeated trials. Standard methods, no external packages."""
import random
from math import comb, sqrt


def wilson(passed: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson interval for a pass rate."""
    if total == 0:
        return 0.0, 1.0
    p, z2 = passed / total, z * z
    mid = (p + z2 / (2 * total)) / (1 + z2 / total)
    half = z * sqrt(p * (1 - p) / total + z2 / (4 * total * total)) / (1 + z2 / total)
    return max(0.0, mid - half), min(1.0, mid + half)


def fisher(a_pass: int, a_total: int, b_pass: int, b_total: int) -> float:
    """Two-sided Fisher exact p-value for two pass rates."""
    k, n = a_pass + b_pass, a_total + b_total

    def prob(x: int) -> float:
        return comb(a_total, x) * comb(b_total, k - x) / comb(n, k)
    seen = prob(a_pass)
    return min(1.0, sum(p for x in range(max(0, k - b_total), min(k, a_total) + 1)
                        if (p := prob(x)) <= seen * (1 + 1e-9)))


def holm(ps: list[float]) -> list[float]:
    """Correct p-values for testing many cases at once."""
    out, high = [0.0] * len(ps), 0.0
    for rank, i in enumerate(sorted(range(len(ps)), key=ps.__getitem__)):
        high = max(high, min(1.0, ps[i] * (len(ps) - rank)))
        out[i] = high
    return out


def overall(pairs: list[tuple[int, int, int, int]], rounds: int = 5000) -> float:
    """Permutation test over all cases. Trials are only shuffled within a case."""
    rng = random.Random(0)
    seen = abs(sum(bp / bt - ap / at for ap, at, bp, bt in pairs))
    pools = [([1] * (ap + bp) + [0] * (at + bt - ap - bp), at, bt) for ap, at, bp, bt in pairs]
    hits = 0
    for _ in range(rounds):
        diff = 0.0
        for pool, at, bt in pools:
            a = sum(rng.sample(pool, at))
            diff += (sum(pool) - a) / bt - a / at
        hits += abs(diff) >= seen - 1e-12
    return (hits + 1) / (rounds + 1)


def compare(base: dict[str, tuple[int, int]], new: dict[str, tuple[int, int]]) -> dict:
    ids = sorted(base.keys() & new.keys())
    ps = holm([fisher(*base[i], *new[i]) for i in ids])
    cases = []
    for i, p in zip(ids, ps):
        before, after = base[i][0] / base[i][1], new[i][0] / new[i][1]
        cases.append({"case_id": i, "before": list(base[i]), "after": list(new[i]), "p": round(p, 4),
                      "change": "better" if after > before else "worse" if after < before else "same",
                      "could_be_random": p >= 0.05})
        # The best p-value these totals could ever give. Above 0.05, more tries are needed to prove anything.
        n_a, n_b = base[i][1], new[i][1]
        cases[-1]["can_prove"] = min(fisher(0, n_a, n_b, n_b), fisher(n_a, n_a, 0, n_b)) * len(ids) < 0.05
    p_all = overall([(*base[i], *new[i]) for i in ids]) if ids else 1.0
    return {"cases": cases, "p": round(p_all, 4), "could_be_random": p_all >= 0.05,
            "net": round(sum(c["after"][0] / c["after"][1] - c["before"][0] / c["before"][1] for c in cases), 4),
            "only_before": sorted(base.keys() - new.keys()), "only_after": sorted(new.keys() - base.keys())}


MIN_LABELS, MIN_KAPPA = 30, 0.6


def agreement(pairs: list[tuple[bool, bool]]) -> dict:
    """Judge against people, as [(judge, person)]. Kappa removes the agreement that luck alone would give."""
    n = len(pairs)
    same = sum(a == b for a, b in pairs)
    out = {"labels": n, "agree": same, "need_labels": MIN_LABELS, "need_kappa": MIN_KAPPA, "kappa": None, "validated": False,
           "too_kind": sum(a and not b for a, b in pairs), "too_strict": sum(b and not a for a, b in pairs)}
    if n:
        judge, person = sum(a for a, _ in pairs) / n, sum(b for _, b in pairs) / n
        luck = judge * person + (1 - judge) * (1 - person)
        if luck < 1:  # when both gave only one verdict, agreement says nothing
            out["kappa"] = round((same / n - luck) / (1 - luck), 3)
    out["validated"] = n >= MIN_LABELS and out["kappa"] is not None and out["kappa"] >= MIN_KAPPA
    return out
