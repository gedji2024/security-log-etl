"""Detection experiment on labelled CTU-13 flows. Rules are fixed in PROTOCOL.md."""

from collections.abc import Callable
from typing import Any

import numpy as np

from .db import query

DEV = ["ctu46", "ctu52"]
TEST = ["ctu47", "ctu48", "ctu53"]
SCORES = ["unanswered_destinations", "flows", "destinations", "src_bytes"]
PROPOSED, MAIN_BASELINE = "unanswered_destinations", "flows"
INTERNAL_PREFIX = "147.32."
BLOCK_MINUTES = 5
BOOTSTRAPS = 2000
SEED = 20261228

Windows = dict[str, np.ndarray]  # column name -> values, one row per (address, minute)


def fetch_windows(conn: Any, source_name: str) -> Windows:
    rows = query(conn, "EXEC dw.usp_flow_windows %s, %s", (source_name, INTERNAL_PREFIX))
    names = ["address", "minute_no", "flows", "destinations", "unanswered_destinations", "src_bytes", "label"]
    data = {name: np.array(values) for name, values in zip(names, zip(*rows), strict=True)}
    data["block"] = (data["minute_no"] - data["minute_no"].min()) // BLOCK_MINUTES
    return data


def average_precision(label: np.ndarray, score: np.ndarray, weight: np.ndarray | None = None) -> float:
    """Area under the precision-recall steps. Tied scores form a single step."""
    weight = np.ones(len(label)) if weight is None else weight
    order = np.argsort(-score, kind="stable")
    label, score, weight = label[order], score[order], weight[order]
    last_of_tie = np.append(np.flatnonzero(np.diff(score)), len(score) - 1)
    true_positive = np.cumsum(weight * label)[last_of_tie]
    alerts = np.cumsum(weight)[last_of_tie]
    if true_positive[-1] == 0:
        return float("nan")
    precision = np.divide(true_positive, alerts, out=np.zeros_like(alerts), where=alerts > 0)
    return float(np.sum(np.diff(true_positive, prepend=0) * precision) / true_positive[-1])


def best_threshold(label: np.ndarray, score: np.ndarray) -> float:
    """Threshold with the best F1 (highest threshold if tied)."""
    f1 = {t: metrics_at(label, score, t)["f1"] for t in np.unique(score)}
    return float(max(f1, key=lambda t: (f1[t], t)))


def metrics_at(label: np.ndarray, score: np.ndarray, threshold: float,
               weight: np.ndarray | None = None) -> dict[str, float]:
    weight = np.ones(len(label)) if weight is None else weight
    alert = score >= threshold
    tp = float(np.sum(weight * (alert & (label == 1))))
    fp = float(np.sum(weight * (alert & (label == 0))))
    fn = float(np.sum(weight * (~alert & (label == 1))))
    return {
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "recall": tp / (tp + fn) if tp + fn else 0.0,
        "f1": 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else 0.0,
        "false_alerts": fp,
    }


def block_weights(windows: Windows, rng: np.random.Generator) -> np.ndarray:
    """Resample whole 5-minute blocks: minutes that follow each other are not independent."""
    n_blocks = int(windows["block"].max()) + 1
    return np.bincount(rng.integers(n_blocks, size=n_blocks), minlength=n_blocks)[windows["block"]].astype(float)


def scenario_mean(data: dict[str, Windows], metric: Callable[[Windows, np.ndarray | None], float],
                  weights: dict[str, np.ndarray] | None = None) -> float:
    values = [metric(w, weights[name] if weights else None) for name, w in data.items()]
    return float(np.nanmean(values))


def evaluate(data: dict[str, Windows], thresholds: dict[str, float]) -> dict[str, Any]:
    """Metrics averaged over scenarios, each scenario having the same weight."""
    def metric_functions(score: str) -> dict[str, Callable[[Windows, np.ndarray | None], float]]:
        functions: dict[str, Callable[[Windows, np.ndarray | None], float]] = {
            "average_precision": lambda w, k: average_precision(w["label"], w[score], k)}
        for name in ["precision", "recall", "f1"]:
            functions[name] = lambda w, k, name=name: metrics_at(w["label"], w[score], thresholds[score], k)[name]
        return functions

    functions = {score: metric_functions(score) for score in SCORES}
    rng = np.random.default_rng(SEED)
    samples: dict[str, dict[str, list[float]]] = {s: {m: [] for m in functions[s]} for s in SCORES}
    for _ in range(BOOTSTRAPS):
        weights = {name: block_weights(w, rng) for name, w in data.items()}
        for score in SCORES:
            for metric, function in functions[score].items():
                samples[score][metric].append(scenario_mean(data, function, weights))

    def summary(value: float, draws: np.ndarray) -> dict[str, float]:
        low, high = np.nanpercentile(draws, [2.5, 97.5])
        return {"value": value, "low": float(low), "high": float(high)}

    result: dict[str, Any] = {"scores": {}, "scenarios": {}}
    for score in SCORES:
        result["scores"][score] = {"threshold": thresholds[score]} | {
            metric: summary(scenario_mean(data, function), np.array(samples[score][metric]))
            for metric, function in functions[score].items()}
    difference = (np.array(samples[PROPOSED]["average_precision"])
                  - np.array(samples[MAIN_BASELINE]["average_precision"]))
    ap = {s: result["scores"][s]["average_precision"]["value"] for s in SCORES}
    result["ap_difference_proposed_minus_flows"] = summary(ap[PROPOSED] - ap[MAIN_BASELINE], difference)
    for name, w in data.items():
        result["scenarios"][name] = {
            "windows": len(w["label"]), "botnet_windows": int(w["label"].sum()),
            "infected_hosts": len(set(w["address"][w["label"] == 1])),
            "random_average_precision": float(w["label"].mean()),
            "average_precision": {s: average_precision(w["label"], w[s]) for s in SCORES},
            "at_threshold": {s: metrics_at(w["label"], w[s], thresholds[s]) for s in SCORES},
        }
    return result


def run(conn: Any, split: str, thresholds: dict[str, float] | None = None) -> dict[str, Any]:
    data = {name: fetch_windows(conn, name) for name in (DEV if split == "dev" else TEST)}
    if thresholds is None:
        if split != "dev":
            raise ValueError("thresholds must come from the development scenarios")
        label = np.concatenate([w["label"] for w in data.values()])
        thresholds = {s: best_threshold(label, np.concatenate([w[s] for w in data.values()])) for s in SCORES}
    return {"split": split} | evaluate(data, thresholds)
