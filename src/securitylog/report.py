"""Build results/RESULTS.md and the results section of README.md from the JSON files."""

import json
from typing import Any

from .config import RESULTS_DIR, ROOT

START, END = "<!-- results:start -->", "<!-- results:end -->"


def load(name: str) -> Any:
    return json.loads((RESULTS_DIR / f"{name}.json").read_text(encoding="utf-8"))


def interval(x: dict[str, float]) -> str:
    return f"{x['value']:.3f} [{x['low']:.3f}, {x['high']:.3f}]"


def yes(value: bool) -> str:
    return "yes" if value else "NO"


def build() -> str:
    loads, bench, security = load("load"), load("index_benchmark"), load("security_summary")
    test, dev, check = load("detection_test"), load("detection_dev"), load("verification")
    out: list[str] = []

    rows = loads["reconciliation"]
    total = {k: sum(r[k] for r in rows) for k in ["file_lines", "facts", "rejected", "difference"]}
    total_seconds = sum(loads["seconds"].values())
    out += ["### Loading", "",
            "| Source | Lines in file | Rows in fact table | Rejected | Difference | Seconds |",
            "|---|---:|---:|---:|---:|---:|"]
    out += [f"| {r['source']} | {r['file_lines']:,} | {r['facts']:,} | {r['rejected']:,} | {r['difference']} "
            f"| {loads['seconds'][r['source']]:.1f} |" for r in rows]
    out += [f"| **Total** | **{total['file_lines']:,}** | **{total['facts']:,}** | **{total['rejected']:,}** "
            f"| **{total['difference']}** | **{total_seconds:.1f}** |", ""]

    failed = [c for c in loads["checks"] if not c["passed"]]
    out += [f"Quality checks: {len(loads['checks']) - len(failed)} of {len(loads['checks'])} pass. Failed checks "
            "are real properties of the data and are kept visible:", ""]
    out += [f"- {c['source']}, {c['check']}: {c['failed_rows']:,} of {c['total_rows']:,} "
            f"({100 * c['failed_rows'] / c['total_rows']:.1f}%, limit {c['max_failed_pct']:g}%)" for c in failed]

    rerun, lost = check["rerun"], check["rerun_after_losing_watermark"]
    grow, kills = check["growing_file"], check["kills"]
    out += ["", f"### Reliability ({' + '.join(check['sources'])})", "",
            "| Experiment | Lines read again | Rows inserted or updated | Same content as one clean load |",
            "|---|---:|---:|---|",
            f"| Run the load a second time | {rerun['lines_read']:,} | {rerun['rows_changed']:,} "
            f"| {yes(rerun['same_content'])} |",
            f"| Delete the watermark, load again | {lost['lines_read']:,} | {lost['rows_changed']:,} "
            f"| {yes(lost['same_content'])} |",
            f"| Files that grow in 3 steps (cut in mid-line) | n/a | n/a | {yes(grow['same_content'])} |",
            f"| Loader killed {kills['count']} times (SIGKILL, random moment), then resumed | n/a | n/a "
            f"| {yes(kills['same_content_after_resume'])} |", "",
            f"Inconsistent states found after the {kills['count']} kills: {kills['inconsistent_states']}."]

    out += ["", "### Indexes", "",
            f"Median of {bench['runs_per_query']} runs, warm cache, 95% bootstrap interval of the median.", "",
            "| Query | Before (ms) | After (ms) | Logical reads before | After |", "|---|---:|---:|---:|---:|"]
    for name, b in bench["before"].items():
        a = bench["after"][name]
        out.append(f"| {name} | {b['median_ms']:.1f} [{b['low_ms']:.1f}, {b['high_ms']:.1f}] "
                   f"| {a['median_ms']:.1f} [{a['low_ms']:.1f}, {a['high_ms']:.1f}] "
                   f"| {b['logical_reads']:,} | {a['logical_reads']:,} |")
    cost = {k: sum(v) / len(v) for k, v in bench["load_cost"]["seconds"].items()}
    out += ["", f"Cost: {bench['size_mb']['nonclustered']:.0f} MB of nonclustered indexes next to "
            f"{bench['size_mb']['clustered']:.0f} MB of fact data; loading {bench['load_cost']['source']} takes "
            f"{cost['with_indexes']:.1f} s with them and {cost['without_indexes']:.1f} s without (mean of "
            f"{len(bench['load_cost']['seconds']['with_indexes'])} loads each)."]

    share = 100 * (1 - security["failed_login_lines"] / security["failed_logins"])
    out += ["", "### Security questions (OpenSSH log, no labels, so no accuracy claim)", "",
            f"- {security['failed_logins']:,} failed logins in {security['failed_login_lines']:,} lines. Counting "
            f"lines and ignoring \"message repeated N times\" would miss {share:.0f}% of them.",
            f"- {security['bursts']} bursts (at least 20 failures in 5 minutes) from {security['burst_addresses']} "
            f"addresses, out of {security['addresses_seen']} addresses seen; "
            f"{security['bursts_followed_by_success']} followed by a successful login from the same address.",
            f"- The burst procedure takes {security['burst_query_seconds']:.1f} s on the full log."]

    out += ["", "### Detection on labelled flows (CTU-13, test scenarios 47, 48, 53)", "",
            "| Score (threshold from development data) | Average precision | Precision | Recall | F1 |",
            "|---|---:|---:|---:|---:|"]
    names = {"unanswered_destinations": "Unanswered destinations (proposed rule)", "flows": "Number of flows (baseline)",
             "destinations": "Distinct destinations (baseline)", "src_bytes": "Bytes sent (baseline)"}
    for score, v in test["scores"].items():
        out.append(f"| {names[score]} >= {v['threshold']:g} | " + " | ".join(
            interval(v[m]) for m in ["average_precision", "precision", "recall", "f1"]) + " |")
    chance = sum(s["random_average_precision"] for s in test["scenarios"].values()) / len(test["scenarios"])
    out += [f"| Random order | {chance:.3f} | | | |", "",
            "Mean of the three scenarios, 95% time-block bootstrap intervals. Difference in average precision, "
            f"proposed minus number of flows: {interval(test['ap_difference_proposed_minus_flows'])}.", "",
            "| Scenario | Split | Windows | Botnet windows | Infected hosts | AP proposed | AP flows | "
            "False alerts of the proposed rule |", "|---|---|---:|---:|---:|---:|---:|---:|"]
    for split, data in [("dev", dev), ("test", test)]:
        for name, s in data["scenarios"].items():
            out.append(f"| {name} | {split} | {s['windows']:,} | {s['botnet_windows']} | {s['infected_hosts']} "
                       f"| {s['average_precision']['unanswered_destinations']:.3f} "
                       f"| {s['average_precision']['flows']:.3f} "
                       f"| {s['at_threshold']['unanswered_destinations']['false_alerts']:.0f} |")
    return "\n".join(out) + "\n"


def write_report() -> None:
    text = build()
    (RESULTS_DIR / "RESULTS.md").write_text("# Results (generated)\n\n" + text, encoding="utf-8")
    readme = ROOT / "README.md"
    content = readme.read_text(encoding="utf-8")
    before, rest = content.split(START)
    readme.write_text(before + START + "\n" + text + END + rest.split(END)[1], encoding="utf-8")
    print("wrote results/RESULTS.md and the results section of README.md")
