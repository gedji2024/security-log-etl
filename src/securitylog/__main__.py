"""Command line: python -m securitylog <command>."""

import argparse
import json
import time
from typing import Any

from . import benchmark, evaluate, report, verify
from .config import RAW_DIR, RESULTS_DIR, SOURCES
from .db import connect, query, recreate_database, transaction
from .loader import load_source


def save(name: str, data: Any) -> None:
    RESULTS_DIR.mkdir(exist_ok=True)
    (RESULTS_DIR / f"{name}.json").write_text(json.dumps(data, indent=2, default=str) + "\n", encoding="utf-8")
    print("wrote", f"results/{name}.json")


def command_load(database: str, names: list[str]) -> dict[str, float]:
    seconds = {}
    with connect(database) as conn:
        for name in names:
            start = time.perf_counter()
            lines = load_source(conn, SOURCES[name], RAW_DIR / SOURCES[name].file_name)
            seconds[name] = time.perf_counter() - start
            print(f"{name}: {lines} new lines in {seconds[name]:.1f} s", flush=True)
    return seconds


def command_check(database: str) -> dict[str, Any]:
    with connect(database) as conn:
        with transaction(conn) as cursor:
            cursor.execute("EXEC etl.usp_run_quality_checks")
            names = ["source", "check", "failed_rows", "total_rows", "max_failed_pct", "passed"]
            checks = [dict(zip(names, row, strict=True)) for row in cursor.fetchall()]
        for check in checks:
            check["max_failed_pct"] = float(check["max_failed_pct"])
            if not check["passed"]:
                print("CHECK FAILED", check)
        return {"reconciliation": verify.reconcile(conn, list(SOURCES)), "checks": checks}


def security_summary(database: str) -> dict[str, Any]:
    with connect(database) as conn:
        start = time.perf_counter()
        bursts = query(conn, "EXEC dw.usp_failed_login_bursts 'openssh', 300, 20")
        seconds = time.perf_counter() - start
        lines, attempts = query(conn, """
            SELECT COUNT(*), SUM(f.repeat_count) FROM dw.fact_log_event f
            JOIN dw.dim_source s ON s.source_id = f.source_id AND s.source_name = 'openssh'
            JOIN dw.dim_event_type e ON e.event_type_key = f.event_type_key AND e.is_failed_login = 1""")[0]
        hosts = query(conn, "SELECT COUNT(*) FROM dw.v_first_seen_host WHERE source_name = 'openssh'")[0][0]
    return {"failed_login_lines": lines, "failed_logins": attempts, "addresses_seen": hosts,
            "bursts": len(bursts), "burst_addresses": len({b[0] for b in bursts}),
            "bursts_followed_by_success": sum(b[5] is not None for b in bursts), "burst_query_seconds": seconds}


def command_reproduce(database: str) -> None:
    """Everything, from an empty database to the results files. The test split is evaluated once."""
    recreate_database(database, with_indexes=False)
    seconds = command_load(database, list(SOURCES))
    save("load", {"seconds": seconds} | command_check(database))
    with connect(database) as conn:
        save("index_benchmark", benchmark.benchmark_queries(conn) | {"load_cost": benchmark.benchmark_load()})
        save("security_summary", security_summary(database))
        development = evaluate.run(conn, "dev")
        save("detection_dev", development)
        thresholds = {s: v["threshold"] for s, v in development["scores"].items()}
        save("detection_test", evaluate.run(conn, "test", thresholds))
    save("verification", verify.run_verification())
    report.write_report()


def main() -> None:
    parser = argparse.ArgumentParser(prog="securitylog")
    parser.add_argument("command", choices=["init", "load", "check", "verify", "reproduce", "report"])
    parser.add_argument("--database", default="seclog")
    parser.add_argument("--sources", nargs="+", default=list(SOURCES), choices=list(SOURCES))
    args = parser.parse_args()
    if args.command == "init":
        recreate_database(args.database)
    elif args.command == "load":
        command_load(args.database, args.sources)
    elif args.command == "check":
        command_check(args.database)
    elif args.command == "verify":
        save("verification", verify.run_verification())
    elif args.command == "reproduce":
        command_reproduce(args.database)
    else:
        report.write_report()


if __name__ == "__main__":
    main()
