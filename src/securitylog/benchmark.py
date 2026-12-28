"""Measure queries before and after creating the nonclustered indexes, and what the indexes cost."""

import re
import time
from typing import Any

import numpy as np

from .config import RAW_DIR, SOURCES
from .db import connect, query, recreate_database, run_script
from .loader import load_source

RUNS = 15
QUERIES = {
    "failed logins per address, one day": """
        SELECT h.address, SUM(f.repeat_count) FROM dw.fact_log_event f
        JOIN dw.dim_host h ON h.host_key = f.host_key
        WHERE f.source_id = (SELECT source_id FROM dw.dim_source WHERE source_name = 'openssh')
          AND f.event_type_key = (SELECT event_type_key FROM dw.dim_event_type
                                  WHERE event_code = 'ssh_failed_password')
          AND f.event_time >= '2017-12-20' AND f.event_time < '2017-12-21'
        GROUP BY h.address""",
    "log history of one address": """
        SELECT f.event_time, f.event_type_key, f.user_key FROM dw.fact_log_event f
        WHERE f.host_key = (SELECT host_key FROM dw.dim_host WHERE address = '173.234.31.186')
        ORDER BY f.event_time""",
    "flows of one host, 10 minutes": """
        SELECT f.start_time, f.dst_host_key, f.dst_port, f.state, f.total_bytes FROM dw.fact_net_flow f
        WHERE f.src_host_key = (SELECT host_key FROM dw.dim_host WHERE address = '147.32.84.59')
          AND f.start_time >= '2011-08-15 16:50' AND f.start_time < '2011-08-15 17:00'
        ORDER BY f.start_time""",
    "failed logins per day, all sources": """
        SELECT source_name, full_date, failed_logins, hosts, users FROM dw.v_failed_logins_daily""",
}


def measure(conn: Any, sql: str) -> dict[str, Any]:
    cursor = conn.cursor()
    cursor.execute(sql)
    rows = len(cursor.fetchall())  # warms the cache: all timings are in-memory
    times = []
    for _ in range(RUNS):
        start = time.perf_counter()
        cursor.execute(sql)
        cursor.fetchall()
        times.append((time.perf_counter() - start) * 1000)
    cursor.execute("SET STATISTICS XML ON")
    cursor.execute(sql)
    cursor.fetchall()
    cursor.nextset()
    plan = cursor.fetchone()[0]
    cursor.execute("SET STATISTICS XML OFF")
    fact_access = re.findall(
        r'<RelOp [^>]*PhysicalOp="([^"]+)"(?:(?!<RelOp ).)*?<Object [^>]*Table="\[fact_\w+\]"[^>]*Index="\[(\w+)\]"',
        plan, flags=re.S)
    rng = np.random.default_rng(0)
    medians = np.median(rng.choice(times, size=(2000, RUNS)), axis=1)
    low, high = np.percentile(medians, [2.5, 97.5])
    return {"rows": rows, "median_ms": float(np.median(times)), "low_ms": float(low), "high_ms": float(high),
            "logical_reads": sum(map(int, re.findall(r'ActualLogicalReads="(\d+)"', plan))),
            "fact_table_access": sorted({f"{op} on {index}" for op, index in fact_access})}


def benchmark_queries(conn: Any) -> dict[str, Any]:
    """The database must not have the nonclustered indexes yet; they are created here."""
    before = {name: measure(conn, sql) for name, sql in QUERIES.items()}
    conn.commit()
    start = time.perf_counter()
    run_script(conn, "04_indexes.sql")
    build_seconds = time.perf_counter() - start
    after = {name: measure(conn, sql) for name, sql in QUERIES.items()}
    sizes = query(conn, """
        SELECT CASE WHEN i.type = 1 THEN 'clustered' ELSE 'nonclustered' END,
               SUM(p.used_page_count) * 8 / 1024.0
        FROM sys.dm_db_partition_stats p
        JOIN sys.indexes i ON i.object_id = p.object_id AND i.index_id = p.index_id
        WHERE p.object_id IN (OBJECT_ID('dw.fact_log_event'), OBJECT_ID('dw.fact_net_flow'))
        GROUP BY CASE WHEN i.type = 1 THEN 'clustered' ELSE 'nonclustered' END""")
    return {"runs_per_query": RUNS, "before": before, "after": after, "build_seconds": build_seconds,
            "size_mb": {kind: float(mb) for kind, mb in sizes}}


def benchmark_load(database: str = "seclog_loadtest", repeats: int = 3) -> dict[str, Any]:
    """Load time of one flow file with and without the nonclustered indexes, alternating the order."""
    seconds: dict[str, list[float]] = {"without_indexes": [], "with_indexes": []}
    source = SOURCES["ctu46"]
    for _ in range(repeats):
        for name in seconds:
            recreate_database(database, with_indexes=name == "with_indexes")
            with connect(database) as conn:
                start = time.perf_counter()
                load_source(conn, source, RAW_DIR / source.file_name)
                seconds[name].append(time.perf_counter() - start)
    return {"source": source.name, "seconds": seconds}
