"""Prove idempotence, incremental loading and crash safety on scratch databases."""

import hashlib
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np

from .config import RAW_DIR, SOURCES
from .db import connect, query, recreate_database, transaction
from .loader import load_source

VERIFY_SOURCES = ["openssh", "ctu46"]
KILLS = 20
SEED = 20261228

LOG_ROWS = """
SELECT s.source_name, f.line_no, f.event_time, e.event_code, h.address, u.user_name, f.process_name,
       f.process_id, f.repeat_count
FROM dw.fact_log_event f JOIN dw.dim_source s ON s.source_id = f.source_id
JOIN dw.dim_event_type e ON e.event_type_key = f.event_type_key
LEFT JOIN dw.dim_host h ON h.host_key = f.host_key LEFT JOIN dw.dim_user u ON u.user_key = f.user_key
ORDER BY s.source_name, f.line_no"""
FLOW_ROWS = """
SELECT s.source_name, f.line_no, f.start_time, f.duration_s, f.protocol, a.address, f.src_port, b.address,
       f.dst_port, f.state, f.total_packets, f.total_bytes, f.src_bytes, l.label
FROM dw.fact_net_flow f JOIN dw.dim_source s ON s.source_id = f.source_id
JOIN dw.dim_host a ON a.host_key = f.src_host_key JOIN dw.dim_host b ON b.host_key = f.dst_host_key
JOIN dw.dim_flow_label l ON l.label_key = f.label_key
ORDER BY s.source_name, f.line_no"""
REJECTED_ROWS = "SELECT source_id, line_no, reason, raw_line FROM etl.rejected_row ORDER BY source_id, line_no"


def content_hash(conn: Any) -> str:
    """SHA-256 of all business values. Surrogate keys and batch numbers are left out."""
    digest = hashlib.sha256()
    for sql in [LOG_ROWS, FLOW_ROWS, REJECTED_ROWS]:
        cursor = conn.cursor()
        cursor.execute(sql)
        for row in cursor:
            digest.update(repr(row).encode())
    return digest.hexdigest()


def inconsistencies(conn: Any) -> list[str]:
    """Compare facts + rejects, batch log and watermark for every source."""
    rows = query(conn, """
        SELECT s.source_name, ISNULL(w.last_line_no, 0),
               (SELECT COUNT_BIG(*) FROM dw.fact_log_event f WHERE f.source_id = s.source_id)
             + (SELECT COUNT_BIG(*) FROM dw.fact_net_flow f WHERE f.source_id = s.source_id)
             + (SELECT COUNT_BIG(*) FROM etl.rejected_row r WHERE r.source_id = s.source_id),
               (SELECT ISNULL(MAX(b.last_line_no), 0) FROM etl.batch b WHERE b.source_id = s.source_id)
        FROM dw.dim_source s LEFT JOIN etl.watermark w ON w.source_id = s.source_id""")
    return [f"{name}: watermark {mark}, stored {stored}, batches {batches}"
            for name, mark, stored, batches in rows if not mark == stored == batches]


def count_lines(path: Path) -> int:
    """Independent count for reconciliation: does not use the loader's reader."""
    data = path.read_bytes()
    return data.count(b"\n") + (0 if data.endswith(b"\n") else 1)


def reconcile(conn: Any, names: list[str]) -> list[dict[str, Any]]:
    result = []
    for name in names:
        facts, rejected = query(conn, """
            SELECT (SELECT COUNT_BIG(*) FROM dw.fact_log_event f WHERE f.source_id = s.source_id)
                 + (SELECT COUNT_BIG(*) FROM dw.fact_net_flow f WHERE f.source_id = s.source_id),
                   (SELECT COUNT_BIG(*) FROM etl.rejected_row r WHERE r.source_id = s.source_id)
            FROM dw.dim_source s WHERE s.source_name = %s""", (name,))[0]
        lines = count_lines(RAW_DIR / SOURCES[name].file_name)
        result.append({"source": name, "file_lines": lines, "facts": facts, "rejected": rejected,
                       "difference": lines - facts - rejected})
    return result


def load_all(conn: Any, names: list[str]) -> int:
    return sum(load_source(conn, SOURCES[n], RAW_DIR / SOURCES[n].file_name) for n in names)


def inserted_or_updated(conn: Any) -> int:
    return int(query(conn, "SELECT ISNULL(SUM(rows_inserted + rows_updated), 0) FROM etl.batch")[0][0])


def run_verification(database: str = "seclog_verify") -> dict[str, Any]:
    result: dict[str, Any] = {"sources": VERIFY_SOURCES}

    recreate_database(database)
    with connect(database) as conn:
        load_all(conn, VERIFY_SOURCES)
        reference = content_hash(conn)
        changed = inserted_or_updated(conn)
        lines_read = load_all(conn, VERIFY_SOURCES)
        result["rerun"] = {"lines_read": lines_read, "rows_changed": inserted_or_updated(conn) - changed,
                           "same_content": content_hash(conn) == reference}
        with transaction(conn) as cursor:
            cursor.execute("DELETE etl.watermark")
        lines_read = load_all(conn, VERIFY_SOURCES)
        result["rerun_after_losing_watermark"] = {
            "lines_read": lines_read, "rows_changed": inserted_or_updated(conn) - changed,
            "same_content": content_hash(conn) == reference}

    recreate_database(database)
    with connect(database) as conn:
        steps = []
        growing = RAW_DIR / "growing_file.part"
        for name in VERIFY_SOURCES:
            data = (RAW_DIR / SOURCES[name].file_name).read_bytes()
            for fraction in [0.3, 0.7, 1.0]:  # the first two cuts fall in the middle of a line
                growing.write_bytes(data[: int(len(data) * fraction)])
                read = load_source(conn, SOURCES[name], growing, closed=fraction == 1.0)
                steps.append({"source": name, "file_fraction": fraction, "lines_read": read})
        growing.unlink()
        result["growing_file"] = {"steps": steps, "same_content": content_hash(conn) == reference}

    recreate_database(database)
    rng = np.random.default_rng(SEED)
    kills = []
    with connect(database) as conn:
        for _ in range(KILLS):
            process = subprocess.Popen([sys.executable, "-m", "securitylog", "load", "--database", database,
                                        "--sources", *VERIFY_SOURCES], stdout=subprocess.DEVNULL)
            time.sleep(float(rng.uniform(0.5, 6.0)))
            was_running = process.poll() is None
            process.send_signal(signal.SIGKILL)
            process.wait()
            lines = int(query(conn, "SELECT ISNULL(SUM(last_line_no), 0) FROM etl.watermark")[0][0])
            problems = inconsistencies(conn)
            conn.commit()
            kills.append({"was_running": was_running, "lines_committed": lines, "problems": problems})
        load_all(conn, VERIFY_SOURCES)
        result["kills"] = {
            "count": sum(k["was_running"] for k in kills),
            "inconsistent_states": sum(bool(k["problems"]) for k in kills),
            "lines_committed_after_each_kill": [k["lines_committed"] for k in kills],
            "same_content_after_resume": content_hash(conn) == reference,
            "abandoned_runs": query(conn, "SELECT COUNT(*) FROM etl.run WHERE status = 'abandoned'")[0][0]}
    return result
