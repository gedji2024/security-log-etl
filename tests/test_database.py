"""Integration tests on a real SQL Server. They need MSSQL_SA_PASSWORD. Log lines are SYNTHETIC."""

import os
import signal
import subprocess
import sys
from pathlib import Path

import pymssql
import pytest

from securitylog.config import SOURCES
from securitylog.db import connect, query, recreate_database, transaction
from securitylog.loader import load_source
from securitylog.parsers import MESSAGE_RULES
from securitylog.verify import content_hash, inconsistencies

pytestmark = [pytest.mark.db, pytest.mark.skipif("MSSQL_SA_PASSWORD" not in os.environ, reason="no SQL Server")]
DATABASE = "seclog_test"
SSH, FLOW, APACHE = SOURCES["openssh"], SOURCES["ctu46"], SOURCES["apache"]


def failed(second: int, address: str = "192.0.2.1", user: str = "root", minute: int = 0) -> str:
    return f"Dec 10 06:{minute:02}:{second:02} host1 sshd[1]: Failed password for {user} from {address} port 9 ssh2\n"


@pytest.fixture
def conn():
    recreate_database(DATABASE)
    with connect(DATABASE) as connection:
        yield connection


@pytest.fixture
def log(tmp_path: Path) -> Path:
    path = tmp_path / "ssh.log"
    path.write_text("".join(failed(i) for i in range(10)) + "broken line\n")
    return path


def facts(conn) -> int:
    return query(conn, "SELECT COUNT(*) FROM dw.fact_log_event")[0][0]


def test_rerun_and_lost_watermark_create_no_duplicate(conn, log):
    assert load_source(conn, SSH, log, chunk_lines=4) == 11
    before = content_hash(conn)
    assert load_source(conn, SSH, log) == 0
    with transaction(conn) as cursor:
        cursor.execute("DELETE etl.watermark")
    assert load_source(conn, SSH, log) == 11
    assert (facts(conn), content_hash(conn), inconsistencies(conn)) == (10, before, [])
    assert query(conn, "SELECT line_no, reason FROM etl.rejected_row") == [(11, "no syslog header")]


def test_incomplete_last_line_waits_for_the_next_run(conn, log):
    text = log.read_text()
    log.write_text(text + failed(30)[:40])
    assert load_source(conn, SSH, log, closed=False) == 11
    log.write_text(text + failed(30))
    assert load_source(conn, SSH, log, closed=False) == 1
    assert facts(conn) == 11


def test_replaced_file_is_refused(conn, log):
    load_source(conn, SSH, log)
    log.write_text("x" * log.stat().st_size + "\n")
    with pytest.raises(RuntimeError, match="replaced or truncated"):
        load_source(conn, SSH, log)
    assert query(conn, "SELECT TOP 1 status FROM etl.run ORDER BY run_id DESC") == [("failed",)]


def test_error_before_commit_rolls_back_the_chunk(conn, log):
    calls = []

    def fail_on_second_chunk() -> None:
        calls.append(1)
        if len(calls) == 2:
            raise OSError("disk error")

    with pytest.raises(OSError):
        load_source(conn, SSH, log, chunk_lines=4, before_commit=fail_on_second_chunk)
    assert (facts(conn), inconsistencies(conn)) == (4, [])
    load_source(conn, SSH, log)
    assert (facts(conn), inconsistencies(conn)) == (10, [])


def test_process_killed_before_commit(conn, log):
    code = f"""
import os, signal
from pathlib import Path
from securitylog.config import SOURCES
from securitylog.db import connect
from securitylog.loader import load_source
load_source(connect({DATABASE!r}), SOURCES["openssh"], Path({str(log)!r}),
            before_commit=lambda: os.kill(os.getpid(), signal.SIGKILL))
"""
    assert subprocess.run([sys.executable, "-c", code]).returncode == -signal.SIGKILL
    assert (facts(conn), inconsistencies(conn)) == (0, [])
    conn.commit()
    load_source(conn, SSH, log)
    assert facts(conn) == 10
    assert query(conn, "SELECT status FROM etl.run ORDER BY run_id") == [("abandoned",), ("succeeded",)]


def test_corrected_line_is_updated_by_merge(conn, log):
    load_source(conn, SSH, log)
    log.write_text(log.read_text().replace("broken line", failed(50).strip()).replace("root", "Root", 1))
    with transaction(conn) as cursor:
        cursor.execute("DELETE etl.watermark")
    load_source(conn, SSH, log)
    assert query(conn, "SELECT TOP 1 rows_inserted, rows_updated FROM etl.batch ORDER BY batch_id DESC") == [(1, 1)]
    assert query(conn, "SELECT COUNT(*) FROM etl.rejected_row") == [(0,)]
    # Case-sensitive: "root" and "Root" are two Linux accounts.
    assert query(conn, "SELECT COUNT(*) FROM dw.dim_user") == [(2,)]


def test_bursts(conn, tmp_path):
    lines = [failed(i) for i in range(5)] + [failed(i, minute=30) for i in range(5)]  # two bursts
    lines += [failed(i * 10, address="192.0.2.2", minute=i) for i in range(5)]        # too slow
    lines += ["Dec 10 06:31:00 host1 sshd[1]: message repeated 5 times: [ Failed password for amy "
              "from 192.0.2.3 port 9 ssh2]\n",
              "Dec 10 06:40:00 host1 sshd[1]: Accepted password for amy from 192.0.2.3 port 9 ssh2\n"]
    path = tmp_path / "ssh.log"
    path.write_text("".join(lines))
    load_source(conn, SSH, path)
    rows = query(conn, "EXEC dw.usp_failed_login_bursts 'openssh', 60, 5")
    assert [(r[0], r[1].minute, r[3], r[4], r[5] is not None) for r in rows] == [
        ("192.0.2.1", 0, 5, 1, False), ("192.0.2.1", 30, 5, 1, False), ("192.0.2.3", 31, 5, 1, True)]


def test_flow_windows_and_quality_checks(conn, tmp_path):
    template = "2011/08/15 16:43:{:02}.0,1,tcp,147.32.0.1,1,->,192.0.2.{},80,{},0,0,2,{},60,flow={}\n"
    path = tmp_path / "flows.csv"
    path.write_text("".join([
        template.format(1, 1, "S_", 120, "From-Botnet-X"),
        template.format(2, 2, "FSPA_FSPA", 120, "Background"),
        template.format(3, 2, "S_", 10, "Background"),  # more source bytes than total bytes
    ]))
    load_source(conn, FLOW, path)
    row = query(conn, "EXEC dw.usp_flow_windows 'ctu46', '147.32.'")[0]
    assert (row[0], row[2:]) == ("147.32.0.1", (3, 2, 2, 180, 1))
    checks = {r[1]: (r[2], r[5]) for r in query(conn, "EXEC etl.usp_run_quality_checks")}
    assert checks["impossible numeric value"] == (1, False)
    assert checks["lines = facts + rejects"] == (0, True)


def test_every_parser_code_exists_in_the_dimension(conn):
    known = {r[0] for r in query(conn, "SELECT event_code FROM dw.dim_event_type")}
    assert {code for code, _ in MESSAGE_RULES} | {"http_client_error", "http_server_message", "other"} == known


def test_procedure_refuses_to_run_without_transaction():
    recreate_database(DATABASE)
    with connect(DATABASE, autocommit=True) as conn, pytest.raises(pymssql.Error, match="inside a transaction"):
        conn.cursor().execute("EXEC etl.usp_load_log_chunk 1, 1")
