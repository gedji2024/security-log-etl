"""Incremental load: read new lines after the watermark, one transaction per chunk."""

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import Source
from .db import query, transaction
from .parsers import RejectedLine, parse_apache, parse_flow, parse_syslog

CHUNK_LINES = 50_000
HEAD_BYTES = 4096


@dataclass(frozen=True)
class Watermark:
    line_no: int = 0
    byte_offset: int = 0
    last_event_time: datetime | None = None
    head_bytes: int = 0
    head_sha256: str = hashlib.sha256(b"").hexdigest()


def head_hash(path: Path, size: int) -> str:
    with path.open("rb") as file:
        return hashlib.sha256(file.read(size)).hexdigest()


def read_watermark(conn: Any, source_id: int) -> Watermark:
    rows = query(conn, "SELECT last_line_no, byte_offset, last_event_time, head_bytes, head_sha256 "
                       "FROM etl.watermark WHERE source_id = %s", (source_id,))
    return Watermark(*rows[0]) if rows else Watermark()


def check_same_file(path: Path, mark: Watermark) -> None:
    """The watermark is only valid if the file is the same one, possibly longer."""
    if path.stat().st_size < mark.byte_offset or head_hash(path, mark.head_bytes) != mark.head_sha256:
        raise RuntimeError(f"{path.name} was replaced or truncated since the last load; check it first")


def read_chunk(path: Path, offset: int, max_lines: int, closed: bool) -> tuple[list[str], int]:
    """Read complete lines from a byte offset. A last line without newline is kept only if the
    file is closed; in a live file it may still be growing."""
    lines: list[str] = []
    with path.open("rb") as file:
        file.seek(offset)
        while len(lines) < max_lines and (raw := file.readline()):
            if not raw.endswith(b"\n") and not closed:
                break
            offset += len(raw)
            # Non-ASCII bytes are kept visible as \xNN: attackers control part of this text.
            lines.append(raw.decode("ascii", errors="backslashreplace").rstrip("\r\n"))
    return lines, offset


def parse_lines(
    source: Source, lines: list[str], first_line_no: int, previous: datetime | None
) -> tuple[list[tuple[Any, ...]], list[tuple[Any, ...]], datetime | None]:
    good: list[tuple[Any, ...]] = []
    rejected: list[tuple[Any, ...]] = []
    for line_no, line in enumerate(lines, start=first_line_no):
        try:
            if source.log_type == "syslog":
                row: Any = parse_syslog(line, source.start_year, previous)
            elif source.log_type == "apache":
                row = parse_apache(line)
            else:
                row = parse_flow(line)
            previous = row[0]
            good.append((line_no, *row))
        except RejectedLine as reason:
            rejected.append((line_no, str(reason), line[:4000]))
    return good, rejected, previous


def load_chunk(conn: Any, source: Source, source_id: int, run_id: int, path: Path,
               chunk_lines: int, closed: bool, before_commit: Callable[[], None] | None) -> int:
    """Load one chunk and return the number of lines read. All or nothing."""
    with transaction(conn) as cursor:
        # Staging tables are shared, so only one loader may work at a time.
        cursor.execute("DECLARE @r int; EXEC @r = sp_getapplock 'securitylog_load', 'Exclusive', "
                       "'Transaction', 60000; IF @r < 0 THROW 50003, 'another load is running', 1;")
        mark = read_watermark(conn, source_id)
        check_same_file(path, mark)
        lines, new_offset = read_chunk(path, mark.byte_offset, chunk_lines, closed)
        if not lines:
            return 0
        first, last = mark.line_no + 1, mark.line_no + len(lines)
        good, rejected, last_time = parse_lines(source, lines, first, mark.last_event_time)

        cursor.execute("TRUNCATE TABLE stg.log_event; TRUNCATE TABLE stg.net_flow; "
                       "TRUNCATE TABLE stg.rejected_row")
        flow = source.log_type == "flow"
        if good:
            conn.bulk_copy("stg.net_flow" if flow else "stg.log_event", good)
        if rejected:
            conn.bulk_copy("stg.rejected_row", rejected)

        cursor.execute(
            "INSERT etl.batch (run_id, source_id, first_line_no, last_line_no, rows_read, rows_rejected) "
            "OUTPUT inserted.batch_id VALUES (%s,%s,%s,%s,%s,%s)",
            (run_id, source_id, first, last, len(lines), len(rejected)))
        batch_id = cursor.fetchone()[0]
        procedure = "etl.usp_load_flow_chunk" if flow else "etl.usp_load_log_chunk"
        cursor.execute(f"EXEC {procedure} %s, %s", (source_id, batch_id))

        head_size = min(HEAD_BYTES, new_offset)
        cursor.execute(
            """
            MERGE etl.watermark WITH (HOLDLOCK) AS t
            USING (SELECT %s AS source_id, %s AS line_no, %s AS byte_offset,
                          CAST(%s AS datetime2(6)) AS event_time, %s AS head_bytes, %s AS head_sha256) AS s
                ON t.source_id = s.source_id
            WHEN MATCHED THEN UPDATE SET last_line_no = s.line_no, byte_offset = s.byte_offset,
                last_event_time = s.event_time, head_bytes = s.head_bytes, head_sha256 = s.head_sha256,
                updated_at = SYSUTCDATETIME()
            WHEN NOT MATCHED THEN INSERT (source_id, last_line_no, byte_offset, last_event_time,
                head_bytes, head_sha256)
                VALUES (s.source_id, s.line_no, s.byte_offset, s.event_time, s.head_bytes, s.head_sha256);
            """,
            (source_id, last, new_offset, last_time.isoformat() if last_time else None,
             head_size, head_hash(path, head_size)))
        if before_commit:
            before_commit()  # used by tests to simulate a crash at the worst moment
        return len(lines)


def load_source(conn: Any, source: Source, path: Path, chunk_lines: int = CHUNK_LINES,
                closed: bool = True, before_commit: Callable[[], None] | None = None) -> int:
    """Load all new lines of one file and return how many lines were read."""
    source_id = query(conn, "SELECT source_id FROM dw.dim_source WHERE source_name = %s", (source.name,))[0][0]
    with transaction(conn) as cursor:
        # A run still marked 'running' belongs to a process that died.
        cursor.execute("UPDATE etl.run SET status = 'abandoned', finished_at = SYSUTCDATETIME() "
                       "WHERE source_name = %s AND status = 'running'", (source.name,))
        cursor.execute("INSERT etl.run (source_name) OUTPUT inserted.run_id VALUES (%s)", (source.name,))
        run_id = cursor.fetchone()[0]

    def finish(status: str, message: str | None) -> None:
        with transaction(conn) as cursor:
            cursor.execute("UPDATE etl.run SET status = %s, message = %s, finished_at = SYSUTCDATETIME() "
                           "WHERE run_id = %s", (status, message, run_id))

    total = 0
    try:
        while read := load_chunk(conn, source, source_id, run_id, path, chunk_lines, closed, before_commit):
            total += read
    except Exception as error:
        finish("failed", str(error)[:1000])
        raise
    finish("succeeded", None)
    return total
