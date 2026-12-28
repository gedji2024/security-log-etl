"""Connection, transaction and database creation."""

import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pymssql

from .config import SOURCES, SQL_DIR


def connect(database: str, autocommit: bool = False) -> Any:
    return pymssql.connect(
        server=os.environ.get("MSSQL_HOST", "127.0.0.1"),
        port=os.environ.get("MSSQL_PORT", "1433"),
        user=os.environ.get("MSSQL_USER", "sa"),
        password=os.environ["MSSQL_SA_PASSWORD"],
        database=database,
        autocommit=autocommit,
        login_timeout=15,
    )


@contextmanager
def transaction(conn: Any) -> Iterator[Any]:
    """Commit everything or nothing. If the process dies, SQL Server rolls back by itself."""
    cursor = conn.cursor()
    try:
        cursor.execute("SET XACT_ABORT ON")
        yield cursor
        conn.commit()
    except BaseException:
        conn.rollback()
        raise


def query(conn: Any, sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    cursor = conn.cursor()
    cursor.execute(sql, params)
    return list(cursor.fetchall())


def run_script(conn: Any, name: str) -> None:
    """Run a .sql file; GO is a batch separator for client tools, not T-SQL."""
    text = (SQL_DIR / name).read_text(encoding="utf-8")
    with transaction(conn) as cursor:
        for batch in re.split(r"(?mi)^GO\s*$", text):
            if batch.strip():
                cursor.execute(batch)


def recreate_database(name: str, with_indexes: bool = True) -> None:
    """DROP and create the database. Only names starting with 'seclog' are accepted."""
    if not re.fullmatch(r"seclog\w*", name):
        raise ValueError(f"refusing to drop database {name!r}")
    with connect("master", autocommit=True) as conn:
        cursor = conn.cursor()
        cursor.execute(
            f"IF DB_ID('{name}') IS NOT NULL BEGIN "
            f"ALTER DATABASE {name} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE {name}; END"
        )
        cursor.execute(f"CREATE DATABASE {name}")
        cursor.execute(f"ALTER DATABASE {name} SET RECOVERY SIMPLE")
    with connect(name) as conn:
        for script in ["01_schema.sql", "02_load_procedures.sql", "03_security_views.sql"]:
            run_script(conn, script)
        if with_indexes:
            run_script(conn, "04_indexes.sql")
        with transaction(conn) as cursor:
            for s in SOURCES.values():
                cursor.execute(
                    "INSERT dw.dim_source (source_name, log_type, licence, source_url) VALUES (%s,%s,%s,%s)",
                    (s.name, s.log_type, s.licence, s.url),
                )
