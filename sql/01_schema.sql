-- Schemas: stg = staging (emptied for every chunk), dw = star schema, etl = control tables.
CREATE SCHEMA stg;
GO
CREATE SCHEMA dw;
GO
CREATE SCHEMA etl;
GO

-- ---------- control tables ----------
CREATE TABLE etl.run (
    run_id       int IDENTITY PRIMARY KEY,
    source_name  varchar(30)  NOT NULL,
    started_at   datetime2(3) NOT NULL DEFAULT SYSUTCDATETIME(),
    finished_at  datetime2(3) NULL,
    status       varchar(10)  NOT NULL DEFAULT 'running'
                 CHECK (status IN ('running', 'succeeded', 'failed', 'abandoned')),
    message      varchar(1000) NULL
);

-- ---------- dimensions ----------
CREATE TABLE dw.dim_source (
    source_id    smallint IDENTITY PRIMARY KEY,
    source_name  varchar(30)  NOT NULL UNIQUE,
    log_type     varchar(10)  NOT NULL,
    licence      varchar(200) NOT NULL,
    source_url   varchar(300) NOT NULL
);

CREATE TABLE dw.dim_date (
    date_key     int  PRIMARY KEY,          -- yyyymmdd
    full_date    date NOT NULL UNIQUE,
    month_number tinyint NOT NULL,
    weekday_name varchar(10) NOT NULL
);

CREATE TABLE dw.dim_host (
    host_key     int IDENTITY PRIMARY KEY,
    address      varchar(255) NOT NULL UNIQUE,
    address_kind AS CAST(CASE
        WHEN address LIKE '%.%.%.%' AND address NOT LIKE '%[^0-9.]%' THEN 'ipv4'
        WHEN address LIKE '%:%' THEN 'ipv6_or_mac'
        ELSE 'name' END AS varchar(12))
);

-- Binary collation: Linux user names are case-sensitive, SQL Server's default comparison is not.
CREATE TABLE dw.dim_user (
    user_key     int IDENTITY PRIMARY KEY,
    user_name    varchar(255) COLLATE Latin1_General_100_BIN2 NOT NULL UNIQUE
);

CREATE TABLE dw.dim_event_type (
    event_type_key  smallint IDENTITY PRIMARY KEY,
    event_code      varchar(40)  NOT NULL UNIQUE,
    is_failed_login bit          NOT NULL,
    description     varchar(200) NOT NULL
);

-- is_failed_login is set on ONE event type per attempt, so an attempt is never counted twice
-- (modern sshd writes both a "Failed password" line and a PAM line for the same attempt).
INSERT dw.dim_event_type (event_code, is_failed_login, description) VALUES
 ('ssh_failed_password',   1, 'sshd: Failed password (including "message repeated N times")'),
 ('legacy_auth_failure',   1, 'sshd(pam_unix) on the 2005 host: the only trace of a failed login'),
 ('ssh_accepted',          0, 'sshd: Accepted password or key'),
 ('ssh_invalid_user',      0, 'sshd: Invalid user (precedes a failed password)'),
 ('pam_auth_failure',      0, 'PAM detail line for a failed password already counted'),
 ('ssh_reverse_dns',       0, 'sshd: reverse DNS mismatch, POSSIBLE BREAK-IN ATTEMPT'),
 ('ssh_disconnect',        0, 'sshd: connection closed or disconnected'),
 ('session_opened',        0, 'PAM session opened'),
 ('session_closed',        0, 'PAM session closed'),
 ('ftp_connection',        0, 'ftpd: connection from a client'),
 ('http_client_error',     0, 'Apache: error line that names a client'),
 ('http_server_message',   0, 'Apache: server message without a client'),
 ('other',                 0, 'Valid line, no specific rule');

CREATE TABLE dw.dim_flow_label (
    label_key    int IDENTITY PRIMARY KEY,
    label        varchar(200) NOT NULL UNIQUE,
    is_botnet    AS CAST(CASE WHEN label LIKE '%Botnet%' THEN 1 ELSE 0 END AS bit) PERSISTED
);

-- ---------- control tables that reference dim_source ----------
CREATE TABLE etl.watermark (
    source_id       smallint PRIMARY KEY REFERENCES dw.dim_source,
    last_line_no    bigint       NOT NULL,
    byte_offset     bigint       NOT NULL,
    last_event_time datetime2(6) NULL,     -- needed to infer the year of syslog lines
    head_bytes      int          NOT NULL, -- length and hash of the start of the file:
    head_sha256     char(64)     NOT NULL, -- detects a replaced or rotated file
    updated_at      datetime2(3) NOT NULL DEFAULT SYSUTCDATETIME()
);

-- One row per committed chunk. Written in the same transaction as the data.
CREATE TABLE etl.batch (
    batch_id      int IDENTITY PRIMARY KEY,
    run_id        int      NOT NULL REFERENCES etl.run,
    source_id     smallint NOT NULL REFERENCES dw.dim_source,
    first_line_no bigint   NOT NULL,
    last_line_no  bigint   NOT NULL,
    rows_read     int      NOT NULL,
    rows_rejected int      NOT NULL,
    rows_inserted int      NOT NULL DEFAULT 0,
    rows_updated  int      NOT NULL DEFAULT 0,
    committed_at  datetime2(3) NOT NULL DEFAULT SYSUTCDATETIME()
);

CREATE TABLE etl.rejected_row (
    source_id  smallint NOT NULL REFERENCES dw.dim_source,
    line_no    bigint   NOT NULL,
    reason     varchar(100)  NOT NULL,
    raw_line   varchar(4000) NOT NULL,
    batch_id   int NOT NULL REFERENCES etl.batch,
    CONSTRAINT pk_rejected_row PRIMARY KEY (source_id, line_no)
);

CREATE TABLE etl.dq_result (
    check_time   datetime2(3) NOT NULL,
    source_name  varchar(30)  NOT NULL,
    check_name   varchar(60)  NOT NULL,
    failed_rows  bigint NOT NULL,
    total_rows   bigint NOT NULL,
    max_failed_pct decimal(6, 3) NOT NULL,
    passed AS CAST(CASE WHEN failed_rows * 100.0 <= max_failed_pct * total_rows
                        THEN 1 ELSE 0 END AS bit)
);

-- ---------- facts: natural key = (source, line number) ----------
-- Identical syslog lines are legitimate, so line content cannot be the key.
CREATE TABLE dw.fact_log_event (
    source_id      smallint NOT NULL REFERENCES dw.dim_source,
    line_no        bigint   NOT NULL,
    date_key       int      NOT NULL REFERENCES dw.dim_date,
    event_time     datetime2(0) NOT NULL,
    event_type_key smallint NOT NULL REFERENCES dw.dim_event_type,
    host_key       int      NULL REFERENCES dw.dim_host,
    user_key       int      NULL REFERENCES dw.dim_user,
    process_name   varchar(60) NULL,
    process_id     int      NULL,
    repeat_count   int      NOT NULL CHECK (repeat_count >= 1),
    batch_id       int      NOT NULL REFERENCES etl.batch,
    CONSTRAINT pk_fact_log_event PRIMARY KEY (source_id, line_no)
);

CREATE TABLE dw.fact_net_flow (
    source_id      smallint NOT NULL REFERENCES dw.dim_source,
    line_no        bigint   NOT NULL,
    date_key       int      NOT NULL REFERENCES dw.dim_date,
    start_time     datetime2(6) NOT NULL,
    duration_s     float    NOT NULL,
    protocol       varchar(12) NOT NULL,
    src_host_key   int      NOT NULL REFERENCES dw.dim_host,
    src_port       int      NULL,
    dst_host_key   int      NOT NULL REFERENCES dw.dim_host,
    dst_port       int      NULL,
    state          varchar(20) NOT NULL,
    total_packets  bigint   NOT NULL,
    total_bytes    bigint   NOT NULL,
    src_bytes      bigint   NOT NULL,
    label_key      int      NOT NULL REFERENCES dw.dim_flow_label,
    batch_id       int      NOT NULL REFERENCES etl.batch,
    CONSTRAINT pk_fact_net_flow PRIMARY KEY (source_id, line_no)
);

-- ---------- staging ----------
CREATE TABLE stg.log_event (
    line_no      bigint NOT NULL PRIMARY KEY,
    event_time   datetime2(0) NOT NULL,
    event_code   varchar(40)  NOT NULL,
    address      varchar(255) NULL,
    user_name    varchar(255) COLLATE Latin1_General_100_BIN2 NULL,
    process_name varchar(60)  NULL,
    process_id   int NULL,
    repeat_count int NOT NULL
);

CREATE TABLE stg.net_flow (
    line_no       bigint NOT NULL PRIMARY KEY,
    start_time    datetime2(6) NOT NULL,
    duration_s    float        NOT NULL,
    protocol      varchar(12)  NOT NULL,
    src_address   varchar(255) NOT NULL,
    src_port      int NULL,
    dst_address   varchar(255) NOT NULL,
    dst_port      int NULL,
    state         varchar(20)  NOT NULL,
    total_packets bigint NOT NULL,
    total_bytes   bigint NOT NULL,
    src_bytes     bigint NOT NULL,
    label         varchar(200) NOT NULL
);

CREATE TABLE stg.rejected_row (
    line_no  bigint        NOT NULL PRIMARY KEY,
    reason   varchar(100)  NOT NULL,
    raw_line varchar(4000) NOT NULL
);
