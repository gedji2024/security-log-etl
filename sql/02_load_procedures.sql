-- The caller (Python) owns the transaction: staging, MERGE, batch row and watermark commit together.
CREATE PROCEDURE etl.usp_merge_dates_and_rejects @source_id smallint, @batch_id int
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    INSERT dw.dim_date (date_key, full_date, month_number, weekday_name)
    SELECT CONVERT(int, CONVERT(char(8), d.day, 112)), d.day, MONTH(d.day), DATENAME(weekday, d.day)
    FROM (SELECT CAST(event_time AS date) AS day FROM stg.log_event
          UNION
          SELECT CAST(start_time AS date) FROM stg.net_flow) AS d
    WHERE NOT EXISTS (SELECT 1 FROM dw.dim_date AS x WHERE x.full_date = d.day);

    MERGE etl.rejected_row WITH (HOLDLOCK) AS t
    USING stg.rejected_row AS s ON t.source_id = @source_id AND t.line_no = s.line_no
    WHEN MATCHED THEN UPDATE SET reason = s.reason, raw_line = s.raw_line
    WHEN NOT MATCHED THEN INSERT (source_id, line_no, reason, raw_line, batch_id)
        VALUES (@source_id, s.line_no, s.reason, s.raw_line, @batch_id);
END;
GO

CREATE PROCEDURE etl.usp_load_log_chunk @source_id smallint, @batch_id int
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    IF @@TRANCOUNT = 0 THROW 50001, 'usp_load_log_chunk must run inside a transaction.', 1;

    EXEC etl.usp_merge_dates_and_rejects @source_id, @batch_id;

    MERGE dw.dim_host WITH (HOLDLOCK) AS t
    USING (SELECT DISTINCT address FROM stg.log_event WHERE address IS NOT NULL) AS s
        ON t.address = s.address
    WHEN NOT MATCHED THEN INSERT (address) VALUES (s.address);

    MERGE dw.dim_user WITH (HOLDLOCK) AS t
    USING (SELECT DISTINCT user_name FROM stg.log_event WHERE user_name IS NOT NULL) AS s
        ON t.user_name = s.user_name
    WHEN NOT MATCHED THEN INSERT (user_name) VALUES (s.user_name);

    DECLARE @actions TABLE (action_name nvarchar(10));

    MERGE dw.fact_log_event WITH (HOLDLOCK) AS t
    USING (
        SELECT s.line_no, CONVERT(int, CONVERT(char(8), s.event_time, 112)) AS date_key, s.event_time,
               e.event_type_key, h.host_key, u.user_key, s.process_name, s.process_id, s.repeat_count
        FROM stg.log_event AS s
        LEFT JOIN dw.dim_event_type AS e ON e.event_code = s.event_code -- unknown code -> NOT NULL error
        LEFT JOIN dw.dim_host AS h ON h.address = s.address
        LEFT JOIN dw.dim_user AS u ON u.user_name = s.user_name
    ) AS s ON t.source_id = @source_id AND t.line_no = s.line_no
    -- EXISTS(... EXCEPT ...) is a NULL-safe "something changed": a re-parse corrects old rows.
    WHEN MATCHED AND EXISTS (
        SELECT s.event_time, s.event_type_key, s.host_key, s.user_key, s.process_name, s.process_id, s.repeat_count
        EXCEPT
        SELECT t.event_time, t.event_type_key, t.host_key, t.user_key, t.process_name, t.process_id, t.repeat_count)
    THEN UPDATE SET date_key = s.date_key, event_time = s.event_time, event_type_key = s.event_type_key,
        host_key = s.host_key, user_key = s.user_key, process_name = s.process_name,
        process_id = s.process_id, repeat_count = s.repeat_count, batch_id = @batch_id
    WHEN NOT MATCHED THEN INSERT (source_id, line_no, date_key, event_time, event_type_key, host_key,
        user_key, process_name, process_id, repeat_count, batch_id)
        VALUES (@source_id, s.line_no, s.date_key, s.event_time, s.event_type_key, s.host_key,
        s.user_key, s.process_name, s.process_id, s.repeat_count, @batch_id)
    OUTPUT $action INTO @actions;

    UPDATE etl.batch
    SET rows_inserted = (SELECT COUNT(*) FROM @actions WHERE action_name = 'INSERT'),
        rows_updated  = (SELECT COUNT(*) FROM @actions WHERE action_name = 'UPDATE')
    WHERE batch_id = @batch_id;

    -- A line is either a fact or a reject, never both, even after a re-parse with new rules.
    DELETE r FROM etl.rejected_row AS r JOIN stg.log_event AS s
        ON r.source_id = @source_id AND r.line_no = s.line_no;
    DELETE f FROM dw.fact_log_event AS f JOIN stg.rejected_row AS s
        ON f.source_id = @source_id AND f.line_no = s.line_no;
END;
GO

CREATE PROCEDURE etl.usp_load_flow_chunk @source_id smallint, @batch_id int
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    IF @@TRANCOUNT = 0 THROW 50001, 'usp_load_flow_chunk must run inside a transaction.', 1;

    EXEC etl.usp_merge_dates_and_rejects @source_id, @batch_id;

    MERGE dw.dim_host WITH (HOLDLOCK) AS t
    USING (SELECT src_address AS address FROM stg.net_flow
           UNION SELECT dst_address FROM stg.net_flow) AS s ON t.address = s.address
    WHEN NOT MATCHED THEN INSERT (address) VALUES (s.address);

    MERGE dw.dim_flow_label WITH (HOLDLOCK) AS t
    USING (SELECT DISTINCT label FROM stg.net_flow) AS s ON t.label = s.label
    WHEN NOT MATCHED THEN INSERT (label) VALUES (s.label);

    DECLARE @actions TABLE (action_name nvarchar(10));

    MERGE dw.fact_net_flow WITH (HOLDLOCK) AS t
    USING (
        SELECT s.line_no, CONVERT(int, CONVERT(char(8), s.start_time, 112)) AS date_key, s.start_time,
               s.duration_s, s.protocol, a.host_key AS src_host_key, s.src_port,
               b.host_key AS dst_host_key, s.dst_port, s.state,
               s.total_packets, s.total_bytes, s.src_bytes, l.label_key
        FROM stg.net_flow AS s
        JOIN dw.dim_host AS a ON a.address = s.src_address
        JOIN dw.dim_host AS b ON b.address = s.dst_address
        JOIN dw.dim_flow_label AS l ON l.label = s.label
    ) AS s ON t.source_id = @source_id AND t.line_no = s.line_no
    WHEN MATCHED AND EXISTS (
        SELECT s.start_time, s.duration_s, s.protocol, s.src_host_key, s.src_port, s.dst_host_key,
               s.dst_port, s.state, s.total_packets, s.total_bytes, s.src_bytes, s.label_key
        EXCEPT
        SELECT t.start_time, t.duration_s, t.protocol, t.src_host_key, t.src_port, t.dst_host_key,
               t.dst_port, t.state, t.total_packets, t.total_bytes, t.src_bytes, t.label_key)
    THEN UPDATE SET date_key = s.date_key, start_time = s.start_time, duration_s = s.duration_s,
        protocol = s.protocol, src_host_key = s.src_host_key, src_port = s.src_port,
        dst_host_key = s.dst_host_key, dst_port = s.dst_port, state = s.state,
        total_packets = s.total_packets, total_bytes = s.total_bytes, src_bytes = s.src_bytes,
        label_key = s.label_key, batch_id = @batch_id
    WHEN NOT MATCHED THEN INSERT (source_id, line_no, date_key, start_time, duration_s, protocol,
        src_host_key, src_port, dst_host_key, dst_port, state, total_packets, total_bytes, src_bytes,
        label_key, batch_id)
        VALUES (@source_id, s.line_no, s.date_key, s.start_time, s.duration_s, s.protocol,
        s.src_host_key, s.src_port, s.dst_host_key, s.dst_port, s.state, s.total_packets,
        s.total_bytes, s.src_bytes, s.label_key, @batch_id)
    OUTPUT $action INTO @actions;

    UPDATE etl.batch
    SET rows_inserted = (SELECT COUNT(*) FROM @actions WHERE action_name = 'INSERT'),
        rows_updated  = (SELECT COUNT(*) FROM @actions WHERE action_name = 'UPDATE')
    WHERE batch_id = @batch_id;

    DELETE r FROM etl.rejected_row AS r JOIN stg.net_flow AS s
        ON r.source_id = @source_id AND r.line_no = s.line_no;
    DELETE f FROM dw.fact_net_flow AS f JOIN stg.rejected_row AS s
        ON f.source_id = @source_id AND f.line_no = s.line_no;
END;
GO

CREATE PROCEDURE etl.usp_run_quality_checks
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @now datetime2(3) = SYSUTCDATETIME();

    SELECT x.source_id, x.line_no, x.event_time, x.bad_value, x.missing_value INTO #rows
    FROM (
        SELECT f.source_id, f.line_no, CAST(f.event_time AS datetime2(6)) AS event_time,
               0 AS bad_value,
               CASE WHEN e.is_failed_login = 1 AND (f.host_key IS NULL OR f.user_key IS NULL)
                    THEN 1 ELSE 0 END AS missing_value
        FROM dw.fact_log_event AS f JOIN dw.dim_event_type AS e ON e.event_type_key = f.event_type_key
        UNION ALL
        SELECT source_id, line_no, start_time,
               CASE WHEN duration_s < 0 OR src_bytes < 0 OR total_packets < 1 OR src_bytes > total_bytes
                         OR src_port NOT BETWEEN 0 AND 65535 OR dst_port NOT BETWEEN 0 AND 65535
                    THEN 1 ELSE 0 END,
               CASE WHEN src_port IS NULL OR dst_port IS NULL THEN 1 ELSE 0 END
        FROM dw.fact_net_flow
    ) AS x;

    SELECT source_id, COUNT_BIG(*) AS facts, SUM(bad_value) AS bad_values, SUM(missing_value) AS missing_values,
           SUM(CASE WHEN event_time < previous_time THEN 1 ELSE 0 END) AS out_of_order
    INTO #stats
    FROM (SELECT *, LAG(event_time) OVER (PARTITION BY source_id ORDER BY line_no) AS previous_time
          FROM #rows) AS r
    GROUP BY source_id;

    INSERT etl.dq_result (check_time, source_name, check_name, failed_rows, total_rows, max_failed_pct)
    SELECT @now, s.source_name, c.check_name, c.failed_rows, w.last_line_no, c.max_failed_pct
    FROM dw.dim_source AS s
    JOIN etl.watermark AS w ON w.source_id = s.source_id
    LEFT JOIN #stats AS t ON t.source_id = s.source_id
    CROSS APPLY (SELECT COUNT_BIG(*) AS n FROM etl.rejected_row AS r WHERE r.source_id = s.source_id) AS r
    CROSS APPLY (VALUES
        ('lines = facts + rejects',              ABS(w.last_line_no - ISNULL(t.facts, 0) - r.n), 0.0),
        ('rejected lines',                       r.n,                                            1.0),
        ('event time earlier than previous line', ISNULL(t.out_of_order, 0),                     1.0),
        ('impossible numeric value',             ISNULL(t.bad_values, 0),                        0.0),
        (IIF(s.log_type = 'flow', 'flow without a port', 'failed login without user or host'),
                                                 ISNULL(t.missing_values, 0),                    1.0)
    ) AS c (check_name, failed_rows, max_failed_pct);

    SELECT source_name, check_name, failed_rows, total_rows, max_failed_pct, passed
    FROM etl.dq_result WHERE check_time = @now ORDER BY source_name, check_name;
END;
GO
