-- First time each address appears in each source.
CREATE VIEW dw.v_first_seen_host AS
SELECT s.source_name, h.address, MIN(f.event_time) AS first_seen, MAX(f.event_time) AS last_seen,
       COUNT_BIG(*) AS events,
       SUM(CASE WHEN e.is_failed_login = 1 THEN f.repeat_count ELSE 0 END) AS failed_logins
FROM dw.fact_log_event AS f
JOIN dw.dim_source AS s ON s.source_id = f.source_id
JOIN dw.dim_host AS h ON h.host_key = f.host_key
JOIN dw.dim_event_type AS e ON e.event_type_key = f.event_type_key
GROUP BY s.source_name, h.address;
GO

CREATE VIEW dw.v_failed_logins_daily AS
SELECT s.source_name, d.full_date, SUM(f.repeat_count) AS failed_logins,
       COUNT(DISTINCT f.host_key) AS hosts, COUNT(DISTINCT f.user_key) AS users
FROM dw.fact_log_event AS f
JOIN dw.dim_source AS s ON s.source_id = f.source_id
JOIN dw.dim_date AS d ON d.date_key = f.date_key
JOIN dw.dim_event_type AS e ON e.event_type_key = f.event_type_key AND e.is_failed_login = 1
GROUP BY s.source_name, d.full_date;
GO

-- Bursts: at least @min_failures failed logins from one address within @window_seconds.
-- A failure belongs to a burst when the (@min_failures - 1)-th failure before it is recent enough.
-- Overlapping windows are then joined into one burst (gaps-and-islands).
CREATE PROCEDURE dw.usp_failed_login_bursts
    @source_name varchar(30), @window_seconds int = 300, @min_failures int = 20,
    @from datetime2(0) = '0001-01-01', @to datetime2(0) = '9999-12-31'
AS
BEGIN
    SET NOCOUNT ON;
    IF @min_failures < 2 THROW 50002, '@min_failures must be at least 2.', 1;
    WITH failures AS (  -- "message repeated 5 times" counts as 5 failures
        SELECT f.host_key, f.user_key, f.event_time, f.line_no, g.value AS copy_no
        FROM dw.fact_log_event AS f
        JOIN dw.dim_source AS s ON s.source_id = f.source_id AND s.source_name = @source_name
        JOIN dw.dim_event_type AS e ON e.event_type_key = f.event_type_key AND e.is_failed_login = 1
        CROSS APPLY GENERATE_SERIES(1, f.repeat_count) AS g
        WHERE f.host_key IS NOT NULL AND f.event_time >= @from AND f.event_time < @to
    ), marked AS (      -- window that ends at each failure
        SELECT *, LAG(event_time, @min_failures - 1) OVER
                     (PARTITION BY host_key ORDER BY event_time, line_no, copy_no) AS window_start
        FROM failures
    ), hits AS (
        SELECT host_key, window_start, event_time AS window_end, line_no, copy_no,
               MAX(event_time) OVER (PARTITION BY host_key ORDER BY event_time, line_no, copy_no
                                     ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS previous_end
        FROM marked WHERE DATEDIFF_BIG(second, window_start, event_time) <= @window_seconds
    ), islands AS (
        SELECT *, SUM(CASE WHEN window_start <= previous_end THEN 0 ELSE 1 END) OVER
                     (PARTITION BY host_key ORDER BY window_end, line_no, copy_no
                      ROWS UNBOUNDED PRECEDING) AS burst_no
        FROM hits
    ), bursts AS (
        SELECT host_key, burst_no, MIN(window_start) AS burst_start, MAX(window_end) AS burst_end
        FROM islands GROUP BY host_key, burst_no
    )
    SELECT h.address, b.burst_start, b.burst_end, x.failures, x.users,
           (SELECT MIN(a.event_time) FROM dw.fact_log_event AS a
            JOIN dw.dim_event_type AS e ON e.event_type_key = a.event_type_key
            JOIN dw.dim_source AS s ON s.source_id = a.source_id
            WHERE e.event_code = 'ssh_accepted' AND s.source_name = @source_name
              AND a.host_key = b.host_key AND a.event_time >= b.burst_start) AS first_success_after
    FROM bursts AS b
    JOIN dw.dim_host AS h ON h.host_key = b.host_key
    CROSS APPLY (SELECT COUNT(*) AS failures, COUNT(DISTINCT f.user_key) AS users FROM failures AS f
                 WHERE f.host_key = b.host_key AND f.event_time BETWEEN b.burst_start AND b.burst_end) AS x
    ORDER BY x.failures DESC, h.address, b.burst_start;
END;
GO

-- One row per source address and minute: the scores compared in the detection experiment.
-- "Unanswered" = TCP with no flag from the destination (state ends with _), or UDP in state INT.
CREATE PROCEDURE dw.usp_flow_windows @source_name varchar(30), @address_prefix varchar(20)
AS
BEGIN
    SET NOCOUNT ON;
    SELECT h.address, DATEDIFF(minute, '2011-01-01', f.start_time) AS minute_no,
           COUNT(*) AS flows,
           COUNT(DISTINCT f.dst_host_key) AS destinations,
           COUNT(DISTINCT CASE WHEN f.state LIKE '%[_]' OR f.state = 'INT'
                               THEN f.dst_host_key END) AS unanswered_destinations,
           SUM(f.src_bytes) AS src_bytes,
           MAX(CAST(l.is_botnet AS int)) AS is_botnet
    FROM dw.fact_net_flow AS f
    JOIN dw.dim_source AS s ON s.source_id = f.source_id AND s.source_name = @source_name
    JOIN dw.dim_host AS h ON h.host_key = f.src_host_key AND h.address LIKE @address_prefix + '%'
    JOIN dw.dim_flow_label AS l ON l.label_key = f.label_key
    GROUP BY h.address, DATEDIFF(minute, '2011-01-01', f.start_time)
    ORDER BY h.address, minute_no;
END;
GO
