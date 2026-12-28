-- Nonclustered indexes added AFTER measuring the queries without them (see results/index_benchmark.json).
CREATE INDEX ix_log_type_time ON dw.fact_log_event (source_id, event_type_key, event_time)
    INCLUDE (host_key, user_key, repeat_count);
GO
CREATE INDEX ix_log_host_time ON dw.fact_log_event (host_key, event_time)
    INCLUDE (event_type_key, user_key, repeat_count);
GO
CREATE INDEX ix_flow_src_time ON dw.fact_net_flow (src_host_key, start_time)
    INCLUDE (dst_host_key, dst_port, state, total_bytes);
GO
