use std::collections::HashSet;
use std::sync::OnceLock;

use crate::dbeaver::workspace::DbType;

pub fn forbidden_functions(db_type: DbType) -> &'static HashSet<&'static str> {
    match db_type {
        DbType::Postgresql => postgres_forbidden_functions(),
        DbType::Mysql => mysql_forbidden_functions(),
        DbType::Unsupported => empty_set(),
    }
}

fn empty_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(HashSet::new)
}

/// Complete PostgreSQL forbidden function list (matching dbpeek's PostgresDialect + sequence/sleep guards).
fn postgres_forbidden_functions() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        [
            // Backend / server control
            "pg_terminate_backend",
            "pg_cancel_backend",
            "pg_reload_conf",
            "pg_rotate_logfile",
            "pg_switch_wal",
            "pg_switch_xlog",
            "pg_create_restore_point",
            "pg_backup_start",
            "pg_backup_stop",
            "pg_start_backup",
            "pg_stop_backup",
            "pg_promote",
            "pg_wal_replay_pause",
            "pg_wal_replay_resume",
            "pg_log_backend_memory_contexts",
            "pg_log_standby_snapshot",
            // Stats mutation
            "pg_stat_reset",
            "pg_stat_reset_shared",
            "pg_stat_reset_single_table_counters",
            "pg_stat_reset_single_function_counters",
            "pg_stat_reset_slru",
            "pg_stat_reset_replication_slot",
            "pg_stat_reset_subscription_stats",
            "pg_stat_reset_backend_stats",
            "pg_stat_statements_reset",
            "pg_restore_relation_stats",
            "pg_restore_attribute_stats",
            "pg_clear_relation_stats",
            "pg_clear_attribute_stats",
            "pg_set_relation_stats",
            "pg_set_attribute_stats",
            // Advisory locks
            "pg_advisory_lock",
            "pg_advisory_lock_shared",
            "pg_try_advisory_lock",
            "pg_advisory_xact_lock",
            "pg_try_advisory_lock_shared",
            "pg_advisory_xact_lock_shared",
            "pg_try_advisory_xact_lock",
            "pg_try_advisory_xact_lock_shared",
            "pg_advisory_unlock",
            "pg_advisory_unlock_shared",
            "pg_advisory_unlock_all",
            // Transaction / sequence / notify side effects
            "pg_export_snapshot",
            "pg_current_xact_id",
            "txid_current",
            "pg_notify",
            "nextval",
            "setval",
            // Replication slots & origins
            "pg_create_physical_replication_slot",
            "pg_create_logical_replication_slot",
            "pg_copy_physical_replication_slot",
            "pg_copy_logical_replication_slot",
            "pg_drop_replication_slot",
            "pg_replication_slot_advance",
            "pg_sync_replication_slots",
            "pg_logical_slot_get_changes",
            "pg_logical_slot_get_binary_changes",
            "pg_logical_emit_message",
            "pg_replication_origin_create",
            "pg_replication_origin_drop",
            "pg_replication_origin_advance",
            "pg_replication_origin_session_setup",
            "pg_replication_origin_session_reset",
            "pg_replication_origin_xact_setup",
            "pg_replication_origin_xact_reset",
            "pg_import_system_collations",
            // Dynamic SQL execution helpers
            "query_to_xml",
            "query_to_xmlschema",
            "query_to_xml_and_xmlschema",
            "table_to_xml",
            "table_to_xmlschema",
            "table_to_xml_and_xmlschema",
            "schema_to_xml",
            "schema_to_xmlschema",
            "schema_to_xml_and_xmlschema",
            "database_to_xml",
            "database_to_xmlschema",
            "database_to_xml_and_xmlschema",
            "cursor_to_xml",
            "cursor_to_xmlschema",
            "ts_stat",
            "ts_rewrite",
            "crosstab",
            "crosstab2",
            "crosstab3",
            "crosstab4",
            "connectby",
            // External network / dblink / FDW
            "dblink",
            "dblink_exec",
            "dblink_connect",
            "dblink_connect_u",
            "dblink_disconnect",
            "dblink_open",
            "dblink_fetch",
            "dblink_send_query",
            "dblink_get_result",
            "dblink_close",
            "dblink_get_connections",
            "dblink_cancel_query",
            "dblink_error_message",
            "dblink_is_busy",
            "dblink_get_notify",
            "postgres_fdw_disconnect",
            "postgres_fdw_disconnect_all",
            // Server filesystem access
            "pg_read_file",
            "pg_read_binary_file",
            "pg_ls_dir",
            "pg_stat_file",
            "pg_ls_waldir",
            "pg_ls_tmpdir",
            "pg_ls_archive_statusdir",
            "pg_ls_logdir",
            "pg_ls_replslotdir",
            "pg_ls_logicalsnapdir",
            "pg_ls_logicalmapdir",
            "pg_file_write",
            "pg_file_rename",
            "pg_file_unlink",
            "pg_file_sync",
            "pg_logdir_ls",
            // Large objects
            "lo_import",
            "lo_export",
            "lo_unlink",
            "lo_create",
            "lo_creat",
            "lo_open",
            "lo_put",
            "lo_from_bytea",
            "lo_get",
            "lowrite",
            "loread",
            "lo_truncate",
            "lo_truncate64",
            // Low-level heap/buffer mutation
            "pg_truncate_visibility_map",
            "heap_force_kill",
            "heap_force_freeze",
            "pg_buffercache_evict",
            "pg_buffercache_evict_relation",
            "pg_buffercache_evict_all",
            "pg_prewarm",
            "autoprewarm_start_worker",
            "autoprewarm_dump_now",
            // Config read/write & DoS sleep
            "set_config",
            "current_setting",
            "pg_sleep",
            "pg_sleep_for",
            "pg_sleep_until",
        ]
        .into_iter()
        .collect()
    })
}

/// MySQL forbidden functions (matching dbeaver-mcp's MySQL dialect + lock/file/DoS guards).
fn mysql_forbidden_functions() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        [
            "get_lock",
            "release_lock",
            "release_all_locks",
            "is_free_lock",
            "is_used_lock",
            "load_file",
            "sleep",
            "benchmark",
            "sys_exec",
            "sys_eval",
            "master_pos_wait",
            "source_pos_wait",
            "wait_for_executed_gtid_set",
            "wait_until_sql_thread_after_gtids",
        ]
        .into_iter()
        .collect()
    })
}
