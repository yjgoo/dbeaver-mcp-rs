use std::collections::HashSet;
use std::sync::OnceLock;

use crate::dbeaver::workspace::DbType;

pub fn forbidden_functions(db_type: DbType) -> &'static HashSet<&'static str> {
    match db_type {
        DbType::Postgresql => postgres_forbidden_functions(),
        DbType::Mysql => mysql_forbidden_functions(),
        DbType::Oracle => oracle_forbidden_functions(),
        DbType::SqlServer => sqlserver_forbidden_functions(),
        DbType::Sqlite => sqlite_forbidden_functions(),
        DbType::Jdbc => jdbc_generic_forbidden_functions(),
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

/// Oracle forbidden functions and package members (matching dbpeek's OracleDialect + sleep/sequence guards).
fn oracle_forbidden_functions() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        [
            // Network & outbound HTTP/TCP/SMTP/LDAP/Cloud
            "utl_http.request",
            "utl_http.request_pieces",
            "utl_http.begin_request",
            "utl_http.get_response",
            "utl_inaddr.get_host_address",
            "utl_inaddr.get_host_name",
            "utl_tcp.open_connection",
            "utl_tcp.write_line",
            "utl_tcp.write_text",
            "utl_tcp.write_raw",
            "utl_tcp.read_line",
            "utl_tcp.read_text",
            "utl_tcp.read_raw",
            "utl_tcp.get_line",
            "utl_tcp.get_text",
            "utl_tcp.get_raw",
            "utl_smtp.open_connection",
            "utl_smtp.mail",
            "utl_smtp.rcpt",
            "utl_smtp.data",
            "utl_smtp.open_data",
            "utl_smtp.close_data",
            "utl_smtp.command",
            "utl_smtp.command_replies",
            "dbms_ldap.init",
            "dbms_ldap.simple_bind_s",
            "dbms_ldap.bind_s",
            "dbms_ldap.search_s",
            "dbms_ldap.search_st",
            "dbms_cloud.send_request",
            "dbms_cloud.get_object",
            "apex_web_service.make_rest_request",
            "apex_web_service.make_rest_request_b",
            "apex_web_service.make_request",
            // Filesystem / URI / XDB / BFILE
            "utl_file.fopen",
            "utl_file.fopen_nchar",
            "httpuritype",
            "xdburitype",
            "dburitype",
            "urifactory.geturi",
            "httpuritype.createuri",
            "xdburitype.createuri",
            "dburitype.createuri",
            "dbms_xslprocessor.read2clob",
            "bfilename",
            "dbms_xdb.createresource",
            "dbms_xdb.createfolder",
            "dbms_xdb_repos.createresource",
            "dbms_xdb_repos.createfolder",
            // Dynamic SQL / XML / Java / Export / Text side effects
            "dbms_xmlgen.getxml",
            "dbms_xmlgen.getxmltype",
            "dbms_xmlgen.newcontext",
            "dbms_xmlquery.getxml",
            "dbms_xmlquery.newcontext",
            "dbms_xmlstore.newcontext",
            "dbms_xmlstore.insertxml",
            "dbms_xmlstore.updatexml",
            "dbms_xmlstore.deletexml",
            "dbms_sql.open_cursor",
            "dbms_sql.execute",
            "dbms_sql.execute_and_fetch",
            "dbms_sql.fetch_rows",
            "dbms_java.runjava",
            "dbms_java.runjava_in_current_session",
            "dbms_java_test.funcall",
            "dbms_export_extension.get_domain_index_tables",
            "dbms_export_extension.get_v2_domain_index_tables",
            "dbms_export_extension.get_domain_index_metadata",
            "drithsx.sn",
            // Locks, pipes, queues & sleep
            "dbms_lock.request",
            "dbms_lock.convert",
            "dbms_lock.release",
            "dbms_lock.sleep",
            "dbms_session.sleep",
            "user_lock.sleep",
            "dbms_pipe.create_pipe",
            "dbms_pipe.remove_pipe",
            "dbms_pipe.send_message",
            "dbms_pipe.receive_message",
            "dbms_aq.enqueue_array",
            "dbms_aq.dequeue_array",
        ]
        .into_iter()
        .collect()
    })
}

/// SQL Server (T-SQL) forbidden functions, rowset providers, and extended stored procedures.
fn sqlserver_forbidden_functions() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        [
            // External network / OLEDB / file access
            "openrowset",
            "opendatasource",
            "openquery",
            "fn_xe_file_target_read_file",
            "fn_trace_gettable",
            "fn_get_audit_file",
            "fn_dblog",
            "fn_dump_dblog",
            // Extended / OLE / command execution stored procedures
            "xp_cmdshell",
            "xp_dirtree",
            "xp_fileexist",
            "xp_subdirs",
            "xp_regread",
            "xp_regwrite",
            "xp_regdeletevalue",
            "xp_regdeletekey",
            "xp_servicecontrol",
            "xp_availablemedia",
            "xp_fixeddrives",
            "xp_loginconfig",
            "xp_msver",
            "sp_oacreate",
            "sp_oamethod",
            "sp_oagetproperty",
            "sp_oasetproperty",
            "sp_oadestroy",
            "sp_configure",
            "sp_executesql",
            "sp_addextendedproc",
            "sp_xml_preparedocument",
            "sp_makewebtask",
            "waitfor",
        ]
        .into_iter()
        .collect()
    })
}

/// SQLite forbidden functions (dynamic extension loading and file I/O extensions).
fn sqlite_forbidden_functions() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        [
            "load_extension",
            "fts3_tokenizer",
            "writefile",
            "readfile",
            "edit",
            "sqlar_compress",
            "sqlar_uncompress",
        ]
        .into_iter()
        .collect()
    })
}

/// Baseline forbidden functions always enforced on Generic JDBC Bridge connections
/// (combined with built-in provider defaults and optional `dialect.json` entries).
fn jdbc_generic_forbidden_functions() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        [
            "load_extension",
            "load_file",
            "pg_read_file",
            "pg_read_binary_file",
            "pg_terminate_backend",
            "pg_sleep",
            "dblink",
            "dblink_exec",
            "lo_import",
            "lo_export",
            "xp_cmdshell",
            "openrowset",
            "opendatasource",
            "openquery",
            "utl_http.request",
            "utl_file.fopen",
            "dbms_lock.sleep",
            "sleep",
            "benchmark",
            "sys_exec",
            "sys_eval",
        ]
        .into_iter()
        .collect()
    })
}
