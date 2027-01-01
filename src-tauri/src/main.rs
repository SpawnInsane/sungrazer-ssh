#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

// The agent core (policy, settings, transcript tap) is built ahead of the
// Settings pane and agent dock that consume it.
#[allow(dead_code)]
mod agent;
#[allow(dead_code)]
mod agent_connection;
mod agent_audit;
#[allow(dead_code)]
mod agent_identity;
#[allow(dead_code)]
mod agent_policy;
#[allow(dead_code)]
mod agent_policy_editor;
#[allow(dead_code)]
mod agent_provider;
mod agent_scope;
#[allow(dead_code)]
mod agent_usage;
mod askpass;
mod cipher;
mod cli;
mod clipboard;
mod command_actions;
mod device_backup;
mod diagnostics;
mod exports;
mod external_links;
mod known_hosts;
mod logging;
mod mcp;
mod mcp_clients;
mod platform;
mod post_quantum;
mod profiles;
mod session_login;
mod settings_export;
mod sftp;
mod ssh;
mod sync;
mod sync_crypto;
mod sync_devices;
mod sync_mfa;
mod sync_model;
mod sync_transport;
mod sync_workspace;
mod telnet;
mod update_bridge;
mod updates;
mod vault;
mod window_appearance;

use tauri::{Manager, WindowEvent};

/// Credential-store reads and writes from parallel test threads can race on
/// some platforms (Windows returns stale or missing entries), so tests that
/// touch the OS credential store take this lock for their whole run.
#[cfg(test)]
pub(crate) fn keyring_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn main() {
    if askpass::is_helper() {
        std::process::exit(if askpass::run_helper().is_ok() { 0 } else { 1 });
    }
    // `--export`, `--import` and `--list-sessions` run headlessly; no flags
    // starts the desktop workspace.
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !args.is_empty() {
        if let Ok(directory) = cli::config_dir() {
            let _ = diagnostics::init(&directory);
        }
        if let Some(code) = cli::run_from_args(args) {
            std::process::exit(code);
        }
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(ssh::Sessions::default())
        .manage(sftp::Transfers::default())
        .manage(session_login::LoginPrompts::default())
        .manage(sync_mfa::MfaManager::new())
        .setup(|app| {
            let directory = app.path().app_data_dir()?;
            // Diagnostics come first so a failure in the steps below is on
            // disk for the support report.
            if let Err(err) = diagnostics::init(&directory) {
                eprintln!("sungrazer-ssh: could not start the diagnostic log: {err}");
            }
            // An install from the previous release candidate keeps its device
            // library and saved logins under the old identifier.
            cli::adopt_legacy_library(&directory);
            app.manage(profiles::Profiles::new(directory.clone()));
            app.manage(agent::AgentState::new(directory.clone()));
            app.manage(mcp::McpManager::new(directory.clone()));
            app.manage(sync::SyncManager::new(directory.clone()));
            app.manage(vault::Vault::new(directory));
            mcp::start_on_launch(app.handle().clone());
            // Poll the configured sync in the background so another computer's
            // edits arrive without opening Settings. The first tick waits a
            // little so startup stays quick.
            let auto_sync = app.handle().clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(15));
                loop {
                    sync::auto_sync_tick(&auto_sync);
                    std::thread::sleep(std::time::Duration::from_secs(120));
                }
            });
            // Probe the installed OpenSSH client in the background so the
            // first connection dialog has its key-exchange hint ready without
            // waiting on the probe.
            std::thread::spawn(|| {
                let _ = post_quantum::capabilities();
            });
            diagnostics::info_message("app", "Device library and credential vault are ready");
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main" && matches!(event, WindowEvent::Destroyed) {
                window.state::<ssh::Sessions>().close_all();
                agent_connection::window_closed();
                window.state::<sftp::Transfers>().close_all();
            }
        })
        .invoke_handler(tauri::generate_handler![
            profiles::list_profiles,
            profiles::rename_profile_folder,
            profiles::move_profile_entries,
            profiles::delete_profile_folders,
            profiles::save_profile,
            profiles::update_profiles,
            profiles::delete_profile,
            profiles::import_profiles,
            vault::list_credentials,
            vault::save_credential,
            vault::save_session_login,
            vault::delete_credential,
            session_login::answer_session_prompt,
            session_login::forget_login_memory,
            agent::agent_status,
            agent::agent_save_provider,
            agent::agent_delete_provider,
            agent::agent_set_active_provider,
            agent::agent_clear_key,
            agent::agent_test_provider,
            agent::agent_fetch_models,
            agent::agent_test_provider_draft,
            agent::agent_fetch_models_draft,
            agent::agent_read_instructions,
            agent::agent_write_instructions,
            agent::agent_create_instructions_template,
            agent::agent_open_instructions,
            agent::agent_attach_sessions,
            agent::agent_thread_for_session,
            agent::agent_session_ended,
            agent::agent_chat,
            agent::agent_cancel,
            agent::agent_new_conversation,
            agent::agent_approve,
            agent::agent_device_identity,
            agent::agent_set_platform_override,
            agent::agent_confirm_pending_policy,
            agent::agent_discard_pending_policy,
            agent_connection::agent_connection_failed,
            agent_policy_editor::agent_policy_presets,
            agent_policy_editor::agent_policy_inspect,
            agent_policy_editor::agent_policy_simulate,
            agent_policy_editor::agent_policy_migration_preview,
            agent_usage::agent_usage,
            agent_usage::agent_spend_status,
            agent_usage::agent_spend_set_paused,
            agent_usage::agent_spend_set_critical_confirm,
            agent_usage::agent_spend_increase,
            mcp::mcp_status,
            mcp::mcp_update_config,
            mcp::mcp_copy_config,
            mcp::mcp_regenerate_token,
            mcp::mcp_pending_approvals,
            mcp::mcp_approve,
            mcp_clients::mcp_clients_status,
            mcp_clients::mcp_client_create,
            mcp_clients::mcp_client_update_permissions,
            mcp_clients::mcp_client_regenerate_token,
            mcp_clients::mcp_client_revoke,
            agent_scope::scope_status,
            agent_scope::scope_save_assignment,
            agent_scope::scope_delete_assignment,
            agent_scope::scope_session_shares,
            agent_scope::scope_set_session_share,
            agent_audit::agent_audit_history,
            agent_audit::agent_audit_clear,
            sync::sync_status,
            sync::sync_setup,
            sync_mfa::sync_mfa,
            sync_devices::sync_devices,
            sync::sync_now,
            sync::sync_disconnect,
            sync::sync_pick_folder,
            sync::workspace_sync_bootstrap,
            sync::workspace_sync_update,
            sync::workspace_sync_snapshot,
            settings_export::import_settings_logins,
            device_backup::export_device_backup,
            device_backup::import_backup_credentials,
            device_backup::preview_backup_agent,
            device_backup::import_backup_agent,
            exports::save_text,
            exports::open_printable,
            clipboard::read_clipboard_text,
            known_hosts::list_known_hosts,
            known_hosts::remove_known_host,
            post_quantum::ssh_capabilities,
            platform::windows_build_number,
            ssh::validate_endpoint,
            ssh::start_session,
            ssh::start_network_session,
            ssh::list_serial_ports,
            ssh::start_serial_session,
            ssh::write_session,
            ssh::resize_session,
            ssh::close_session,
            sftp::sftp_connect,
            sftp::sftp_answer_prompt,
            sftp::sftp_list,
            sftp::sftp_search,
            sftp::sftp_cancel_search,
            sftp::sftp_mkdir,
            sftp::sftp_rename,
            sftp::sftp_remove,
            sftp::sftp_rmdir,
            sftp::sftp_close,
            sftp::sftp_download,
            sftp::sftp_upload,
            sftp::sftp_cancel_transfer,
            sftp::sftp_pick_upload_files,
            sftp::sftp_pick_download_folder,
            sftp::sftp_open_local_file,
            sftp::sftp_start_remote_edit,
            sftp::sftp_remote_edit_status,
            sftp::sftp_remote_edit_diff,
            sftp::sftp_save_remote_edit,
            sftp::sftp_discard_remote_edit,
            ssh::set_session_logging,
            command_actions::send_saved_credential,
            command_actions::launch_local,
            diagnostics::diagnostic_log,
            diagnostics::reveal_diagnostic_log,
            diagnostics::log_ui_error,
            diagnostics::log_ui_debug,
            diagnostics::set_debug_logging,
            updates::check_for_update,
            updates::open_release_page,
            updates::open_issue_page,
            external_links::open_external_url,
            updates::install_update,
            updates::restart_app,
            window_appearance::set_window_appearance,
        ])
        .run(tauri::generate_context!())
        .expect("could not launch Sungrazer SSH");
}
