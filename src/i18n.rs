use anyhow::Result;
use bootroot::locale::Locale;

pub(crate) mod audit_store;
pub(crate) mod compose_overrides;
pub(crate) mod en;
pub(crate) mod infra;
pub(crate) mod init;
pub(crate) mod ko;
pub(crate) mod registrar;
pub(crate) mod reinit;
pub(crate) mod rotate;
pub(crate) mod service;
pub(crate) mod status;

pub(crate) struct ServiceNextStepsDaemon<'a> {
    pub(crate) registration_id: &'a str,
    pub(crate) service_name: &'a str,
    pub(crate) instance_id: &'a str,
    pub(crate) hostname: &'a str,
    pub(crate) domain: &'a str,
    pub(crate) cert_path: &'a str,
    pub(crate) key_path: &'a str,
    pub(crate) config_path: &'a str,
}

pub(crate) struct Strings {
    pub(crate) infra_up_completed: &'static str,
    pub(crate) infra_readiness_summary: &'static str,
    pub(crate) readiness_entry_with_health: &'static str,
    pub(crate) readiness_entry_without_health: &'static str,
    pub(crate) infra_unhealthy: &'static str,
    pub(crate) monitoring_up_completed: &'static str,
    pub(crate) monitoring_readiness_summary: &'static str,
    pub(crate) monitoring_unhealthy: &'static str,
    pub(crate) monitoring_status_title: &'static str,
    pub(crate) monitoring_status_profile: &'static str,
    pub(crate) monitoring_status_section_services: &'static str,
    pub(crate) status_entry_with_health: &'static str,
    pub(crate) status_entry_without_health: &'static str,
    pub(crate) monitoring_status_grafana_url: &'static str,
    pub(crate) monitoring_status_grafana_admin_password: &'static str,
    pub(crate) monitoring_status_value_set: &'static str,
    pub(crate) monitoring_status_value_default: &'static str,
    pub(crate) monitoring_status_value_unknown: &'static str,
    pub(crate) monitoring_status_no_services: &'static str,
    pub(crate) monitoring_down_completed: &'static str,
    pub(crate) monitoring_down_reset_grafana: &'static str,
    pub(crate) monitoring_down_reset_grafana_skipped: &'static str,
    pub(crate) monitoring_up_already_running: &'static str,
    pub(crate) error_service_no_container: &'static str,
    pub(crate) init_failed_rollback: &'static str,
    pub(crate) init_rollback_secrets_step_incomplete: &'static str,
    pub(crate) prompt_openbao_root_token: &'static str,
    pub(crate) error_openbao_root_token_required: &'static str,
    pub(crate) warning_openbao_unseal_from_file: &'static str,
    pub(crate) warning_openbao_sealed_non_interactive: &'static str,
    pub(crate) error_openbao_audit_setup_failed: &'static str,
    pub(crate) warning_db_password_rotation_skipped: &'static str,
    pub(crate) warning_secret_id_ttl_exceeds_recommended: &'static str,
    pub(crate) error_secret_id_ttl_exceeds_max: &'static str,
    pub(crate) error_secret_id_ttl_invalid: &'static str,
    pub(crate) error_rn_cidrs_invalid: &'static str,
    pub(crate) error_rn_cidrs_clear_conflict: &'static str,
    pub(crate) error_rn_cidrs_clear_on_add: &'static str,
    pub(crate) prompt_openbao_unseal_from_file_confirm: &'static str,
    pub(crate) error_openbao_unseal_file_empty: &'static str,
    pub(crate) openbao_unseal_source_in_memory: &'static str,
    pub(crate) openbao_unseal_source_prompt: &'static str,
    pub(crate) init_openbao_tls_recreate: &'static str,
    pub(crate) init_openbao_tls_verified: &'static str,
    pub(crate) init_registrar_internal_provisioning: &'static str,
    pub(crate) init_registrar_internal_ready: &'static str,
    pub(crate) init_openbao_already_unsealed: &'static str,
    pub(crate) init_openbao_unseal_from_source: &'static str,
    pub(crate) error_openbao_tls_probe_failed: &'static str,
    pub(crate) error_openbao_unseal_source_unavailable: &'static str,
    pub(crate) error_openbao_unseal_source_still_sealed: &'static str,
    pub(crate) prompt_unseal_threshold: &'static str,
    pub(crate) prompt_unseal_key: &'static str,
    pub(crate) prompt_stepca_password: &'static str,
    pub(crate) prompt_http_hmac: &'static str,
    pub(crate) prompt_db_admin_dsn: &'static str,
    pub(crate) prompt_db_dsn: &'static str,
    pub(crate) prompt_db_user: &'static str,
    pub(crate) prompt_db_password: &'static str,
    pub(crate) prompt_db_name: &'static str,
    pub(crate) error_invalid_unseal_threshold: &'static str,
    pub(crate) error_eab_requires_both: &'static str,
    pub(crate) error_openbao_sealed: &'static str,
    pub(crate) error_openbao_not_active: &'static str,
    pub(crate) error_invalid_db_dsn: &'static str,
    pub(crate) error_db_host_not_single_host: &'static str,
    pub(crate) error_db_host_compose_runtime: &'static str,
    pub(crate) error_postgres_port_binding_unsafe: &'static str,
    pub(crate) error_service_port_binding_unsafe: &'static str,
    pub(crate) error_db_check_failed: &'static str,
    pub(crate) error_db_auth_failed: &'static str,
    pub(crate) error_db_type_unsupported: &'static str,
    pub(crate) error_db_provision_conflict: &'static str,
    pub(crate) error_invalid_db_identifier: &'static str,
    pub(crate) prompt_eab_register_now: &'static str,
    pub(crate) eab_prompt_instructions: &'static str,
    pub(crate) prompt_eab_kid: &'static str,
    pub(crate) prompt_eab_hmac: &'static str,
    pub(crate) prompt_confirm_db_provision: &'static str,
    pub(crate) error_responder_check_failed: &'static str,
    pub(crate) error_responder_unreachable: &'static str,
    pub(crate) error_responder_rejected: &'static str,
    pub(crate) error_responder_ready_timeout_invalid: &'static str,
    pub(crate) error_state_missing: &'static str,
    pub(crate) info_state_lock_waiting: &'static str,
    pub(crate) error_service_duplicate: &'static str,
    pub(crate) error_service_agent_config_conflict: &'static str,
    pub(crate) error_service_agent_config_stale_profile: &'static str,
    pub(crate) error_service_secret_id_path_not_absolute: &'static str,
    pub(crate) error_service_secret_id_path_role_id_collision: &'static str,
    pub(crate) error_service_secret_id_path_eab_collision: &'static str,
    pub(crate) error_service_secret_id_path_inside_secrets_dir: &'static str,
    pub(crate) error_service_secret_id_path_parent_missing: &'static str,
    pub(crate) error_service_secret_id_path_exists: &'static str,
    pub(crate) error_service_secret_id_path_claimed: &'static str,
    pub(crate) error_service_policy_mismatch: &'static str,
    pub(crate) error_service_not_found: &'static str,
    pub(crate) error_service_instance_id_required: &'static str,
    pub(crate) error_value_required: &'static str,
    pub(crate) error_service_name_invalid: &'static str,
    pub(crate) error_service_name_reserved: &'static str,
    pub(crate) error_registration_id_invalid: &'static str,
    pub(crate) error_hostname_invalid: &'static str,
    pub(crate) error_domain_invalid: &'static str,
    pub(crate) error_instance_id_invalid: &'static str,
    pub(crate) error_path_not_found: &'static str,
    pub(crate) error_parent_not_found: &'static str,
    pub(crate) error_path_not_below_secrets_dir: &'static str,
    pub(crate) error_backup_destination_not_regular: &'static str,
    pub(crate) error_registrar_issue_scratch_dir_failed: &'static str,
    pub(crate) error_operation_cancelled: &'static str,
    pub(crate) error_infra_failed: &'static str,
    pub(crate) error_monitoring_failed: &'static str,
    pub(crate) error_init_failed: &'static str,
    pub(crate) error_status_failed: &'static str,
    pub(crate) error_service_add_failed: &'static str,
    pub(crate) error_service_info_failed: &'static str,
    pub(crate) error_service_remove_failed: &'static str,
    pub(crate) error_verify_failed: &'static str,
    pub(crate) error_rotate_failed: &'static str,
    pub(crate) error_details: &'static str,
    pub(crate) error_runtime_init_failed: &'static str,
    pub(crate) error_prompt_write_failed: &'static str,
    pub(crate) error_prompt_flush_failed: &'static str,
    pub(crate) error_prompt_read_failed: &'static str,
    pub(crate) error_prompt_eof: &'static str,
    pub(crate) error_prompt_error_write_failed: &'static str,
    pub(crate) error_file_missing: &'static str,
    pub(crate) error_read_file_failed: &'static str,
    pub(crate) error_write_file_failed: &'static str,
    pub(crate) error_read_dir_failed: &'static str,
    pub(crate) error_read_dir_entry_failed: &'static str,
    pub(crate) error_remove_file_failed: &'static str,
    pub(crate) error_restore_file_failed: &'static str,
    pub(crate) error_resolve_path_failed: &'static str,
    pub(crate) error_generate_secret_failed: &'static str,
    pub(crate) error_db_auth_task_failed: &'static str,
    pub(crate) error_db_provision_task_failed: &'static str,
    pub(crate) error_stepca_password_missing: &'static str,
    pub(crate) error_openbao_client_create_failed: &'static str,
    pub(crate) error_openbao_health_check_failed: &'static str,
    pub(crate) error_openbao_init_status_failed: &'static str,
    pub(crate) error_openbao_init_failed: &'static str,
    pub(crate) error_openbao_seal_status_failed: &'static str,
    pub(crate) error_openbao_unseal_failed: &'static str,
    pub(crate) error_openbao_kv_mount_failed: &'static str,
    pub(crate) error_openbao_kv_mount_status_failed: &'static str,
    pub(crate) error_openbao_approle_auth_failed: &'static str,
    pub(crate) error_openbao_policy_exists_failed: &'static str,
    pub(crate) error_openbao_policy_write_failed: &'static str,
    pub(crate) error_openbao_approle_exists_failed: &'static str,
    pub(crate) error_openbao_approle_create_failed: &'static str,
    pub(crate) error_openbao_role_id_failed: &'static str,
    pub(crate) error_openbao_secret_id_failed: &'static str,
    pub(crate) error_openbao_approle_login_failed: &'static str,
    pub(crate) error_openbao_kv_exists_failed: &'static str,
    pub(crate) error_openbao_kv_write_failed: &'static str,
    pub(crate) error_openbao_kv_read_failed: &'static str,
    pub(crate) error_openbao_kv_delete_failed: &'static str,
    pub(crate) error_openbao_role_output_missing: &'static str,
    pub(crate) error_parse_container_env_failed: &'static str,
    pub(crate) error_parse_container_mounts_failed: &'static str,
    pub(crate) error_command_run_failed: &'static str,
    pub(crate) error_command_failed_status: &'static str,
    pub(crate) error_docker_compose_failed: &'static str,
    pub(crate) error_docker_command_failed: &'static str,
    pub(crate) error_bootroot_agent_run_failed: &'static str,
    pub(crate) error_bootroot_agent_not_found: &'static str,
    pub(crate) error_secrets_dir_resolve_failed: &'static str,
    pub(crate) error_rendered_file_timeout: &'static str,
    pub(crate) error_parse_ca_json_failed: &'static str,
    pub(crate) error_serialize_ca_json_failed: &'static str,
    pub(crate) error_ca_json_db_missing: &'static str,
    pub(crate) error_ca_cert_missing: &'static str,
    pub(crate) error_ca_cert_parse_failed: &'static str,
    pub(crate) error_ca_trust_missing: &'static str,
    pub(crate) error_ca_trust_invalid: &'static str,
    pub(crate) error_ca_trust_empty: &'static str,
    pub(crate) error_parse_state_failed: &'static str,
    pub(crate) error_serialize_state_failed: &'static str,
    pub(crate) prompt_registration_id: &'static str,
    pub(crate) prompt_service_name: &'static str,
    pub(crate) prompt_hostname: &'static str,
    pub(crate) prompt_domain: &'static str,
    pub(crate) prompt_agent_config: &'static str,
    pub(crate) prompt_cert_path: &'static str,
    pub(crate) prompt_key_path: &'static str,
    pub(crate) prompt_instance_id: &'static str,
    pub(crate) prompt_confirm_overwrite_password: &'static str,
    pub(crate) prompt_confirm_overwrite_ca_json: &'static str,
    pub(crate) prompt_confirm_overwrite_state: &'static str,
    pub(crate) prompt_rotate_stepca_password: &'static str,
    pub(crate) prompt_rotate_db: &'static str,
    pub(crate) prompt_rotate_responder_hmac: &'static str,
    pub(crate) prompt_rotate_approle_secret_id: &'static str,
    pub(crate) prompt_rotate_all_approle_secret_ids: &'static str,
    pub(crate) prompt_rotate_infra_approle_secret_id: &'static str,
    pub(crate) init_plan_title: &'static str,
    pub(crate) init_plan_overwrite_password: &'static str,
    pub(crate) init_plan_overwrite_ca_json: &'static str,
    pub(crate) init_plan_overwrite_state: &'static str,
    pub(crate) service_add_summary: &'static str,
    pub(crate) service_add_plan_title: &'static str,
    pub(crate) service_info_summary: &'static str,
    pub(crate) service_summary_registration_id: &'static str,
    pub(crate) service_summary_kind: &'static str,
    pub(crate) service_summary_hostname: &'static str,
    pub(crate) service_summary_domain: &'static str,
    pub(crate) service_summary_delivery_mode: &'static str,
    pub(crate) service_summary_instance_id: &'static str,
    pub(crate) service_summary_notes: &'static str,
    pub(crate) service_summary_post_renew_hook: &'static str,
    pub(crate) service_summary_policy: &'static str,
    pub(crate) service_summary_approle: &'static str,
    pub(crate) service_summary_secret_path: &'static str,
    pub(crate) service_summary_openbao_path: &'static str,
    pub(crate) service_summary_dns_alias_registered: &'static str,
    pub(crate) service_summary_dns_alias_skipped: &'static str,
    pub(crate) service_summary_auto_applied_agent_config: &'static str,
    pub(crate) service_summary_auto_applied_eab_file: &'static str,
    pub(crate) service_scope_bootroot_managed: &'static str,
    pub(crate) service_scope_operator_required: &'static str,
    pub(crate) service_scope_operator_recommended: &'static str,
    pub(crate) service_scope_operator_optional: &'static str,
    pub(crate) service_summary_remote_bootstrap_file: &'static str,
    pub(crate) service_summary_remote_run_command: &'static str,
    pub(crate) service_summary_remote_handoff_title: &'static str,
    pub(crate) service_summary_remote_handoff_service_host: &'static str,
    pub(crate) service_summary_remote_handoff_service_host_no_wrap: &'static str,
    pub(crate) service_summary_remote_placeholder_warning: &'static str,
    pub(crate) service_summary_remote_handoff_status_check: &'static str,
    pub(crate) service_summary_agent_config: &'static str,
    pub(crate) service_summary_cert_path: &'static str,
    pub(crate) service_summary_key_path: &'static str,
    pub(crate) service_summary_next_steps: &'static str,
    pub(crate) service_summary_preview_mode: &'static str,
    pub(crate) service_summary_preview_trust_skipped_no_token: &'static str,
    pub(crate) service_summary_preview_trust_not_found: &'static str,
    pub(crate) service_summary_preview_trust_lookup_failed: &'static str,
    pub(crate) service_summary_remote_idempotent_hint: &'static str,
    pub(crate) service_next_steps_daemon_profile: &'static str,
    pub(crate) service_next_steps_remote_selfheal_keep: &'static str,
    pub(crate) service_next_steps_remote_selfheal_note: &'static str,
    pub(crate) service_snippet_daemon_title: &'static str,
    pub(crate) service_snippet_daemon_run_title: &'static str,
    pub(crate) service_snippet_trust_title: &'static str,
    pub(crate) service_snippet_domain_hint: &'static str,
    pub(crate) verify_plan_title: &'static str,
    pub(crate) verify_summary_title: &'static str,
    pub(crate) verify_registration_id: &'static str,
    pub(crate) verify_service_name: &'static str,
    pub(crate) verify_agent_config: &'static str,
    pub(crate) verify_cert_path: &'static str,
    pub(crate) verify_key_path: &'static str,
    pub(crate) verify_result_ok: &'static str,
    pub(crate) verify_agent_failed: &'static str,
    pub(crate) verify_missing_cert: &'static str,
    pub(crate) verify_missing_key: &'static str,
    pub(crate) verify_empty_cert: &'static str,
    pub(crate) verify_empty_key: &'static str,
    pub(crate) verify_cert_parse_failed: &'static str,
    pub(crate) verify_cert_missing_san: &'static str,
    pub(crate) verify_cert_san_mismatch: &'static str,
    pub(crate) verify_agent_config_load_failed: &'static str,
    pub(crate) verify_ca_bundle_read_failed: &'static str,
    pub(crate) verify_ca_bundle_parse_failed: &'static str,
    pub(crate) verify_ca_bundle_missing_fingerprints: &'static str,
    pub(crate) verify_cert_chain_failed: &'static str,
    pub(crate) status_summary_title: &'static str,
    pub(crate) status_section_infra: &'static str,
    pub(crate) status_section_openbao: &'static str,
    pub(crate) status_section_kv_paths: &'static str,
    pub(crate) status_section_approles: &'static str,
    pub(crate) status_section_services: &'static str,
    pub(crate) status_services_none: &'static str,
    pub(crate) status_openbao_health: &'static str,
    pub(crate) status_openbao_sealed: &'static str,
    pub(crate) status_openbao_kv_mount: &'static str,
    pub(crate) status_kv_path_entry: &'static str,
    pub(crate) status_approle_entry: &'static str,
    pub(crate) status_service_delivery_mode: &'static str,
    pub(crate) status_value_ok: &'static str,
    pub(crate) status_value_unreachable: &'static str,
    pub(crate) status_value_present: &'static str,
    pub(crate) status_value_missing: &'static str,
    pub(crate) status_value_optional_missing: &'static str,
    pub(crate) status_value_unknown: &'static str,
    pub(crate) status_value_invalid: &'static str,
    pub(crate) status_error_infra_unhealthy: &'static str,
    pub(crate) status_error_openbao_unreachable: &'static str,
    pub(crate) status_last_secret_id_rotation: &'static str,
    pub(crate) status_warning_secret_id_rotation_stale: &'static str,
    pub(crate) status_section_registrar_audit: &'static str,
    pub(crate) status_audit_not_configured: &'static str,
    pub(crate) status_audit_unpaired_intents: &'static str,
    pub(crate) status_audit_malformed_records: &'static str,
    pub(crate) status_audit_retention_shortfall: &'static str,
    pub(crate) status_audit_yes: &'static str,
    pub(crate) status_audit_no: &'static str,
    pub(crate) status_warning_audit_unpaired_intents: &'static str,
    pub(crate) status_warning_audit_malformed_records: &'static str,
    pub(crate) status_warning_audit_retention_shortfall: &'static str,
    pub(crate) status_warning_audit_scan_failed: &'static str,
    pub(crate) status_warning_audit_config_not_regular_file: &'static str,
    pub(crate) status_error_agent_config_missing: &'static str,
    pub(crate) summary_title: &'static str,
    pub(crate) summary_openbao_url: &'static str,
    pub(crate) summary_kv_mount: &'static str,
    pub(crate) summary_secrets_dir: &'static str,
    pub(crate) summary_stepca_completed: &'static str,
    pub(crate) summary_stepca_skipped: &'static str,
    pub(crate) summary_openbao_init_completed: &'static str,
    pub(crate) summary_openbao_init_skipped: &'static str,
    pub(crate) summary_root_token: &'static str,
    pub(crate) summary_unseal_key: &'static str,
    pub(crate) summary_stepca_password: &'static str,
    pub(crate) summary_db_dsn: &'static str,
    pub(crate) summary_responder_hmac: &'static str,
    pub(crate) summary_eab_kid: &'static str,
    pub(crate) summary_eab_hmac: &'static str,
    pub(crate) summary_eab_missing: &'static str,
    pub(crate) rotate_summary_title: &'static str,
    pub(crate) rotate_summary_stepca_password: &'static str,
    pub(crate) rotate_summary_restart_stepca: &'static str,
    pub(crate) rotate_summary_db_dsn: &'static str,
    pub(crate) rotate_summary_responder_config: &'static str,
    pub(crate) rotate_summary_reload_responder: &'static str,
    pub(crate) rotate_summary_internal_config: &'static str,
    pub(crate) rotate_summary_approle_secret_id: &'static str,
    pub(crate) rotate_summary_approle_login_ok: &'static str,
    pub(crate) rotate_summary_infra_approle_secret_id: &'static str,
    pub(crate) rotate_summary_infra_agent_restarted: &'static str,
    pub(crate) rotate_summary_infra_approle_login_ok: &'static str,
    pub(crate) rotate_infra_provisioned_role: &'static str,
    pub(crate) rotate_infra_provisioned_role_id: &'static str,
    pub(crate) rotate_infra_provisioned_secret_id: &'static str,
    pub(crate) rotate_infra_cidr_binding_kept: &'static str,
    pub(crate) rotate_infra_cidr_binding_cleared: &'static str,
    pub(crate) error_infra_secret_id_mint_failed: &'static str,
    pub(crate) error_service_secret_id_mint_failed: &'static str,
    pub(crate) rotate_all_no_services: &'static str,
    pub(crate) rotate_all_target_failed: &'static str,
    pub(crate) rotate_all_result: &'static str,
    pub(crate) error_rotate_all_partial_failure: &'static str,
    pub(crate) rotate_summary_self_mint: &'static str,
    pub(crate) rotate_summary_self_mint_login_ok: &'static str,
    pub(crate) warning_self_mint_skipped_non_file: &'static str,
    pub(crate) error_self_mint_failed: &'static str,
    pub(crate) error_self_mint_verify_failed: &'static str,
    pub(crate) error_rotate_bound_cidrs_requires_provisioning: &'static str,
    pub(crate) error_clear_rotate_bound_cidrs_requires_provisioning: &'static str,
    pub(crate) error_if_due_invalid_duration: &'static str,
    pub(crate) error_if_due_out_of_range: &'static str,
    pub(crate) error_if_due_requires_file_auth: &'static str,
    pub(crate) error_if_due_backing_off: &'static str,
    pub(crate) error_if_due_budget_spent: &'static str,
    pub(crate) error_rotate_bound_cidrs_invalid: &'static str,
    pub(crate) rotate_summary_openbao_recovery_targets: &'static str,
    pub(crate) rotate_summary_openbao_recovery_output: &'static str,
    pub(crate) rotate_summary_openbao_recovery_approle_unchanged: &'static str,
    pub(crate) rotate_summary_openbao_recovery_next_steps: &'static str,
    pub(crate) prompt_rotate_openbao_recovery: &'static str,
    pub(crate) error_openbao_recovery_target_required: &'static str,
    pub(crate) error_openbao_recovery_unseal_keys_required: &'static str,
    pub(crate) prompt_rotate_trust_sync: &'static str,
    pub(crate) prompt_rotate_force_reissue: &'static str,
    pub(crate) prompt_rotate_force_reissue_remote: &'static str,
    pub(crate) rotate_summary_trust_sync_global: &'static str,
    pub(crate) rotate_summary_trust_sync_service: &'static str,
    pub(crate) rotate_summary_force_reissue_deleted: &'static str,
    pub(crate) rotate_summary_force_reissue_local_signal: &'static str,
    pub(crate) rotate_summary_force_reissue_requested: &'static str,
    pub(crate) rotate_summary_force_reissue_will_apply: &'static str,
    pub(crate) rotate_summary_force_reissue_completed: &'static str,
    pub(crate) rotate_summary_force_reissue_wait_timeout: &'static str,
    pub(crate) warning_rotation_in_progress: &'static str,
    pub(crate) error_trust_sync_blocked_by_rotation: &'static str,
    pub(crate) prompt_rotate_ca_key: &'static str,
    pub(crate) prompt_rotate_ca_key_full: &'static str,
    pub(crate) rotate_ca_key_full_checklist: &'static str,
    pub(crate) error_rotation_state_corrupt: &'static str,
    pub(crate) error_rotation_mode_mismatch: &'static str,
    pub(crate) error_parse_cert_failed: &'static str,
    pub(crate) warning_stale_backup: &'static str,
    pub(crate) rotate_ca_key_resuming: &'static str,
    pub(crate) rotate_ca_key_phase_backup: &'static str,
    pub(crate) rotate_ca_key_phase_generate: &'static str,
    pub(crate) rotate_ca_key_phase_trust_additive: &'static str,
    pub(crate) rotate_ca_key_phase_restart_stepca: &'static str,
    pub(crate) rotate_ca_key_registrar_internal_repair: &'static str,
    pub(crate) rotate_registrar_internal_complete: &'static str,
    pub(crate) rotate_registrar_internal_up_to_date: &'static str,
    pub(crate) registrar_capabilities_summary: &'static str,
    pub(crate) registrar_issue_complete: &'static str,
    pub(crate) prompt_rotate_registrar_internal: &'static str,
    pub(crate) rotate_ca_key_phase_reissue: &'static str,
    pub(crate) rotate_ca_key_phase_finalize: &'static str,
    pub(crate) rotate_ca_key_phase_cleanup: &'static str,
    pub(crate) rotate_ca_key_skip_migrated: &'static str,
    pub(crate) error_rotate_ca_key_reissue_request_failed: &'static str,
    pub(crate) error_rotate_registrar_targets_list_failed: &'static str,
    pub(crate) error_rotate_agent_config_required: &'static str,
    pub(crate) error_rotate_agent_config_unreadable: &'static str,
    pub(crate) error_rotate_agent_config_malformed: &'static str,
    pub(crate) error_rotate_agent_config_undeserializable: &'static str,
    pub(crate) error_rotate_agent_config_rejected: &'static str,
    pub(crate) rotate_all_target_skipped: &'static str,
    pub(crate) rotate_skip_reason_binding_creating: &'static str,
    pub(crate) rotate_skip_reason_binding_gone: &'static str,
    pub(crate) rotate_all_skipped_result: &'static str,
    pub(crate) rotate_registrar_listing_target: &'static str,
    pub(crate) error_rotate_registrar_identity_not_minted: &'static str,
    pub(crate) error_rotate_registrar_binding_read_failed: &'static str,
    pub(crate) error_rotate_registrar_binding_undecodable: &'static str,
    pub(crate) rotate_ca_key_finalize_blocked: &'static str,
    pub(crate) warning_force_finalize: &'static str,
    pub(crate) warning_force_finalize_full: &'static str,
    pub(crate) rotate_ca_key_complete: &'static str,
    pub(crate) rotate_ca_key_complete_full: &'static str,
    pub(crate) rotate_ca_key_phase_generate_root: &'static str,
    pub(crate) rotate_ca_key_current_fingerprints: &'static str,
    pub(crate) rotate_ca_key_phase_skipped: &'static str,
    pub(crate) error_rotate_endpoint_config_unusable: &'static str,
    pub(crate) error_rotate_endpoint_setting_missing: &'static str,
    pub(crate) error_rotate_endpoint_generation_mismatch: &'static str,
    pub(crate) error_rotate_endpoint_pin_file_missing: &'static str,
    pub(crate) error_rotate_endpoint_pin_file_malformed: &'static str,
    pub(crate) error_rotate_endpoint_pin_file_no_anchor: &'static str,
    pub(crate) rotate_endpoint_check_key_match: &'static str,
    pub(crate) rotate_endpoint_check_validity: &'static str,
    pub(crate) rotate_endpoint_check_chain: &'static str,
    pub(crate) error_rotate_endpoint_client_pair_check_failed: &'static str,
    pub(crate) rotate_ca_key_endpoint_retired_preserved: &'static str,
    pub(crate) rotate_endpoint_retired_absent: &'static str,
    pub(crate) rotate_ca_key_endpoint_pin_widened: &'static str,
    pub(crate) rotate_ca_key_endpoint_pin_unchanged: &'static str,
    pub(crate) rotate_ca_key_endpoint_pin_narrowed: &'static str,
    pub(crate) error_rotate_endpoint_pin_counterpart_missing: &'static str,
    pub(crate) rotate_ca_key_endpoint_surface_already_moved: &'static str,
    pub(crate) rotate_ca_key_endpoint_surface_removed: &'static str,
    pub(crate) rotate_ca_key_endpoint_waiting: &'static str,
    pub(crate) error_rotate_endpoint_surface_not_reissued: &'static str,
    pub(crate) error_rotate_endpoint_still_old_chain: &'static str,
    pub(crate) error_rotate_endpoint_reissued_client_refused: &'static str,
    pub(crate) error_rotate_endpoint_unanswered: &'static str,
    pub(crate) error_rotate_endpoint_before_dial_refused: &'static str,
    pub(crate) error_rotate_endpoint_before_dial_failed: &'static str,
    pub(crate) error_rotate_endpoint_retired_unusable: &'static str,
    pub(crate) warning_rotate_endpoint_refusal_unproven: &'static str,
    pub(crate) error_rotate_endpoint_warning_write_failed: &'static str,
    pub(crate) error_rotate_endpoint_current_not_accepted: &'static str,
    pub(crate) error_rotate_endpoint_retired_still_accepted: &'static str,
    pub(crate) rotate_endpoint_pair_refused: &'static str,
    pub(crate) rotate_ca_key_paused_before_finalize: &'static str,
    pub(crate) rotate_ca_key_phase_generate_root_staged: &'static str,
    pub(crate) rotate_ca_key_phase_generate_staged: &'static str,
    pub(crate) rotate_ca_key_paused_before_stepca: &'static str,
    pub(crate) error_rotation_pause_stepca_switched: &'static str,
    pub(crate) error_rotation_pause_not_staged: &'static str,
    pub(crate) error_rotation_pause_phase4_started: &'static str,
    pub(crate) error_staged_cert_not_new: &'static str,
    pub(crate) error_staged_chain_not_new_root: &'static str,
    pub(crate) error_staged_chain_old_root: &'static str,
    pub(crate) error_step_public_key_unreadable: &'static str,
    pub(crate) error_staged_key_mismatch: &'static str,
    pub(crate) error_staged_key_meta_failed: &'static str,
    pub(crate) error_postgres_cert_not_new_generation: &'static str,
    pub(crate) error_stepca_switch_verification_failed: &'static str,
    pub(crate) error_stepca_restart_policy_unreadable: &'static str,
    pub(crate) rotate_ca_key_phase_switch_stepca: &'static str,
    pub(crate) rotate_ca_key_stepca_removing: &'static str,
    pub(crate) rotate_ca_key_staged_moved: &'static str,
    pub(crate) rotate_ca_key_staged_already_moved: &'static str,
    pub(crate) rotate_ca_key_postgres_reissue_new_generation: &'static str,
    pub(crate) rotate_ca_key_stepca_starting: &'static str,
    pub(crate) warning_rotate_ca_agent_restart_failed: &'static str,
    pub(crate) summary_responder_check_ok: &'static str,
    pub(crate) summary_responder_check_skipped: &'static str,
    pub(crate) summary_db_check_ok: &'static str,
    pub(crate) summary_db_check_skipped: &'static str,
    pub(crate) summary_db_host_resolution: &'static str,
    pub(crate) summary_kv_paths: &'static str,
    pub(crate) summary_approles: &'static str,
    pub(crate) summary_role_id: &'static str,
    pub(crate) summary_secret_id: &'static str,
    pub(crate) summary_next_steps: &'static str,
    pub(crate) next_steps_configure_templates: &'static str,
    pub(crate) next_steps_responder_template: &'static str,
    pub(crate) next_steps_responder_config: &'static str,
    pub(crate) next_steps_responder_url: &'static str,
    pub(crate) next_steps_openbao_agent_stepca_config: &'static str,
    pub(crate) next_steps_openbao_agent_responder_config: &'static str,
    pub(crate) next_steps_openbao_agent_override: &'static str,
    pub(crate) next_steps_reload_services: &'static str,
    pub(crate) next_steps_run_status: &'static str,
    pub(crate) next_steps_eab_hint: &'static str,
    pub(crate) infra_install_completed: &'static str,
    pub(crate) infra_install_port_held_by_own_container: &'static str,
    pub(crate) infra_install_env_written: &'static str,
    pub(crate) infra_install_dirs_created: &'static str,
    pub(crate) error_infra_install_failed: &'static str,
    pub(crate) clean_completed: &'static str,
    pub(crate) clean_confirm: &'static str,
    pub(crate) clean_confirm_certs: &'static str,
    pub(crate) clean_confirm_openbao_only: &'static str,
    pub(crate) clean_openbao_only_completed: &'static str,
    pub(crate) error_init_partial_openbao_state: &'static str,
    pub(crate) error_clean_failed: &'static str,
    pub(crate) error_env_parse_failed: &'static str,
    pub(crate) prompt_save_unseal_keys: &'static str,
    pub(crate) openbao_unseal_keys_saved: &'static str,
    pub(crate) openbao_unseal_keys_not_saved_warning: &'static str,
    pub(crate) openbao_unseal_keys_deleted: &'static str,
    pub(crate) error_openbao_save_unseal_keys_failed: &'static str,
    pub(crate) error_openbao_delete_unseal_keys_failed: &'static str,
    pub(crate) error_remove_dir_failed: &'static str,
    pub(crate) infra_install_stepca_not_checked: &'static str,
    pub(crate) dns_alias_registered: &'static str,
    pub(crate) dns_alias_replaying: &'static str,
    pub(crate) dns_alias_responder_not_running: &'static str,
    pub(crate) dns_alias_connect_failed: &'static str,
    pub(crate) dns_alias_connect_rollback: &'static str,
    pub(crate) dns_alias_connect_recovered: &'static str,
    pub(crate) dns_alias_rollback_failed: &'static str,
    pub(crate) dns_alias_network_not_found: &'static str,
    pub(crate) dns_alias_responder_ambiguous: &'static str,
    pub(crate) error_instance_name_invalid: &'static str,
    pub(crate) error_openbao_user_invalid: &'static str,
    pub(crate) error_openbao_user_recorded_invalid: &'static str,
    pub(crate) error_openbao_user_env_mismatch: &'static str,
    pub(crate) error_openbao_user_env_unrecorded: &'static str,
    pub(crate) error_openbao_user_env_empty: &'static str,
    pub(crate) error_postgres_user_invalid: &'static str,
    pub(crate) error_postgres_user_recorded_invalid: &'static str,
    pub(crate) error_postgres_user_env_mismatch: &'static str,
    pub(crate) error_postgres_user_env_unrecorded: &'static str,
    pub(crate) error_postgres_user_env_empty: &'static str,
    pub(crate) error_service_update_failed: &'static str,
    pub(crate) error_service_update_no_flags: &'static str,
    pub(crate) service_update_summary: &'static str,
    pub(crate) service_update_field_changed: &'static str,
    pub(crate) service_update_rotate_hint: &'static str,
    pub(crate) hint_secret_id_ttl_rotation_cadence: &'static str,
    pub(crate) service_info_secret_id_ttl: &'static str,
    pub(crate) service_info_secret_id_wrap_ttl: &'static str,
    pub(crate) service_info_token_bound_cidrs: &'static str,
    pub(crate) policy_label_inherit: &'static str,
    pub(crate) policy_label_disabled: &'static str,
    pub(crate) policy_label_default_wrap_ttl: &'static str,
    pub(crate) service_update_no_changes: &'static str,
    pub(crate) service_update_hook_value_none: &'static str,
    pub(crate) service_remove_plan_header: &'static str,
    pub(crate) service_remove_plan_approle: &'static str,
    pub(crate) service_remove_plan_policy: &'static str,
    pub(crate) service_remove_plan_kv: &'static str,
    pub(crate) service_remove_plan_artifact: &'static str,
    pub(crate) service_remove_plan_agent_config: &'static str,
    pub(crate) service_remove_plan_artifacts_preserved: &'static str,
    pub(crate) service_remove_dry_run: &'static str,
    pub(crate) service_remove_confirm_prompt: &'static str,
    pub(crate) service_remove_requires_yes: &'static str,
    pub(crate) service_remove_aborted: &'static str,
    pub(crate) service_remove_resource_removed: &'static str,
    pub(crate) service_remove_resource_absent: &'static str,
    pub(crate) service_remove_resource_failed: &'static str,
    pub(crate) service_remove_success: &'static str,
    pub(crate) service_remove_partial_failure: &'static str,
    pub(crate) hint_consumer_reload_required: &'static str,
    pub(crate) hint_consumer_reload_service_with_hook: &'static str,
    pub(crate) hint_consumer_reload_service_without_hook: &'static str,
    pub(crate) hint_consumer_reload_remediation: &'static str,
    pub(crate) hint_reinit_reload_style: &'static str,
    pub(crate) error_openbao_bind_wildcard_required: &'static str,
    pub(crate) error_openbao_bind_tls_flag_required: &'static str,
    pub(crate) error_openbao_bind_tls_missing: &'static str,
    pub(crate) openbao_tls_key_missing: &'static str,
    pub(crate) openbao_tls_key_owner_mismatch: &'static str,
    pub(crate) error_openbao_bind_invalid_format: &'static str,
    pub(crate) error_openbao_bind_ipv6_requires_brackets: &'static str,
    pub(crate) error_openbao_advertise_addr_required: &'static str,
    pub(crate) error_openbao_advertise_addr_invalid: &'static str,
    pub(crate) error_openbao_advertise_addr_ipv6_requires_brackets: &'static str,
    pub(crate) error_openbao_advertise_addr_not_reachable: &'static str,
    pub(crate) error_openbao_advertise_addr_specific_bind_rejected: &'static str,
    pub(crate) error_openbao_override_file_missing: &'static str,
    pub(crate) error_openbao_override_binding_mismatch: &'static str,
    pub(crate) info_openbao_bind_intent_recorded: &'static str,
    pub(crate) info_openbao_bind_intent_cleared: &'static str,
    pub(crate) error_http01_admin_bind_requires_responder: &'static str,
    pub(crate) error_http01_admin_bind_invalid_format: &'static str,
    pub(crate) error_http01_admin_bind_wildcard_required: &'static str,
    pub(crate) error_http01_admin_bind_tls_flag_required: &'static str,
    pub(crate) error_http01_admin_bind_ipv6_requires_brackets: &'static str,
    pub(crate) error_http01_admin_advertise_addr_required: &'static str,
    pub(crate) error_http01_admin_advertise_addr_invalid: &'static str,
    pub(crate) error_http01_admin_advertise_addr_ipv6_requires_brackets: &'static str,
    pub(crate) error_http01_admin_advertise_addr_not_reachable: &'static str,
    pub(crate) error_http01_admin_advertise_addr_specific_bind_rejected: &'static str,
    pub(crate) info_http01_admin_bind_intent_recorded: &'static str,
    pub(crate) info_http01_admin_bind_intent_cleared: &'static str,
    pub(crate) error_http01_admin_override_file_missing: &'static str,
    pub(crate) error_http01_admin_override_binding_mismatch: &'static str,
    pub(crate) error_http01_admin_bind_tls_missing: &'static str,
    pub(crate) error_stepca_bind_requires_stepca: &'static str,
    pub(crate) error_stepca_bind_invalid_format: &'static str,
    pub(crate) error_stepca_bind_wildcard_required: &'static str,
    pub(crate) error_stepca_bind_ipv6_requires_brackets: &'static str,
    pub(crate) error_stepca_advertise_addr_required: &'static str,
    pub(crate) error_stepca_advertise_addr_invalid: &'static str,
    pub(crate) error_stepca_advertise_addr_ipv6_requires_brackets: &'static str,
    pub(crate) error_stepca_advertise_addr_not_reachable: &'static str,
    pub(crate) error_stepca_advertise_addr_specific_bind_rejected: &'static str,
    pub(crate) info_stepca_bind_intent_recorded: &'static str,
    pub(crate) info_stepca_bind_intent_cleared: &'static str,
    pub(crate) error_stepca_override_file_missing: &'static str,
    pub(crate) error_stepca_override_binding_mismatch: &'static str,
    pub(crate) error_registrar_endpoint_host_invalid: &'static str,
    pub(crate) error_registrar_endpoint_domain_invalid: &'static str,
    pub(crate) error_registrar_endpoint_conflict: &'static str,
    pub(crate) info_registrar_endpoint_recorded: &'static str,
    pub(crate) info_openbao_tls_provisioned: &'static str,
    pub(crate) info_postgres_tls_provisioned: &'static str,
    pub(crate) info_postgres_tls_config_written: &'static str,
    pub(crate) info_postgres_tls_waiting: &'static str,
    pub(crate) error_postgres_tls_wait_failed: &'static str,
    pub(crate) info_openbao_hcl_tls_written: &'static str,
    pub(crate) info_openbao_hcl_tls_reverted: &'static str,
    pub(crate) error_openbao_tls_provision_failed: &'static str,
    pub(crate) error_openbao_tls_output_dir_symlink: &'static str,
    pub(crate) error_openbao_tls_key_handover_failed: &'static str,
    pub(crate) error_openbao_tls_key_not_regular_file: &'static str,
    pub(crate) error_postgres_tls_provision_failed: &'static str,
    pub(crate) error_postgres_tls_output_dir_symlink: &'static str,
    pub(crate) error_postgres_tls_key_handover_failed: &'static str,
    pub(crate) error_postgres_tls_key_not_regular_file: &'static str,
    pub(crate) error_openbao_hcl_write_failed: &'static str,
    pub(crate) error_openbao_hcl_audit_stanza_unrecognized: &'static str,
    pub(crate) error_compose_dependencies_unresolved: &'static str,
    pub(crate) error_compose_config_unreadable: &'static str,
    pub(crate) info_openbao_audit_device_set: &'static str,
    pub(crate) info_http01_admin_tls_reverted: &'static str,
    pub(crate) info_http01_admin_tls_provisioned: &'static str,
    pub(crate) error_http01_admin_tls_provision_failed: &'static str,
    pub(crate) error_http01_admin_tls_output_dir_symlink: &'static str,
    pub(crate) error_step_scratch_dir_failed: &'static str,
    pub(crate) error_step_output_invalid: &'static str,
    pub(crate) error_registrar_internal_provision_failed: &'static str,
    pub(crate) error_registrar_internal_staging_symlink: &'static str,
    pub(crate) warning_registrar_internal_acme_file_replaced: &'static str,
    pub(crate) info_infra_tls_renewed: &'static str,
    pub(crate) info_infra_tls_reload: &'static str,
    pub(crate) info_infra_tls_verified: &'static str,
    pub(crate) error_infra_tls_renew_failed: &'static str,
    pub(crate) error_infra_tls_openbao_url_not_https: &'static str,
    pub(crate) error_infra_tls_probe_unreachable: &'static str,
    pub(crate) error_infra_tls_probe_mismatch: &'static str,
    pub(crate) prompt_rotate_infra_tls: &'static str,
    pub(crate) rotate_infra_tls_no_entries: &'static str,
    pub(crate) reinit_plan_title: &'static str,
    pub(crate) reinit_plan_destructive_actions: &'static str,
    pub(crate) reinit_plan_destructive_container: &'static str,
    pub(crate) reinit_plan_destructive_volumes: &'static str,
    pub(crate) reinit_plan_destructive_state_file: &'static str,
    pub(crate) reinit_plan_destructive_runtime_files: &'static str,
    pub(crate) reinit_plan_destructive_service_creds: &'static str,
    pub(crate) reinit_plan_preserved_actions: &'static str,
    pub(crate) reinit_plan_preserved_ca: &'static str,
    pub(crate) reinit_plan_preserved_password: &'static str,
    pub(crate) reinit_plan_preserved_postgres: &'static str,
    pub(crate) reinit_plan_preserved_compose_overrides: &'static str,
    pub(crate) reinit_plan_preserved_intent: &'static str,
    pub(crate) reinit_plan_preserved_intent_section: &'static str,
    pub(crate) reinit_plan_preserved_intent_secrets_dir: &'static str,
    pub(crate) reinit_plan_preserved_intent_openbao_bind: &'static str,
    pub(crate) reinit_plan_preserved_intent_openbao_advertise: &'static str,
    pub(crate) reinit_plan_preserved_intent_http01_bind: &'static str,
    pub(crate) reinit_plan_preserved_intent_http01_advertise: &'static str,
    pub(crate) reinit_plan_preserved_intent_stepca_bind: &'static str,
    pub(crate) reinit_plan_preserved_intent_stepca_advertise: &'static str,
    pub(crate) reinit_plan_preserved_intent_infra_certs: &'static str,
    pub(crate) reinit_plan_preserved_intent_none: &'static str,
    pub(crate) reinit_plan_service_registry_warning: &'static str,
    pub(crate) reinit_confirm: &'static str,
    pub(crate) reinit_completed: &'static str,
    pub(crate) reinit_service_registry_post_summary: &'static str,
    pub(crate) error_reinit_failed: &'static str,
    pub(crate) error_reinit_external_openbao: &'static str,
    pub(crate) error_reinit_container_project_mismatch: &'static str,
    pub(crate) error_reinit_container_missing_compose_label: &'static str,
    pub(crate) error_reinit_root_token_output_unsafe: &'static str,
    pub(crate) error_reinit_root_token_output_not_file: &'static str,
    pub(crate) error_reinit_root_token_output_unwritable: &'static str,
    pub(crate) error_reinit_root_token_persist_failed: &'static str,
    pub(crate) error_reinit_summary_json_not_file: &'static str,
    pub(crate) error_reinit_summary_json_unwritable: &'static str,
    pub(crate) error_reinit_summary_json_unsafe: &'static str,
    pub(crate) error_reinit_classical_key_exchange: &'static str,
    pub(crate) error_reinit_explicit_openbao_url: &'static str,
    pub(crate) error_reinit_stepca_password_missing_with_ca_material: &'static str,
    pub(crate) error_audit_store_agent_config_required: &'static str,
    pub(crate) error_audit_store_agent_config_unreadable: &'static str,
    pub(crate) error_audit_store_agent_config_malformed: &'static str,
    pub(crate) error_audit_store_agent_config_undeserializable: &'static str,
    pub(crate) error_audit_store_agent_config_rejected: &'static str,
    pub(crate) error_registrar_endpoint_tables_rejected: &'static str,
    pub(crate) error_registrar_internal_tables_unreadable: &'static str,
    pub(crate) error_audit_store_enablement_mismatch: &'static str,
    pub(crate) error_audit_store_not_privileged: &'static str,
    pub(crate) error_audit_store_override_stale: &'static str,
    pub(crate) error_audit_store_override_unreadable: &'static str,
    pub(crate) error_audit_store_override_missing: &'static str,
    pub(crate) error_audit_store_dir_invalid: &'static str,
    pub(crate) error_audit_store_dir_unusable: &'static str,
    pub(crate) error_audit_store_ancestor_invalid: &'static str,
    pub(crate) error_audit_store_openbao_invalid: &'static str,
    pub(crate) error_audit_store_layout_failed: &'static str,
    pub(crate) error_audit_store_dir_unrenderable: &'static str,
    pub(crate) audit_store_fault_symlink: &'static str,
    pub(crate) audit_store_fault_not_directory: &'static str,
    pub(crate) audit_store_fault_not_traversable: &'static str,
    pub(crate) audit_store_fault_owner: &'static str,
    pub(crate) audit_store_fault_mode: &'static str,
    pub(crate) error_audit_reserve_store_path_unrenderable: &'static str,
    pub(crate) audit_reserve_path_fault_line_break: &'static str,
    pub(crate) audit_reserve_path_fault_edge_whitespace: &'static str,
    pub(crate) audit_reserve_path_fault_final_backslash: &'static str,
    pub(crate) error_audit_reserve_image_parentless: &'static str,
    pub(crate) error_audit_reserve_staging_inside_store: &'static str,
    pub(crate) error_audit_reserve_below_minimum: &'static str,
    pub(crate) error_audit_reserve_minimum_unreachable: &'static str,
    pub(crate) error_audit_reserve_image_not_regular: &'static str,
    pub(crate) error_audit_reserve_image_size_mismatch: &'static str,
    pub(crate) error_audit_reserve_free_space: &'static str,
    pub(crate) error_audit_reserve_underlying_too_large: &'static str,
    pub(crate) error_audit_reserve_arithmetic: &'static str,
    pub(crate) error_audit_reserve_unreadable: &'static str,
    pub(crate) audit_reserve_figure_allocated: &'static str,
    pub(crate) audit_reserve_figure_underlying: &'static str,
    pub(crate) audit_reserve_figure_available: &'static str,
    pub(crate) audit_reserve_kind_regular: &'static str,
    pub(crate) audit_reserve_kind_directory: &'static str,
    pub(crate) audit_reserve_kind_symlink: &'static str,
    pub(crate) audit_reserve_kind_other: &'static str,
    pub(crate) audit_reserve_mount_description: &'static str,
    pub(crate) audit_reserve_outcome_directory: &'static str,
    pub(crate) audit_reserve_outcome_enforced: &'static str,
    pub(crate) audit_reserve_outcome_not_activated: &'static str,
    pub(crate) audit_reserve_openbao_owner_caveat: &'static str,
    pub(crate) audit_reserve_outstanding_header: &'static str,
    pub(crate) audit_reserve_artifacts_header: &'static str,
    pub(crate) audit_reserve_steps_header: &'static str,
    pub(crate) audit_reserve_no_steps: &'static str,
    pub(crate) audit_reserve_no_steps_unremediable: &'static str,
    pub(crate) audit_reserve_note_stacked: &'static str,
    pub(crate) audit_reserve_finding_store_not_empty: &'static str,
    pub(crate) audit_reserve_finding_image_absent: &'static str,
    pub(crate) audit_reserve_finding_image_sparse: &'static str,
    pub(crate) audit_reserve_finding_image_owner: &'static str,
    pub(crate) audit_reserve_finding_image_mode: &'static str,
    pub(crate) audit_reserve_finding_artifact_absent: &'static str,
    pub(crate) audit_reserve_finding_artifact_differs: &'static str,
    pub(crate) audit_reserve_finding_mount_absent: &'static str,
    pub(crate) audit_reserve_finding_mount_foreign: &'static str,
    pub(crate) audit_reserve_finding_subdir_absent: &'static str,
    pub(crate) audit_reserve_finding_subdir_invalid: &'static str,
    pub(crate) audit_reserve_step_stop_writers: &'static str,
    pub(crate) audit_reserve_step_image: &'static str,
    pub(crate) audit_reserve_step_install: &'static str,
    pub(crate) audit_reserve_step_subdirectories: &'static str,
    pub(crate) audit_reserve_step_rerun: &'static str,
    pub(crate) audit_reserve_outcome_migration_incomplete: &'static str,
    pub(crate) audit_reserve_directory_migration_open: &'static str,
    pub(crate) audit_reserve_finding_migration_holding: &'static str,
    pub(crate) audit_reserve_finding_migration_store_not_empty: &'static str,
    pub(crate) audit_reserve_finding_migration_path_exists: &'static str,
    pub(crate) audit_reserve_finding_migration_mount_absent: &'static str,
    pub(crate) audit_reserve_finding_migration_mount_foreign: &'static str,
    pub(crate) audit_reserve_finding_migration_mount_point: &'static str,
    pub(crate) audit_reserve_finding_migration_holding_kind: &'static str,
    pub(crate) audit_reserve_finding_migration_deferred: &'static str,
    pub(crate) audit_reserve_finding_migration_forbidden_entry: &'static str,
    pub(crate) audit_reserve_finding_migration_arithmetic: &'static str,
    pub(crate) audit_reserve_finding_migration_capacity_fits: &'static str,
    pub(crate) audit_reserve_finding_migration_capacity_short: &'static str,
    pub(crate) audit_reserve_note_migrated_reclaimable: &'static str,
    pub(crate) audit_reserve_note_migrated_reclaimable_unsized: &'static str,
    pub(crate) audit_reserve_note_retained_image_reclaimable: &'static str,
    pub(crate) audit_reserve_figure_source_plus_margin: &'static str,
    pub(crate) audit_reserve_migration_prerequisites: &'static str,
    pub(crate) audit_reserve_migration_window: &'static str,
    pub(crate) audit_reserve_step_aside_rename: &'static str,
    pub(crate) audit_reserve_step_type_guard: &'static str,
    pub(crate) audit_reserve_step_copy: &'static str,
    pub(crate) audit_reserve_step_verify: &'static str,
    pub(crate) audit_reserve_step_closing_rename: &'static str,
    pub(crate) audit_reserve_step_rollback: &'static str,
    pub(crate) error_compose_override_symlink: &'static str,
    pub(crate) error_compose_override_not_directory: &'static str,
    pub(crate) error_compose_override_not_regular_file: &'static str,
    pub(crate) error_compose_override_untrusted_owner: &'static str,
    pub(crate) error_compose_override_writable: &'static str,
    pub(crate) error_compose_override_inside_secrets: &'static str,
    pub(crate) error_compose_override_legacy_exposure: &'static str,
    pub(crate) error_compose_override_legacy_init: &'static str,
    pub(crate) warning_clean_compose_override_skipped: &'static str,
}

/// `Clone` so a message bundle can cross into a `spawn_blocking`
/// closure without the caller giving up its own — it is one `Locale`
/// discriminant, and every string it reaches is `&'static`, so the
/// clone is a byte copy. Deliberately not `Copy`: the crate passes
/// `&Messages` through several hundred signatures, and
/// `clippy::trivially_copy_pass_by_ref` would demand every one of them
/// change.
#[derive(Clone)]
pub(crate) struct Messages {
    locale: Locale,
}

impl Messages {
    pub(crate) fn locale(&self) -> Locale {
        self.locale
    }
    pub(crate) fn new(lang: &str) -> Result<Self> {
        let locale = Locale::parse(lang)?;
        Ok(Self { locale })
    }

    pub(super) fn strings(&self) -> &'static Strings {
        match self.locale {
            Locale::En => &en::STRINGS,
            Locale::Ko => &ko::STRINGS,
        }
    }
}

pub(super) fn format_template(template: &str, pairs: &[(&str, &str)]) -> String {
    let mut output = template.to_string();
    for (key, value) in pairs {
        output = output.replace(&format!("{{{key}}}"), value);
    }
    output
}

/// Creates a default English `Messages` instance for use in tests.
#[cfg(test)]
pub(crate) fn test_messages() -> Messages {
    Messages::new("en").expect("valid language")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rollback's report of a secrets-directory task that did not
    /// complete renders a real task error in both languages, and in
    /// English reads as the sentence printed before it was localized.
    #[tokio::test]
    async fn init_rollback_secrets_step_incomplete_renders_a_task_error() {
        const PANIC: &str = "the secrets-directory step panicked";
        let err = tokio::task::spawn_blocking(|| panic!("{PANIC}"))
            .await
            .expect_err("the task panicked");
        let error = err.to_string();
        assert!(!error.contains('{'), "{error}");
        for locale in ["en", "ko"] {
            let text = Messages::new(locale)
                .unwrap()
                .init_rollback_secrets_step_incomplete(&error);
            assert!(text.contains(&error), "{locale}: {text}");
            assert!(!text.contains('{'), "{locale} left a placeholder: {text}");
        }
        assert_eq!(
            Messages::new("en")
                .unwrap()
                .init_rollback_secrets_step_incomplete(&error),
            format!("Rollback: a secrets-directory step did not complete: {err}")
        );
    }

    /// Nine messages name a container an operator reads or runs.  On a
    /// non-default instance a hard-coded `bootroot-*` names something
    /// that does not exist there, so every one of them has to render the
    /// resolved container name — in both languages.
    #[test]
    fn container_naming_messages_render_the_resolved_container() {
        const OPENBAO: &str = "insight-openbao";
        const HTTP01: &str = "insight-http01";
        for locale in ["en", "ko"] {
            let m = Messages::new(locale).unwrap();
            let rendered = [
                m.clean_confirm_openbao_only(OPENBAO),
                m.dns_alias_replaying(2, HTTP01),
                m.dns_alias_responder_not_running(HTTP01),
                m.dns_alias_connect_failed(HTTP01),
                m.dns_alias_connect_rollback(HTTP01),
                m.dns_alias_rollback_failed(HTTP01, "bootroot_default", "boom"),
                m.reinit_plan_destructive_container(OPENBAO),
                m.error_reinit_container_project_mismatch(OPENBAO, "other", "insight"),
                m.error_reinit_container_missing_compose_label(
                    OPENBAO,
                    "com.docker.compose.project",
                ),
            ];
            for text in &rendered {
                assert!(
                    text.contains(OPENBAO) || text.contains(HTTP01),
                    "{locale}: message does not name the resolved container: {text}"
                );
                assert!(
                    !text.contains("bootroot-openbao") && !text.contains("bootroot-http01"),
                    "{locale}: message still hard-codes a default container name: {text}"
                );
                assert!(!text.contains('{'), "{locale} left a placeholder: {text}");
            }
        }
    }

    /// The `--if-due` refusals name the target, the counts and the
    /// instant they are about, and the budget refusal states both ways
    /// back, in both locales.
    #[test]
    fn if_due_refusals_render_their_values_in_both_locales() {
        for locale in ["en", "ko"] {
            let m = Messages::new(locale).unwrap();
            let backing_off =
                m.error_if_due_backing_off("infra_stepca", 1, 2, "2026-10-10T05:45:00Z");
            let spent = m.error_if_due_budget_spent("all_services", 4, 4);
            let invalid = m.error_if_due_invalid_duration("soon");
            let range = m.error_if_due_out_of_range("13h", "12h");
            for value in ["infra_stepca", "1", "2", "2026-10-10T05:45:00Z"] {
                assert!(backing_off.contains(value), "{locale}: {backing_off}");
            }
            assert!(
                spent.contains("all_services") && spent.contains('4'),
                "{locale}: {spent}"
            );
            assert!(spent.contains("--if-due"), "{locale}: {spent}");
            assert!(invalid.contains("soon"), "{locale}: {invalid}");
            assert!(
                range.contains("13h") && range.contains("12h"),
                "{locale}: {range}"
            );
            for text in [
                backing_off.as_str(),
                spent.as_str(),
                invalid.as_str(),
                range.as_str(),
                m.error_if_due_requires_file_auth(),
            ] {
                assert!(!text.contains('{'), "{locale} left a placeholder: {text}");
            }
        }
    }

    /// `service add`'s alias line is the only place the outcome is
    /// stated, so both locales have to render the count and both have
    /// to say zero on the skipped path — an operator reading Korean
    /// gets the same assertion as one reading English.
    #[test]
    fn dns_alias_summary_messages_state_a_count_in_both_locales() {
        for locale in ["en", "ko"] {
            let m = Messages::new(locale).unwrap();
            let registered = m.service_summary_dns_alias_registered(3);
            let zero = m.service_summary_dns_alias_registered(0);
            let skipped = m.service_summary_dns_alias_skipped();
            assert!(registered.contains('3'), "{locale}: {registered}");
            assert!(zero.contains('0'), "{locale}: {zero}");
            assert!(skipped.contains('0'), "{locale}: {skipped}");
            // The skipped line is the zero line plus the pointer at the
            // warning already on stderr, so one grep finds both.
            assert!(skipped.starts_with(&zero), "{locale}: {skipped}");
            for text in [registered.as_str(), zero.as_str(), skipped] {
                assert!(!text.contains('{'), "{locale} left a placeholder: {text}");
            }
        }
    }

    /// The registrar surface's two summaries are what an operator gets
    /// without `--json`, and both carry the wire token the surface is
    /// versioned by.  That token is protocol rather than prose, so
    /// neither locale may translate or decorate it, and a misspelled
    /// placeholder in one table would drop the one field an operator
    /// cannot otherwise discover without asking for a JSON body.
    #[test]
    fn registrar_surface_summaries_carry_the_api_version_in_every_locale() {
        const API_VERSION: &str = "bootroot.registrar.v1";
        const SOCKET_PATH: &str = "/run/bootroot/registrar.sock";
        const VERBS: &str = "capabilities, issue";
        const IDENTITY: &str = "registrar.host.example.com";
        const NOT_AFTER: &str = "2026-01-02T03:04:05.678Z";

        for locale in ["en", "ko"] {
            let m = Messages::new(locale).unwrap();
            let capabilities = m.registrar_capabilities_summary(API_VERSION, SOCKET_PATH, VERBS);
            let issued = m.registrar_issue_complete(API_VERSION, IDENTITY, NOT_AFTER);

            for value in [API_VERSION, SOCKET_PATH, VERBS] {
                assert!(
                    capabilities.contains(value),
                    "{locale} capabilities summary dropped {value:?}: {capabilities}"
                );
            }
            for value in [API_VERSION, IDENTITY, NOT_AFTER] {
                assert!(
                    issued.contains(value),
                    "{locale} issue summary dropped {value:?}: {issued}"
                );
            }
            for rendered in [&capabilities, &issued] {
                assert!(
                    !rendered.contains('{'),
                    "{locale} left an unsubstituted placeholder: {rendered}"
                );
            }
        }
    }

    /// The recovery command an operator is handed has to name a
    /// container that exists for their instance.
    #[test]
    fn dns_alias_rollback_recovery_command_names_the_instance_container() {
        for locale in ["en", "ko"] {
            let m = Messages::new(locale).unwrap();
            let text = m.dns_alias_rollback_failed("insight-http01", "insight_default", "boom");
            assert!(
                text.contains("docker network connect insight_default insight-http01"),
                "{locale}: {text}"
            );
        }
    }

    /// `error_http01_admin_bind_requires_responder` names the compose
    /// *service*, which does not follow the install identity, so it must
    /// keep reading `bootroot-http01`.
    #[test]
    fn responder_service_message_still_names_the_service() {
        for locale in ["en", "ko"] {
            let m = Messages::new(locale).unwrap();
            assert!(
                m.error_http01_admin_bind_requires_responder()
                    .contains("bootroot-http01"),
                "{locale}: the compose service name must not be instance-scoped"
            );
        }
    }

    /// The `registration_id` prompt and its invalid-value message must be
    /// present, distinct, and localized in both shipped locales — an
    /// operator who runs `service add` under `ko` gets a Korean prompt and
    /// a Korean rejection, not an English fallback.
    #[test]
    fn registration_id_strings_present_in_both_locales() {
        let en = Messages::new("en").unwrap();
        let ko = Messages::new("ko").unwrap();

        for m in [&en, &ko] {
            assert_ne!(m.prompt_registration_id(), "");
            assert_ne!(m.error_registration_id_invalid(), "");
            assert_ne!(
                m.error_registration_id_invalid(),
                m.error_service_name_invalid(),
                "the registration key and the SAN label must not share a message"
            );
        }
        assert_ne!(en.prompt_registration_id(), ko.prompt_registration_id());
        assert_ne!(
            en.error_registration_id_invalid(),
            ko.error_registration_id_invalid()
        );
    }

    #[test]
    fn readiness_entry_templates_identical_across_locales() {
        let en = Messages::new("en").unwrap();
        let ko = Messages::new("ko").unwrap();

        let svc = "test-svc";
        let st = "running";
        let hp = "healthy";

        assert_eq!(
            en.readiness_entry_with_health(svc, st, hp),
            ko.readiness_entry_with_health(svc, st, hp),
        );
        assert_eq!(
            en.readiness_entry_without_health(svc, st),
            ko.readiness_entry_without_health(svc, st),
        );
    }

    #[test]
    fn status_entry_templates_identical_across_locales() {
        let en = Messages::new("en").unwrap();
        let ko = Messages::new("ko").unwrap();

        let svc = "test-svc";
        let st = "running";
        let hp = "healthy";

        assert_eq!(
            en.status_entry_with_health(svc, st, hp),
            ko.status_entry_with_health(svc, st, hp),
        );
        assert_eq!(
            en.status_entry_without_health(svc, st),
            ko.status_entry_without_health(svc, st),
        );
    }

    #[test]
    fn readiness_entry_template_output() {
        let messages = Messages::new("en").unwrap();

        assert_eq!(
            messages.readiness_entry_with_health("nginx", "running", "healthy"),
            "- nginx: running (health: healthy)"
        );
        assert_eq!(
            messages.readiness_entry_without_health("nginx", "running"),
            "- nginx: running"
        );
    }

    #[test]
    fn status_entry_template_output() {
        let messages = Messages::new("en").unwrap();

        assert_eq!(
            messages.status_entry_with_health("nginx", "running", "healthy"),
            "  - nginx: running (health: healthy)"
        );
        assert_eq!(
            messages.status_entry_without_health("nginx", "running"),
            "  - nginx: running"
        );
    }

    #[test]
    fn audit_retention_shortfall_uses_the_active_locale() {
        let en = Messages::new("en").expect("load English messages");
        let ko = Messages::new("ko").expect("load Korean messages");

        assert_eq!(
            en.status_audit_retention_shortfall(true),
            "  - retention shortfall: yes"
        );
        assert_eq!(
            en.status_audit_retention_shortfall(false),
            "  - retention shortfall: no"
        );
        assert_eq!(
            ko.status_audit_retention_shortfall(true),
            "  - 보존 기간 부족: 예"
        );
        assert_eq!(
            ko.status_audit_retention_shortfall(false),
            "  - 보존 기간 부족: 아니요"
        );
    }

    /// The responder readiness failures are the operator's only clue about
    /// what to look at, so every locale must actually substitute their
    /// values.  A misspelled placeholder in one table would otherwise ship a
    /// literal `{endpoint}` and drop the cause the message exists to carry.
    #[test]
    fn responder_failure_templates_substitute_in_every_locale() {
        const ENDPOINT: &str = "http://127.0.0.1:8080/admin/http01";
        const ELAPSED: &str = "60";
        const TRANSPORT_ERROR: &str = "tcp connect error: Connection refused";
        const STATUS: &str = "401 Unauthorized";
        const BODY: &str = "Invalid signature";

        for locale in ["en", "ko"] {
            let messages = Messages::new(locale).unwrap();

            let unreachable =
                messages.error_responder_unreachable(ENDPOINT, ELAPSED, TRANSPORT_ERROR);
            for value in [ENDPOINT, ELAPSED, TRANSPORT_ERROR] {
                assert!(
                    unreachable.contains(value),
                    "{locale} unreachable message dropped {value:?}: {unreachable}"
                );
            }

            let rejected = messages.error_responder_rejected(ENDPOINT, STATUS, BODY);
            for value in [ENDPOINT, STATUS, BODY] {
                assert!(
                    rejected.contains(value),
                    "{locale} rejected message dropped {value:?}: {rejected}"
                );
            }

            for rendered in [&unreachable, &rejected] {
                assert!(
                    !rendered.contains('{'),
                    "{locale} left an unsubstituted placeholder: {rendered}"
                );
            }

            // The two must not read alike: they send an operator to the
            // container and its published port versus the URL and the HMAC.
            assert_ne!(unreachable, rejected);
        }
    }

    /// The `OpenBao` TLS-transition messages (#737) are what an operator
    /// gets when `init` refuses to record an HTTPS URL, and each one
    /// carries the single value that makes it actionable — the probed
    /// URL, the key file, the key source.  A misspelled placeholder in
    /// one locale would ship a literal `{url}` and drop exactly that.
    #[test]
    fn openbao_tls_transition_templates_substitute_in_every_locale() {
        const URL: &str = "https://172.17.0.1:8200";
        const KEYS_PATH: &str = "/srv/bootroot/secrets/openbao/unseal-keys.txt";
        const SOURCE: &str = "/srv/bootroot/keys/shares.txt";

        for locale in ["en", "ko"] {
            let messages = Messages::new(locale).unwrap();

            let cases = [
                (messages.init_openbao_tls_verified(URL), URL),
                (messages.error_openbao_tls_probe_failed(URL), URL),
                (
                    messages.error_openbao_unseal_source_unavailable(KEYS_PATH),
                    KEYS_PATH,
                ),
                (messages.init_openbao_unseal_from_source(SOURCE), SOURCE),
                (
                    messages.error_openbao_unseal_source_still_sealed(SOURCE),
                    SOURCE,
                ),
            ];

            for (rendered, value) in &cases {
                assert!(
                    rendered.contains(value),
                    "{locale} message dropped {value:?}: {rendered}"
                );
                assert!(
                    !rendered.contains('{'),
                    "{locale} left an unsubstituted placeholder: {rendered}"
                );
            }

            // The missing-source error is the one that has to name every
            // way of supplying keys, not just the default file.
            let unavailable = messages.error_openbao_unseal_source_unavailable(KEYS_PATH);
            assert!(
                unavailable.contains("--openbao-unseal-from-file"),
                "{locale} missing-source error does not name the flag: {unavailable}"
            );
        }
    }

    /// The relocation's own catalog, rendered in both locales.
    ///
    /// Every one of these is a verdict about an irreplaceable audit
    /// trail: the holding directory it names, the entry it refuses, the
    /// three capacity figures an operator tells "finish the copy" from
    /// "this will never fit" by. A misspelled placeholder in one table
    /// ships a literal `{holding}` and drops exactly the value that
    /// makes the message actionable, and the outcome is decided in Rust
    /// rather than by reading the text, so nothing else would notice.
    #[test]
    // A table of every migration template against every locale: one
    // entry per message, and the length is the table's rather than a
    // function that grew.
    #[allow(clippy::too_many_lines)]
    fn migration_templates_substitute_in_every_locale() {
        const HOLDING: &str = "/var/lib/bootroot/audit-store.pre-mount";
        const STORE: &str = "/var/lib/bootroot/audit-store";
        const MIGRATED: &str = "/var/lib/bootroot/audit-store.migrated";
        const RETAINED_IMAGE: &str = "/var/lib/bootroot/audit-store.img.old";
        const REFUSAL: &str = "the image is 1 byte and the reserve is 2.";
        const AVAILABLE: u64 = 1_000;
        const SOURCE: u64 = 2_000;
        const MARGIN: u64 = 3_000;

        for locale in ["en", "ko"] {
            let m = Messages::new(locale).unwrap();
            let figure = m.audit_reserve_figure_available(STORE);
            let cases: [(String, Vec<String>); 16] = [
                (
                    m.audit_reserve_outcome_migration_incomplete(STORE),
                    vec![STORE.to_string()],
                ),
                (
                    m.audit_reserve_directory_migration_open(HOLDING, STORE),
                    vec![HOLDING.to_string(), STORE.to_string()],
                ),
                (
                    m.audit_reserve_finding_migration_holding(HOLDING, STORE),
                    vec![HOLDING.to_string(), STORE.to_string()],
                ),
                (
                    m.audit_reserve_finding_migration_store_not_empty(STORE, HOLDING),
                    vec![STORE.to_string(), HOLDING.to_string()],
                ),
                (
                    m.audit_reserve_finding_migration_path_exists(MIGRATED),
                    vec![MIGRATED.to_string()],
                ),
                (m.audit_reserve_finding_migration_mount_absent(), Vec::new()),
                (
                    m.audit_reserve_finding_migration_mount_foreign(STORE, "a tmpfs", HOLDING),
                    vec![STORE.to_string(), HOLDING.to_string()],
                ),
                (
                    m.audit_reserve_finding_migration_mount_point(HOLDING),
                    vec![HOLDING.to_string()],
                ),
                (
                    m.audit_reserve_finding_migration_forbidden_entry(
                        HOLDING,
                        m.audit_reserve_kind_symlink(),
                    ),
                    vec![
                        HOLDING.to_string(),
                        m.audit_reserve_kind_symlink().to_string(),
                    ],
                ),
                (
                    m.audit_reserve_finding_migration_holding_kind(
                        HOLDING,
                        m.audit_reserve_kind_symlink(),
                    ),
                    vec![
                        HOLDING.to_string(),
                        m.audit_reserve_kind_symlink().to_string(),
                    ],
                ),
                (
                    m.audit_reserve_finding_migration_deferred(REFUSAL),
                    vec![REFUSAL.to_string()],
                ),
                (
                    m.audit_reserve_finding_migration_arithmetic(&figure),
                    vec![figure.clone()],
                ),
                (
                    m.audit_reserve_finding_migration_capacity_fits(AVAILABLE, SOURCE, MARGIN),
                    vec![
                        AVAILABLE.to_string(),
                        SOURCE.to_string(),
                        MARGIN.to_string(),
                    ],
                ),
                (
                    m.audit_reserve_finding_migration_capacity_short(AVAILABLE, SOURCE, MARGIN),
                    vec![
                        AVAILABLE.to_string(),
                        SOURCE.to_string(),
                        MARGIN.to_string(),
                    ],
                ),
                (
                    m.audit_reserve_note_migrated_reclaimable(MIGRATED, SOURCE),
                    vec![MIGRATED.to_string(), SOURCE.to_string()],
                ),
                (
                    m.audit_reserve_note_retained_image_reclaimable(RETAINED_IMAGE, SOURCE),
                    vec![RETAINED_IMAGE.to_string(), SOURCE.to_string()],
                ),
            ];
            for (rendered, values) in &cases {
                for value in values {
                    assert!(
                        rendered.contains(value.as_str()),
                        "{locale} message dropped {value:?}: {rendered}"
                    );
                }
                assert!(
                    !rendered.contains('{'),
                    "{locale} left an unsubstituted placeholder: {rendered}"
                );
            }
        }
    }

    /// The rest of the same catalog: the three figure names and the
    /// unsized note, which carry one path each, and the step titles and
    /// standing paragraphs, which carry none. A placeholder left in any
    /// of them is a literal an operator reads.
    #[test]
    fn migration_figures_and_step_titles_carry_no_placeholder_in_any_locale() {
        const HOLDING: &str = "/var/lib/bootroot/audit-store.pre-mount";
        const STORE: &str = "/var/lib/bootroot/audit-store";
        const MIGRATED: &str = "/var/lib/bootroot/audit-store.migrated";

        for locale in ["en", "ko"] {
            let m = Messages::new(locale).unwrap();
            for (rendered, value) in [
                (m.audit_reserve_figure_available(STORE), STORE),
                (m.audit_reserve_figure_underlying(HOLDING), HOLDING),
                (m.audit_reserve_figure_source_plus_margin(HOLDING), HOLDING),
                (
                    m.audit_reserve_note_migrated_reclaimable_unsized(MIGRATED),
                    MIGRATED,
                ),
            ] {
                assert!(
                    rendered.contains(value),
                    "{locale} message dropped {value:?}: {rendered}"
                );
                assert!(
                    !rendered.contains('{'),
                    "{locale} left an unsubstituted placeholder: {rendered}"
                );
            }
            for text in [
                m.audit_reserve_migration_window(),
                m.audit_reserve_migration_prerequisites(),
                m.audit_reserve_step_aside_rename(),
                m.audit_reserve_step_type_guard(),
                m.audit_reserve_step_copy(),
                m.audit_reserve_step_verify(),
                m.audit_reserve_step_closing_rename(),
                m.audit_reserve_step_rollback(),
            ] {
                assert!(
                    !text.contains('{'),
                    "{locale} left a placeholder in a fixed message: {text}"
                );
            }
        }
    }
}
