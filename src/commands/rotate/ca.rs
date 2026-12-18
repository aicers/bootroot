use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use bootroot::fs_util::{EntryKind, SecretsTree};
use bootroot::openbao::OpenBaoClient;

use super::helpers::{
    ca_cert_fingerprint, confirm_action, ensure_file_exists, restart_compose_service,
    signal_bootroot_agent, try_restart_container,
};
use super::infra_cert::execute_reload_strategy;
use super::registrar_endpoint::{self, EndpointHost, RetiredOwner, SocketDialer, WaitBudget};
use super::registrar_internal;
use super::registrar_targets::{kv_fanout_targets, registrar_only_targets};
use super::{
    INTERMEDIATE_CA_COMMON_NAME, ROOT_CA_COMMON_NAME, RotateContext, RotateOutcome,
    STEP_CA_HELPER_IMAGE, SURFACE_MOVE_TIMEOUT,
};
use crate::cli::args::{RotateCaKeyArgs, RotateForceReissueArgs, RotateSkipPhase};
use crate::commands::compose_file::compose_file_dir;
use crate::commands::compose_project::ComposeIdentity;
use crate::commands::container_name::BootrootContainer;
use crate::commands::infra::run_docker_with_exec;
use crate::commands::init::{
    POSTGRES_INFRA_CERT_KEY, compute_ca_bundle_pem, compute_ca_fingerprints, fingerprint_ca_cert,
    issue_postgres_tls_cert,
};
use crate::commands::trust::{
    self, RotationMode, RotationState, create_rotation_state_async, delete_rotation_state,
    load_rotation_state, update_rotation_state_async,
};
use crate::i18n::Messages;
use crate::state::{DeliveryMode, ServiceEntry, StateFile};

mod staged;

/// Cadence shared by `--wait` polling for both `remote-bootstrap` (KV
/// payload) and `local-file` (cert on disk) delivery so operators see
/// identical behaviour from `--wait-timeout`.
const REISSUE_WAIT_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

// Phases 0–7 form a single logical workflow; splitting would harm readability.
#[allow(clippy::too_many_lines)]
pub(super) async fn rotate_ca_key(
    ctx: &mut RotateContext,
    client: &OpenBaoClient,
    args: &RotateCaKeyArgs,
    auto_confirm: bool,
    messages: &Messages,
) -> Result<()> {
    // Phase 0 — Pre-flight
    ensure_file_exists(&ctx.paths.root_cert(), messages)?;
    ensure_file_exists(&ctx.paths.intermediate_cert(), messages)?;
    ensure_file_exists(&ctx.paths.stepca_intermediate_key(), messages)?;
    ensure_file_exists(&ctx.paths.stepca_password(), messages)?;
    if args.full {
        ensure_file_exists(&ctx.paths.stepca_root_key(), messages)?;
    }

    let root_fp = ca_cert_fingerprint(&ctx.secrets, &ctx.paths.root_cert(), messages).await?;
    let current_inter_fp =
        ca_cert_fingerprint(&ctx.secrets, &ctx.paths.intermediate_cert(), messages).await?;

    println!(
        "{}",
        messages.rotate_ca_key_current_fingerprints(&root_fp, &current_inter_fp)
    );

    if args.full {
        println!("{}", messages.rotate_ca_key_full_checklist());
    }

    let expected_mode = if args.full {
        RotationMode::Full
    } else {
        RotationMode::IntermediateOnly
    };

    let mut start_phase: u8 = 0;
    let mut resumed = false;
    let loaded_state = load_rotation_state(&ctx.state_dir, messages)?;
    if let Some(state) = &loaded_state
        && state.mode != expected_mode
    {
        let mode_str = if state.mode == RotationMode::Full {
            "full"
        } else {
            "intermediate-only"
        };
        anyhow::bail!(messages.error_rotation_mode_mismatch(mode_str));
    }
    // Decided right after the state is read, before any file, container,
    // ownership or state change: a refusal, or a repeated pause, leaves
    // the host exactly as it found it.
    let staging =
        staged::decide_staging(loaded_state.as_ref(), args.pause_before_step_ca, messages)?;
    if staging == staged::StagingDecision::RepeatPause
        && let Some(state) = &loaded_state
    {
        println!("{}", staged::pause_notice(ctx, state, messages).await?);
        return Ok(());
    }
    let mut rot_state = if let Some(state) = loaded_state {
        println!(
            "{}",
            messages.rotate_ca_key_resuming(&state.phase.to_string())
        );
        start_phase = state.phase;
        resumed = true;
        state
    } else {
        if any_present(
            &ctx.secrets,
            &[
                ctx.paths.intermediate_cert_bak(),
                ctx.paths.intermediate_key_bak(),
            ],
        )
        .await?
        {
            eprintln!("{}", messages.warning_stale_backup());
        }
        if args.full
            && any_present(
                &ctx.secrets,
                &[ctx.paths.root_cert_bak(), ctx.paths.root_key_bak()],
            )
            .await?
        {
            eprintln!("{}", messages.warning_stale_backup());
        }
        let prompt = if args.full {
            messages.prompt_rotate_ca_key_full(&root_fp, &current_inter_fp)
        } else {
            messages.prompt_rotate_ca_key(&root_fp, &current_inter_fp)
        };
        confirm_action(prompt.as_str(), auto_confirm, messages)?;
        RotationState {
            mode: expected_mode,
            started_at: time::OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default(),
            old_root_fp: root_fp.clone(),
            new_root_fp: root_fp,
            old_intermediate_fp: current_inter_fp,
            new_intermediate_fp: String::new(),
            phase: 0,
            staged: staging == staged::StagingDecision::Start { staged: true },
            phase4_started: false,
            stepca_restart_policy: None,
        }
    };

    // Phase 0, on a registrar endpoint host: the endpoint pin file has
    // to be one the rotation can work from, and the registrar client pair
    // of the generation being retired has to be secured before anything
    // can replace it — Phase 6 proves the narrowed trust took effect by
    // showing the endpoint stops accepting exactly that pair. Both come
    // before any backup or generation, so a refusal leaves nothing done.
    let endpoint_host = if registrar_internal::internal_rotation_applies(
        &rot_state.mode,
        ctx.paths.secrets_dir(),
    ) {
        Some(endpoint_phase0(ctx, &rot_state, resumed, messages).await?)
    } else {
        None
    };

    // Converge secrets ownership before reading or rewriting any key
    // material. A host that rotated (or ran the documented manual init)
    // before this change can carry root-owned keys the invoking user
    // cannot even read, which would fail the host-side Phase 1 backup
    // below and, on resume, the later key reads. The sweep repairs that in
    // place and is a no-op when ownership is already correct. It reuses the
    // `STEP_CA_HELPER_IMAGE` the `step` helpers already run, so it adds no
    // new dependency. Runs unconditionally (not gated on `start_phase`)
    // so a resumed rotation converges too.
    crate::commands::infra::sweep_secrets_ownership(
        ctx.paths.secrets_dir(),
        STEP_CA_HELPER_IMAGE,
        messages,
    )?;

    // Phase 1 — Backup
    if start_phase < 1 {
        println!("{}", messages.rotate_ca_key_phase_backup());
        let mut backups = Vec::new();
        if rot_state.mode == RotationMode::Full {
            backups.push((ctx.paths.root_cert(), ctx.paths.root_cert_bak()));
            backups.push((ctx.paths.stepca_root_key(), ctx.paths.root_key_bak()));
        }
        backups.push((
            ctx.paths.intermediate_cert(),
            ctx.paths.intermediate_cert_bak(),
        ));
        backups.push((
            ctx.paths.stepca_intermediate_key(),
            ctx.paths.intermediate_key_bak(),
        ));
        let messages_for_task = messages.clone();
        ctx.secrets
            .run(move |tree| {
                for (src, dst) in &backups {
                    backup_file(tree, src, dst, &messages_for_task)?;
                }
                Ok(())
            })
            .await?;
        rot_state.phase = 1;
        if start_phase == 0 && rot_state.new_intermediate_fp.is_empty() {
            create_rotation_state_async(&ctx.state_dir, &rot_state, messages).await?;
        } else {
            update_rotation_state_async(&ctx.state_dir, &rot_state, messages).await?;
        }
    } else {
        println!("{}", messages.rotate_ca_key_phase_skipped("1"));
    }

    // Phase 2 — Generate new key pair(s)
    if start_phase < 2 && rot_state.staged {
        // Phase 2a and 2b at the staging paths: the live files keep the
        // old generation, which step-ca goes on reading, until Phase 4.
        staged::generate_staged_generation(ctx, &mut rot_state, resumed, messages).await?;
        rot_state.phase = 2;
        update_rotation_state_async(&ctx.state_dir, &rot_state, messages).await?;
    } else if start_phase < 2 {
        if rot_state.mode == RotationMode::Full {
            // Phase 2a — Generate new root CA
            println!("{}", messages.rotate_ca_key_phase_generate_root());
            let pre_root_fp =
                ca_cert_fingerprint(&ctx.secrets, &ctx.paths.root_cert(), messages).await?;
            if pre_root_fp != rot_state.old_root_fp && !rot_state.old_root_fp.is_empty() {
                rot_state.new_root_fp = pre_root_fp;
            } else {
                generate_new_root(ctx, &LIVE_CA_TARGETS, messages)?;
                rot_state.new_root_fp =
                    ca_cert_fingerprint(&ctx.secrets, &ctx.paths.root_cert(), messages).await?;
            }
        }

        // Phase 2b — Generate new intermediate CA (signed by current root on disk)
        println!("{}", messages.rotate_ca_key_phase_generate());
        let pre_fp =
            ca_cert_fingerprint(&ctx.secrets, &ctx.paths.intermediate_cert(), messages).await?;
        if pre_fp != rot_state.old_intermediate_fp && !rot_state.old_intermediate_fp.is_empty() {
            rot_state.new_intermediate_fp = pre_fp;
        } else {
            generate_new_intermediate(ctx, &LIVE_CA_TARGETS, messages)?;
            let new_fp =
                ca_cert_fingerprint(&ctx.secrets, &ctx.paths.intermediate_cert(), messages).await?;
            rot_state.new_intermediate_fp = new_fp;
        }

        rot_state.phase = 2;
        update_rotation_state_async(&ctx.state_dir, &rot_state, messages).await?;
    } else {
        println!("{}", messages.rotate_ca_key_phase_skipped("2"));
    }

    // Phase 3 — Distribute transitional trust (additive)
    if start_phase < 3 {
        println!("{}", messages.rotate_ca_key_phase_trust_additive());

        // First, before the additive trust: Phase 2 has just put the new
        // intermediate on disk (and, in a full rotation, the new root in
        // place of the old one), and Phase 4 restarts step-ca. A failure
        // aborts before Phase 3 is recorded, and a resume repeats this.
        //
        // Not in a staged rotation: its live intermediate is still the
        // old one, and a certificate issued under it would stop being
        // trusted once Phase 6 drops the old generation. Phase 4 issues
        // it under the new intermediate instead, once that is live.
        if !rot_state.staged {
            reissue_postgres_tls_cert(
                &ctx.state,
                &compose_file_dir(&ctx.compose_file),
                ctx.paths.secrets_dir(),
                &ctx.docker,
                messages,
            )?;
        }

        let transitional_fps = if rot_state.mode == RotationMode::Full {
            vec![
                rot_state.old_root_fp.clone(),
                rot_state.old_intermediate_fp.clone(),
                rot_state.new_root_fp.clone(),
                rot_state.new_intermediate_fp.clone(),
            ]
        } else {
            vec![
                rot_state.old_root_fp.clone(),
                rot_state.old_intermediate_fp.clone(),
                rot_state.new_intermediate_fp.clone(),
            ]
        };
        // The live certs already hold the new generation (Phase 2), so
        // `compute_ca_bundle_pem` would publish a new-generation-only
        // bundle against the transitional pin list above and every
        // `bootroot verify` run mid-rotation would fail its fingerprint
        // check. Include the Phase-1 backups so the bundle carries both
        // generations, matching the pins.
        //
        // A staged rotation has the new generation at the staging paths
        // and the old one still live, so it reads them from there.
        let bundle_sources = if rot_state.staged {
            staged::phase3_bundle_sources(&ctx.paths)
        } else {
            let mut sources = vec![ctx.paths.root_cert()];
            if rot_state.mode == RotationMode::Full {
                sources.push(ctx.paths.root_cert_bak());
            }
            sources.push(ctx.paths.intermediate_cert_bak());
            sources.push(ctx.paths.intermediate_cert());
            sources
        };
        let ca_bundle_pem = concat_unique_ca_certs(&ctx.secrets, &bundle_sources, messages).await?;
        // Enumerated here, inside the phase, so a resumed rotation sees
        // identities minted since the run that failed; a failure aborts
        // before `bootroot/ca` is written and Phase 3 stays unrecorded.
        let registration_ids = kv_fanout_targets(ctx, client, messages).await?;
        trust::write_trust_to_openbao(
            client,
            &ctx.kv_mount,
            &registration_ids,
            &transitional_fps,
            &ca_bundle_pem,
            messages,
        )
        .await?;

        restart_infra_openbao_agents(ctx, messages);

        // The bootroot-internal credential's private trust moves with
        // the fleet's, and only in a full rotation. The `auth/cert`
        // entry is pinned to the internal leaf itself, which it goes on
        // accepting under a new intermediate, and an intermediate-only
        // rotation does not replace the root either, so nothing
        // internal changes there. The bundle and the config's pins take
        // exactly the additive set published to KV above.
        //
        // Written, not published: the internal agent is deliberately
        // not reloaded here. Phase 2a already put the new root on disk,
        // and the credential still records the old one until the tail
        // after Phase 4 replaces it, so an invocation a reload starts in
        // between refuses the credential and ends the endpoint daemon.
        // Nothing the daemon does before that tail needs the widened
        // set, and Phase 5 reloads it once the tail has made the
        // credential match.
        if registrar_internal::internal_rotation_applies(&rot_state.mode, ctx.paths.secrets_dir()) {
            registrar_internal::write_internal_trust(
                &ctx.secrets,
                &registrar_internal::InternalTrustState {
                    fingerprints: transitional_fps.clone(),
                    bundle_pem: ca_bundle_pem.clone(),
                },
                messages,
            )
            .await?;
            // In the same step, before Phase 3 is recorded: every pinned
            // old anchor gains its new counterpart, so a server leaf
            // issued under the new root from Phase 4 on is one both the
            // registrar client and the daemon's renewal accept. A resumed
            // Phase 3 finds them present and changes nothing.
            if let Some(host) = &endpoint_host {
                registrar_endpoint::widen_pin_file(
                    &host.pin_file,
                    &registrar_endpoint::anchor_succession(&rot_state),
                    messages,
                )
                .await?;
            }
        }

        rot_state.phase = 3;
        update_rotation_state_async(&ctx.state_dir, &rot_state, messages).await?;
    } else {
        println!("{}", messages.rotate_ca_key_phase_skipped("3"));
    }

    // `--pause-before-step-ca`: the new generation is staged and its
    // trust distributed, and step-ca still runs on the old one. A run
    // without the flag continues from Phase 4.
    if args.pause_before_step_ca && rot_state.staged {
        println!("{}", staged::pause_notice(ctx, &rot_state, messages).await?);
        return Ok(());
    }

    // Phase 4 — Restart step-ca
    if start_phase < 4 {
        if rot_state.staged {
            // Moves the staged generation into place with step-ca
            // removed, and brings it back only once all four files and
            // the PostgreSQL certificate are proven to be the new
            // generation.
            println!("{}", messages.rotate_ca_key_phase_switch_stepca());
            let switch = staged::DockerStepCaSwitch::prepare(ctx, messages)?;
            staged::switch_to_staged_generation(ctx, &mut rot_state, &switch, messages).await?;
        } else {
            println!("{}", messages.rotate_ca_key_phase_restart_stepca());
            restart_compose_service(&ctx.compose_file, "step-ca", messages)?;
        }

        // The mandatory tail. Unnumbered on purpose — renumbering the
        // phases would break every operator runbook and every resume of
        // a rotation started on an older build — and unskippable:
        // `--skip reissue` skips Phase 5, not this. It runs *after*
        // step-ca is back (the new root has to be able to sign) and
        // *before* Phase 4 is recorded, so a failure retains the
        // pre-Phase-4 state and a resume repeats the restart and the
        // repair together.
        if registrar_internal::internal_rotation_applies(&rot_state.mode, ctx.paths.secrets_dir()) {
            println!("{}", messages.rotate_ca_key_registrar_internal_repair());
            let transitional_fps = transitional_fingerprints(&rot_state);
            registrar_internal::ensure_internal_trust_is(
                ctx.paths.secrets_dir(),
                &transitional_fps,
                messages,
            )?;
            // The live certificates already hold the new generation, so
            // the Phase-1 backups are what carry the old one — the same
            // bytes Phase 3 concatenated.
            let bundle_pem =
                concat_unique_ca_certs_for_repair(ctx, rot_state.staged, messages).await?;
            // Not reloaded here. Phase 5 moves the endpoint's surface
            // leaves, and its one reload also picks up this credential;
            // a second one sent here could still be running when Phase 5
            // removes the leaves, and end the daemon. Where Phase 5 is
            // skipped, its skip branch below sends that reload instead,
            // so a resume that skips it still reaches the daemon.
            registrar_internal::repair_internal_credential(
                ctx,
                client,
                &registrar_internal::InternalTrustState {
                    fingerprints: transitional_fps,
                    bundle_pem,
                },
                registrar_internal::InternalReload::Deferred,
                messages,
            )
            .await?;
        }

        rot_state.phase = 4;
        update_rotation_state_async(&ctx.state_dir, &rot_state, messages).await?;
    } else {
        println!("{}", messages.rotate_ca_key_phase_skipped("4"));
    }

    // Phase 5 — Re-issue service certificates
    if start_phase < 5 && !args.skip.contains(&RotateSkipPhase::Reissue) {
        println!("{}", messages.rotate_ca_key_phase_reissue());

        // Enumerated before any local file is deleted, agent signalled or
        // request published, so a listing failure aborts Phase 5 with
        // nothing done and a re-run resumes here.
        let registrar_ids = registrar_only_targets(ctx, client, messages).await?;

        let new_inter_cert_path = ctx.paths.intermediate_cert();
        let mut reissued_local: Vec<&ServiceEntry> = Vec::new();
        for entry in ctx.state.services.values() {
            match classify_phase5_action(entry, &new_inter_cert_path, messages) {
                Phase5Action::SkipMigrated => {
                    println!(
                        "{}",
                        messages.rotate_ca_key_skip_migrated(&entry.registration_id)
                    );
                }
                Phase5Action::LocalReissue => {
                    let _ = fs::remove_file(&entry.cert_path);
                    let _ = fs::remove_file(&entry.key_path);
                    signal_bootroot_agent(entry, messages)?;
                    reissued_local.push(entry);
                }
                Phase5Action::RemoteReissueRequest => {
                    // Published but not awaited: a rotation must not block
                    // on the slowest remote agent, and `rotate
                    // force-reissue --wait` observes one service. A
                    // failure aborts before Phase 5 is recorded, so a
                    // re-run republishes for every remote service.
                    let published = publish_reissue_request(
                        ctx,
                        client,
                        &entry.registration_id,
                        None,
                        messages,
                    )
                    .await
                    .with_context(|| {
                        messages.error_rotate_ca_key_reissue_request_failed(&entry.registration_id)
                    })?;
                    println!(
                        "{}",
                        messages.rotate_summary_force_reissue_requested(
                            &entry.registration_id,
                            &published.requested_at,
                        )
                    );
                }
            }
        }

        // A registrar-minted identity's leaf lives only on its host, so
        // there is no migration check to make: every one gets the same
        // unawaited request as a `remote-bootstrap` service.
        for registration_id in &registrar_ids {
            let published = publish_reissue_request(ctx, client, registration_id, None, messages)
                .await
                .with_context(|| {
                    messages.error_rotate_ca_key_reissue_request_failed(registration_id)
                })?;
            println!(
                "{}",
                messages.rotate_summary_force_reissue_requested(
                    registration_id,
                    &published.requested_at,
                )
            );
        }

        crate::commands::service::print_consumer_reload_hint(
            reissued_local.iter().copied(),
            messages,
        );

        // The endpoint's two surface leaves are in no `state.json` entry,
        // so the loop above never reaches them. They are moved here, after
        // the listing above could still abort with nothing done, and
        // Phase 5 is recorded only once the endpoint is proven to serve
        // the new generation.
        if let Some(host) = &endpoint_host {
            let new_generation = registrar_endpoint::CaGeneration::load(
                &ctx.paths.root_cert(),
                &ctx.paths.intermediate_cert(),
                messages,
            )?;
            let dialer = endpoint_dialer(host, args)?;
            let secrets_dir = ctx.paths.secrets_dir().to_path_buf();
            registrar_endpoint::move_surface_leaves(
                host,
                &new_generation,
                &dialer,
                || super::helpers::signal_internal_registrar_agent(&secrets_dir, messages),
                surface_wait_budget(),
                messages,
            )
            .await?;
        }

        rot_state.phase = 5;
        update_rotation_state_async(&ctx.state_dir, &rot_state, messages).await?;
    } else if start_phase < 5 {
        println!("{}", messages.rotate_ca_key_phase_skipped("5"));
        // The tail after Phase 4 left the reload that loads the replaced
        // credential to Phase 5. With Phase 5 skipped, it is sent here,
        // with no surface material removed for it to race.
        if endpoint_host.is_some() {
            super::helpers::signal_internal_registrar_agent(ctx.paths.secrets_dir(), messages)?;
        }
    }

    // Phase 6 — Finalize trust (subtractive)
    if start_phase < 6 && !args.skip.contains(&RotateSkipPhase::Finalize) {
        println!("{}", messages.rotate_ca_key_phase_finalize());

        let new_inter_cert_path = ctx.paths.intermediate_cert();
        let mut unmigrated = Vec::new();
        for entry in ctx.state.services.values() {
            if matches!(entry.delivery_mode, DeliveryMode::RemoteBootstrap) {
                continue;
            }
            let cert_path = &entry.cert_path;
            match cert_issued_by_new_intermediate(cert_path, &new_inter_cert_path, messages) {
                Ok(true) => {}
                _ => unmigrated.push(entry.registration_id.clone()),
            }
        }
        // The two surface leaves are held to the endpoint's own signature
        // check, which differs from the service check above in that it
        // also verifies the intermediate against the new root and compares
        // no names.
        if let Some(host) = &endpoint_host {
            let new_generation = registrar_endpoint::CaGeneration::load(
                &ctx.paths.root_cert(),
                &ctx.paths.intermediate_cert(),
                messages,
            )?;
            unmigrated.extend(registrar_endpoint::unmigrated_surface_leaves(
                host,
                &new_generation,
            ));
        }

        if !unmigrated.is_empty() {
            let list = unmigrated.join(", ");
            if !args.force {
                anyhow::bail!(messages.rotate_ca_key_finalize_blocked(&list));
            }
            if rot_state.mode == RotationMode::Full {
                eprintln!("{}", messages.warning_force_finalize_full(&list));
            } else {
                eprintln!("{}", messages.warning_force_finalize());
            }
            if !auto_confirm {
                confirm_action(
                    messages.rotate_ca_key_finalize_blocked(&list).as_str(),
                    false,
                    messages,
                )?;
            }
        }

        // Decided before any trust is narrowed, so a failure here leaves
        // the KV trust, the internal trust and the pin file untouched.
        let endpoint_proof = match &endpoint_host {
            Some(host) => {
                Some(endpoint_phase6_before(ctx, host, &rot_state, args, messages).await?)
            }
            None => None,
        };

        let final_fps = vec![
            rot_state.new_root_fp.clone(),
            rot_state.new_intermediate_fp.clone(),
        ];
        let ca_bundle_pem = compute_ca_bundle_pem(
            &bootroot::fs_util::SecretsTree::open_shared(ctx.paths.secrets_dir()).await?,
            messages,
        )
        .await?;
        // Re-enumerated rather than reused from Phase 3: an identity
        // minted in between must be narrowed too, and a resumed run may
        // not have run Phase 3 at all.
        let registration_ids = kv_fanout_targets(ctx, client, messages).await?;
        trust::write_trust_to_openbao(
            client,
            &ctx.kv_mount,
            &registration_ids,
            &final_fps,
            &ca_bundle_pem,
            messages,
        )
        .await?;

        // Without a restart the infra OpenBao Agents keep serving the
        // Phase-3 transitional pin list (which still includes the
        // retired intermediate) for up to the 30s static-secret render
        // interval. Service agents converge on their own via fast-poll.
        restart_infra_openbao_agents(ctx, messages);

        // Narrowed only here, after the finalization checks above have
        // passed and before Phase 6 is recorded. A run that skips
        // finalization never reaches this line and keeps the additive
        // internal trust set, exactly as it keeps the additive KV set.
        //
        // Full rotations only, matching Phase 3 and the Phase-4 tail: an
        // intermediate-only rotation never widened the internal trust
        // set, so there is nothing here for it to narrow, and rewriting
        // the bundle would be a change to artifacts that rotation is
        // specified to leave alone.
        if registrar_internal::internal_rotation_applies(&rot_state.mode, ctx.paths.secrets_dir()) {
            registrar_internal::publish_internal_trust(
                &ctx.secrets,
                &registrar_internal::InternalTrustState {
                    fingerprints: final_fps.clone(),
                    bundle_pem: ca_bundle_pem.clone(),
                },
                messages,
            )
            .await?;
        }

        // `publish_internal_trust` signalled the daemon and returned
        // without waiting. Nothing leaves the pin file until the endpoint
        // is proven to accept the current pair and — unless `--force`
        // waived it — to refuse the retired one; then the old anchors go,
        // before Phase 6 is recorded.
        if let (Some(host), Some((dialer, proof))) = (&endpoint_host, &endpoint_proof) {
            registrar_endpoint::finish_narrowing(
                host,
                dialer,
                proof,
                &registrar_endpoint::anchor_succession(&rot_state),
                surface_wait_budget(),
                messages,
            )
            .await?;
        }

        rot_state.phase = 6;
        update_rotation_state_async(&ctx.state_dir, &rot_state, messages).await?;
    } else if start_phase < 6 {
        println!("{}", messages.rotate_ca_key_phase_skipped("6"));
    }

    // On a registrar endpoint host, skipping finalization defers Phase 6
    // rather than abandoning it. Narrowing the trust and the pin file later
    // needs the recorded generations and the retired client pair, and
    // Phase 7 would delete both — making the widened trust permanent and
    // turning the next `rotate ca-key` into a new rotation.
    if let Some(notice) = pause_before_finalize_notice(
        endpoint_host.is_some(),
        start_phase,
        rot_state.phase,
        &args.skip,
        messages,
    ) {
        println!("{notice}");
        return Ok(());
    }

    // Phase 7 — Cleanup
    phase7_cleanup(ctx, &rot_state.mode, args.cleanup, messages)?;

    if rot_state.mode == RotationMode::Full {
        println!(
            "{}",
            messages.rotate_ca_key_complete_full(
                &rot_state.old_root_fp,
                &rot_state.new_root_fp,
                &rot_state.old_intermediate_fp,
                &rot_state.new_intermediate_fp,
            )
        );
    } else {
        println!(
            "{}",
            messages.rotate_ca_key_complete(
                &rot_state.old_intermediate_fp,
                &rot_state.new_intermediate_fp,
            )
        );
    }

    Ok(())
}

/// Returns the notice a run prints when it pauses before finalizing on a
/// registrar endpoint host, or `None` when it goes on to Phase 7.
///
/// The notice names the phase the next run executes first, which is the
/// one after `recorded_phase`: Phase 6 once Phase 5 is recorded, or
/// Phase 5 when `--skip reissue` left only Phase 4 recorded.
fn pause_before_finalize_notice(
    endpoint_host: bool,
    start_phase: u8,
    recorded_phase: u8,
    skip: &[RotateSkipPhase],
    messages: &Messages,
) -> Option<String> {
    if !registrar_endpoint::pauses_before_finalize(
        endpoint_host,
        start_phase,
        skip.contains(&RotateSkipPhase::Finalize),
    ) {
        return None;
    }
    let resume_at = recorded_phase.saturating_add(1).to_string();
    Some(messages.rotate_ca_key_paused_before_finalize(&resume_at))
}

/// Phase 7: removes the retired registrar client pair, the backups when
/// `cleanup` asks for it, and the rotation state.
///
/// The retired pair goes whether or not `cleanup` is given: it holds the
/// private key of an identity that has been replaced. On every host but a
/// registrar endpoint host it is absent and nothing is removed.
fn phase7_cleanup(
    ctx: &RotateContext,
    mode: &RotationMode,
    cleanup: bool,
    messages: &Messages,
) -> Result<()> {
    println!("{}", messages.rotate_ca_key_phase_cleanup());
    let tree = &*ctx.secrets;
    registrar_endpoint::sweep_retired_staging(tree, &ctx.paths, messages)?;
    registrar_endpoint::remove_retired_pair(tree, &ctx.paths, messages)?;
    if cleanup {
        let mut backups = vec![
            ctx.paths.intermediate_cert_bak(),
            ctx.paths.intermediate_key_bak(),
        ];
        if *mode == RotationMode::Full {
            backups.push(ctx.paths.root_cert_bak());
            backups.push(ctx.paths.root_key_bak());
        }
        // Best effort, as it always was: a backup that cannot be
        // removed is left for the operator, and the rotation is done.
        for backup in backups {
            if tree.is_rooted() {
                let _ = tree.remove_file(&backup);
            } else {
                let _ = fs::remove_file(backup);
            }
        }
    }
    delete_rotation_state(&ctx.state_dir, messages)
}

/// Phase 0 on a registrar endpoint host.
///
/// Reads the endpoint's paths from the internal config, holds the pin
/// file to the fingerprints this run can work from, clears a staging
/// directory an interrupted copy left behind, and — on a fresh rotation
/// only — checks and preserves the current registrar client pair. A
/// resumed rotation never re-copies it: the current pair may already be
/// the new generation.
async fn endpoint_phase0(
    ctx: &RotateContext,
    state: &RotationState,
    resumed: bool,
    messages: &Messages,
) -> Result<EndpointHost> {
    let secrets_dir = ctx.paths.secrets_dir().to_path_buf();
    let messages_for_task = messages.clone();
    let host = ctx
        .secrets
        .run(move |tree| EndpointHost::resolve(tree, &secrets_dir, &messages_for_task))
        .await?;
    let accepted = registrar_endpoint::phase0_accepted_fingerprints(
        resumed.then_some(state),
        &state.old_root_fp,
        &state.old_intermediate_fp,
    );
    registrar_endpoint::check_pin_file(&host.pin_file, &accepted, messages)?;
    let paths = ctx.paths.clone();
    let messages_for_task = messages.clone();
    ctx.secrets
        .run(move |tree| {
            registrar_endpoint::sweep_retired_staging(tree, &paths, &messages_for_task)
        })
        .await?;
    if !resumed {
        let current = registrar_endpoint::CaGeneration::load(
            &ctx.paths.root_cert(),
            &ctx.paths.intermediate_cert(),
            messages,
        )?;
        registrar_endpoint::preserve_retired_pair(
            &ctx.secrets,
            &host.client,
            &ctx.paths,
            &current,
            RetiredOwner::root(),
            messages,
        )
        .await?;
    }
    Ok(host)
}

/// The part of Phase 6 that runs before any trust is narrowed on a
/// registrar endpoint host: the retired pair's local checks and, while
/// the internal pins still include the old generation, the dial that
/// shows the transitional trust still accepts it.
async fn endpoint_phase6_before(
    ctx: &RotateContext,
    host: &EndpointHost,
    state: &RotationState,
    args: &RotateCaKeyArgs,
    messages: &Messages,
) -> Result<(SocketDialer, registrar_endpoint::RefusalProof)> {
    let retired = registrar_endpoint::assess_recorded_retired_pair(&ctx.paths, state, messages);
    let narrowed =
        registrar_endpoint::internal_trust_narrowed(ctx.paths.secrets_dir(), state, messages)?;
    let dialer = endpoint_dialer(host, args)?;
    let proof = registrar_endpoint::prepare_refusal_proof(
        &dialer,
        retired,
        narrowed,
        args.force,
        &mut std::io::stderr(),
        messages,
    )
    .await?;
    Ok((dialer, proof))
}

/// The dialer every Phase 5 and Phase 6 check reaches the endpoint with,
/// on the socket `registrar capabilities` reports.
fn endpoint_dialer(host: &EndpointHost, args: &RotateCaKeyArgs) -> Result<SocketDialer> {
    let socket_path =
        crate::commands::registrar::endpoint_socket_path(args.registrar_socket_unit.as_deref())?;
    Ok(SocketDialer::new(host, socket_path))
}

/// The bounded wait Phase 5 and Phase 6 both use.
fn surface_wait_budget() -> WaitBudget {
    WaitBudget {
        timeout: SURFACE_MOVE_TIMEOUT,
        poll: registrar_endpoint::SURFACE_POLL_INTERVAL,
    }
}

/// The CA bundle a `rotate ca-key` run builds its own `OpenBao`
/// connection on while a staged full rotation is in progress, or `None`
/// when none is and the live certificates alone are the trust.
///
/// See [`staged::openbao_recovery_trust`]: once Phase 4 has moved the
/// new generation into place, an `OpenBao` listener certificate issued
/// under the old one still has to verify for the run to finish.
///
/// # Errors
///
/// Returns an error when the rotation state or a present CA file cannot
/// be read.
pub(super) async fn staged_rotation_openbao_trust(
    ctx: &RotateContext,
    messages: &Messages,
) -> Result<Option<String>> {
    match load_rotation_state(&ctx.state_dir, messages)? {
        Some(state) if state.staged && state.mode == RotationMode::Full => {
            staged::openbao_recovery_trust(ctx, messages)
                .await
                .map(Some)
        }
        _ => Ok(None),
    }
}

/// The additive PEM bundle a repair republishes mid-rotation.
///
/// Exactly the sources Phase 3 concatenated, so a recovery run and the
/// rotation that preceded it cannot publish different bytes for the same
/// generation pair.
///
/// An unstaged rotation put the new generation at the live paths in
/// Phase 2, so the Phase-1 backups carry the old one. A `staged` rotation
/// keeps the old generation live until Phase 4, so the old generation is
/// read from the backups — the same bytes Phase 3 read from the live
/// paths — and the new one from each staging path while its file is
/// still there, otherwise from the live path Phase 4 moved it to. A
/// repair run while paused, or between two of Phase 4's moves, therefore
/// still publishes both generations.
pub(super) async fn concat_unique_ca_certs_for_repair(
    ctx: &RotateContext,
    staged: bool,
    messages: &Messages,
) -> Result<String> {
    let paths = &ctx.paths;
    let sources: Vec<Vec<PathBuf>> = if staged {
        vec![
            vec![paths.root_cert_staged(), paths.root_cert()],
            vec![paths.root_cert_bak()],
            vec![paths.intermediate_cert_bak()],
            vec![paths.intermediate_cert_staged(), paths.intermediate_cert()],
        ]
    } else {
        vec![
            vec![paths.root_cert()],
            vec![paths.root_cert_bak()],
            vec![paths.intermediate_cert_bak()],
            vec![paths.intermediate_cert()],
        ]
    };
    concat_unique_ca_cert_sources(&ctx.secrets, &sources, messages).await
}

/// The additive trust set a full rotation publishes in Phase 3 and
/// keeps through the Phase-4 tail.
///
/// Derived from the rotation state rather than recomputed from disk, so
/// a resumed rotation reaches exactly the set the original Phase 3
/// published.
fn transitional_fingerprints(state: &RotationState) -> Vec<String> {
    vec![
        state.old_root_fp.clone(),
        state.old_intermediate_fp.clone(),
        state.new_root_fp.clone(),
        state.new_intermediate_fp.clone(),
    ]
}

/// Concatenates the given CA certificate files into a PEM bundle,
/// skipping duplicates by DER SHA-256 (first occurrence wins). Phase 3
/// uses this to publish a transitional bundle that contains both CA
/// generations, so the rendered `ca-bundle.pem` satisfies every
/// fingerprint in the transitional pin list. Missing files are an
/// error: silently omitting a source would republish a bundle that no
/// longer covers the pins.
///
/// On a rooted `tree` each source is read once, through the handle, and
/// both the fingerprint and the bundled bytes come from that one read.
async fn concat_unique_ca_certs(
    tree: &Arc<SecretsTree>,
    paths: &[PathBuf],
    messages: &Messages,
) -> Result<String> {
    let sources: Vec<Vec<PathBuf>> = paths.iter().map(|path| vec![path.clone()]).collect();
    concat_unique_ca_cert_sources(tree, &sources, messages).await
}

/// [`concat_unique_ca_certs`] where each certificate of the bundle is the
/// first of its candidate paths that exists.
///
/// Only an absent candidate passes to the next: anything else a read
/// returns — a link refused through a rooted `tree`, a file that does not
/// parse — fails the bundle as a single path would. A source none of
/// whose candidates exists is the missing-file error, naming its last
/// candidate. Each candidate is read once, and its fingerprint and
/// bundled bytes come from that one read, so a file renamed from one
/// candidate to the next between two reads is still found.
async fn concat_unique_ca_cert_sources(
    tree: &Arc<SecretsTree>,
    sources: &[Vec<PathBuf>],
    messages: &Messages,
) -> Result<String> {
    if tree.is_rooted() {
        let sources = sources.to_vec();
        let messages = messages.clone();
        return tree
            .run(move |tree| {
                concat_unique_ca_cert_sources_with(&sources, &messages, |path| tree.read(path))
            })
            .await;
    }
    let mut read = Vec::with_capacity(sources.len());
    for candidates in sources {
        read.push(read_first_present_async(candidates, messages).await?);
    }
    bundle_unique_ca_certs(read, messages)
}

/// Reads the first of `candidates` that exists, by path. Returns the
/// path read and its contents.
async fn read_first_present_async(
    candidates: &[PathBuf],
    messages: &Messages,
) -> Result<(PathBuf, Vec<u8>)> {
    for path in candidates {
        match tokio::fs::read(path).await {
            Ok(contents) => return Ok((path.clone(), contents)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(anyhow::Error::new(err)
                    .context(messages.error_read_file_failed(&path.display().to_string())));
            }
        }
    }
    anyhow::bail!(messages.error_ca_cert_missing(&last_candidate(candidates)))
}

/// [`concat_unique_ca_cert_sources`] with each candidate read by `read`.
/// Blocking.
fn concat_unique_ca_cert_sources_with(
    sources: &[Vec<PathBuf>],
    messages: &Messages,
    read: impl Fn(&Path) -> std::io::Result<Vec<u8>>,
) -> Result<String> {
    let mut contents = Vec::with_capacity(sources.len());
    'sources: for candidates in sources {
        for path in candidates {
            match read(path) {
                Ok(bytes) => {
                    contents.push((path.clone(), bytes));
                    continue 'sources;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(anyhow::Error::new(err)
                        .context(messages.error_read_file_failed(&path.display().to_string())));
                }
            }
        }
        anyhow::bail!(messages.error_ca_cert_missing(&last_candidate(candidates)));
    }
    bundle_unique_ca_certs(contents, messages)
}

/// The display of the last of `candidates`, which the missing-file error
/// names.
fn last_candidate(candidates: &[PathBuf]) -> String {
    candidates
        .last()
        .map_or_else(String::new, |path| path.display().to_string())
}

/// Concatenates certificates already read, skipping duplicates by DER
/// SHA-256 (first occurrence wins).
fn bundle_unique_ca_certs(read: Vec<(PathBuf, Vec<u8>)>, messages: &Messages) -> Result<String> {
    let mut bundle = String::new();
    let mut seen: Vec<String> = Vec::new();
    for (path, contents) in read {
        let fingerprint = fingerprint_ca_cert(&contents, &path, messages)?;
        if seen.contains(&fingerprint) {
            continue;
        }
        seen.push(fingerprint);
        let pem = String::from_utf8(contents)
            .with_context(|| messages.error_read_file_failed(&path.display().to_string()))?;
        bundle.push_str(&pem);
        if !bundle.ends_with('\n') {
            bundle.push('\n');
        }
    }
    Ok(bundle)
}

/// Whether anything is at any of `paths` below the secrets directory:
/// read without following a name through a rooted `tree`, by `exists()`
/// otherwise. Only ever a warning's condition, so an entry that cannot
/// be read counts as absent, as `exists()` counts it.
async fn any_present(tree: &Arc<SecretsTree>, paths: &[PathBuf]) -> Result<bool> {
    if !tree.is_rooted() {
        return Ok(paths.iter().any(|path| path.exists()));
    }
    let paths = paths.to_vec();
    tree.run(move |tree| {
        Ok(paths
            .iter()
            .any(|path| matches!(tree.entry_kind(path), Ok(Some(_)))))
    })
    .await
}

/// Resolves the `--user <uid>:<gid>` value for a `step` helper container
/// from the owner of `secrets_dir`. Every `step` subcommand bootroot runs
/// against `secrets/` runs as that owner so the material it writes matches
/// the host ownership kept by the `OpenBao` Agent sidecars — never `root`.
fn owner_user_arg(secrets_dir: &Path, messages: &Messages) -> Result<String> {
    let meta = fs::metadata(secrets_dir)
        .with_context(|| messages.error_resolve_path_failed(&secrets_dir.display().to_string()))?;
    Ok(format!("{}:{}", meta.uid(), meta.gid()))
}

/// Where `step certificate create` writes one CA generation, as the
/// helper container sees `secrets/` mounted at `/home/step`.
///
/// The intermediate is always signed by the root of the same targets:
/// the live root for an unstaged rotation (the new one, in a full
/// rotation, once Phase 2a has replaced it), the staged new root for a
/// staged one.
pub(super) struct CaFileTargets {
    pub(super) root_cert: &'static str,
    pub(super) root_key: &'static str,
    pub(super) intermediate_cert: &'static str,
    pub(super) intermediate_key: &'static str,
}

/// The live CA files, which step-ca's `ca.json` names.
pub(super) const LIVE_CA_TARGETS: CaFileTargets = CaFileTargets {
    root_cert: "/home/step/certs/root_ca.crt",
    root_key: "/home/step/secrets/root_ca_key",
    intermediate_cert: "/home/step/certs/intermediate_ca.crt",
    intermediate_key: "/home/step/secrets/intermediate_ca_key",
};

/// The staging paths of a staged full rotation: each live name followed
/// by [`super::STAGED_CA_FILE_SUFFIX`], which a test holds these to.
pub(super) const STAGED_CA_TARGETS: CaFileTargets = CaFileTargets {
    root_cert: "/home/step/certs/root_ca.crt.staged",
    root_key: "/home/step/secrets/root_ca_key.staged",
    intermediate_cert: "/home/step/certs/intermediate_ca.crt.staged",
    intermediate_key: "/home/step/secrets/intermediate_ca_key.staged",
};

/// Builds the `docker run` argv that regenerates the root CA as the
/// secrets-directory owner, at `targets`. Kept pure so tests can assert
/// it carries `--user <uid>:<gid>` rather than `--user root`.
fn generate_root_docker_args(mount: &str, user_arg: &str, targets: &CaFileTargets) -> Vec<String> {
    [
        "run",
        "--user",
        user_arg,
        "--rm",
        "-v",
        mount,
        STEP_CA_HELPER_IMAGE,
        "step",
        "certificate",
        "create",
        ROOT_CA_COMMON_NAME,
        targets.root_cert,
        targets.root_key,
        "--profile",
        "root-ca",
        "--password-file",
        "/home/step/password.txt",
        "--force",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

/// Builds the `docker run` argv that regenerates the intermediate CA as
/// the secrets-directory owner, at `targets` and signed by the root of
/// `targets`. Kept pure so tests can assert it carries `--user
/// <uid>:<gid>` rather than `--user root`.
fn generate_intermediate_docker_args(
    mount: &str,
    user_arg: &str,
    targets: &CaFileTargets,
) -> Vec<String> {
    [
        "run",
        "--user",
        user_arg,
        "--rm",
        "-v",
        mount,
        STEP_CA_HELPER_IMAGE,
        "step",
        "certificate",
        "create",
        INTERMEDIATE_CA_COMMON_NAME,
        targets.intermediate_cert,
        targets.intermediate_key,
        "--profile",
        "intermediate-ca",
        "--ca",
        targets.root_cert,
        "--ca-key",
        targets.root_key,
        "--password-file",
        "/home/step/password.txt",
        "--ca-password-file",
        "/home/step/password.txt",
        "--force",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

/// The `-v` mount and `--user` value every `step` helper container
/// against `secrets/` runs with.
pub(super) fn step_helper_mount_and_user(
    ctx: &RotateContext,
    messages: &Messages,
) -> Result<(String, String)> {
    let secrets_dir = ctx.paths.secrets_dir();
    let mount_root = fs::canonicalize(secrets_dir)
        .with_context(|| messages.error_resolve_path_failed(&secrets_dir.display().to_string()))?;
    let mount = format!("{}:/home/step", mount_root.display());
    let user_arg = owner_user_arg(secrets_dir, messages)?;
    Ok((mount, user_arg))
}

pub(super) fn generate_new_root(
    ctx: &RotateContext,
    targets: &CaFileTargets,
    messages: &Messages,
) -> Result<()> {
    let (mount, user_arg) = step_helper_mount_and_user(ctx, messages)?;
    let args = generate_root_docker_args(&mount, &user_arg, targets);
    run_docker_with_exec(
        &args,
        "docker step certificate create (root)",
        &ctx.docker,
        messages,
    )
}

pub(super) fn generate_new_intermediate(
    ctx: &RotateContext,
    targets: &CaFileTargets,
    messages: &Messages,
) -> Result<()> {
    let (mount, user_arg) = step_helper_mount_and_user(ctx, messages)?;
    let args = generate_intermediate_docker_args(&mount, &user_arg, targets);
    run_docker_with_exec(
        &args,
        "docker step certificate create",
        &ctx.docker,
        messages,
    )
}

/// Copies the CA file `src` to its backup `dst`, both below the secrets
/// directory, unless a backup is already there.
///
/// On a rooted `tree` the destination is read without following it: a
/// regular file is kept, as a resumed rotation keeps it, and anything
/// else, a symbolic link included, is refused. The source is read
/// through the handle and the backup created exclusively at the source's
/// permission bits, owned by the writer, as `fs::copy` leaves it.
fn backup_file(tree: &SecretsTree, src: &Path, dst: &Path, messages: &Messages) -> Result<()> {
    if tree.is_rooted() {
        match tree.entry_kind(dst)? {
            Some(EntryKind::File) => return Ok(()),
            Some(_) => {
                anyhow::bail!(
                    messages.error_backup_destination_not_regular(&dst.display().to_string())
                );
            }
            None => {}
        }
        let (contents, meta) = tree
            .read_with_meta(src)
            .with_context(|| messages.error_read_file_failed(&src.display().to_string()))?;
        tree.create_new(dst, &contents, meta.mode, None)
            .with_context(|| messages.error_write_file_failed(&dst.display().to_string()))?;
        return Ok(());
    }
    if dst.exists() {
        return Ok(());
    }
    fs::copy(src, dst)
        .with_context(|| messages.error_write_file_failed(&dst.display().to_string()))?;
    Ok(())
}

/// Restarts the infrastructure `OpenBao` Agents (step-ca / responder) so
/// they re-render their KV templates against the updated trust bundle.
/// Per-service trust propagation is fast-poll's job: each local
/// host-daemon `bootroot-agent` observes the KV trust update on its next
/// fast-poll cycle, so no per-service restart happens here.
///
/// The sidecars are addressed by name, bypassing Compose, so the names
/// come from the recorded instance: a rotation against one install must
/// never restart a co-located install's sidecar.
///
/// A failed restart warns and the phase still completes.  Both call
/// sites run *after* their phase's destructive KV write, and the restart
/// is only a convergence accelerator — without it the agents keep
/// serving the previous pin list until the next 30-second static-secret
/// render, after which they converge unaided — so a hard error would
/// strand the operator mid-rotation over a self-healing condition.
fn restart_infra_openbao_agents(ctx: &RotateContext, messages: &Messages) {
    restart_infra_openbao_agents_with(ctx, &try_restart_container, messages);
}

/// [`restart_infra_openbao_agents`] with an injectable restart, so the
/// warn-and-continue behaviour is exercised without a Docker daemon.
fn restart_infra_openbao_agents_with(
    ctx: &RotateContext,
    restart: &dyn Fn(&str) -> Result<()>,
    messages: &Messages,
) {
    let identity = match ComposeIdentity::resolve(&ctx.compose_file, None, messages) {
        Ok(identity) => identity,
        Err(err) => {
            // Without the identity there is no container to address;
            // warn naming the compose file and carry on for the same
            // reason a failed restart does.
            eprintln!(
                "{}",
                messages.warning_rotate_ca_agent_restart_failed(
                    &ctx.compose_file.display().to_string(),
                    &err.to_string()
                )
            );
            return;
        }
    };
    for kind in [
        BootrootContainer::OpenBaoAgentStepCa,
        BootrootContainer::OpenBaoAgentResponder,
    ] {
        let container = identity.container(kind);
        if let Err(err) = restart(&container) {
            eprintln!(
                "{}",
                messages.warning_rotate_ca_agent_restart_failed(&container, &err.to_string())
            );
        }
    }
}

/// Outcome for one service entry during phase-5 reissue. Decoupled from
/// the side-effecting loop so the consumer-reload hint can be exercised
/// from tests without invoking real signal/filesystem operations.
#[derive(Debug, PartialEq, Eq)]
enum Phase5Action {
    /// Service already presents a cert issued by the new intermediate
    /// (e.g., resumed rotation, partial manual migration). Nothing to
    /// reissue and the service should NOT appear in the consumer-reload
    /// hint.
    SkipMigrated,
    /// Local-file delivery service whose cert needs to be wiped and
    /// re-signaled. Goes into the consumer-reload hint.
    LocalReissue,
    /// Remote-bootstrap delivery service. A versioned reissue request is
    /// published to `OpenBao` KV for its agent's fast-poll loop; the
    /// consumer-reload hint targets local-file consumers only.
    RemoteReissueRequest,
}

fn classify_phase5_action(
    entry: &ServiceEntry,
    new_inter_cert_path: &Path,
    messages: &Messages,
) -> Phase5Action {
    if entry.cert_path.exists()
        && cert_issued_by_new_intermediate(&entry.cert_path, new_inter_cert_path, messages)
            .unwrap_or(false)
    {
        return Phase5Action::SkipMigrated;
    }
    if matches!(entry.delivery_mode, DeliveryMode::LocalFile) {
        Phase5Action::LocalReissue
    } else {
        Phase5Action::RemoteReissueRequest
    }
}

/// Checks whether a leaf certificate was issued by the new intermediate CA:
/// the leaf's Issuer DN must equal the intermediate's Subject DN *and* the
/// leaf's signature must verify under the intermediate's public key.
///
/// The DN alone cannot decide, because every rotation creates its
/// intermediate under the same name, so a leaf from the previous
/// generation names the new intermediate as its issuer too. Each rotation
/// generates a fresh intermediate key, so the signature is what identifies
/// the generation; the DN is kept because a TLS client builds no chain
/// from a leaf whose issuer field names another certificate.
///
/// A read or parse failure is an `Err`; a signature that does not verify
/// is `Ok(false)`.
fn cert_issued_by_new_intermediate(
    cert_path: &Path,
    new_inter_cert_path: &Path,
    messages: &Messages,
) -> Result<bool> {
    use x509_parser::pem::parse_x509_pem;

    let leaf_display = cert_path.display().to_string();
    let leaf_pem_bytes =
        fs::read(cert_path).with_context(|| messages.error_read_file_failed(&leaf_display))?;
    let (_, leaf_pem) = parse_x509_pem(&leaf_pem_bytes).map_err(|e| {
        anyhow::anyhow!(
            "{}",
            messages.error_parse_cert_failed(&leaf_display, &format!("{e:?}"))
        )
    })?;
    let leaf_cert = leaf_pem.parse_x509().map_err(|e| {
        anyhow::anyhow!(
            "{}",
            messages.error_parse_cert_failed(&leaf_display, &format!("{e:?}"))
        )
    })?;

    let inter_display = new_inter_cert_path.display().to_string();
    let inter_pem_bytes = fs::read(new_inter_cert_path)
        .with_context(|| messages.error_read_file_failed(&inter_display))?;
    let (_, inter_pem) = parse_x509_pem(&inter_pem_bytes).map_err(|e| {
        anyhow::anyhow!(
            "{}",
            messages.error_parse_cert_failed(&inter_display, &format!("{e:?}"))
        )
    })?;
    let inter_cert = inter_pem.parse_x509().map_err(|e| {
        anyhow::anyhow!(
            "{}",
            messages.error_parse_cert_failed(&inter_display, &format!("{e:?}"))
        )
    })?;

    Ok(leaf_cert.issuer() == inter_cert.subject()
        && bootroot::cert_chain::check_cert_signature(&leaf_cert, inter_cert.public_key()).is_ok())
}

pub(super) async fn rotate_trust_sync(
    ctx: &mut RotateContext,
    client: &OpenBaoClient,
    auto_confirm: bool,
    messages: &Messages,
) -> Result<()> {
    confirm_action(messages.prompt_rotate_trust_sync(), auto_confirm, messages)?;

    if crate::commands::trust::rotation_in_progress(&ctx.state_dir) {
        eprintln!("{}", messages.warning_rotation_in_progress());
        anyhow::bail!(messages.error_trust_sync_blocked_by_rotation());
    }

    let registration_ids = kv_fanout_targets(ctx, client, messages).await?;

    let secrets_dir = ctx.paths.secrets_dir();
    let secrets_tree = bootroot::fs_util::SecretsTree::open_shared(secrets_dir).await?;
    let fingerprints = compute_ca_fingerprints(&secrets_tree, messages).await?;
    let ca_bundle_pem = compute_ca_bundle_pem(&secrets_tree, messages).await?;

    crate::commands::trust::write_trust_to_openbao(
        client,
        &ctx.kv_mount,
        &registration_ids,
        &fingerprints,
        &ca_bundle_pem,
        messages,
    )
    .await?;

    println!("{}", messages.rotate_summary_title());
    println!(
        "{}",
        messages.rotate_summary_trust_sync_global(&fingerprints.join(", "))
    );
    for registration_id in &registration_ids {
        println!(
            "{}",
            messages.rotate_summary_trust_sync_service(registration_id)
        );
    }
    Ok(())
}

pub(super) async fn rotate_force_reissue(
    ctx: &mut RotateContext,
    client: &OpenBaoClient,
    args: &RotateForceReissueArgs,
    auto_confirm: bool,
    messages: &Messages,
) -> Result<RotateOutcome> {
    let entry = ctx
        .state
        .services
        .get(&args.registration_id)
        .ok_or_else(|| anyhow::anyhow!(messages.error_service_not_found(&args.registration_id)))?
        .clone();

    let prompt = if matches!(entry.delivery_mode, DeliveryMode::RemoteBootstrap) {
        messages.prompt_rotate_force_reissue_remote(&args.registration_id)
    } else {
        messages.prompt_rotate_force_reissue(&args.registration_id)
    };
    confirm_action(&prompt, auto_confirm, messages)?;

    if matches!(entry.delivery_mode, DeliveryMode::RemoteBootstrap) {
        return rotate_force_reissue_remote(ctx, client, args, messages).await;
    }

    rotate_force_reissue_local(args, &entry, messages).await
}

async fn rotate_force_reissue_local(
    args: &RotateForceReissueArgs,
    entry: &ServiceEntry,
    messages: &Messages,
) -> Result<RotateOutcome> {
    let cert_path = &entry.cert_path;
    let key_path = &entry.key_path;

    // Capture the current cert signal *before* delete + signal so the wait
    // path can detect the agent's rewrite even if the agent races us and
    // produces a fresh cert with the same mtime resolution as the old one.
    let before = read_cert_signal(cert_path);

    let _ = fs::remove_file(cert_path);
    let _ = fs::remove_file(key_path);

    println!("{}", messages.rotate_summary_title());
    println!(
        "{}",
        messages.rotate_summary_force_reissue_deleted(
            &args.registration_id,
            &cert_path.display().to_string(),
            &key_path.display().to_string(),
        )
    );
    signal_bootroot_agent(entry, messages)?;
    println!(
        "{}",
        messages.rotate_summary_force_reissue_local_signal(&args.registration_id)
    );
    crate::commands::service::print_consumer_reload_hint(std::iter::once(entry), messages);

    if !args.wait {
        return Ok(RotateOutcome::Completed);
    }

    let wait_timeout = humantime::parse_duration(&args.wait_timeout)
        .with_context(|| format!("invalid --wait-timeout value: {}", args.wait_timeout))?;
    let started_at = time::OffsetDateTime::now_utc();

    match wait_for_local_completion(cert_path, before.as_ref(), wait_timeout).await {
        Ok(_after) => {
            let completed_at = time::OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_else(|_| "unknown".to_string());
            let started_at = started_at
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_else(|_| "unknown".to_string());
            let elapsed = format_reissue_elapsed(&started_at, &completed_at);
            println!(
                "{}",
                messages.rotate_summary_force_reissue_completed(
                    &args.registration_id,
                    &completed_at,
                    &elapsed,
                )
            );
            Ok(RotateOutcome::Completed)
        }
        Err(WaitError::Timeout) => {
            println!(
                "{}",
                messages.rotate_summary_force_reissue_wait_timeout(
                    &args.registration_id,
                    &args.wait_timeout,
                )
            );
            Ok(RotateOutcome::WaitTimedOut)
        }
        Err(WaitError::Other(err)) => Err(err),
    }
}

/// A reissue request written to a remote-bootstrap service's KV record.
struct PublishedReissue {
    kv_path: String,
    /// KV v2 version assigned by the write, when `OpenBao` reported one.
    version: Option<u64>,
    requested_at: String,
}

/// Publishes a versioned reissue request for a remote-bootstrap service,
/// which its agent picks up on a fast-poll tick. `requester` falls back
/// to `USER`, then `LOGNAME`, then `"unknown"`.
async fn publish_reissue_request(
    ctx: &RotateContext,
    client: &OpenBaoClient,
    registration_id: &str,
    requester: Option<&str>,
    messages: &Messages,
) -> Result<PublishedReissue> {
    use bootroot::trust_bootstrap::{
        REISSUE_REQUESTED_AT_KEY, REISSUE_REQUESTER_KEY, SERVICE_KV_BASE, SERVICE_REISSUE_KV_SUFFIX,
    };
    use time::OffsetDateTime;
    use time::format_description::well_known::Rfc3339;

    let requester = requester
        .map(str::to_owned)
        .or_else(|| std::env::var("USER").ok())
        .or_else(|| std::env::var("LOGNAME").ok())
        .unwrap_or_else(|| "unknown".to_string());

    let requested_at = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .context("Failed to format requested_at timestamp")?;

    let kv_path = format!("{SERVICE_KV_BASE}/{registration_id}/{SERVICE_REISSUE_KV_SUFFIX}");

    // Capture the version assigned by *this* POST directly from the
    // response body. A follow-up GET would race with the agent's own
    // completion write: if the agent observes, renews, and writes back
    // before the CLI's readback, the GET would report version N+1 and
    // `--wait` would then compare `completed_version (N) >= N+1` and
    // hang forever.
    let version = client
        .write_kv_with_version(
            &ctx.kv_mount,
            &kv_path,
            serde_json::json!({
                REISSUE_REQUESTED_AT_KEY: requested_at,
                REISSUE_REQUESTER_KEY: requester,
            }),
        )
        .await
        .with_context(|| messages.error_openbao_kv_write_failed())?;

    Ok(PublishedReissue {
        kv_path,
        version,
        requested_at,
    })
}

async fn rotate_force_reissue_remote(
    ctx: &RotateContext,
    client: &OpenBaoClient,
    args: &RotateForceReissueArgs,
    messages: &Messages,
) -> Result<RotateOutcome> {
    let wait_timeout = humantime::parse_duration(&args.wait_timeout)
        .with_context(|| format!("invalid --wait-timeout value: {}", args.wait_timeout))?;

    let PublishedReissue {
        kv_path,
        version: request_version,
        requested_at,
    } = publish_reissue_request(
        ctx,
        client,
        &args.registration_id,
        args.requester.as_deref(),
        messages,
    )
    .await?;

    println!("{}", messages.rotate_summary_title());
    println!(
        "{}",
        messages.rotate_summary_force_reissue_requested(&args.registration_id, &requested_at)
    );
    println!(
        "{}",
        messages.rotate_summary_force_reissue_will_apply(&args.registration_id)
    );

    if !args.wait {
        return Ok(RotateOutcome::Completed);
    }

    match wait_for_remote_completion(
        client,
        &ctx.kv_mount,
        &kv_path,
        request_version,
        &requested_at,
        wait_timeout,
    )
    .await
    {
        Ok(outcome) => {
            // Prefer the `requested_at` stored in the KV payload over
            // the local variable: the KV read is the authoritative
            // source of what the agent applied, and it keeps the
            // elapsed calculation coherent if a subsequent forced
            // reissue wrote a newer request while --wait was polling.
            let requested_for_elapsed = outcome.requested_at.as_deref().unwrap_or(&requested_at);
            let elapsed = format_reissue_elapsed(requested_for_elapsed, &outcome.completed_at);
            println!(
                "{}",
                messages.rotate_summary_force_reissue_completed(
                    &args.registration_id,
                    &outcome.completed_at,
                    &elapsed,
                )
            );
            Ok(RotateOutcome::Completed)
        }
        Err(WaitError::Timeout) => {
            println!(
                "{}",
                messages.rotate_summary_force_reissue_wait_timeout(
                    &args.registration_id,
                    &args.wait_timeout,
                )
            );
            Ok(RotateOutcome::WaitTimedOut)
        }
        Err(WaitError::Other(err)) => Err(err),
    }
}

#[derive(Debug)]
enum WaitError {
    Timeout,
    Other(anyhow::Error),
}

struct WaitOutcome {
    completed_at: String,
    requested_at: Option<String>,
}

/// Formats the end-to-end latency between `requested_at` and
/// `completed_at` (both RFC3339) as a human-readable duration. Falls
/// back to "unknown" when either timestamp cannot be parsed or the
/// completion precedes the request (host-clock skew), so the operator
/// still gets a completion confirmation without a misleading negative
/// or wildly out-of-range duration.
fn format_reissue_elapsed(requested_at: &str, completed_at: &str) -> String {
    use time::OffsetDateTime;
    use time::format_description::well_known::Rfc3339;

    let Ok(requested) = OffsetDateTime::parse(requested_at, &Rfc3339) else {
        return "unknown".to_string();
    };
    let Ok(completed) = OffsetDateTime::parse(completed_at, &Rfc3339) else {
        return "unknown".to_string();
    };
    let diff = completed - requested;
    let secs = diff.whole_seconds();
    if secs < 0 {
        return "unknown".to_string();
    }
    let Ok(secs_u64) = u64::try_from(secs) else {
        return "unknown".to_string();
    };
    humantime::format_duration(std::time::Duration::from_secs(secs_u64)).to_string()
}

async fn wait_for_remote_completion(
    client: &OpenBaoClient,
    kv_mount: &str,
    kv_path: &str,
    request_version: Option<u64>,
    requested_at: &str,
    wait_timeout: std::time::Duration,
) -> std::result::Result<WaitOutcome, WaitError> {
    use bootroot::trust_bootstrap::{
        REISSUE_COMPLETED_AT_KEY, REISSUE_COMPLETED_VERSION_KEY, REISSUE_REQUESTED_AT_KEY,
    };

    let deadline = tokio::time::Instant::now() + wait_timeout;
    loop {
        match client.try_read_kv_with_version(kv_mount, kv_path).await {
            Ok(Some(read)) => {
                if let Some(obj) = read.data.as_object() {
                    let completed_version = obj
                        .get(REISSUE_COMPLETED_VERSION_KEY)
                        .and_then(serde_json::Value::as_u64);
                    let completed_at = obj
                        .get(REISSUE_COMPLETED_AT_KEY)
                        .and_then(serde_json::Value::as_str);
                    let payload_requested_at = obj
                        .get(REISSUE_REQUESTED_AT_KEY)
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string);
                    if let (Some(completed_at), Some(completed_version)) =
                        (completed_at, completed_version)
                    {
                        let matches_request =
                            request_version.is_none_or(|requested| completed_version >= requested);
                        if matches_request {
                            return Ok(WaitOutcome {
                                completed_at: completed_at.to_string(),
                                requested_at: payload_requested_at,
                            });
                        }
                    } else if let Some(completed_at) = completed_at
                        && request_version.is_none()
                        && completed_at >= requested_at
                    {
                        return Ok(WaitOutcome {
                            completed_at: completed_at.to_string(),
                            requested_at: payload_requested_at,
                        });
                    }
                }
            }
            Ok(None) => {}
            Err(err) => return Err(WaitError::Other(err)),
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(WaitError::Timeout);
        }
        tokio::time::sleep(REISSUE_WAIT_POLL_INTERVAL).await;
    }
}

/// Snapshot used to detect a `local-file` cert rewrite under `--wait`.
///
/// Serial-only equality is the success signal; mtime is captured as a
/// tiebreaker only because sub-second resolution varies by filesystem and
/// can collide across short polling intervals.
#[derive(Debug, Clone)]
struct CertSignal {
    serial: Option<String>,
    mtime: Option<std::time::SystemTime>,
}

/// Reads `(serial, mtime)` for an existing cert path. Missing files map to
/// `None` for both fields so the post-delete poll treats any new readable
/// cert as success. Errors during parse degrade gracefully to "no
/// captured serial" so the polling path can still detect a rewrite via
/// mtime/file-presence.
fn read_cert_signal(cert_path: &Path) -> Option<CertSignal> {
    let metadata = fs::metadata(cert_path).ok()?;
    let mtime = metadata.modified().ok();
    let serial = read_cert_serial(cert_path).ok();
    Some(CertSignal { serial, mtime })
}

fn read_cert_serial(cert_path: &Path) -> Result<String> {
    use x509_parser::pem::parse_x509_pem;

    let bytes = fs::read(cert_path)
        .with_context(|| format!("Failed to read cert file: {}", cert_path.display()))?;
    let (_, pem) = parse_x509_pem(&bytes).map_err(|err| {
        anyhow::anyhow!(
            "Failed to parse cert PEM ({}): {err:?}",
            cert_path.display()
        )
    })?;
    let cert = pem.parse_x509().map_err(|err| {
        anyhow::anyhow!("Failed to parse cert ({}): {err:?}", cert_path.display())
    })?;
    Ok(format!("{:X}", cert.tbs_certificate.serial))
}

async fn wait_for_local_completion(
    cert_path: &Path,
    before: Option<&CertSignal>,
    wait_timeout: std::time::Duration,
) -> std::result::Result<CertSignal, WaitError> {
    let deadline = tokio::time::Instant::now() + wait_timeout;
    loop {
        if let Some(after) = read_cert_signal(cert_path) {
            let serial_changed = match (
                before.and_then(|b| b.serial.as_ref()),
                after.serial.as_ref(),
            ) {
                (None, Some(_)) => true,
                (Some(prev), Some(curr)) => prev != curr,
                _ => false,
            };
            if serial_changed {
                return Ok(after);
            }
            // Mtime tiebreaker for the rare case where the agent reissues
            // with an identical serial but a freshly written file (e.g.
            // some CA-key rotation paths). Sub-second mtime precision is
            // filesystem-dependent so this is intentionally a fallback,
            // not the primary signal — we require strictly newer mtime
            // and a still-parseable post-rewrite cert.
            let same_serial = matches!(
                (
                    before.and_then(|b| b.serial.as_ref()),
                    after.serial.as_ref(),
                ),
                (Some(prev), Some(curr)) if prev == curr,
            );
            let mtime_strictly_advanced = matches!(
                (before.and_then(|b| b.mtime), after.mtime),
                (Some(prev), Some(curr)) if curr > prev,
            );
            if same_serial && mtime_strictly_advanced {
                return Ok(after);
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(WaitError::Timeout);
        }
        tokio::time::sleep(REISSUE_WAIT_POLL_INTERVAL).await;
    }
}

/// Re-issues the `PostgreSQL` server certificate under the intermediate
/// now on disk and reloads the server, when `state` records one.
///
/// An installation with no `postgres` entry is left as it is: its compose
/// file declares no such service, or it was initialized before bootroot
/// issued this certificate.
fn reissue_postgres_tls_cert(
    state: &StateFile,
    compose_dir: &Path,
    secrets_dir: &Path,
    docker: &Path,
    messages: &Messages,
) -> Result<()> {
    let Some(entry) = state.infra_certs.get(POSTGRES_INFRA_CERT_KEY) else {
        return Ok(());
    };
    issue_postgres_tls_cert(compose_dir, secrets_dir, docker, messages)
        .with_context(|| messages.error_infra_tls_renew_failed(POSTGRES_INFRA_CERT_KEY))?;
    execute_reload_strategy(&entry.reload_strategy, docker)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use tempfile::tempdir;

    use super::super::test_support::{
        decode_fake_docker_log, path_tree, test_messages, write_self_contained_fake_docker,
        write_self_contained_fake_docker_exiting,
    };
    use super::*;
    use crate::commands::compose_project::DOCKER_BIN;

    /// Builds a rotate context whose compose directory records a
    /// non-default identity.
    fn ctx_for_instance(dir: &Path, instance: &str) -> RotateContext {
        fs::write(dir.join(".env"), format!("BOOTROOT_INSTANCE={instance}\n")).expect("write .env");
        RotateContext {
            openbao_allow_classical_key_exchange: false,
            openbao_url: String::new(),
            kv_mount: "secret".to_string(),
            compose_file: dir.join("docker-compose.yml"),
            state: crate::state::StateFile::default(),
            paths: super::super::StatePaths::new(dir.join("secrets")),
            state_dir: dir.to_path_buf(),
            state_file: dir.join("state.json"),
            docker: PathBuf::from(DOCKER_BIN),
            secrets: path_tree(&dir.join("secrets")),
        }
    }

    /// A state recording the `postgres` entry, with the certificate's
    /// directories under `dir` as the fake docker's no-op `step` needs
    /// them. Returns the state and the compose and secrets directories.
    fn state_with_postgres_entry(dir: &Path) -> (StateFile, PathBuf, PathBuf) {
        let compose_dir = dir.join("compose");
        let secrets_dir = dir.join("secrets");
        let tls_dir = compose_dir.join("postgres").join("tls");
        fs::create_dir_all(&tls_dir).expect("tls dir");
        fs::create_dir_all(&secrets_dir).expect("secrets dir");
        fs::write(tls_dir.join("server.crt"), "cert").expect("write cert");
        fs::write(tls_dir.join("server.key"), "key").expect("write key");
        let mut state = StateFile::default();
        state.infra_certs.insert(
            POSTGRES_INFRA_CERT_KEY.to_string(),
            crate::state::InfraCertEntry {
                cert_path: tls_dir.join("server.crt"),
                key_path: tls_dir.join("server.key"),
                sans: vec!["postgres".to_string()],
                renew_before: "720h".to_string(),
                reload_strategy: crate::state::ReloadStrategy::ContainerSignal {
                    container_name: "insight-postgres".to_string(),
                    signal: "SIGHUP".to_string(),
                },
                issued_at: None,
                expires_at: None,
            },
        );
        (state, compose_dir, secrets_dir)
    }

    /// The Phase 3 step re-issues and only then reloads: a signal sent
    /// first would have the server re-read the leaf being replaced.
    #[test]
    fn phase3_postgres_step_reissues_then_reloads() {
        let dir = tempdir().expect("tempdir");
        let fake = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker(&fake, &args_log);
        let (state, compose_dir, secrets_dir) = state_with_postgres_entry(dir.path());

        reissue_postgres_tls_cert(&state, &compose_dir, &secrets_dir, &fake, &test_messages())
            .expect("the step must succeed against the fake docker");

        let invocations = decode_fake_docker_log(&args_log);
        assert_eq!(invocations.len(), 4, "{invocations:?}");
        assert!(
            invocations
                .get(1)
                .is_some_and(|argv| argv.iter().any(|arg| arg == "--bundle")),
            "the second container must be the certificate write: {invocations:?}"
        );
        assert!(
            invocations
                .get(2)
                .is_some_and(|argv| argv.iter().any(|arg| arg == "999:0")),
            "the third container must hand over the key: {invocations:?}"
        );
        assert_eq!(
            invocations.get(3),
            Some(&vec![
                "kill".to_string(),
                "-s".to_string(),
                "SIGHUP".to_string(),
                "insight-postgres".to_string(),
            ])
        );
    }

    /// With `BOOTROOT_POSTGRES_USER` recorded beside the compose file, the
    /// re-issued key goes to `<uid>:0`, before the reload.
    #[test]
    fn phase3_postgres_step_hands_the_key_to_the_recorded_user() {
        let dir = tempdir().expect("tempdir");
        let fake = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker(&fake, &args_log);
        let (state, compose_dir, secrets_dir) = state_with_postgres_entry(dir.path());
        fs::write(
            compose_dir.join(".env"),
            "BOOTROOT_POSTGRES_USER=4242:4343\n",
        )
        .expect("write .env");

        reissue_postgres_tls_cert(&state, &compose_dir, &secrets_dir, &fake, &test_messages())
            .expect("the step must succeed against the fake docker");

        let invocations = decode_fake_docker_log(&args_log);
        assert_eq!(invocations.len(), 4, "{invocations:?}");
        assert!(
            invocations.get(2).is_some_and(|argv| {
                argv.iter().any(|arg| arg == "4242:0") && !argv.iter().any(|arg| arg == "999:0")
            }),
            "the third container must hand the key to <uid>:0: {invocations:?}"
        );
        assert_eq!(
            invocations
                .get(3)
                .and_then(|argv| argv.first())
                .map(String::as_str),
            Some("kill")
        );
    }

    /// An installation with no entry is left as it is: nothing runs.
    #[test]
    fn phase3_postgres_step_does_nothing_without_an_entry() {
        let dir = tempdir().expect("tempdir");
        let fake = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker(&fake, &args_log);

        reissue_postgres_tls_cert(
            &StateFile::default(),
            &dir.path().join("compose"),
            &dir.path().join("secrets"),
            &fake,
            &test_messages(),
        )
        .expect("no entry must be a no-op");

        assert!(!args_log.exists(), "no docker command may run");
        assert!(!dir.path().join("compose").exists());
    }

    /// A failure propagates, which is what keeps Phase 3 unrecorded so a
    /// resume repeats the step, and the reload does not run after it.
    #[test]
    fn phase3_postgres_step_propagates_a_failed_issuance() {
        let dir = tempdir().expect("tempdir");
        let fake = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker_exiting(&fake, &args_log, 1);
        let (state, compose_dir, secrets_dir) = state_with_postgres_entry(dir.path());

        reissue_postgres_tls_cert(&state, &compose_dir, &secrets_dir, &fake, &test_messages())
            .expect_err("a failed issuance must fail the step");

        let invocations = decode_fake_docker_log(&args_log);
        assert_eq!(invocations.len(), 1, "{invocations:?}");
    }

    /// The sidecars are addressed by name, so a rotation against one
    /// install must restart only that install's containers.
    #[test]
    fn infra_agent_restarts_target_the_recorded_instance() {
        let dir = tempdir().expect("tempdir");
        let ctx = ctx_for_instance(dir.path(), "insight");
        let restarted = std::cell::RefCell::new(Vec::new());
        restart_infra_openbao_agents_with(
            &ctx,
            &|container| {
                restarted.borrow_mut().push(container.to_string());
                Ok(())
            },
            &test_messages(),
        );
        assert_eq!(
            restarted.into_inner(),
            vec![
                "insight-openbao-agent-stepca",
                "insight-openbao-agent-responder"
            ]
        );
    }

    /// A failed restart must not abort the phase: both call sites run
    /// after their phase's destructive KV write, and the agents converge
    /// unaided at the next static-secret render.  The operator still has
    /// to be told, in either language, which container failed.
    #[test]
    fn a_failed_infra_agent_restart_warns_and_continues() {
        let dir = tempdir().expect("tempdir");
        let ctx = ctx_for_instance(dir.path(), "insight");
        for locale in ["en", "ko"] {
            let messages = crate::i18n::Messages::new(locale).expect("locale");
            let attempted = std::cell::RefCell::new(Vec::new());
            // Returns unit: a failure inside must not propagate out.
            restart_infra_openbao_agents_with(
                &ctx,
                &|container| {
                    attempted.borrow_mut().push(container.to_string());
                    anyhow::bail!("no such container")
                },
                &messages,
            );
            assert_eq!(
                attempted.into_inner().len(),
                2,
                "{locale}: a failed first restart must not skip the second"
            );
            let warning = messages.warning_rotate_ca_agent_restart_failed(
                "insight-openbao-agent-stepca",
                "no such container",
            );
            assert!(
                warning.contains("insight-openbao-agent-stepca"),
                "{warning}"
            );
            assert!(warning.contains("no such container"), "{warning}");
            assert!(
                !warning.contains('{'),
                "{locale} left a placeholder: {warning}"
            );
        }
    }

    /// Phase 7 removes the retired registrar client pair and the rotation
    /// state whether or not `--cleanup` is given, and a leftover staging
    /// directory with them.
    #[test]
    fn phase7_removes_the_retired_pair_and_the_state_without_cleanup() {
        let dir = tempdir().expect("tempdir");
        let ctx = ctx_for_instance(dir.path(), "insight");
        let messages = test_messages();
        for retired in [
            ctx.paths.registrar_client_retired(),
            ctx.paths.registrar_client_retired_staging(),
        ] {
            fs::create_dir_all(&retired).expect("retired dir");
            fs::write(retired.join("client.key"), "key").expect("key");
        }
        let state = RotationState {
            mode: RotationMode::Full,
            started_at: String::new(),
            old_root_fp: String::new(),
            new_root_fp: String::new(),
            old_intermediate_fp: String::new(),
            new_intermediate_fp: String::new(),
            phase: 6,
            staged: false,
            phase4_started: false,
            stepca_restart_policy: None,
        };
        fs::write(
            crate::commands::trust::rotation_state_path(&ctx.state_dir),
            serde_json::to_string(&state).expect("json"),
        )
        .expect("state");

        phase7_cleanup(&ctx, &RotationMode::Full, false, &messages).expect("cleanup");

        assert!(!ctx.paths.registrar_client_retired().exists());
        assert!(!ctx.paths.registrar_client_retired_staging().exists());
        assert!(
            load_rotation_state(&ctx.state_dir, &messages)
                .expect("load")
                .is_none()
        );
    }

    /// `--skip finalize` on an endpoint host stops before Phase 7, so the
    /// state it keeps is what the next run resumes from. With Phase 5
    /// recorded the next run starts at Phase 6; with `--skip reissue` too,
    /// only Phase 4 is recorded and it starts at Phase 5. Either way it
    /// holds the pin file to the new generation. A host without the
    /// internal credential goes on to Phase 7, which deletes the state, as
    /// it always has.
    #[tokio::test]
    async fn skip_finalize_on_an_endpoint_host_keeps_what_phase6_needs() {
        let messages = test_messages();
        for (recorded, skip) in [
            (4, vec![RotateSkipPhase::Reissue, RotateSkipPhase::Finalize]),
            (5, vec![RotateSkipPhase::Finalize]),
        ] {
            let dir = tempdir().expect("tempdir");
            let ctx = ctx_for_instance(dir.path(), "insight");
            let state = RotationState {
                mode: RotationMode::Full,
                started_at: String::new(),
                old_root_fp: "a".repeat(64),
                new_root_fp: "b".repeat(64),
                old_intermediate_fp: "c".repeat(64),
                new_intermediate_fp: "d".repeat(64),
                phase: recorded,
                staged: false,
                phase4_started: false,
                stepca_restart_policy: None,
            };
            create_rotation_state_async(&ctx.state_dir, &state, &messages)
                .await
                .expect("state");
            fs::create_dir_all(ctx.paths.registrar_client_retired()).expect("retired");

            assert!(
                pause_before_finalize_notice(true, 0, recorded, &skip, &messages).is_some(),
                "Phase {recorded} recorded pauses"
            );
            let resumed = load_rotation_state(&ctx.state_dir, &messages)
                .expect("load")
                .expect("kept");
            assert_eq!(resumed.phase, recorded, "the next run starts after it");
            assert_eq!(
                registrar_endpoint::phase0_accepted_fingerprints(Some(&resumed), "", ""),
                ["b".repeat(64), "d".repeat(64)]
            );
            assert!(ctx.paths.registrar_client_retired().exists());

            assert!(pause_before_finalize_notice(false, 0, recorded, &skip, &messages).is_none());
            phase7_cleanup(&ctx, &RotationMode::Full, false, &messages).expect("cleanup");
            assert!(
                load_rotation_state(&ctx.state_dir, &messages)
                    .expect("load")
                    .is_none()
            );
        }
    }

    /// The pause notice names the phase the next run executes in both
    /// places it names one, in every language: Phase 5 when `--skip
    /// reissue` left Phase 4 recorded, Phase 6 once Phase 5 is recorded.
    /// The whole notice is compared, so a fixed phase in either clause
    /// cannot pass on the placeholder alone.
    #[test]
    fn pause_notice_names_the_phase_the_next_run_executes() {
        let english = Messages::new("en").expect("English is supported");
        let korean = Messages::new("ko").expect("Korean is supported");
        let both = [RotateSkipPhase::Reissue, RotateSkipPhase::Finalize];
        let finalize = [RotateSkipPhase::Finalize];

        for (start_phase, recorded, skip, next) in [
            (0, 4, &both[..], 5),
            (3, 4, &both[..], 5),
            (4, 4, &both[..], 5),
            (0, 5, &finalize[..], 6),
            (5, 5, &finalize[..], 6),
        ] {
            assert_eq!(
                pause_before_finalize_notice(true, start_phase, recorded, skip, &english)
                    .expect("paused"),
                format!(
                    "Rotation paused before Phase {next} (--skip finalize on a registrar \
                     endpoint host). The rotation state and the retired registrar client pair \
                     are kept; re-run `bootroot rotate ca-key --full` to resume at Phase {next}"
                ),
                "started at {start_phase}, recorded {recorded}"
            );
            assert_eq!(
                pause_before_finalize_notice(true, start_phase, recorded, skip, &korean)
                    .expect("paused"),
                format!(
                    "{next}단계 전에 교체를 일시 중지했습니다 (registrar 엔드포인트 호스트에서 \
                     --skip finalize). 교체 상태와 이전 registrar 클라이언트 쌍을 보존합니다. \
                     {next}단계부터 재개하려면 `bootroot rotate ca-key --full`을 다시 실행하세요"
                ),
                "started at {start_phase}, recorded {recorded}"
            );
        }
    }

    /// Only an endpoint host that skips finalization with Phase 6 still
    /// ahead pauses; every other run goes on to Phase 7 without a notice.
    #[test]
    fn pause_notice_is_only_for_an_endpoint_host_skipping_finalize() {
        let messages = test_messages();
        let finalize = [RotateSkipPhase::Finalize];
        assert!(pause_before_finalize_notice(false, 0, 5, &finalize, &messages).is_none());
        assert!(
            pause_before_finalize_notice(true, 0, 5, &[RotateSkipPhase::Reissue], &messages)
                .is_none()
        );
        assert!(pause_before_finalize_notice(true, 0, 6, &[], &messages).is_none());
        assert!(pause_before_finalize_notice(true, 6, 6, &finalize, &messages).is_none());
    }

    /// Phase 3 must publish a bundle covering both CA generations: the
    /// transitional pin list still trusts the old intermediate, so a
    /// bundle missing it makes every mid-rotation `bootroot verify`
    /// fail its fingerprint-subset check.
    #[tokio::test]
    async fn concat_unique_ca_certs_includes_every_generation() {
        let dir = tempdir().expect("tempdir");
        let messages = test_messages();
        let (_, root_pem) = build_issuer("Root CA");
        let (_, old_inter_pem) = build_issuer("Old Intermediate CA");
        let (_, new_inter_pem) = build_issuer("New Intermediate CA");

        let root = dir.path().join("root_ca.crt");
        let old_inter = dir.path().join("intermediate_ca.crt.bak");
        let new_inter = dir.path().join("intermediate_ca.crt");
        fs::write(&root, &root_pem).expect("write root");
        fs::write(&old_inter, &old_inter_pem).expect("write old intermediate");
        fs::write(&new_inter, &new_inter_pem).expect("write new intermediate");

        let bundle = concat_unique_ca_certs(
            &path_tree(dir.path()),
            &[root, old_inter, new_inter],
            &messages,
        )
        .await
        .expect("bundle");

        assert!(bundle.contains(root_pem.trim()));
        assert!(bundle.contains(old_inter_pem.trim()));
        assert!(bundle.contains(new_inter_pem.trim()));
    }

    /// An intermediate-only resume can hand the same certificate in
    /// twice (e.g. the backup equals the live cert when Phase 2 found
    /// the new intermediate already in place); the bundle must contain
    /// each certificate once.
    #[tokio::test]
    async fn concat_unique_ca_certs_dedupes_by_fingerprint() {
        let dir = tempdir().expect("tempdir");
        let messages = test_messages();
        let (_, root_pem) = build_issuer("Root CA");
        let (_, inter_pem) = build_issuer("Intermediate CA");

        let root = dir.path().join("root_ca.crt");
        let inter = dir.path().join("intermediate_ca.crt");
        let inter_bak = dir.path().join("intermediate_ca.crt.bak");
        fs::write(&root, &root_pem).expect("write root");
        fs::write(&inter, &inter_pem).expect("write intermediate");
        fs::write(&inter_bak, &inter_pem).expect("write intermediate backup");

        let bundle =
            concat_unique_ca_certs(&path_tree(dir.path()), &[root, inter_bak, inter], &messages)
                .await
                .expect("bundle");

        assert_eq!(bundle.matches("BEGIN CERTIFICATE").count(), 2);
        assert!(bundle.contains(root_pem.trim()));
        assert!(bundle.contains(inter_pem.trim()));
    }

    /// A missing source file must fail the Phase-3 bundle build instead
    /// of silently publishing a bundle that no longer covers the
    /// transitional pins.
    #[tokio::test]
    async fn concat_unique_ca_certs_errors_on_missing_source() {
        let dir = tempdir().expect("tempdir");
        let messages = test_messages();
        let (_, root_pem) = build_issuer("Root CA");

        let root = dir.path().join("root_ca.crt");
        fs::write(&root, &root_pem).expect("write root");
        let missing = dir.path().join("intermediate_ca.crt.bak");

        let result =
            concat_unique_ca_certs(&path_tree(dir.path()), &[root, missing], &messages).await;
        assert!(result.is_err());
    }

    #[test]
    fn format_reissue_elapsed_reports_seconds_difference() {
        let elapsed = format_reissue_elapsed("2026-04-19T12:34:56Z", "2026-04-19T12:35:10Z");
        assert_eq!(elapsed, "14s");
    }

    #[test]
    fn format_reissue_elapsed_handles_multi_minute_gap() {
        let elapsed = format_reissue_elapsed("2026-04-19T12:30:00Z", "2026-04-19T12:32:07Z");
        assert_eq!(elapsed, "2m 7s");
    }

    #[test]
    fn format_reissue_elapsed_returns_unknown_on_parse_failure() {
        let elapsed = format_reissue_elapsed("not-a-timestamp", "2026-04-19T12:35:10Z");
        assert_eq!(elapsed, "unknown");
    }

    #[test]
    fn format_reissue_elapsed_returns_unknown_when_completion_precedes_request() {
        let elapsed = format_reissue_elapsed("2026-04-19T12:35:10Z", "2026-04-19T12:34:56Z");
        assert_eq!(elapsed, "unknown");
    }

    #[test]
    fn cert_issued_by_self_signed_matches() {
        for algorithm in [&rcgen::PKCS_ECDSA_P256_SHA256, &rcgen::PKCS_ML_DSA_87] {
            use rcgen::{CertificateParams, DnType, Issuer, KeyPair};

            let dir = tempdir().expect("tempdir");
            let messages = test_messages();

            let ca_key = KeyPair::generate_for(algorithm).expect("ca key");
            let mut ca_params =
                CertificateParams::new(vec!["Test CA".to_string()]).expect("ca params");
            ca_params
                .distinguished_name
                .push(DnType::CommonName, "Test CA");
            ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let ca_cert = ca_params
                .clone()
                .self_signed(&ca_key)
                .expect("self-signed CA");
            let ca_issuer = Issuer::new(ca_params, ca_key);

            let leaf_key = KeyPair::generate_for(algorithm).expect("leaf key");
            let mut leaf_params =
                CertificateParams::new(vec!["leaf.example.com".to_string()]).expect("leaf params");
            leaf_params
                .distinguished_name
                .push(DnType::CommonName, "leaf.example.com");
            let leaf_cert = leaf_params
                .signed_by(&leaf_key, &ca_issuer)
                .expect("signed leaf");

            let ca_path = dir.path().join("ca.crt");
            let leaf_path = dir.path().join("leaf.crt");
            fs::write(&ca_path, ca_cert.pem()).expect("write ca cert");
            fs::write(&leaf_path, leaf_cert.pem()).expect("write leaf cert");

            assert!(
                cert_issued_by_new_intermediate(&leaf_path, &ca_path, &messages)
                    .expect("check issuer"),
                "leaf should be recognized as issued by the CA"
            );
        }
    }

    #[test]
    fn cert_issued_by_different_ca_does_not_match() {
        for algorithm in [&rcgen::PKCS_ECDSA_P256_SHA256, &rcgen::PKCS_ML_DSA_87] {
            use rcgen::{CertificateParams, DnType, Issuer, KeyPair};

            let dir = tempdir().expect("tempdir");
            let messages = test_messages();

            let ca1_key = KeyPair::generate_for(algorithm).expect("ca1 key");
            let mut ca1_params =
                CertificateParams::new(vec!["CA One".to_string()]).expect("ca1 params");
            ca1_params
                .distinguished_name
                .push(DnType::CommonName, "CA One");
            ca1_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let ca1_issuer = Issuer::new(ca1_params, ca1_key);

            let ca2_key = KeyPair::generate_for(algorithm).expect("ca2 key");
            let mut ca2_params =
                CertificateParams::new(vec!["CA Two".to_string()]).expect("ca2 params");
            ca2_params
                .distinguished_name
                .push(DnType::CommonName, "CA Two");
            ca2_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let ca2_cert = ca2_params.self_signed(&ca2_key).expect("self-signed CA2");

            let leaf_key = KeyPair::generate_for(algorithm).expect("leaf key");
            let mut leaf_params =
                CertificateParams::new(vec!["leaf.example.com".to_string()]).expect("leaf params");
            leaf_params
                .distinguished_name
                .push(DnType::CommonName, "leaf.example.com");
            let leaf_cert = leaf_params
                .signed_by(&leaf_key, &ca1_issuer)
                .expect("signed leaf");

            let ca2_path = dir.path().join("ca2.crt");
            let leaf_path = dir.path().join("leaf.crt");
            fs::write(&ca2_path, ca2_cert.pem()).expect("write ca2 cert");
            fs::write(&leaf_path, leaf_cert.pem()).expect("write leaf cert");

            assert!(
                !cert_issued_by_new_intermediate(&leaf_path, &ca2_path, &messages)
                    .expect("check issuer"),
                "leaf should NOT be recognized as issued by a different CA"
            );
        }
    }

    #[test]
    fn cert_issued_by_invalid_pem_returns_error() {
        let dir = tempdir().expect("tempdir");
        let messages = test_messages();

        let bad_cert = dir.path().join("bad.crt");
        let good_cert = dir.path().join("good.crt");
        fs::write(&bad_cert, "NOT A PEM FILE").expect("write bad cert");
        fs::write(&good_cert, "ALSO NOT PEM").expect("write good cert");

        let result = cert_issued_by_new_intermediate(&bad_cert, &good_cert, &messages);
        assert!(result.is_err(), "invalid PEM should return error");
    }

    #[test]
    fn cert_issued_by_missing_file_returns_error() {
        let dir = tempdir().expect("tempdir");
        let messages = test_messages();

        let missing = dir.path().join("nonexistent.crt");
        let also_missing = dir.path().join("also_missing.crt");

        let result = cert_issued_by_new_intermediate(&missing, &also_missing, &messages);
        assert!(result.is_err(), "missing file should return error");
    }

    fn write_self_signed_cert(path: &Path, cn: &str) -> String {
        use rcgen::{CertificateParams, DnType, KeyPair};
        let key = KeyPair::generate().expect("key");
        let mut params = CertificateParams::new(vec![cn.to_string()]).expect("params");
        params.distinguished_name.push(DnType::CommonName, cn);
        let cert = params.self_signed(&key).expect("self signed");
        let pem = cert.pem();
        fs::write(path, &pem).expect("write cert");
        read_cert_serial(path).expect("read serial")
    }

    #[test]
    fn read_cert_serial_returns_uppercase_hex() {
        let dir = tempdir().expect("tempdir");
        let cert_path = dir.path().join("leaf.crt");
        let serial = write_self_signed_cert(&cert_path, "leaf.example");
        assert!(!serial.is_empty(), "serial must be parsed");
        assert!(
            serial.chars().all(|c| c.is_ascii_hexdigit()),
            "serial must be ASCII hex"
        );
        assert!(
            serial.chars().all(|c| !c.is_ascii_lowercase()),
            "serial must be uppercase hex"
        );
    }

    #[tokio::test]
    async fn wait_for_local_completion_returns_immediately_when_serial_already_changed() {
        let dir = tempdir().expect("tempdir");
        let cert_path = dir.path().join("leaf.crt");
        let serial1 = write_self_signed_cert(&cert_path, "leaf-one.example");
        let before = read_cert_signal(&cert_path);
        assert_eq!(
            before.as_ref().and_then(|s| s.serial.clone()),
            Some(serial1)
        );

        let new_serial = write_self_signed_cert(&cert_path, "leaf-two.example");
        let result = wait_for_local_completion(
            &cert_path,
            before.as_ref(),
            std::time::Duration::from_secs(5),
        )
        .await;
        let signal = result.expect("wait should succeed when serial already changed");
        assert_eq!(signal.serial.as_deref(), Some(new_serial.as_str()));
    }

    #[tokio::test]
    async fn wait_for_local_completion_succeeds_when_starting_with_no_cert() {
        let dir = tempdir().expect("tempdir");
        let cert_path = dir.path().join("leaf.crt");
        let before = read_cert_signal(&cert_path);
        assert!(before.is_none(), "no cert before");

        let _serial = write_self_signed_cert(&cert_path, "fresh.example");
        let result = wait_for_local_completion(
            &cert_path,
            before.as_ref(),
            std::time::Duration::from_secs(5),
        )
        .await;
        let signal = result.expect("wait should succeed once a cert appears");
        assert!(signal.serial.is_some(), "must observe a serial");
    }

    #[tokio::test]
    async fn wait_for_local_completion_times_out_when_unchanged() {
        let dir = tempdir().expect("tempdir");
        let cert_path = dir.path().join("leaf.crt");
        let _serial = write_self_signed_cert(&cert_path, "stable.example");
        let before = read_cert_signal(&cert_path);

        let result = wait_for_local_completion(
            &cert_path,
            before.as_ref(),
            std::time::Duration::from_millis(50),
        )
        .await;
        assert!(matches!(result, Err(WaitError::Timeout)));
    }

    /// Mtime tiebreaker: serial is identical (rare reissue case) but the
    /// file was rewritten with a strictly newer mtime. The wait must
    /// detect the rewrite via mtime rather than time out.
    #[tokio::test]
    async fn wait_for_local_completion_uses_mtime_tiebreaker_for_same_serial() {
        let dir = tempdir().expect("tempdir");
        let cert_path = dir.path().join("leaf.crt");

        // Synthesise a "before" signal whose serial matches what the
        // post-rewrite file will have, but whose mtime is strictly older.
        let serial = write_self_signed_cert(&cert_path, "leaf-pre.example");
        let raw = fs::read(&cert_path).expect("read cert");

        let older_mtime = std::time::SystemTime::now() - std::time::Duration::from_mins(1);
        let before = Some(CertSignal {
            serial: Some(serial.clone()),
            mtime: Some(older_mtime),
        });

        // Rewrite the file in place to advance mtime while keeping the
        // exact serial bytes intact.
        std::thread::sleep(std::time::Duration::from_millis(10));
        fs::write(&cert_path, &raw).expect("rewrite cert");

        let result = wait_for_local_completion(
            &cert_path,
            before.as_ref(),
            std::time::Duration::from_secs(5),
        )
        .await;
        let signal = result.expect("mtime tiebreaker should succeed");
        assert_eq!(signal.serial.as_deref(), Some(serial.as_str()));
    }

    fn make_local_file_entry(name: &str, cert_path: std::path::PathBuf) -> ServiceEntry {
        use std::path::PathBuf;

        use crate::state::ServiceRoleEntry;

        ServiceEntry {
            registration_id: name.to_string(),
            service_name: name.to_string(),
            delivery_mode: DeliveryMode::LocalFile,
            hostname: "h".to_string(),
            domain: "d.example".to_string(),
            agent_config_path: PathBuf::from("agent.toml"),
            cert_path,
            key_path: PathBuf::from("key.pem"),
            instance_id: None,
            notes: None,
            post_renew_hooks: vec![],
            approle: ServiceRoleEntry {
                role_name: "r".to_string(),
                role_id: "id".to_string(),
                secret_id_path: PathBuf::from("s"),
                policy_name: "p".to_string(),
                secret_id_ttl: None,
                secret_id_wrap_ttl: None,
                token_bound_cidrs: None,
            },
            agent_email: None,
            agent_server: None,
            agent_responder_url: None,
            cert_group_gid: None,
            cert_owner_uid: None,
            remote_secret_id_path: None,
        }
    }

    fn build_issuer(cn: &str) -> (rcgen::Issuer<'static, rcgen::KeyPair>, String) {
        use rcgen::{CertificateParams, DnType, Issuer, KeyPair};

        let key = KeyPair::generate().expect("ca key");
        let mut params = CertificateParams::new(vec![cn.to_string()]).expect("ca params");
        params.distinguished_name.push(DnType::CommonName, cn);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.clone().self_signed(&key).expect("self-signed CA");
        (Issuer::new(params, key), cert.pem())
    }

    fn sign_leaf_with(cn: &str, issuer: &rcgen::Issuer<'static, rcgen::KeyPair>) -> String {
        use rcgen::{CertificateParams, DnType, KeyPair};

        let key = KeyPair::generate().expect("leaf key");
        let mut params = CertificateParams::new(vec![cn.to_string()]).expect("leaf params");
        params.distinguished_name.push(DnType::CommonName, cn);
        params.signed_by(&key, issuer).expect("sign leaf").pem()
    }

    /// Every rotation reuses the intermediate's name, so two generations
    /// share a subject DN and differ only in their keys: a leaf counts as
    /// migrated only when the new intermediate's key signed it.
    #[test]
    fn cert_issued_by_same_name_different_key_is_decided_by_signature() {
        let dir = tempdir().expect("tempdir");
        let messages = test_messages();

        let (old_issuer, _old_inter_pem) = build_issuer("Bootroot Intermediate CA");
        let (new_issuer, new_inter_pem) = build_issuer("Bootroot Intermediate CA");

        let new_inter_path = dir.path().join("new_intermediate.crt");
        fs::write(&new_inter_path, &new_inter_pem).expect("write new intermediate");
        let old_leaf_path = dir.path().join("old_leaf.crt");
        fs::write(&old_leaf_path, sign_leaf_with("svc.example", &old_issuer))
            .expect("write old leaf");
        let new_leaf_path = dir.path().join("new_leaf.crt");
        fs::write(&new_leaf_path, sign_leaf_with("svc.example", &new_issuer))
            .expect("write new leaf");

        assert!(
            !cert_issued_by_new_intermediate(&old_leaf_path, &new_inter_path, &messages)
                .expect("check old leaf"),
            "a leaf signed by a same-named intermediate with another key is not migrated"
        );
        assert!(
            cert_issued_by_new_intermediate(&new_leaf_path, &new_inter_path, &messages)
                .expect("check new leaf"),
            "a leaf signed by the new intermediate is migrated"
        );
    }

    /// The signature alone does not decide either: a leaf whose issuer
    /// field names another certificate builds no chain to the new
    /// intermediate, even when that intermediate's key signed it.
    #[test]
    fn cert_issued_by_same_key_different_issuer_name_does_not_match() {
        use rcgen::{CertificateParams, DnType, Issuer, KeyPair};

        let dir = tempdir().expect("tempdir");
        let messages = test_messages();

        let ca_key = KeyPair::generate().expect("ca key");
        let ca_params = |cn: &str| {
            let mut params = CertificateParams::new(vec![cn.to_string()]).expect("ca params");
            params.distinguished_name.push(DnType::CommonName, cn);
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params
        };
        let inter_cert = ca_params("New Intermediate")
            .self_signed(&ca_key)
            .expect("self-signed intermediate");
        let misnamed_issuer = Issuer::new(ca_params("Other Intermediate"), &ca_key);

        let leaf_key = KeyPair::generate().expect("leaf key");
        let mut leaf_params =
            CertificateParams::new(vec!["svc.example".to_string()]).expect("leaf params");
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "svc.example");
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &misnamed_issuer)
            .expect("signed leaf");

        let inter_path = dir.path().join("intermediate.crt");
        let leaf_path = dir.path().join("leaf.crt");
        fs::write(&inter_path, inter_cert.pem()).expect("write intermediate");
        fs::write(&leaf_path, leaf_cert.pem()).expect("write leaf");

        assert!(
            !cert_issued_by_new_intermediate(&leaf_path, &inter_path, &messages)
                .expect("check issuer"),
            "a leaf naming another issuer is not migrated even if the key signed it"
        );
    }

    /// The root-CA regeneration container must run as the secrets-directory
    /// owner, so the `--user` value is the resolved `uid:gid` and never
    /// `root` — otherwise the regenerated key would land root-owned.
    #[test]
    fn generate_root_docker_args_run_as_owner_not_root() {
        let args =
            generate_root_docker_args("/host/secrets:/home/step", "1000:1000", &LIVE_CA_TARGETS);
        let user_pos = args
            .iter()
            .position(|a| a == "--user")
            .expect("--user present");
        assert_eq!(
            args.get(user_pos + 1).map(String::as_str),
            Some("1000:1000")
        );
        assert!(!args.iter().any(|a| a == "root"));
        assert!(args.iter().any(|a| a == STEP_CA_HELPER_IMAGE));
    }

    /// The intermediate-CA regeneration container must likewise run as the
    /// secrets-directory owner rather than `root`.
    #[test]
    fn generate_intermediate_docker_args_run_as_owner_not_root() {
        let args = generate_intermediate_docker_args(
            "/host/secrets:/home/step",
            "1000:1000",
            &LIVE_CA_TARGETS,
        );
        let user_pos = args
            .iter()
            .position(|a| a == "--user")
            .expect("--user present");
        assert_eq!(
            args.get(user_pos + 1).map(String::as_str),
            Some("1000:1000")
        );
        assert!(!args.iter().any(|a| a == "root"));
        assert!(args.iter().any(|a| a == STEP_CA_HELPER_IMAGE));
    }

    /// Both CA regeneration containers run the step-ca image the runtime
    /// declaration approves: the argv production hands to docker, not
    /// just the constant it is built from.
    #[test]
    fn ca_regeneration_runs_the_declared_step_ca_image() {
        let mount = "/host/secrets:/home/step";
        for (source, args) in [
            (
                "rotate ca-key root regeneration",
                generate_root_docker_args(mount, "1000:1000", &LIVE_CA_TARGETS),
            ),
            (
                "rotate ca-key intermediate regeneration",
                generate_intermediate_docker_args(mount, "1000:1000", &LIVE_CA_TARGETS),
            ),
        ] {
            let image = args
                .iter()
                .skip_while(|arg| *arg != "-v")
                .nth(2)
                .expect("the image follows the `-v <mount>` pair");
            crate::runtime_image_declaration::assert_declared_image("step-ca", image, source);
        }
    }

    /// `owner_user_arg` resolves the `uid:gid` from the secrets directory
    /// owner. In tests that is the invoking user, which is not root.
    #[test]
    fn owner_user_arg_resolves_directory_owner() {
        let dir = tempdir().expect("tempdir");
        let messages = test_messages();
        let user_arg = owner_user_arg(dir.path(), &messages).expect("owner uid:gid");
        assert!(user_arg.contains(':'));
        assert_ne!(user_arg, "root");
    }

    /// Regression for issue #619: in a mixed registry where one service
    /// still presents a cert from the old intermediate and another has
    /// already been migrated, only the unmigrated service should be
    /// classified for local reissue (and therefore make it into the
    /// consumer-reload hint).
    #[test]
    fn phase5_classifies_only_unmigrated_local_services_for_reissue() {
        let dir = tempdir().expect("tempdir");
        let messages = test_messages();

        // Build two intermediates: "old" and "new". A leaf signed by
        // the new one should be SkipMigrated; a leaf signed by the old
        // one should be LocalReissue.
        let (old_issuer, _old_inter_pem) = build_issuer("Old Intermediate");
        let (new_issuer, new_inter_pem) = build_issuer("New Intermediate");

        let new_inter_path = dir.path().join("new_intermediate.crt");
        fs::write(&new_inter_path, &new_inter_pem).expect("write new intermediate");

        let unmigrated_cert = dir.path().join("svc_old.crt");
        fs::write(
            &unmigrated_cert,
            sign_leaf_with("svc-old.example", &old_issuer),
        )
        .expect("write old leaf");
        let migrated_cert = dir.path().join("svc_new.crt");
        fs::write(
            &migrated_cert,
            sign_leaf_with("svc-new.example", &new_issuer),
        )
        .expect("write new leaf");

        // Every rotation names its intermediate alike, so an old leaf can
        // carry the new intermediate's subject as its issuer.
        let (same_name_issuer, _same_name_pem) = build_issuer("New Intermediate");
        let same_name_cert = dir.path().join("svc_same_name.crt");
        fs::write(
            &same_name_cert,
            sign_leaf_with("svc-same-name.example", &same_name_issuer),
        )
        .expect("write same-name leaf");

        let unmigrated = make_local_file_entry("svc-old", unmigrated_cert);
        let migrated = make_local_file_entry("svc-new", migrated_cert);
        let same_name = make_local_file_entry("svc-same-name", same_name_cert);

        assert_eq!(
            classify_phase5_action(&unmigrated, &new_inter_path, &messages),
            Phase5Action::LocalReissue,
            "service still on the old intermediate must be reissued"
        );
        assert_eq!(
            classify_phase5_action(&same_name, &new_inter_path, &messages),
            Phase5Action::LocalReissue,
            "service signed by a same-named intermediate with another key must be reissued"
        );
        assert_eq!(
            classify_phase5_action(&migrated, &new_inter_path, &messages),
            Phase5Action::SkipMigrated,
            "service already on the new intermediate must be skipped"
        );

        // Simulate the phase-5 loop's hint-collection step and verify
        // only the unmigrated entry would be passed to the
        // consumer-reload hint.
        let registry = [&unmigrated, &migrated];
        let reissued: Vec<&ServiceEntry> = registry
            .iter()
            .copied()
            .filter(|entry| {
                matches!(
                    classify_phase5_action(entry, &new_inter_path, &messages),
                    Phase5Action::LocalReissue
                )
            })
            .collect();
        assert_eq!(reissued.len(), 1);
        assert_eq!(reissued[0].registration_id, "svc-old");
    }

    /// A remote-bootstrap service gets a KV reissue request in phase 5
    /// unless the leaf at its `cert_path` already chains to the new
    /// intermediate: an old-intermediate leaf and a missing file both
    /// need one.
    #[test]
    fn phase5_classifies_unmigrated_remote_services_for_reissue_request() {
        let dir = tempdir().expect("tempdir");
        let messages = test_messages();

        let (old_issuer, _old_inter_pem) = build_issuer("Old Intermediate");
        let (new_issuer, new_inter_pem) = build_issuer("New Intermediate");

        let new_inter_path = dir.path().join("new_intermediate.crt");
        fs::write(&new_inter_path, &new_inter_pem).expect("write new intermediate");

        let migrated_cert = dir.path().join("svc_new.crt");
        fs::write(
            &migrated_cert,
            sign_leaf_with("svc-new.example", &new_issuer),
        )
        .expect("write new leaf");
        let unmigrated_cert = dir.path().join("svc_old.crt");
        fs::write(
            &unmigrated_cert,
            sign_leaf_with("svc-old.example", &old_issuer),
        )
        .expect("write old leaf");
        let (same_name_issuer, _same_name_pem) = build_issuer("New Intermediate");
        let same_name_cert = dir.path().join("svc_same_name.crt");
        fs::write(
            &same_name_cert,
            sign_leaf_with("svc-same-name.example", &same_name_issuer),
        )
        .expect("write same-name leaf");
        let missing_cert = dir.path().join("svc_missing.crt");

        let remote = |name: &str, cert_path: std::path::PathBuf| ServiceEntry {
            delivery_mode: DeliveryMode::RemoteBootstrap,
            ..make_local_file_entry(name, cert_path)
        };

        assert_eq!(
            classify_phase5_action(
                &remote("svc-new", migrated_cert),
                &new_inter_path,
                &messages
            ),
            Phase5Action::SkipMigrated,
            "remote service already on the new intermediate must be skipped"
        );
        assert_eq!(
            classify_phase5_action(
                &remote("svc-old", unmigrated_cert),
                &new_inter_path,
                &messages
            ),
            Phase5Action::RemoteReissueRequest,
            "remote service still on the old intermediate must get a request"
        );
        assert_eq!(
            classify_phase5_action(
                &remote("svc-same-name", same_name_cert),
                &new_inter_path,
                &messages
            ),
            Phase5Action::RemoteReissueRequest,
            "remote service signed by a same-named intermediate with another key must get a request"
        );
        assert_eq!(
            classify_phase5_action(
                &remote("svc-missing", missing_cert),
                &new_inter_path,
                &messages
            ),
            Phase5Action::RemoteReissueRequest,
            "remote service with no leaf on disk must get a request"
        );
    }

    fn mode_of(path: &Path) -> u32 {
        fs::symlink_metadata(path).expect("stat").mode() & 0o7777
    }

    #[test]
    fn rooted_backup_file_copies_once_and_follows_no_link() {
        use std::os::unix::fs::PermissionsExt;

        let messages = test_messages();
        // Parity: the rooted copy gives the bytes, mode and owner
        // `fs::copy` does.
        let mut results = Vec::new();
        for rooted in [false, true] {
            let root = crate::test_support::SwapRoot::new();
            let src = root.write("secrets/root_ca_key", "KEY\n");
            fs::set_permissions(&src, fs::Permissions::from_mode(0o640)).expect("chmod");
            let dst = root.secrets.join("secrets").join("root_ca_key.bak");
            let tree = if rooted {
                root.rooted()
            } else {
                SecretsTree::open(&root.secrets).expect("open")
            };
            backup_file(&tree, &src, &dst, &messages).expect("backup");
            let meta = fs::symlink_metadata(&dst).expect("stat");
            results.push((
                fs::read(&dst).expect("read"),
                mode_of(&dst),
                (meta.uid(), meta.gid()),
            ));
            // An existing regular backup is kept, as a resumed rotation
            // keeps it.
            fs::write(&src, "NEWER\n").expect("rewrite source");
            backup_file(&tree, &src, &dst, &messages).expect("kept");
            assert_eq!(fs::read(&dst).expect("read"), b"KEY\n");
        }
        assert_eq!(results[0], results[1]);
        assert_eq!(
            (results[1].0.as_slice(), results[1].1),
            (b"KEY\n".as_slice(), 0o640)
        );

        // A link at the source is refused and nothing is written.
        let root = crate::test_support::SwapRoot::new();
        let tree = root.rooted();
        let src = root.write("secrets/root_ca_key", "KEY\n");
        let dst = root.secrets.join("secrets").join("root_ca_key.bak");
        root.swap("secrets/root_ca_key", &root.outside.join("secret"));
        let err = backup_file(&tree, &src, &dst, &messages).expect_err("source link");
        crate::test_support::assert_error_names(&err, &src);
        assert!(fs::symlink_metadata(&dst).is_err());

        // A link at the destination is refused, not kept, and its target
        // is left as it was.
        let root = crate::test_support::SwapRoot::new();
        let tree = root.rooted();
        let src = root.write("secrets/root_ca_key", "KEY\n");
        let dst = root.secrets.join("secrets").join("root_ca_key.bak");
        let before = root.outside_snapshot();
        std::os::unix::fs::symlink(root.outside.join("secret"), &dst).expect("plant link");
        let err = backup_file(&tree, &src, &dst, &messages).expect_err("destination link");
        crate::test_support::assert_error_names(&err, &dst);
        assert_eq!(root.outside_snapshot(), before);

        // A link at the level above both is refused.
        let link = root.swap("secrets", &root.outside);
        let err = backup_file(&tree, &src, &dst, &messages).expect_err("level link");
        crate::test_support::assert_error_names(&err, &link);
        assert_eq!(root.outside_snapshot(), before);
    }

    #[test]
    fn rooted_phase7_cleanup_removes_nothing_through_a_swapped_certs_dir() {
        let dir = tempdir().expect("tempdir");
        let mut ctx = ctx_for_instance(dir.path(), "insight");
        let secrets = ctx.paths.secrets_dir().to_path_buf();
        fs::create_dir_all(secrets.join("certs")).expect("certs");
        fs::create_dir_all(secrets.join("secrets")).expect("secrets");
        fs::write(ctx.paths.intermediate_key_bak(), "key").expect("key bak");
        ctx.secrets = Arc::new(SecretsTree::open_rooted_for_tests(&secrets).expect("rooted"));
        let outside = dir.path().join("outside");
        fs::create_dir_all(&outside).expect("outside");
        fs::write(outside.join("intermediate_ca.crt.bak"), "OUTSIDE").expect("seed");
        fs::write(outside.join("root_ca.crt.bak"), "OUTSIDE").expect("seed");
        fs::remove_dir(secrets.join("certs")).expect("rm certs");
        std::os::unix::fs::symlink(&outside, secrets.join("certs")).expect("plant link");
        let before = crate::test_support::snapshot_tree(&outside);

        phase7_cleanup(&ctx, &RotationMode::Full, true, &test_messages()).expect("cleanup");
        assert_eq!(crate::test_support::snapshot_tree(&outside), before);
        assert!(
            !ctx.paths.intermediate_key_bak().exists(),
            "a backup below an unswapped level is still removed"
        );
    }

    #[tokio::test]
    async fn rooted_concat_unique_ca_certs_reads_each_source_once_and_follows_no_link() {
        let messages = test_messages();
        let (_, root_pem) = build_issuer("Root CA");
        let (_, inter_pem) = build_issuer("Intermediate CA");
        let mut bundles = Vec::new();
        for rooted in [false, true] {
            let root = crate::test_support::SwapRoot::new();
            let sources = vec![
                root.write("certs/root_ca.crt", &root_pem),
                root.write("certs/intermediate_ca.crt.bak", &inter_pem),
                root.write("certs/intermediate_ca.crt", &inter_pem),
            ];
            let tree = Arc::new(if rooted {
                root.rooted()
            } else {
                SecretsTree::open(&root.secrets).expect("open")
            });
            bundles.push(
                concat_unique_ca_certs(&tree, &sources, &messages)
                    .await
                    .expect("bundle"),
            );
        }
        assert_eq!(bundles[0], bundles[1]);
        assert_eq!(bundles[1].matches("BEGIN CERTIFICATE").count(), 2);

        let root = crate::test_support::SwapRoot::new();
        let tree = Arc::new(root.rooted());
        let root_cert = root.write("certs/root_ca.crt", &root_pem);
        let inter = root.write("certs/intermediate_ca.crt", &inter_pem);
        fs::write(root.outside.join("intermediate_ca.crt"), &root_pem).expect("seed");
        root.swap(
            "certs/intermediate_ca.crt",
            &root.outside.join("intermediate_ca.crt"),
        );
        let err = concat_unique_ca_certs(&tree, &[root_cert.clone(), inter.clone()], &messages)
            .await
            .expect_err("a source that is a link");
        crate::test_support::assert_error_names(&err, &inter);

        let link = root.swap("certs", &root.outside);
        let err = concat_unique_ca_certs(&tree, &[root_cert, inter], &messages)
            .await
            .expect_err("a swapped certs/");
        crate::test_support::assert_error_names(&err, &link);
    }
}
