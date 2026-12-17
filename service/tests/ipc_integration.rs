use isisec_service::db::{QuarantineRecord, ScheduledScanRecord};
use isisec_service::ipc::{
    handle_framed_stream, insert_quarantine_record_for_test, read_framed_bytes,
    write_framed_response, CallerIdentity, IpcRequest, IpcResponse, ServicePaths, ServiceState,
    MAX_IPC_MESSAGE_BYTES,
};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

fn temp_test_dir(name: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "isisec_ipc_test_{}_{}_{}",
        name,
        std::process::id(),
        ts
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

async fn send_raw_frame<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    payload: &[u8],
) -> IpcResponse {
    let len_bytes = (payload.len() as u32).to_le_bytes();
    stream.write_all(&len_bytes).await.unwrap();
    stream.write_all(payload).await.unwrap();
    stream.flush().await.unwrap();

    let mut resp_len_buf = [0u8; 4];
    stream.read_exact(&mut resp_len_buf).await.unwrap();
    let resp_len = u32::from_le_bytes(resp_len_buf) as usize;
    assert!(resp_len > 0 && resp_len <= MAX_IPC_MESSAGE_BYTES);

    let mut resp_buf = vec![0u8; resp_len];
    stream.read_exact(&mut resp_buf).await.unwrap();
    serde_json::from_slice(&resp_buf).unwrap()
}

async fn send_ipc<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    req: &IpcRequest,
) -> IpcResponse {
    let json = serde_json::to_vec(req).unwrap();
    send_raw_frame(stream, &json).await
}

fn spawn_duplex_server(
    state: Arc<ServiceState>,
    caller: CallerIdentity,
) -> (tokio::io::DuplexStream, watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let (client_stream, server_stream) = tokio::io::duplex(256 * 1024);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = tokio::spawn(async move {
        handle_framed_stream(server_stream, state, caller, shutdown_rx).await;
    });
    (client_stream, shutdown_tx, handle)
}

#[tokio::test]
async fn test_all_ipc_requests_as_administrator_without_mock_acks() {
    let base = temp_test_dir("admin_all");
    let state = Arc::new(ServiceState::initialize(ServicePaths::in_base_dir(&base)).unwrap());

    // Создадим тестовые файлы для сканирования и реального карантина
    let scan_dir = base.join("samples");
    fs::create_dir_all(&scan_dir).unwrap();
    let clean_file = scan_dir.join("notes.txt");
    fs::write(&clean_file, b"Safe plain text document for scan verification.").unwrap();

    let restore_target = scan_dir.join("restored_tool.txt");
    fs::write(&restore_target, b"legitimate internal utility bytes").unwrap();
    let entry_restore = state.vault.isolate_file(&restore_target).unwrap();
    assert!(!restore_target.exists());

    let delete_target = scan_dir.join("to_delete.txt");
    fs::write(&delete_target, b"unwanted quarantined artifact").unwrap();
    let entry_delete = state.vault.isolate_file(&delete_target).unwrap();

    // Подготовим запись с запрещённым системным путём восстановления (проверка защиты)
    let forbidden_target = scan_dir.join("sys_spoof.txt");
    fs::write(&forbidden_target, b"should never overwrite system dir").unwrap();
    let entry_forbidden = state.vault.isolate_file(&forbidden_target).unwrap();

    for (entry, override_orig) in [
        (&entry_restore, None),
        (&entry_delete, None),
        (
            &entry_forbidden,
            Some(if cfg!(windows) {
                r"C:\Windows\System32\drivers\etc\hosts_blocked".to_string()
            } else {
                "/etc/isisec_blocked_target".to_string()
            }),
        ),
    ] {
        insert_quarantine_record_for_test(
            &state,
            &QuarantineRecord {
                id: entry.id.clone(),
                original_path: override_orig.unwrap_or_else(|| entry.metadata.original_path.clone()),
                vault_file: entry.vault_file.to_string_lossy().to_string(),
                sha256: entry.metadata.sha256.clone(),
                threat_name: "Test.Sample".into(),
                detection_layer: "Heuristics".into(),
                size_bytes: entry.metadata.size_bytes as i64,
                quarantined_at: entry.metadata.quarantined_at.clone(),
                status: "isolated".into(),
            },
        )
        .unwrap();
    }
    let q_restore_id = entry_restore.id;
    let q_delete_id = entry_delete.id;
    let q_forbidden_id = entry_forbidden.id;

    let (mut client, shutdown_tx, server_task) =
        spawn_duplex_server(Arc::clone(&state), CallerIdentity::administrator(4242));

    // 1. GetStatus (проверка WAL и миграций SQLite)
    let r = send_ipc(&mut client, &IpcRequest::GetStatus).await;
    assert!(r.ok, "GetStatus failed: {:?}", r.error);
    assert_eq!(r.payload["quarantine_active"], 3);
    assert_eq!(r.payload["sqlite_journal_mode"], "wal");
    assert_eq!(r.payload["migrations_applied"], 3);

    // 2. ScanPath (реальный файл + quick)
    let r = send_ipc(
        &mut client,
        &IpcRequest::ScanPath {
            path: clean_file.to_string_lossy().to_string(),
        },
    )
    .await;
    assert!(r.ok, "ScanPath file failed: {:?}", r.error);
    assert_eq!(r.payload["files_scanned"], 1);

    let r = send_ipc(
        &mut client,
        &IpcRequest::ScanPath {
            path: "quick".into(),
        },
    )
    .await;
    assert!(r.ok, "ScanPath quick failed: {:?}", r.error);

    let r = send_ipc(
        &mut client,
        &IpcRequest::ScanPath {
            path: base.join("does_not_exist.exe").to_string_lossy().to_string(),
        },
    )
    .await;
    assert!(!r.ok);
    assert_eq!(r.error_detail.unwrap().code, "NOT_FOUND");

    // 3. RestoreQuarantine (безопасный путь -> реальная расшифровка, запрещённый системный путь -> отказ, несуществующий ID -> NOT_FOUND)
    let r = send_ipc(
        &mut client,
        &IpcRequest::RestoreQuarantine {
            id: q_restore_id.clone(),
            pin: None,
        },
    )
    .await;
    assert!(r.ok, "RestoreQuarantine failed: {:?}", r.error);
    assert_eq!(r.payload["status"], "restored");
    assert_eq!(
        fs::read(&restore_target).unwrap(),
        b"legitimate internal utility bytes"
    );

    let r = send_ipc(
        &mut client,
        &IpcRequest::RestoreQuarantine {
            id: q_forbidden_id,
            pin: None,
        },
    )
    .await;
    assert!(!r.ok);
    assert_eq!(r.error_detail.unwrap().code, "RESTORE_DENIED");

    let r = send_ipc(
        &mut client,
        &IpcRequest::RestoreQuarantine {
            id: "missing-id-999".into(),
            pin: None,
        },
    )
    .await;
    assert!(!r.ok);
    assert_eq!(r.error_detail.unwrap().code, "NOT_FOUND");

    // 4. DeleteQuarantine (реальное затирание и удаление контейнера)
    let r = send_ipc(
        &mut client,
        &IpcRequest::DeleteQuarantine {
            id: q_delete_id.clone(),
        },
    )
    .await;
    assert!(r.ok, "DeleteQuarantine failed: {:?}", r.error);
    assert_eq!(r.payload["status"], "deleted");

    // 5. UpdateSettings -> сохраняется в SQLite и отражается в GetStatus
    let r = send_ipc(
        &mut client,
        &IpcRequest::UpdateSettings {
            sensitivity: "strict".into(),
            dnd_mode: true,
            cloud_opt_in: false,
        },
    )
    .await;
    assert!(r.ok);
    assert_eq!(r.payload["persisted"], true);

    // 6. SetAutostart & GetAutostart
    let r = send_ipc(
        &mut client,
        &IpcRequest::SetAutostart {
            enabled: true,
            start_minimized: true,
        },
    )
    .await;
    assert!(r.ok, "SetAutostart failed: {:?}", r.error);
    let r = send_ipc(&mut client, &IpcRequest::GetAutostart).await;
    assert!(r.ok);
    assert_eq!(r.payload["enabled"], true);

    // 7. SaveSchedule & GetSchedule
    let schedule = ScheduledScanRecord {
        id: "default".into(),
        enabled: true,
        frequency: "weekly".into(),
        time_hhmm: "04:15".into(),
        weekdays_json: "[1,4]".into(),
        scan_mode: "quick".into(),
        custom_path: String::new(),
        defer_during_dnd: true,
        only_on_ac_power: true,
        cpu_cap_percent: 20,
        last_run_at: None,
    };
    let r = send_ipc(&mut client, &IpcRequest::SaveSchedule { schedule }).await;
    assert!(r.ok, "SaveSchedule failed: {:?}", r.error);
    let r = send_ipc(&mut client, &IpcRequest::GetSchedule).await;
    assert!(r.ok);
    assert_eq!(r.payload["frequency"], "weekly");
    assert_eq!(r.payload["time_hhmm"], "04:15");
    assert_eq!(r.payload["cpu_cap_percent"], 20);

    // 8. CloudCheckHash (невалидный хеш и отсутствующий ключ в тестовой среде)
    let r = send_ipc(
        &mut client,
        &IpcRequest::CloudCheckHash {
            sha256: "not-a-sha256".into(),
        },
    )
    .await;
    assert!(!r.ok);
    assert_eq!(r.error_detail.unwrap().code, "VALIDATION_ERROR");

    // 9. GetResourceMetrics
    let r = send_ipc(&mut client, &IpcRequest::GetResourceMetrics).await;
    assert!(r.ok);
    assert_eq!(r.payload["source"], "rust-service");

    // 10. PlaySoundAlert (валидный вызов и отклонённый недоверенный wav_path)
    let r = send_ipc(
        &mut client,
        &IpcRequest::PlaySoundAlert {
            kind: "test".into(),
            wav_path: None,
        },
    )
    .await;
    assert!(r.ok);

    let r = send_ipc(
        &mut client,
        &IpcRequest::PlaySoundAlert {
            kind: "threat".into(),
            wav_path: Some(r"\\attacker.example\share\evil.wav".into()),
        },
    )
    .await;
    assert!(!r.ok);
    assert_eq!(r.error_detail.unwrap().code, "AUDIO_ALERT_ERROR");

    // 11. SetAutoUpdate & CheckSignatureUpdates
    let r = send_ipc(&mut client, &IpcRequest::SetAutoUpdate { enabled: false }).await;
    assert!(r.ok);
    assert_eq!(r.payload["persisted"], true);

    let r = send_ipc(
        &mut client,
        &IpcRequest::CheckSignatureUpdates {
            current_version: "2026.12.01-01".into(),
        },
    )
    .await;
    assert!(r.ok);
    assert_eq!(r.payload["alg"], "Ed25519+SHA-256");

    // 12. ManageExclusion & GetExclusions
    let excl_path = scan_dir.join("safe_build_cache").to_string_lossy().to_string();
    let r = send_ipc(
        &mut client,
        &IpcRequest::ManageExclusion {
            action: "add".into(),
            kind: "path".into(),
            value: excl_path.clone(),
            pin: None,
        },
    )
    .await;
    assert!(r.ok, "ManageExclusion add failed: {:?}", r.error);
    let r = send_ipc(&mut client, &IpcRequest::GetExclusions).await;
    assert!(r.ok);
    assert_eq!(r.payload["exclusions"].as_array().unwrap().len(), 1);
    let r = send_ipc(
        &mut client,
        &IpcRequest::ManageExclusion {
            action: "remove".into(),
            kind: "path".into(),
            value: excl_path,
            pin: None,
        },
    )
    .await;
    assert!(r.ok);

    // 13. ManageFirewallRule, GetFirewallRules & GetNetworkActivity
    let r = send_ipc(
        &mut client,
        &IpcRequest::ManageFirewallRule {
            action: "add".into(),
            id: "fw-block-c2".into(),
            name: "Block Suspicious C2".into(),
            direction: "outbound".into(),
            protocol: "tcp".into(),
            remote_host: "203.0.113.45".into(),
            port: 4444,
            rule_action: "block".into(),
            enabled: true,
            pin: None,
        },
    )
    .await;
    assert!(r.ok, "ManageFirewallRule add failed: {:?}", r.error);
    let r = send_ipc(&mut client, &IpcRequest::GetFirewallRules).await;
    assert!(r.ok);
    assert_eq!(r.payload["rules"].as_array().unwrap().len(), 1);

    let r = send_ipc(&mut client, &IpcRequest::GetNetworkActivity).await;
    assert!(r.ok);
    assert_eq!(r.payload["blocked_connections"], 1);

    let r = send_ipc(
        &mut client,
        &IpcRequest::ManageFirewallRule {
            action: "toggle".into(),
            id: "fw-block-c2".into(),
            name: String::new(),
            direction: String::new(),
            protocol: String::new(),
            remote_host: String::new(),
            port: 0,
            rule_action: String::new(),
            enabled: false,
            pin: None,
        },
    )
    .await;
    assert!(r.ok);
    let r = send_ipc(
        &mut client,
        &IpcRequest::ManageFirewallRule {
            action: "remove".into(),
            id: "fw-block-c2".into(),
            name: String::new(),
            direction: String::new(),
            protocol: String::new(),
            remote_host: String::new(),
            port: 0,
            rule_action: String::new(),
            enabled: false,
            pin: None,
        },
    )
    .await;
    assert!(r.ok);

    // 14. SetQuarantineAutoPurge & PurgeExpiredQuarantine
    let r = send_ipc(
        &mut client,
        &IpcRequest::SetQuarantineAutoPurge {
            enabled: true,
            max_age_days: 45,
        },
    )
    .await;
    assert!(r.ok);
    let r = send_ipc(
        &mut client,
        &IpcRequest::PurgeExpiredQuarantine { max_age_days: 30 },
    )
    .await;
    assert!(r.ok);

    // 15. ManageTrustedCertificate & GetTrustedCertificates
    let thumb = "b".repeat(64);
    let r = send_ipc(
        &mut client,
        &IpcRequest::ManageTrustedCertificate {
            action: "add".into(),
            thumbprint_sha256: thumb.clone(),
            subject_cn: "CN=isiSec Internal Signing".into(),
            enabled: true,
        },
    )
    .await;
    assert!(r.ok);
    let r = send_ipc(&mut client, &IpcRequest::GetTrustedCertificates).await;
    assert!(r.ok);
    assert_eq!(r.payload["certificates"].as_array().unwrap().len(), 1);
    let r = send_ipc(
        &mut client,
        &IpcRequest::ManageTrustedCertificate {
            action: "remove".into(),
            thumbprint_sha256: thumb,
            subject_cn: String::new(),
            enabled: false,
        },
    )
    .await;
    assert!(r.ok);

    // Graceful client disconnect
    drop(client);
    let _ = shutdown_tx.send(true);
    server_task.await.unwrap();
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn test_authenticated_user_whitelist_and_privileged_rejection() {
    let base = temp_test_dir("auth_user_acl");
    let state = Arc::new(ServiceState::initialize(ServicePaths::in_base_dir(&base)).unwrap());
    let (mut client, shutdown_tx, server_task) =
        spawn_duplex_server(Arc::clone(&state), CallerIdentity::authenticated_user(9001));

    // Разрешённые низкорисковые команды работают
    for req in [
        IpcRequest::GetStatus,
        IpcRequest::ListQuarantine,
        IpcRequest::GetAutostart,
        IpcRequest::GetSchedule,
        IpcRequest::GetResourceMetrics,
        IpcRequest::GetNetworkActivity,
        IpcRequest::GetExclusions,
        IpcRequest::GetFirewallRules,
        IpcRequest::GetTrustedCertificates,
        IpcRequest::ScanPath {
            path: "quick".into(),
        },
    ] {
        let resp = send_ipc(&mut client, &req).await;
        assert!(resp.ok, "Low-risk command {:?} was unexpectedly blocked: {:?}", req.method_name(), resp.error);
    }

    // Привилегированные команды обязаны быть отклонены с кодом UNAUTHORIZED
    let privileged_reqs = vec![
        IpcRequest::QuarantineFile {
            path: base.join("sample.txt").to_string_lossy().to_string(),
            threat_name: Some("EICAR-Test-File".into()),
            detection_layer: Some("SHA-256".into()),
        },
        IpcRequest::RestoreQuarantine {
            id: "item-123".into(),
            pin: None,
        },
        IpcRequest::DeleteQuarantine {
            id: "item-123".into(),
        },
        IpcRequest::UpdateSettings {
            sensitivity: "basic".into(),
            dnd_mode: false,
            cloud_opt_in: false,
        },
        IpcRequest::SetAutostart {
            enabled: true,
            start_minimized: false,
        },
        IpcRequest::SetAutoUpdate { enabled: false },
        IpcRequest::SetQuarantineAutoPurge {
            enabled: false,
            max_age_days: 30,
        },
        IpcRequest::PurgeExpiredQuarantine { max_age_days: 30 },
        IpcRequest::ManageExclusion {
            action: "add".into(),
            kind: "path".into(),
            value: base.to_string_lossy().to_string(),
            pin: None,
        },
        IpcRequest::ManageFirewallRule {
            action: "add".into(),
            id: "fw-1".into(),
            name: "Unauth Rule".into(),
            direction: "outbound".into(),
            protocol: "tcp".into(),
            remote_host: "*".into(),
            port: 80,
            rule_action: "allow".into(),
            enabled: true,
            pin: None,
        },
        IpcRequest::ManageTrustedCertificate {
            action: "add".into(),
            thumbprint_sha256: "c".repeat(64),
            subject_cn: "Rogue".into(),
            enabled: true,
        },
        IpcRequest::SetShieldState {
            shield: "realtime_fs_guard".into(),
            enabled: false,
            pin: None,
        },
        IpcRequest::ConfigureTamperPin {
            current_pin: None,
            new_pin: "948271".into(),
        },
        IpcRequest::SetTamperEnabled {
            enabled: false,
            pin: None,
        },
    ];

    for req in privileged_reqs {
        let resp = send_ipc(&mut client, &req).await;
        assert!(!resp.ok, "Privileged command {} succeeded for non-admin caller!", req.method_name());
        assert_eq!(
            resp.error_detail.expect("structured error expected").code,
            "UNAUTHORIZED"
        );
    }

    drop(client);
    let _ = shutdown_tx.send(true);
    server_task.await.unwrap();
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn test_framing_limits_invalid_json_timeouts_and_graceful_disconnect() {
    let base = temp_test_dir("framing");
    let state = Arc::new(
        ServiceState::initialize(ServicePaths::in_base_dir(&base))
            .unwrap()
            .with_request_timeout(Duration::from_millis(250)),
    );

    // 1. Невалидный JSON возвращает структурированную ошибку INVALID_JSON, соединение остаётся рабочим
    {
        let (mut client, shutdown_tx, server_task) =
            spawn_duplex_server(Arc::clone(&state), CallerIdentity::system(1));
        let err_resp = send_raw_frame(&mut client, b"{not valid json").await;
        assert!(!err_resp.ok);
        assert_eq!(err_resp.error_detail.unwrap().code, "INVALID_JSON");

        let ok_resp = send_ipc(&mut client, &IpcRequest::GetStatus).await;
        assert!(ok_resp.ok);
        drop(client);
        let _ = shutdown_tx.send(true);
        server_task.await.unwrap();
    }

    // 2. Превышение размера 1 MiB возвращает FRAME_TOO_LARGE и закрывает соединение
    {
        let (mut client, shutdown_tx, server_task) =
            spawn_duplex_server(Arc::clone(&state), CallerIdentity::system(1));
        let oversized_len = ((MAX_IPC_MESSAGE_BYTES as u32) + 1).to_le_bytes();
        client.write_all(&oversized_len).await.unwrap();
        client.flush().await.unwrap();

        let mut resp_len_buf = [0u8; 4];
        client.read_exact(&mut resp_len_buf).await.unwrap();
        let resp_len = u32::from_le_bytes(resp_len_buf) as usize;
        let mut resp_buf = vec![0u8; resp_len];
        client.read_exact(&mut resp_buf).await.unwrap();
        let err_resp: IpcResponse = serde_json::from_slice(&resp_buf).unwrap();
        assert!(!err_resp.ok);
        assert_eq!(err_resp.error_detail.unwrap().code, "FRAME_TOO_LARGE");

        let _ = shutdown_tx.send(true);
        server_task.await.unwrap();
    }

    // 3. Внезапный разрыв соединения после частичного заголовка завершается gracefully
    {
        let (mut client, shutdown_tx, server_task) =
            spawn_duplex_server(Arc::clone(&state), CallerIdentity::system(1));
        client.write_all(&[10, 0]).await.unwrap();
        drop(client);
        let _ = shutdown_tx.send(true);
        server_task.await.unwrap();
    }

    // 4. Прямая проверка helper read_framed_bytes / write_framed_response round-trip и READ_TIMEOUT
    {
        let (mut tx_side, mut rx_side) = tokio::io::duplex(4096);
        let sample = IpcResponse::ok(serde_json::json!({ "ping": true }));
        write_framed_response(&mut tx_side, &sample, Duration::from_secs(1))
            .await
            .unwrap();
        let bytes = read_framed_bytes(&mut rx_side, Duration::from_secs(1))
            .await
            .unwrap()
            .unwrap();
        let decoded: IpcResponse = serde_json::from_slice(&bytes).unwrap();
        assert!(decoded.ok);
        assert_eq!(decoded.payload["ping"], true);

        // Неполный кадр должен завершиться структурированной ошибкой READ_TIMEOUT
        tx_side.write_all(&32u32.to_le_bytes()).await.unwrap();
        tx_side.write_all(b"partial").await.unwrap();
        let timeout_err = read_framed_bytes(&mut rx_side, Duration::from_millis(50))
            .await
            .unwrap_err();
        assert_eq!(timeout_err.error_detail.unwrap().code, "READ_TIMEOUT");
    }

    let _ = fs::remove_dir_all(&base);
}

#[cfg(not(windows))]
#[tokio::test]
async fn test_real_unix_socket_server_spawn_and_roundtrip() {
    let base = temp_test_dir("unix_socket_srv");
    let socket_path = base.join("test_ipc.sock");
    let state = Arc::new(ServiceState::initialize(ServicePaths::in_base_dir(&base)).unwrap());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();

    let srv_socket = socket_path.clone();
    let srv_handle = tokio::spawn(async move {
        isisec_service::ipc::run_unix_ipc_server(
            &srv_socket,
            state,
            CallerIdentity::administrator(777),
            shutdown_rx,
            Some(ready_tx),
        )
        .await
        .unwrap();
    });

    ready_rx.await.unwrap();
    let mut client = tokio::net::UnixStream::connect(&socket_path).await.unwrap();
    let resp = send_ipc(&mut client, &IpcRequest::GetStatus).await;
    assert!(resp.ok);
    assert_eq!(resp.payload["service"], "isiSecService");

    drop(client);
    let _ = shutdown_tx.send(true);
    srv_handle.await.unwrap();
    let _ = fs::remove_dir_all(&base);
}

#[cfg(windows)]
#[tokio::test]
async fn test_real_windows_named_pipe_server_with_sddl_and_pid_check() {
    use tokio::net::windows::named_pipe::ClientOptions;

    let base = temp_test_dir("win_named_pipe");
    let state = Arc::new(ServiceState::initialize(ServicePaths::in_base_dir(&base)).unwrap());
    let pipe_name = format!(r"\\.\pipe\isiSecCoreIPC_test_{}", std::process::id());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();

    let srv_pipe = pipe_name.clone();
    let srv_handle = tokio::spawn(async move {
        isisec_service::ipc::run_named_pipe_server(&srv_pipe, state, shutdown_rx, Some(ready_tx))
            .await
            .unwrap();
    });

    ready_rx.await.unwrap();
    let mut client = ClientOptions::new().open(&pipe_name).unwrap();

    let status_resp = send_ipc(&mut client, &IpcRequest::GetStatus).await;
    assert!(status_resp.ok);
    assert_eq!(status_resp.payload["service"], "isiSecService");

    drop(client);
    let _ = shutdown_tx.send(true);
    srv_handle.await.unwrap();
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn test_ipc_quarantine_tamper_detection_and_key_loss_behavior() {
    let base = temp_test_dir("tamper_keyloss_ipc");
    let paths = ServicePaths::in_base_dir(&base);
    let samples = base.join("samples");
    fs::create_dir_all(&samples).unwrap();

    let tamper_target = samples.join("tampered.bin");
    let lost_key_target = samples.join("lost_key.bin");
    fs::write(&tamper_target, b"authentic quarantined payload").unwrap();
    fs::write(&lost_key_target, b"key loss quarantined payload").unwrap();

    let tamper_id;
    let tamper_vault_path;
    let lost_key_id;
    {
        let state = Arc::new(ServiceState::initialize(paths.clone()).unwrap());
        let e1 = state.vault.isolate_file(&tamper_target).unwrap();
        let e2 = state.vault.isolate_file(&lost_key_target).unwrap();

        for e in [&e1, &e2] {
            insert_quarantine_record_for_test(
                &state,
                &QuarantineRecord {
                    id: e.id.clone(),
                    original_path: e.metadata.original_path.clone(),
                    vault_file: e.vault_file.to_string_lossy().to_string(),
                    sha256: e.metadata.sha256.clone(),
                    threat_name: "Test.Integrity".into(),
                    detection_layer: "SHA-256".into(),
                    size_bytes: e.metadata.size_bytes as i64,
                    quarantined_at: e.metadata.quarantined_at.clone(),
                    status: "isolated".into(),
                },
            )
            .unwrap();
        }
        tamper_id = e1.id;
        tamper_vault_path = e1.vault_file;
        lost_key_id = e2.id;

        // Повреждаем 1 байт внутри шифртекста контейнера карантина
        let mut blob = fs::read(&tamper_vault_path).unwrap();
        let idx = blob.len() - 1;
        blob[idx] ^= 0xFF;
        fs::write(&tamper_vault_path, &blob).unwrap();

        let (mut client, shutdown_tx, server_task) =
            spawn_duplex_server(Arc::clone(&state), CallerIdentity::system(1));
        let resp = send_ipc(
            &mut client,
            &IpcRequest::RestoreQuarantine {
                id: tamper_id,
                pin: None,
            },
        )
        .await;
        assert!(!resp.ok, "Tampered quarantine container must fail restore");
        assert_eq!(resp.error_detail.unwrap().code, "RESTORE_DENIED");
        assert!(!tamper_target.exists());

        drop(client);
        let _ = shutdown_tx.send(true);
        server_task.await.unwrap();
    }

    // Имитируем потерю мастер-ключа DPAPI и перезапуск службы (генерируется новый ключ)
    fs::remove_file(&paths.master_key_path).unwrap();
    let restarted_state = Arc::new(ServiceState::initialize(paths).unwrap());
    let (mut client2, shutdown_tx2, server_task2) =
        spawn_duplex_server(Arc::clone(&restarted_state), CallerIdentity::system(1));

    let resp = send_ipc(
        &mut client2,
        &IpcRequest::RestoreQuarantine {
            id: lost_key_id,
            pin: None,
        },
    )
    .await;
    assert!(!resp.ok, "Restore with lost master key must fail cleanly");
    assert_eq!(resp.error_detail.unwrap().code, "RESTORE_DENIED");
    assert!(!lost_key_target.exists());

    drop(client2);
    let _ = shutdown_tx2.send(true);
    server_task2.await.unwrap();
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn test_tamper_protection_argon2id_lockout_backoff_and_audit_log() {
    let base = temp_test_dir("tamper_protection_pin");
    let paths = ServicePaths::in_base_dir(&base);
    let samples = base.join("samples");
    fs::create_dir_all(&samples).unwrap();

    let restore_target = samples.join("protected_restore.bin");
    fs::write(&restore_target, b"tamper-protected quarantine payload").unwrap();

    let state = Arc::new(ServiceState::initialize(paths).unwrap());
    let q_entry = state.vault.isolate_file(&restore_target).unwrap();
    insert_quarantine_record_for_test(
        &state,
        &QuarantineRecord {
            id: q_entry.id.clone(),
            original_path: q_entry.metadata.original_path.clone(),
            vault_file: q_entry.vault_file.to_string_lossy().to_string(),
            sha256: q_entry.metadata.sha256.clone(),
            threat_name: "Test.Tamper".into(),
            detection_layer: "YARA".into(),
            size_bytes: q_entry.metadata.size_bytes as i64,
            quarantined_at: q_entry.metadata.quarantined_at.clone(),
            status: "isolated".into(),
        },
    )
    .unwrap();

    let (mut client, shutdown_tx, server_task) =
        spawn_duplex_server(Arc::clone(&state), CallerIdentity::administrator(5050));

    // 1. Изначально PIN не задан -> защита не активна
    let st = send_ipc(&mut client, &IpcRequest::GetTamperStatus).await;
    assert!(st.ok);
    assert_eq!(st.payload["configured"], false);
    assert_eq!(st.payload["enabled"], false);
    assert_eq!(st.payload["kdf"], "Argon2id");
    assert_eq!(st.payload["storage"], "SQLite");

    // 2. Устанавливаем PIN защиты от изменений (Argon2id + per-install salt в SQLite)
    let cfg_resp = send_ipc(
        &mut client,
        &IpcRequest::ConfigureTamperPin {
            current_pin: None,
            new_pin: "842619".into(),
        },
    )
    .await;
    assert!(cfg_resp.ok, "ConfigureTamperPin failed: {:?}", cfg_resp.error);
    assert_eq!(cfg_resp.payload["configured"], true);
    assert_eq!(cfg_resp.payload["enabled"], true);

    // 3. Все 4 критические операции без PIN отклоняются (PIN_REQUIRED)
    let no_pin_cases = vec![
        IpcRequest::SetShieldState {
            shield: "realtime_fs_guard".into(),
            enabled: false,
            pin: None,
        },
        IpcRequest::ManageExclusion {
            action: "add".into(),
            kind: "path".into(),
            value: samples.to_string_lossy().to_string(),
            pin: None,
        },
        IpcRequest::RestoreQuarantine {
            id: q_entry.id.clone(),
            pin: None,
        },
        IpcRequest::ManageFirewallRule {
            action: "add".into(),
            id: "fw-tamper-test".into(),
            name: "Allow Test".into(),
            direction: "outbound".into(),
            protocol: "tcp".into(),
            remote_host: "198.51.100.10".into(),
            port: 8443,
            rule_action: "allow".into(),
            enabled: true,
            pin: None,
        },
        IpcRequest::SetTamperEnabled {
            enabled: false,
            pin: None,
        },
    ];
    for req in no_pin_cases {
        let r = send_ipc(&mut client, &req).await;
        assert!(!r.ok, "{} succeeded without PIN!", req.method_name());
        assert_eq!(r.error_detail.unwrap().code, "PIN_REQUIRED");
    }

    // 4. Экспоненциальная блокировка (backoff): 2 неверные попытки -> INVALID_PIN,
    // 3-я неверная -> TAMPER_LOCKED (30s)
    for attempt in 1..=2 {
        let r = send_ipc(
            &mut client,
            &IpcRequest::SetShieldState {
                shield: "realtime_fs_guard".into(),
                enabled: false,
                pin: Some("000000".into()),
            },
        )
        .await;
        assert!(!r.ok);
        assert_eq!(
            r.error_detail.unwrap().code,
            "INVALID_PIN",
            "attempt {} should yield INVALID_PIN",
            attempt
        );
    }

    let lock3 = send_ipc(
        &mut client,
        &IpcRequest::SetShieldState {
            shield: "realtime_fs_guard".into(),
            enabled: false,
            pin: Some("000000".into()),
        },
    )
    .await;
    assert!(!lock3.ok);
    assert_eq!(lock3.error_detail.unwrap().code, "TAMPER_LOCKED");

    // Во время активной блокировки даже верный PIN должен быть отклонён
    let locked_correct = send_ipc(
        &mut client,
        &IpcRequest::VerifyTamperPin {
            pin: "842619".into(),
        },
    )
    .await;
    assert!(!locked_correct.ok);
    assert_eq!(locked_correct.error_detail.unwrap().code, "TAMPER_LOCKED");

    // Пропускаем 31 секунду (после 30s блокировки) -> 4-я неверная попытка блокирует на 60s
    state.advance_clock_for_test(31);
    let lock4 = send_ipc(
        &mut client,
        &IpcRequest::VerifyTamperPin {
            pin: "111111".into(),
        },
    )
    .await;
    assert!(!lock4.ok);
    assert_eq!(lock4.error_detail.unwrap().code, "TAMPER_LOCKED");
    let st4 = send_ipc(&mut client, &IpcRequest::GetTamperStatus).await;
    assert_eq!(st4.payload["failed_attempts"], 4);
    assert!(st4.payload["lockout_remaining_secs"].as_i64().unwrap() >= 55);

    // Пропускаем 61 секунду -> 5-я неверная попытка блокирует на 120s
    state.advance_clock_for_test(61);
    let lock5 = send_ipc(
        &mut client,
        &IpcRequest::VerifyTamperPin {
            pin: "222222".into(),
        },
    )
    .await;
    assert!(!lock5.ok);
    assert_eq!(lock5.error_detail.unwrap().code, "TAMPER_LOCKED");
    let st5 = send_ipc(&mut client, &IpcRequest::GetTamperStatus).await;
    assert_eq!(st5.payload["failed_attempts"], 5);
    assert!(st5.payload["lockout_remaining_secs"].as_i64().unwrap() >= 115);

    // 5. После окончания 120s блокировки верный PIN сбрасывает счётчик и разрешает все 4 операции
    state.advance_clock_for_test(121);

    let r = send_ipc(
        &mut client,
        &IpcRequest::SetShieldState {
            shield: "realtime_fs_guard".into(),
            enabled: false,
            pin: Some("842619".into()),
        },
    )
    .await;
    assert!(r.ok, "SetShieldState with valid PIN failed: {:?}", r.error);
    assert_eq!(r.payload["enabled"], false);

    let st_reset = send_ipc(&mut client, &IpcRequest::GetTamperStatus).await;
    assert_eq!(st_reset.payload["failed_attempts"], 0);
    assert_eq!(st_reset.payload["locked_out"], false);

    // Включаем экран обратно (включение разрешено без PIN)
    let r_re = send_ipc(
        &mut client,
        &IpcRequest::SetShieldState {
            shield: "realtime_fs_guard".into(),
            enabled: true,
            pin: None,
        },
    )
    .await;
    assert!(r_re.ok);

    // Исключения, карантин, правила МСЭ проходят с верным PIN
    let r_excl = send_ipc(
        &mut client,
        &IpcRequest::ManageExclusion {
            action: "add".into(),
            kind: "extension".into(),
            value: ".tmpbuild".into(),
            pin: Some("842619".into()),
        },
    )
    .await;
    assert!(r_excl.ok);

    let r_fw = send_ipc(
        &mut client,
        &IpcRequest::ManageFirewallRule {
            action: "add".into(),
            id: "fw-tamper-ok".into(),
            name: "Allow Signed Tool".into(),
            direction: "outbound".into(),
            protocol: "tcp".into(),
            remote_host: "198.51.100.12".into(),
            port: 443,
            rule_action: "allow".into(),
            enabled: true,
            pin: Some("842619".into()),
        },
    )
    .await;
    assert!(r_fw.ok);

    let r_q = send_ipc(
        &mut client,
        &IpcRequest::RestoreQuarantine {
            id: q_entry.id,
            pin: Some("842619".into()),
        },
    )
    .await;
    assert!(r_q.ok, "RestoreQuarantine with valid PIN failed: {:?}", r_q.error);
    assert!(restore_target.exists());

    // 6. Смена PIN требует верный current_pin
    let bad_change = send_ipc(
        &mut client,
        &IpcRequest::ConfigureTamperPin {
            current_pin: Some("999999".into()),
            new_pin: "551199".into(),
        },
    )
    .await;
    assert!(!bad_change.ok);
    assert_eq!(bad_change.error_detail.unwrap().code, "INVALID_PIN");

    let ok_change = send_ipc(
        &mut client,
        &IpcRequest::ConfigureTamperPin {
            current_pin: Some("842619".into()),
            new_pin: "551199".into(),
        },
    )
    .await;
    assert!(ok_change.ok);

    // Проверяем, что старый PIN больше не принимается, а новый работает
    let old_pin_denied = send_ipc(
        &mut client,
        &IpcRequest::VerifyTamperPin {
            pin: "842619".into(),
        },
    )
    .await;
    assert!(!old_pin_denied.ok);
    assert_eq!(old_pin_denied.error_detail.unwrap().code, "INVALID_PIN");

    let new_pin_ok = send_ipc(
        &mut client,
        &IpcRequest::VerifyTamperPin {
            pin: "551199".into(),
        },
    )
    .await;
    assert!(new_pin_ok.ok);

    // 7. Все привилегированные операции, отказы и блокировки зафиксированы в Центре событий
    let ev_resp = send_ipc(&mut client, &IpcRequest::GetSystemEvents { limit: Some(50) }).await;
    assert!(ev_resp.ok);
    let events = ev_resp.payload["events"].as_array().unwrap();
    assert!(!events.is_empty(), "Event Center audit log must not be empty");
    assert!(
        events.iter().any(|e| e["outcome"] == "Заблокировано"),
        "Expected blocked tamper attempts in Event Center"
    );
    assert!(
        events.iter().any(|e| e["outcome"] == "Разрешено" || e["outcome"] == "Изменено"),
        "Expected allowed/modified privileged actions in Event Center"
    );

    drop(client);
    let _ = shutdown_tx.send(true);
    server_task.await.unwrap();
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn signed_signature_update_hot_reloads_engine_preserves_inflight_scans_and_supports_rollback() {
    use ed25519_dalek::SigningKey;
    use isisec_engine::sha256_db::ThreatHashEntry;
    use isisec_engine::yara_engine::YaraRule;
    use isisec_updater::mock_server::MockUpdateServer;
    use isisec_updater::{
        sign_bundle_manifest, SignatureBundle, TrustedKeySet, TrustedPublicKey,
        UpdateClientConfig,
    };

    let base = temp_test_dir("signed_update_ipc");
    let paths = ServicePaths::in_base_dir(&base);

    let signing_key = SigningKey::from_bytes(&[0x5Au8; 32]);
    let pub_key = TrustedPublicKey {
        key_id: "test-root-2026".into(),
        public_key_bytes: signing_key.verifying_key().to_bytes(),
    };
    let trusted_keys = TrustedKeySet::with_primary(pub_key.key_id, pub_key.public_key_bytes);

    let mock_server = MockUpdateServer::start("{}".into(), Vec::new()).unwrap();
    let update_cfg = UpdateClientConfig::for_local_test(mock_server.manifest_url(), trusted_keys);

    // Корпус чистых файлов и образец новой угрозы, неизвестной встроенным правилам
    let scan_corpus = base.join("corpus");
    fs::create_dir_all(&scan_corpus).unwrap();
    for i in 0..15 {
        fs::write(
            scan_corpus.join(format!("note_{}.txt", i)),
            format!("Ordinary clean text {}", i),
        )
        .unwrap();
    }
    let zero_day_file = base.join("candidate.bin");
    fs::write(&zero_day_file, b"CLEAN_PREFIX_IPC_UPDATED_MALWARE_SIG_02_SUFFIX").unwrap();

    // Пакет seq=2, содержащий новое YARA-правило
    let bundle_v2 = SignatureBundle {
        version: "2026.12.05-02".into(),
        sequence: 2,
        sha256_entries: vec![ThreatHashEntry {
            sha256_hex: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".into(),
            family: "EICAR-Test-File".into(),
            severity: "critical".into(),
        }],
        yara_rules: vec![YaraRule {
            name: "IPC_HotReload_V2_Threat".into(),
            description: "Hot-reloaded signature v2".into(),
            severity: "critical".into(),
            patterns: vec![b"IPC_UPDATED_MALWARE_SIG_02".to_vec()],
            min_matches: 1,
        }],
        yara_source: None,
    };
    let bundle_v2_bytes = serde_json::to_vec(&bundle_v2).unwrap();
    let manifest_v2 = sign_bundle_manifest(
        &signing_key,
        "test-root-2026",
        "2026.12.05-02",
        2,
        &bundle_v2_bytes,
        mock_server.bundle_url(),
    );
    mock_server.set_payload(serde_json::to_string(&manifest_v2).unwrap(), bundle_v2_bytes);

    let state = Arc::new(
        ServiceState::initialize(paths)
            .unwrap()
            .with_update_config(update_cfg),
    );

    let (mut client_upd, shutdown_tx_upd, server_upd) =
        spawn_duplex_server(Arc::clone(&state), CallerIdentity::administrator(1101));
    let (mut client_scan, shutdown_tx_scan, server_scan) =
        spawn_duplex_server(Arc::clone(&state), CallerIdentity::authenticated_user(1102));

    // До обновления candidate.bin чист
    let pre_scan = send_ipc(
        &mut client_scan,
        &IpcRequest::ScanPath {
            path: zero_day_file.to_string_lossy().to_string(),
        },
    )
    .await;
    assert!(pre_scan.ok);
    assert_eq!(pre_scan.payload["threats_found"], 0);

    // Одновременно запускаем фоновое сканирование корпуса и подписание/горячую перезагрузку баз v2
    let scan_req = IpcRequest::ScanPath {
        path: scan_corpus.to_string_lossy().to_string(),
    };
    let upd_req = IpcRequest::CheckSignatureUpdates {
        current_version: "2026.12.01-01".into(),
    };
    let (scan_res, upd_res) = tokio::join!(
        send_ipc(&mut client_scan, &scan_req),
        send_ipc(&mut client_upd, &upd_req)
    );

    assert!(scan_res.ok, "in-flight scan failed: {:?}", scan_res.error);
    assert_eq!(scan_res.payload["files_scanned"], 15);
    assert!(upd_res.ok, "CheckSignatureUpdates failed: {:?}", upd_res.error);
    assert_eq!(upd_res.payload["updated"], true);
    assert_eq!(upd_res.payload["hot_reloaded"], true);
    assert_eq!(upd_res.payload["sequence"], 2);

    // Сразу после горячей перезагрузки новый скан ловит IPC_UPDATED_MALWARE_SIG_02 без перезапуска службы
    let post_scan = send_ipc(
        &mut client_scan,
        &IpcRequest::ScanPath {
            path: zero_day_file.to_string_lossy().to_string(),
        },
    )
    .await;
    assert!(post_scan.ok);
    assert_eq!(post_scan.payload["threats_found"], 1);
    assert_eq!(
        post_scan.payload["results"][0]["threat_name"],
        "IPC_HotReload_V2_Threat"
    );

    // Обычный пользователь не может запускать CheckSignatureUpdates или RollbackSignatureUpdate
    let unpriv_upd = send_ipc(
        &mut client_scan,
        &IpcRequest::CheckSignatureUpdates {
            current_version: "2026.12.05-02".into(),
        },
    )
    .await;
    assert!(!unpriv_upd.ok);
    assert_eq!(unpriv_upd.error_detail.unwrap().code, "UNAUTHORIZED");

    // Пакет seq=3, затем откат (rollback) к v2
    let bundle_v3 = SignatureBundle {
        version: "2026.12.05-03".into(),
        sequence: 3,
        sha256_entries: bundle_v2.sha256_entries.clone(),
        yara_rules: vec![YaraRule {
            name: "IPC_HotReload_V3_Only".into(),
            description: "Rule v3".into(),
            severity: "high".into(),
            patterns: vec![b"V3_ONLY_SIGNATURE".to_vec()],
            min_matches: 1,
        }],
        yara_source: None,
    };
    let bundle_v3_bytes = serde_json::to_vec(&bundle_v3).unwrap();
    let manifest_v3 = sign_bundle_manifest(
        &signing_key,
        "test-root-2026",
        "2026.12.05-03",
        3,
        &bundle_v3_bytes,
        mock_server.bundle_url(),
    );
    mock_server.set_payload(serde_json::to_string(&manifest_v3).unwrap(), bundle_v3_bytes);
    let r3 = send_ipc(
        &mut client_upd,
        &IpcRequest::CheckSignatureUpdates {
            current_version: "2026.12.05-02".into(),
        },
    )
    .await;
    assert!(r3.ok);
    assert_eq!(r3.payload["sequence"], 3);

    // Попытка отката к seq=1 через CheckSignatureUpdates -> DOWNGRADE_REJECTED
    let bundle_v1_down = SignatureBundle {
        version: "2026.12.01-01".into(),
        sequence: 1,
        sha256_entries: bundle_v2.sha256_entries,
        yara_rules: bundle_v2.yara_rules,
        yara_source: None,
    };
    let down_bytes = serde_json::to_vec(&bundle_v1_down).unwrap();
    let manifest_down = sign_bundle_manifest(
        &signing_key,
        "test-root-2026",
        "2026.12.01-01",
        1,
        &down_bytes,
        mock_server.bundle_url(),
    );
    mock_server.set_payload(serde_json::to_string(&manifest_down).unwrap(), down_bytes);
    let down_resp = send_ipc(
        &mut client_upd,
        &IpcRequest::CheckSignatureUpdates {
            current_version: "2026.12.05-03".into(),
        },
    )
    .await;
    assert!(!down_resp.ok);
    assert_eq!(down_resp.error_detail.unwrap().code, "DOWNGRADE_REJECTED");

    // Откат к предыдущей рабочей версии v2 (sequence=2) восстанавливает IPC_HotReload_V2_Threat
    let rb = send_ipc(&mut client_upd, &IpcRequest::RollbackSignatureUpdate).await;
    assert!(rb.ok, "Rollback failed: {:?}", rb.error);
    assert_eq!(rb.payload["rolled_back"], true);
    assert_eq!(rb.payload["sequence"], 2);

    let after_rb_scan = send_ipc(
        &mut client_scan,
        &IpcRequest::ScanPath {
            path: zero_day_file.to_string_lossy().to_string(),
        },
    )
    .await;
    assert_eq!(after_rb_scan.payload["threats_found"], 1);

    drop(client_upd);
    drop(client_scan);
    let _ = shutdown_tx_upd.send(true);
    let _ = shutdown_tx_scan.send(true);
    server_upd.await.unwrap();
    server_scan.await.unwrap();
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn test_quarantine_file_list_restore_and_delete_eicar_roundtrip() {
    let base = temp_test_dir("quarantine_roundtrip");
    let state = Arc::new(ServiceState::initialize(ServicePaths::in_base_dir(&base)).unwrap());
    let (mut client, shutdown_tx, server_task) =
        spawn_duplex_server(Arc::clone(&state), CallerIdentity::administrator(8181));

    // Безопасный тестовый файл EICAR и безвредный документ
    let eicar_bytes =
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*".to_vec();
    let doc_bytes = b"benign user document for purge verification".to_vec();
    let samples_dir = base.join("samples");
    fs::create_dir_all(&samples_dir).unwrap();
    let eicar_path = samples_dir.join("eicar_test.txt");
    let doc_path = samples_dir.join("removable_test.txt");
    fs::write(&eicar_path, &eicar_bytes).unwrap();
    fs::write(&doc_path, &doc_bytes).unwrap();

    // 1. Помещение EICAR в карантин через IPC
    let q1 = send_ipc(
        &mut client,
        &IpcRequest::QuarantineFile {
            path: eicar_path.to_string_lossy().to_string(),
            threat_name: Some("EICAR-Test-File".into()),
            detection_layer: Some("SHA-256".into()),
        },
    )
    .await;
    assert!(q1.ok, "QuarantineFile failed: {:?}", q1.error);
    assert_eq!(q1.payload["encrypted_alg"], "AES-256-GCM");
    let q1_id = q1.payload["item"]["id"].as_str().unwrap().to_string();
    let q1_vault = PathBuf::from(q1.payload["item"]["vault_file"].as_str().unwrap());
    assert!(!eicar_path.exists(), "Original file must be moved into vault");
    assert!(q1_vault.exists(), "Encrypted .isq container must exist");
    let encrypted_blob = fs::read(&q1_vault).unwrap();
    assert!(
        !encrypted_blob.windows(12).any(|w| w == b"X5O!P%@AP[4\\"),
        "Vault payload must be encrypted and not store plaintext EICAR"
    );

    // 2. Помещение второго безвредного тестового файла
    let q2 = send_ipc(
        &mut client,
        &IpcRequest::QuarantineFile {
            path: doc_path.to_string_lossy().to_string(),
            threat_name: Some("Test.Sample.Doc".into()),
            detection_layer: Some("Эвристика".into()),
        },
    )
    .await;
    assert!(q2.ok, "Second QuarantineFile failed: {:?}", q2.error);
    let q2_id = q2.payload["item"]["id"].as_str().unwrap().to_string();
    let q2_vault = PathBuf::from(q2.payload["item"]["vault_file"].as_str().unwrap());
    assert!(!doc_path.exists());

    // 3. Проверка отклонения недопустимых входных данных
    let missing_resp = send_ipc(
        &mut client,
        &IpcRequest::QuarantineFile {
            path: samples_dir.join("missing.bin").to_string_lossy().to_string(),
            threat_name: None,
            detection_layer: None,
        },
    )
    .await;
    assert!(!missing_resp.ok);
    assert_eq!(missing_resp.error_detail.unwrap().code, "NOT_FOUND");

    let self_vault_resp = send_ipc(
        &mut client,
        &IpcRequest::QuarantineFile {
            path: q1_vault.to_string_lossy().to_string(),
            threat_name: None,
            detection_layer: None,
        },
    )
    .await;
    assert!(!self_vault_resp.ok);
    assert_eq!(self_vault_resp.error_detail.unwrap().code, "VALIDATION_ERROR");

    let protected_resp = send_ipc(
        &mut client,
        &IpcRequest::QuarantineFile {
            path: r"C:\Windows\System32\notepad.exe".into(),
            threat_name: None,
            detection_layer: None,
        },
    )
    .await;
    assert!(!protected_resp.ok);
    assert_eq!(protected_resp.error_detail.unwrap().code, "VALIDATION_ERROR");

    let ctrl_meta_resp = send_ipc(
        &mut client,
        &IpcRequest::QuarantineFile {
            path: doc_path.to_string_lossy().to_string(),
            threat_name: Some("Bad\nName".into()),
            detection_layer: None,
        },
    )
    .await;
    assert!(!ctrl_meta_resp.ok);
    assert_eq!(ctrl_meta_resp.error_detail.unwrap().code, "VALIDATION_ERROR");

    // 4. ListQuarantine возвращает оба изолированных объекта и события аудита
    let listed = send_ipc(&mut client, &IpcRequest::ListQuarantine).await;
    assert!(listed.ok, "ListQuarantine failed: {:?}", listed.error);
    let items = listed.payload["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let events = listed.payload["events"].as_array().unwrap();
    assert!(events.len() >= 2);

    // 5. Восстановление EICAR из карантина с проверкой побайтного совпадения
    let restored = send_ipc(
        &mut client,
        &IpcRequest::RestoreQuarantine {
            id: q1_id.clone(),
            pin: None,
        },
    )
    .await;
    assert!(restored.ok, "RestoreQuarantine failed: {:?}", restored.error);
    assert_eq!(restored.payload["status"], "restored");
    assert_eq!(fs::read(&eicar_path).unwrap(), eicar_bytes);
    assert!(!q1_vault.exists());

    let after_restore_list = send_ipc(&mut client, &IpcRequest::ListQuarantine).await;
    assert_eq!(after_restore_list.payload["items"].as_array().unwrap().len(), 1);

    // 6. Безвозвратное удаление второго объекта + проверка CONFLICT при повторном удалении
    let deleted = send_ipc(
        &mut client,
        &IpcRequest::DeleteQuarantine { id: q2_id.clone() },
    )
    .await;
    assert!(deleted.ok, "DeleteQuarantine failed: {:?}", deleted.error);
    assert_eq!(deleted.payload["status"], "deleted");
    assert!(!q2_vault.exists());

    let duplicate_delete = send_ipc(
        &mut client,
        &IpcRequest::DeleteQuarantine { id: q2_id },
    )
    .await;
    assert!(!duplicate_delete.ok);
    assert_eq!(duplicate_delete.error_detail.unwrap().code, "CONFLICT");

    let empty_list = send_ipc(&mut client, &IpcRequest::ListQuarantine).await;
    assert_eq!(empty_list.payload["items"].as_array().unwrap().len(), 0);

    drop(client);
    let _ = shutdown_tx.send(true);
    server_task.await.unwrap();
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn test_stage3_quick_scan_user_folders_live_progress_and_cancel_over_ipc() {
    use isisec_service::ipc::quick_scan_roots_for_user_profile;

    let base = temp_test_dir("stage3_scan");
    let user_profile = base.join("UserProfile");
    let custom_temp = base.join("UserTemp");
    let downloads = user_profile.join("Downloads");
    let desktop = user_profile.join("Desktop");
    let startup = user_profile
        .join("AppData")
        .join("Roaming")
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("Startup");

    fs::create_dir_all(&downloads).unwrap();
    fs::create_dir_all(&desktop).unwrap();
    fs::create_dir_all(&custom_temp).unwrap();
    fs::create_dir_all(&startup).unwrap();

    // Проверим helper построения папок профиля пользователя
    let resolved_roots = quick_scan_roots_for_user_profile(&user_profile, Some(&custom_temp));
    assert_eq!(resolved_roots.len(), 4);
    assert!(resolved_roots.contains(&downloads));
    assert!(resolved_roots.contains(&desktop));
    assert!(resolved_roots.contains(&custom_temp));
    assert!(resolved_roots.contains(&startup));

    let eicar_bytes =
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    fs::write(downloads.join("eicar_dl.txt"), eicar_bytes).unwrap();
    fs::write(desktop.join("notes_desktop.txt"), b"Clean desktop document.").unwrap();
    fs::write(custom_temp.join("tmp_cache.log"), b"Temporary harmless cache file.").unwrap();
    fs::write(startup.join("eicar_startup.txt"), eicar_bytes).unwrap();

    let state = Arc::new(ServiceState::initialize(ServicePaths::in_base_dir(&base)).unwrap());
    // Обычный аутентифицированный пользователь может запускать и отменять сканирование
    let (mut client, shutdown_tx, server_task) =
        spawn_duplex_server(Arc::clone(&state), CallerIdentity::authenticated_user(5150));

    // 1. Валидация некорректных параметров StartScan / GetScanProgress / CancelScan
    let bad_mode = send_ipc(
        &mut client,
        &IpcRequest::StartScan {
            mode: "bogus_mode".into(),
            path: None,
            user_roots: None,
        },
    )
    .await;
    assert!(!bad_mode.ok);
    assert_eq!(bad_mode.error_detail.unwrap().code, "VALIDATION_ERROR");

    let traversal_root = send_ipc(
        &mut client,
        &IpcRequest::StartScan {
            mode: "quick".into(),
            path: None,
            user_roots: Some(vec![r"C:\Users\..\Windows".into()]),
        },
    )
    .await;
    assert!(!traversal_root.ok);
    assert_eq!(traversal_root.error_detail.unwrap().code, "VALIDATION_ERROR");

    let missing_job = send_ipc(
        &mut client,
        &IpcRequest::GetScanProgress {
            scan_id: "00000000-0000-0000-0000-000000000000".into(),
        },
    )
    .await;
    assert!(!missing_job.ok);
    assert_eq!(missing_job.error_detail.unwrap().code, "NOT_FOUND");

    // 2. Быстрое сканирование по 4 папкам (Downloads, Desktop, Temp, Startup) + живой прогресс
    let start_resp = send_ipc(
        &mut client,
        &IpcRequest::StartScan {
            mode: "quick".into(),
            path: None,
            user_roots: Some(
                resolved_roots
                    .iter()
                    .map(|p| p.to_string_lossy().to_string())
                    .collect(),
            ),
        },
    )
    .await;
    assert!(start_resp.ok, "StartScan quick failed: {:?}", start_resp.error);
    let scan_id = start_resp.payload["scan_id"].as_str().unwrap().to_string();
    assert_eq!(start_resp.payload["mode"], "quick");
    assert_eq!(start_resp.payload["target_roots"].as_array().unwrap().len(), 4);

    let mut final_progress = None;
    for _ in 0..100 {
        let prog = send_ipc(
            &mut client,
            &IpcRequest::GetScanProgress {
                scan_id: scan_id.clone(),
            },
        )
        .await;
        assert!(prog.ok, "GetScanProgress failed: {:?}", prog.error);
        let status = prog.payload["status"].as_str().unwrap();
        if status == "completed" {
            final_progress = Some(prog.payload);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let summary = final_progress.expect("Quick scan should complete in time");
    assert_eq!(summary["total_files"], 4);
    assert_eq!(summary["files_scanned"], 4);
    assert_eq!(summary["threats_found"], 2);
    assert_eq!(summary["progress_percent"], 100);
    assert_eq!(summary["directory_findings"].as_array().unwrap().len(), 4);

    // 3. Проверка отмены (CancelScan) на большем наборе файлов
    {
        let mut cfg = state.config.lock().unwrap();
        cfg.max_cpu_percent = 5.0;
    }
    let cancel_dir = base.join("cancel_batch");
    fs::create_dir_all(&cancel_dir).unwrap();
    for i in 0..350 {
        fs::write(
            cancel_dir.join(format!("batch_{:03}.txt", i)),
            vec![b'A'; 32 * 1024],
        )
        .unwrap();
    }

    let start_cancel = send_ipc(
        &mut client,
        &IpcRequest::StartScan {
            mode: "custom".into(),
            path: Some(cancel_dir.to_string_lossy().to_string()),
            user_roots: None,
        },
    )
    .await;
    assert!(start_cancel.ok);
    let cancel_scan_id = start_cancel.payload["scan_id"].as_str().unwrap().to_string();

    let cancel_ack = send_ipc(
        &mut client,
        &IpcRequest::CancelScan {
            scan_id: cancel_scan_id.clone(),
        },
    )
    .await;
    assert!(cancel_ack.ok, "CancelScan failed: {:?}", cancel_ack.error);
    assert_eq!(cancel_ack.payload["cancel_requested"], true);

    let mut cancelled_summary = None;
    for _ in 0..100 {
        let prog = send_ipc(
            &mut client,
            &IpcRequest::GetScanProgress {
                scan_id: cancel_scan_id.clone(),
            },
        )
        .await;
        assert!(prog.ok);
        let status = prog.payload["status"].as_str().unwrap();
        if status == "cancelled" || status == "completed" {
            cancelled_summary = Some(prog.payload);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let cancel_payload = cancelled_summary.expect("Cancelled scan should reach terminal state");
    assert_eq!(cancel_payload["status"], "cancelled");

    drop(client);
    let _ = shutdown_tx.send(true);
    server_task.await.unwrap();
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn test_stage4_realtime_watcher_alerts_and_quarantine_offer_over_ipc() {
    use isisec_service::ipc::quick_scan_roots_for_user_profile;

    let base = temp_test_dir("stage4_realtime");
    let user_profile = base.join("UserProfile");
    let custom_temp = base.join("UserTemp");
    let downloads = user_profile.join("Downloads");
    let desktop = user_profile.join("Desktop");
    let startup = user_profile
        .join("AppData")
        .join("Roaming")
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("Startup");

    fs::create_dir_all(&downloads).unwrap();
    fs::create_dir_all(&desktop).unwrap();
    fs::create_dir_all(&custom_temp).unwrap();
    fs::create_dir_all(&startup).unwrap();

    let startup_target = startup.join("startup_script.txt");
    fs::write(&startup_target, b"benign initial startup config").unwrap();

    let roots = quick_scan_roots_for_user_profile(&user_profile, Some(&custom_temp));
    let root_strings: Vec<String> = roots
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();

    let state = Arc::new(ServiceState::initialize(ServicePaths::in_base_dir(&base)).unwrap());
    let (mut client, shutdown_tx, server_task) =
        spawn_duplex_server(Arc::clone(&state), CallerIdentity::administrator(5250));

    // 1. Валидация отклоняет системные и traversal пути в SyncWatchRoots
    let bad_sys = send_ipc(
        &mut client,
        &IpcRequest::SyncWatchRoots {
            user_roots: vec![r"C:\Windows".into()],
        },
    )
    .await;
    assert!(!bad_sys.ok);
    assert_eq!(bad_sys.error_detail.unwrap().code, "VALIDATION_ERROR");

    let bad_trav = send_ipc(
        &mut client,
        &IpcRequest::SyncWatchRoots {
            user_roots: vec![r"C:\Users\..\Secret".into()],
        },
    )
    .await;
    assert!(!bad_trav.ok);
    assert_eq!(bad_trav.error_detail.unwrap().code, "VALIDATION_ERROR");

    // 2. Синхронизируем 4 пользовательские папки для real-time мониторинга
    let sync_ok = send_ipc(
        &mut client,
        &IpcRequest::SyncWatchRoots {
            user_roots: root_strings,
        },
    )
    .await;
    assert!(sync_ok.ok, "SyncWatchRoots failed: {:?}", sync_ok.error);
    assert_eq!(sync_ok.payload["watched_roots"].as_array().unwrap().len(), 4);

    // 3. Создаём чистый файл и новый EICAR в Downloads, затем изменяем файл в Startup на EICAR
    let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let clean_path = downloads.join("readme_ok.txt");
    let drop_eicar = downloads.join("drop_eicar.txt");
    fs::write(&clean_path, b"Completely safe document").unwrap();
    fs::write(&drop_eicar, eicar).unwrap();
    tokio::time::sleep(Duration::from_millis(450)).await;
    fs::write(&startup_target, eicar).unwrap();

    // 4. Ждём появления обоих pending-оповещений через GetRealtimeAlerts
    let mut alerts_payload = None;
    for _ in 0..80 {
        let resp = send_ipc(&mut client, &IpcRequest::GetRealtimeAlerts).await;
        assert!(resp.ok, "GetRealtimeAlerts failed: {:?}", resp.error);
        let arr = resp.payload["alerts"].as_array().unwrap();
        let has_dl = arr
            .iter()
            .any(|a| a["path"].as_str().unwrap_or("").ends_with("drop_eicar.txt"));
        let has_startup = arr
            .iter()
            .any(|a| a["path"].as_str().unwrap_or("").ends_with("startup_script.txt"));
        if has_dl && has_startup {
            alerts_payload = Some(resp.payload);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let payload = alerts_payload.expect("Expected realtime alerts for created and modified EICAR files");
    assert_eq!(payload["enabled"], true);
    let alerts = payload["alerts"].as_array().unwrap();
    assert!(!alerts
        .iter()
        .any(|a| a["path"].as_str().unwrap_or("").ends_with("readme_ok.txt")));

    // Файлы НЕ удаляются автоматически до выбора пользователя
    assert!(drop_eicar.exists(), "drop_eicar must not be auto-deleted");
    assert!(startup_target.exists(), "startup_target must not be auto-deleted");

    let startup_alert_id = alerts
        .iter()
        .find(|a| a["path"].as_str().unwrap_or("").ends_with("startup_script.txt"))
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 5. Помещаем drop_eicar в карантин по предложению -> статус оповещения становится "quarantined"
    let q_resp = send_ipc(
        &mut client,
        &IpcRequest::QuarantineFile {
            path: drop_eicar.to_string_lossy().to_string(),
            threat_name: Some("EICAR-Test-File".into()),
            detection_layer: Some("SHA-256".into()),
        },
    )
    .await;
    assert!(q_resp.ok, "QuarantineFile failed: {:?}", q_resp.error);
    assert!(!drop_eicar.exists());

    // 6. Скрываем второе оповещение (без удаления файла) -> "dismissed"
    let dismiss_resp = send_ipc(
        &mut client,
        &IpcRequest::DismissRealtimeAlert {
            id: startup_alert_id,
        },
    )
    .await;
    assert!(dismiss_resp.ok, "DismissRealtimeAlert failed: {:?}", dismiss_resp.error);
    assert!(startup_target.exists(), "Dismissing alert must keep user file untouched");

    let after_alerts = send_ipc(&mut client, &IpcRequest::GetRealtimeAlerts).await;
    let after_arr = after_alerts.payload["alerts"].as_array().unwrap();
    let dl_entry = after_arr
        .iter()
        .find(|a| a["path"].as_str().unwrap_or("").ends_with("drop_eicar.txt"))
        .unwrap();
    assert_eq!(dl_entry["status"], "quarantined");
    assert!(dl_entry["quarantine_id"].as_str().is_some());

    let st_entry = after_arr
        .iter()
        .find(|a| a["path"].as_str().unwrap_or("").ends_with("startup_script.txt"))
        .unwrap();
    assert_eq!(st_entry["status"], "dismissed");

    // 7. Отключение/включение щита синхронно обновляет наблюдатель
    let off_resp = send_ipc(
        &mut client,
        &IpcRequest::SetShieldState {
            shield: "realtime_fs_guard".into(),
            enabled: false,
            pin: None,
        },
    )
    .await;
    assert!(off_resp.ok);
    let check_off = send_ipc(&mut client, &IpcRequest::GetRealtimeAlerts).await;
    assert_eq!(check_off.payload["enabled"], false);

    let on_resp = send_ipc(
        &mut client,
        &IpcRequest::SetShieldState {
            shield: "realtime_fs_guard".into(),
            enabled: true,
            pin: None,
        },
    )
    .await;
    assert!(on_resp.ok);
    let check_on = send_ipc(&mut client, &IpcRequest::GetRealtimeAlerts).await;
    assert_eq!(check_on.payload["enabled"], true);

    drop(client);
    let _ = shutdown_tx.send(true);
    server_task.await.unwrap();
    let _ = fs::remove_dir_all(&base);
}


