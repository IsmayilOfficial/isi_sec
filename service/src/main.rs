use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use isisec_service::ipc::NAMED_PIPE_PATH;
#[cfg(not(windows))]
use isisec_service::ipc::{ServicePaths, ServiceState};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
#[cfg(not(windows))]
use std::sync::Arc;
#[cfg(not(windows))]
use tokio::sync::watch;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::EnvFilter;

pub const SERVICE_NAME: &str = "isiSecService";

/// Инициализирует ротируемое логирование службы в каталог логов (ежедневная ротация файлов).
pub fn init_rotating_tracing(log_dir: &Path) -> Result<WorkerGuard, String> {
    fs::create_dir_all(log_dir)
        .map_err(|e| format!("Не удалось создать каталог логов {}: {}", log_dir.display(), e))?;
    let file_appender = tracing_appender::rolling::daily(log_dir, "isisec-service.log");
    let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);
    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(non_blocking)
        .with_ansi(false)
        .with_target(true)
        .try_init();

    Ok(guard)
}

/// Самозащита: проверяет целостность исполняемого файла службы и запрещает несанкционированную подмену.
pub fn verify_self_integrity(
    binary_path: &Path,
    expected_sha256_hex: &str,
    signature_bytes: &[u8; 64],
    public_key_bytes: &[u8; 32],
) -> Result<(), String> {
    let bytes =
        fs::read(binary_path).map_err(|e| format!("Ошибка чтения бинарного файла: {}", e))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let actual_hex = format!("{:x}", hasher.finalize());

    if actual_hex != expected_sha256_hex {
        return Err("Нарушена контрольная сумма SHA-256 службы защиты".into());
    }

    let key = VerifyingKey::from_bytes(public_key_bytes).map_err(|e| e.to_string())?;
    let sig = Signature::from_bytes(signature_bytes);
    key.verify(&bytes, &sig)
        .map_err(|_| "Недействительная цифровая подпись Ed25519 службы защиты".to_string())
}

#[cfg(windows)]
mod windows_scm {
    use super::{init_rotating_tracing, SERVICE_NAME};
    use isisec_service::ipc::{run_named_pipe_server, ServicePaths, ServiceState, NAMED_PIPE_PATH};
    use std::ffi::OsString;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::{oneshot, watch};
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState as WinServiceState,
        ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{
        self, ServiceControlHandlerResult, ServiceStatusHandle,
    };
    use windows_service::{define_windows_service, service_dispatcher};

    define_windows_service!(ffi_service_main, windows_service_main);

    fn set_service_status(
        handle: ServiceStatusHandle,
        state: WinServiceState,
        controls_accepted: ServiceControlAccept,
        exit_code: ServiceExitCode,
        checkpoint: u32,
        wait_hint: Duration,
    ) -> windows_service::Result<()> {
        handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted,
            exit_code,
            checkpoint,
            wait_hint,
            process_id: None,
        })
    }

    fn windows_service_main(_arguments: Vec<OsString>) {
        if let Err(err) = run_scm_lifecycle() {
            tracing::error!(error = %err, "Критическая ошибка системной службы исиSec");
        }
    }

    fn run_scm_lifecycle() -> Result<(), String> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let control_tx = shutdown_tx.clone();

        let status_handle = service_control_handler::register(SERVICE_NAME, move |control_event| {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    tracing::info!(
                        ?control_event,
                        "SCM запросил остановку/завершение работы службы"
                    );
                    let _ = control_tx.send(true);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        })
        .map_err(|e| format!("Не удалось зарегистрировать обработчик SCM: {}", e))?;

        let _ = set_service_status(
            status_handle,
            WinServiceState::StartPending,
            ServiceControlAccept::empty(),
            ServiceExitCode::Win32(0),
            1,
            Duration::from_secs(10),
        );

        let paths = ServicePaths::windows_default();
        let _log_guard = match init_rotating_tracing(&paths.log_dir) {
            Ok(g) => g,
            Err(err) => {
                let _ = set_service_status(
                    status_handle,
                    WinServiceState::Stopped,
                    ServiceControlAccept::empty(),
                    ServiceExitCode::ServiceSpecific(1),
                    0,
                    Duration::default(),
                );
                return Err(err);
            }
        };

        if let Err(err) = isisec_service::tamper::harden_service_dacl(SERVICE_NAME) {
            tracing::warn!(error = %err, "Не удалось применить DACL самозащиты службы");
        } else {
            tracing::info!("Применён DACL самозащиты службы (блокировка остановки не-администраторами)");
        }

        let state = match ServiceState::initialize(paths) {
            Ok(s) => Arc::new(s),
            Err(err) => {
                tracing::error!(error = %err, "Не удалось инициализировать состояние службы");
                let _ = set_service_status(
                    status_handle,
                    WinServiceState::Stopped,
                    ServiceControlAccept::empty(),
                    ServiceExitCode::ServiceSpecific(2),
                    0,
                    Duration::default(),
                );
                return Err(err);
            }
        };

        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("isisec-ipc-worker")
            .build()
        {
            Ok(rt) => rt,
            Err(err) => {
                let msg = format!("Не удалось запустить Tokio runtime: {}", err);
                tracing::error!(error = %msg);
                let _ = set_service_status(
                    status_handle,
                    WinServiceState::Stopped,
                    ServiceControlAccept::empty(),
                    ServiceExitCode::ServiceSpecific(3),
                    0,
                    Duration::default(),
                );
                return Err(msg);
            }
        };

        let (ready_tx, ready_rx) = oneshot::channel::<()>();
        let server_state = Arc::clone(&state);
        let server_handle = runtime.spawn(async move {
            run_named_pipe_server(NAMED_PIPE_PATH, server_state, shutdown_rx, Some(ready_tx)).await
        });

        let ready_ok = runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), ready_rx)
                .await
                .is_ok()
        });

        if !ready_ok {
            let _ = shutdown_tx.send(true);
            let _ = runtime.block_on(server_handle);
            let _ = set_service_status(
                status_handle,
                WinServiceState::Stopped,
                ServiceControlAccept::empty(),
                ServiceExitCode::ServiceSpecific(4),
                0,
                Duration::default(),
            );
            return Err("Истекло время запуска Named Pipe сервера".into());
        }

        let _ = set_service_status(
            status_handle,
            WinServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            ServiceExitCode::Win32(0),
            0,
            Duration::default(),
        );
        tracing::info!(pipe = %NAMED_PIPE_PATH, "Служба исиSec переведена в состояние Running");

        let server_result = runtime.block_on(server_handle);

        let _ = set_service_status(
            status_handle,
            WinServiceState::StopPending,
            ServiceControlAccept::empty(),
            ServiceExitCode::Win32(0),
            1,
            Duration::from_secs(5),
        );

        drop(runtime);

        let exit_code = match server_result {
            Ok(Ok(())) => ServiceExitCode::Win32(0),
            Ok(Err(err)) => {
                tracing::error!(error = %err, "Named Pipe сервер завершился с ошибкой");
                ServiceExitCode::ServiceSpecific(5)
            }
            Err(join_err) => {
                tracing::error!(error = %join_err, "Задача Named Pipe сервера завершилась аварийно");
                ServiceExitCode::ServiceSpecific(6)
            }
        };

        let _ = set_service_status(
            status_handle,
            WinServiceState::Stopped,
            ServiceControlAccept::empty(),
            exit_code,
            0,
            Duration::default(),
        );
        tracing::info!("Служба исиSec остановлена");
        Ok(())
    }

    pub fn try_start_dispatcher() -> windows_service::Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
    }

    pub async fn run_console_windows() -> Result<(), String> {
        let paths = ServicePaths::windows_default();
        let _log_guard = init_rotating_tracing(&paths.log_dir)?;
        let state = Arc::new(ServiceState::initialize(paths)?);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("Получен Ctrl+C, выполняется остановка консольного сервера IPC");
            let _ = shutdown_tx.send(true);
        });

        run_named_pipe_server(NAMED_PIPE_PATH, state, shutdown_rx, None).await
    }
}

#[cfg(not(windows))]
async fn run_console_unix() -> Result<(), String> {
    let base_dir = std::env::temp_dir().join("isisec_service_dev");
    let paths = ServicePaths::in_base_dir(&base_dir);
    let _log_guard = init_rotating_tracing(&paths.log_dir)?;
    let state = Arc::new(ServiceState::initialize(paths)?);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("Получен Ctrl+C, выполняется остановка IPC-сервера");
        let _ = shutdown_tx.send(true);
    });

    let socket_path = base_dir.join("isiSecCoreIPC.sock");
    tracing::info!(
        socket = %socket_path.display(),
        pipe_alias = %NAMED_PIPE_PATH,
        "Запущен локальный IPC-сервер разработки (non-Windows)"
    );
    isisec_service::ipc::run_unix_ipc_server(
        &socket_path,
        state,
        isisec_service::ipc::CallerIdentity::authenticated_user(std::process::id()),
        shutdown_rx,
        None,
    )
    .await
}

fn main() {
    let force_console = std::env::args().any(|a| a == "--console");

    #[cfg(windows)]
    {
        if !force_console {
            match windows_scm::try_start_dispatcher() {
                Ok(()) => return,
                Err(windows_service::Error::Winapi(ref io_err))
                    if io_err.raw_os_error() == Some(1063) =>
                {
                    // ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: запущено интерактивно из консоли
                }
                Err(err) => {
                    eprintln!("[исиSec Service] Ошибка запуска SCM-диспетчера: {}", err);
                    std::process::exit(1);
                }
            }
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Тоkio runtime initialization");
        if let Err(err) = rt.block_on(windows_scm::run_console_windows()) {
            eprintln!("[исиSec Service] Ошибка консольного режима: {}", err);
            std::process::exit(1);
        }
    }

    #[cfg(not(windows))]
    {
        let _ = force_console;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Tokio runtime initialization");
        if let Err(err) = rt.block_on(run_console_unix()) {
            eprintln!("[исиSec Service] Ошибка запуска: {}", err);
            std::process::exit(1);
        }
    }
}
