mod ipc_server;
mod single_instance;

use antlane_common::{IpcRequest, CONTROL_PIPE_NAME};
use antlane_core::wfp::WfpManager;
use antlane_core::AntlaneEngine;
use anyhow::{anyhow, Result};
use ipc_server::{
    create_pipe_server, send_single_ipc_request, serve_ipc_server, ServiceIpcHandler,
};
use std::ffi::OsString;
use std::time::Duration;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

const SERVICE_NAME: &str = "AntlaneService";
const SERVICE_DISPLAY_NAME: &str = "Antlane Per-App Proxy & Kill Switch Service";

define_windows_service!(ffi_service_main, windows_service_main);

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("daemon");

    match cmd {
        "service" => {
            init_logging();
            service_dispatcher::start(SERVICE_NAME, ffi_service_main)
                .map_err(|e| anyhow!("Windows service dispatcher failed: {e}"))?;
        }
        "daemon" => {
            init_logging();
            run_daemon_blocking()?;
        }
        "install-service" => {
            init_logging();
            install_windows_service()?;
        }
        "start-service" => {
            init_logging();
            start_windows_service()?;
        }
        "uninstall-service" => {
            init_logging();
            uninstall_windows_service()?;
        }
        "unlock-all" => {
            init_logging();
            let count = WfpManager::unlock_all_persistent()?;
            println!("Unlocked and removed {count} Antlane WFP rules.");
        }
        "status" => {
            let rt = tokio::runtime::Runtime::new()?;
            let resp = rt.block_on(send_single_ipc_request(
                CONTROL_PIPE_NAME,
                &IpcRequest::GetStatus,
            ))?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        "stop" => {
            let rt = tokio::runtime::Runtime::new()?;
            let resp = rt.block_on(send_single_ipc_request(
                CONTROL_PIPE_NAME,
                &IpcRequest::Shutdown,
            ))?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        other => {
            eprintln!(
                "Unknown subcommand '{other}'. Usage: antlane-service.exe [daemon|service|install-service|start-service|uninstall-service|unlock-all|status|stop]"
            );
            std::process::exit(2);
        }
    }

    Ok(())
}

fn init_logging() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,antlane_core=debug"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

fn run_daemon_blocking() -> Result<()> {
    let _instance_guard = single_instance::ServiceInstanceGuard::try_acquire()?;
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let first_pipe = create_pipe_server(CONTROL_PIPE_NAME, true, true)?;
        let engine = AntlaneEngine::start(None).await?;
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

        let handler = std::sync::Arc::new(ServiceIpcHandler {
            engine: engine.clone(),
            shutdown_tx: shutdown_tx.clone(),
        });
        let ipc_shutdown = shutdown_rx.clone();
        let ipc_err_tx = shutdown_tx.clone();
        let ipc_task = tokio::spawn(async move {
            if let Err(e) = serve_ipc_server(
                handler,
                first_pipe,
                CONTROL_PIPE_NAME.to_string(),
                true,
                ipc_shutdown,
            )
            .await
            {
                error!("IPC server error: {}", e);
                let _ = ipc_err_tx.send(true);
            }
        });

        info!("Antlane daemon running. Press Ctrl+C to stop (persistent Kill Switch stays armed).");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = shutdown_rx.changed() => {}
        }
        info!("Shutting down Antlane daemon...");
        let _ = shutdown_tx.send(true);
        engine.shutdown().await;
        ipc_task.abort();
        Ok::<(), anyhow::Error>(())
    })
}

fn windows_service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_windows_service() {
        error!("Antlane Windows Service failed: {:?}", e);
    }
}

fn run_windows_service() -> Result<()> {
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let ipc_shutdown_tx = shutdown_tx.clone();

    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = shutdown_tx.send(true);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)?;
    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StartPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::from_secs(5),
        process_id: None,
    })?;

    let _instance_guard = match single_instance::ServiceInstanceGuard::try_acquire_with_retry(
        15,
        Duration::from_millis(200),
    ) {
        Ok(guard) => guard,
        Err(e) => {
            let _ = status_handle.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: ServiceState::Stopped,
                controls_accepted: ServiceControlAccept::empty(),
                exit_code: ServiceExitCode::Win32(1),
                checkpoint: 0,
                wait_hint: Duration::from_secs(0),
                process_id: None,
            });
            return Err(e);
        }
    };

    let rt = tokio::runtime::Runtime::new()?;
    let result = rt.block_on(async {
        let first_pipe = create_pipe_server(CONTROL_PIPE_NAME, true, true)?;
        let engine = AntlaneEngine::start(None).await?;
        let handler = std::sync::Arc::new(ServiceIpcHandler {
            engine: engine.clone(),
            shutdown_tx: ipc_shutdown_tx.clone(),
        });
        let ipc_shutdown = shutdown_rx.clone();
        let ipc_err_tx = ipc_shutdown_tx;
        let ipc_task = tokio::spawn(async move {
            if let Err(e) = serve_ipc_server(
                handler,
                first_pipe,
                CONTROL_PIPE_NAME.to_string(),
                true,
                ipc_shutdown,
            )
            .await
            {
                error!("Service IPC server error: {}", e);
                let _ = ipc_err_tx.send(true);
            }
        });

        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(0),
            process_id: None,
        })?;

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            if shutdown_rx.changed().await.is_err() {
                break;
            }
        }

        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::StopPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 1,
            wait_hint: Duration::from_secs(5),
            process_id: None,
        })?;

        engine.shutdown().await;
        ipc_task.abort();
        Ok::<(), anyhow::Error>(())
    });

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(if result.is_ok() { 0 } else { 1 }),
        checkpoint: 0,
        wait_hint: Duration::from_secs(0),
        process_id: None,
    });

    result
}

fn install_windows_service() -> Result<()> {
    let exe_path = std::env::current_exe()?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;

    if manager
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS)
        .is_ok()
    {
        return start_windows_service();
    }

    // Best-effort graceful stop if a standalone `daemon` is currently holding the pipe / WinDivert
    if let Ok(rt) = tokio::runtime::Runtime::new() {
        let stopped = rt.block_on(async {
            matches!(
                tokio::time::timeout(
                    Duration::from_millis(500),
                    send_single_ipc_request(CONTROL_PIPE_NAME, &IpcRequest::Shutdown),
                )
                .await,
                Ok(Ok(_))
            )
        });
        if stopped {
            // Wait until the daemon actually closes the Named Pipe and releases WinDivert/WFP
            for _ in 0..20 {
                std::thread::sleep(Duration::from_millis(150));
                let still_alive = rt.block_on(async {
                    matches!(
                        tokio::time::timeout(
                            Duration::from_millis(150),
                            send_single_ipc_request(CONTROL_PIPE_NAME, &IpcRequest::Ping),
                        )
                        .await,
                        Ok(Ok(_))
                    )
                });
                if !still_alive {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    let service_info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe_path,
        launch_arguments: vec![OsString::from("service")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };

    let service = manager.create_service(&service_info, ServiceAccess::ALL_ACCESS)?;
    let _ = service.set_description(
        "Provides kernel-enforced per-app transparent proxy, subprocess inheritance, and persistent Kill Switch for Antlane.",
    );

    // Configure automatic restart on failure using absolute SystemRoot path
    let sc_path = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join("sc.exe");
    let _ = std::process::Command::new(sc_path)
        .args([
            "failure",
            SERVICE_NAME,
            "reset=",
            "60",
            "actions=",
            "restart/1000/restart/2000/restart/5000",
        ])
        .output();

    service.start(&[] as &[&str])?;
    println!("Service '{SERVICE_NAME}' installed and started.");
    Ok(())
}

fn start_windows_service() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::START | ServiceAccess::QUERY_STATUS,
    )?;

    let mut status = service.query_status()?;
    match status.current_state {
        ServiceState::Running => {
            println!("Service '{SERVICE_NAME}' is already running.");
            return Ok(());
        }
        ServiceState::StopPending => {
            for _ in 0..25 {
                std::thread::sleep(Duration::from_millis(200));
                status = service.query_status()?;
                match status.current_state {
                    ServiceState::Stopped => break,
                    ServiceState::Running => {
                        println!("Service '{SERVICE_NAME}' is already running.");
                        return Ok(());
                    }
                    ServiceState::StopPending => {}
                    _ => break,
                }
            }
            if status.current_state == ServiceState::StopPending {
                return Err(anyhow!(
                    "Service '{SERVICE_NAME}' is still stopping; please retry."
                ));
            }
        }
        _ => {}
    }

    if status.current_state == ServiceState::Stopped {
        service.start(&[] as &[&str])?;
    }

    for _ in 0..30 {
        std::thread::sleep(Duration::from_millis(200));
        let st = service.query_status()?;
        match st.current_state {
            ServiceState::Running => {
                println!("Service '{SERVICE_NAME}' started.");
                return Ok(());
            }
            ServiceState::Stopped => {
                return Err(anyhow!(
                    "Service '{SERVICE_NAME}' stopped unexpectedly while starting."
                ));
            }
            _ => {}
        }
    }

    Err(anyhow!("Timed out waiting for service '{SERVICE_NAME}' to start."))
}

fn uninstall_windows_service() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
    )?;
    let _ = service.stop();
    for _ in 0..15 {
        if let Ok(st) = service.query_status() {
            if st.current_state == ServiceState::Stopped {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    service.delete()?;
    println!("Service '{SERVICE_NAME}' stopped and uninstalled.");
    Ok(())
}
