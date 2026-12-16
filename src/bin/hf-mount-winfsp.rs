#[cfg(not(windows))]
fn main() {
    eprintln!("hf-mount-winfsp is Windows-only (WinFsp). Use hf-mount-fuse on Linux or hf-mount-nfs on macOS.");
    std::process::exit(1);
}

#[cfg(windows)]
fn main() {
    use tracing::{error, info};

    let s = hf_mount::setup::setup(false);
    let mut daemon_guard = hf_mount::daemon::DaemonGuard::from_env();

    if let Err(e) = hf_mount::winfsp::mount_winfsp(&s, daemon_guard.as_mut()) {
        error!("WinFsp mount failed: {}", e);
        std::process::exit(1);
    }

    info!("Unmounted cleanly");
}
