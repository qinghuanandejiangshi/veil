use crate::error::{Result, VeilError};
use crate::sandbox::{SandboxConfig, SpawnOutcome, run_unsandboxed};

pub fn execute(cmd: &[String], config: &SandboxConfig) -> Result<SpawnOutcome> {
    if config.network_disabled {
        return Err(VeilError::Sandbox(
            "--no-net is currently supported on macOS Seatbelt only; refusing to fail open on this OS"
                .to_string(),
        ));
    }
    if config.deny_secrets {
        return Err(VeilError::Sandbox(
            "--deny-secrets is currently supported on macOS Seatbelt only; refusing to fail open on this OS"
                .to_string(),
        ));
    }
    run_unsandboxed(cmd, config)
}
