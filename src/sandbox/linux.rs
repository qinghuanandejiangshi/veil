use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use landlock::{
    ABI, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
    path_beneath_rules,
};

use crate::error::Result;
use crate::model::SandboxEngine;
use crate::sandbox::{SandboxConfig, SpawnOutcome, run_unsandboxed};

/// 探测当前 Linux 内核是否支持 Landlock LSM（Linux 5.13+）
pub fn is_available() -> bool {
    let abi = ABI::V1;
    Ruleset::default()
        .handle_access(AccessFs::from_write(abi))
        .and_then(Ruleset::create)
        .is_ok()
}

pub fn execute(cmd: &[String], config: &SandboxConfig) -> Result<SpawnOutcome> {
    // 严格遵守 Fail-Closed：绝不静默忽略显式传入的断网或密钥读屏蔽参数
    if config.network_disabled {
        return Err(crate::error::VeilError::Sandbox(
            "--no-net is currently supported on macOS Seatbelt only; refusing to fail open on Linux"
                .to_string(),
        ));
    }
    if config.deny_secrets {
        return Err(crate::error::VeilError::Sandbox(
            "--deny-secrets is currently supported on macOS Seatbelt only; refusing to fail open on Linux"
                .to_string(),
        ));
    }
    if !is_available() {
        return run_unsandboxed(cmd, config);
    }

    let mut allowed: Vec<PathBuf> = config.all_allowed_write_paths();
    allowed.push(PathBuf::from("/tmp"));
    allowed.push(PathBuf::from("/dev/null"));
    allowed.push(PathBuf::from("/dev/zero"));
    allowed.push(PathBuf::from("/dev/tty"));
    allowed.push(PathBuf::from("/dev/pts"));
    if let Ok(tmpdir) = std::env::var("TMPDIR") {
        allowed.push(PathBuf::from(tmpdir));
    }

    // 区分目录与普通/设备文件，避免向非目录句柄授予目录专属权限触发 EINVAL
    let mut allowed_dirs = Vec::new();
    let mut allowed_files = Vec::new();
    for p in allowed {
        if let Ok(meta) = std::fs::metadata(&p) {
            if meta.is_dir() {
                allowed_dirs.push(p);
            } else {
                allowed_files.push(p);
            }
        }
    }

    let mut command = Command::new(&cmd[0]);
    command
        .args(&cmd[1..])
        .current_dir(&config.shadow_dir)
        .env("VEIL_ACTIVE", "1")
        .env("VEIL_SANDBOX", "linux-landlock")
        .env("VEIL_SHADOW_DIR", &config.shadow_dir)
        .env("VEIL_ORIGIN_DIR", &config.origin_dir);

    // SAFETY: pre_exec 闭包在 fork 后、exec 前执行，仅调用 Landlock 系统调用限制子进程写权限。
    #[allow(unsafe_code)]
    unsafe {
        command.pre_exec(move || {
            let abi = ABI::V1;
            let dir_write = AccessFs::from_write(abi);
            let file_write = AccessFs::WriteFile;
            let status = Ruleset::default()
                .handle_access(dir_write)
                .and_then(Ruleset::create)
                .and_then(|r| r.add_rules(path_beneath_rules(&allowed_dirs, dir_write)))
                .and_then(|r| r.add_rules(path_beneath_rules(&allowed_files, file_write)))
                .and_then(landlock::RulesetCreated::restrict_self)
                .map_err(|e| std::io::Error::other(format!("Landlock restriction failed: {e}")))?;

            if status.ruleset == RulesetStatus::NotEnforced {
                // 内核降级情况允许继续在 CoW 影子内运行
            }
            Ok(())
        });
    }

    if config.capture_output {
        let out = command.output()?;
        Ok(SpawnOutcome {
            exit_code: out.status.code().unwrap_or(-1),
            engine: SandboxEngine::LinuxLandlock,
            stdout: Some(String::from_utf8_lossy(&out.stdout).into_owned()),
            stderr: Some(String::from_utf8_lossy(&out.stderr).into_owned()),
        })
    } else {
        let status = command
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()?;
        Ok(SpawnOutcome {
            exit_code: status.code().unwrap_or(-1),
            engine: SandboxEngine::LinuxLandlock,
            stdout: None,
            stderr: None,
        })
    }
}
