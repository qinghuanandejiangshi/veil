use std::path::{Path, PathBuf};

use crate::error::Result;
use crate::model::SandboxEngine;

#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod fallback;

/// 预设工具/Agent 沙箱白名单配置
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxProfile {
    /// 极严模式：仅允许写入影子目录和系统临时目录
    Strict,
    /// Claude Code 模式：额外允许 `~/.claude` 与 `~/.claude.json` 会话/日志写入
    Claude,
    /// `OpenAI` Codex CLI 模式：额外允许 `~/.codex` 会话/缓存写入
    Codex,
    /// Cargo / Rust 模式：额外允许 `$CARGO_HOME` 缓存写入
    Cargo,
    /// Node / npm / pnpm 模式：额外允许 `~/.npm`、`~/.pnpm-store`、`~/.cache` 写入
    Node,
}

impl SandboxProfile {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "strict" => Ok(Self::Strict),
            "claude" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "cargo" | "rust" => Ok(Self::Cargo),
            "node" | "npm" | "pnpm" => Ok(Self::Node),
            other => Err(crate::error::VeilError::Sandbox(format!(
                "unknown profile `{other}` (expected: strict, claude, codex, cargo, node)"
            ))),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Cargo => "cargo",
            Self::Node => "node",
        }
    }

    /// 自动根据命令名推断合适的 profile（除非用户显式指定）
    pub fn infer_from_command(cmd: &[String]) -> Self {
        let bin = cmd
            .first()
            .and_then(|s| Path::new(s).file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("");
        match bin {
            "claude" => Self::Claude,
            "codex" => Self::Codex,
            "cargo" | "rustc" | "rustup" => Self::Cargo,
            "npm" | "npx" | "pnpm" | "yarn" | "bun" | "node" => Self::Node,
            _ => Self::Strict,
        }
    }

    /// 返回该 profile 需要额外放行写入的用户目录路径
    pub fn extra_write_paths(self) -> Vec<PathBuf> {
        let Some(home) = dirs::home_dir() else {
            return Vec::new();
        };
        match self {
            Self::Strict => Vec::new(),
            Self::Claude => vec![home.join(".claude"), home.join(".claude.json")],
            Self::Codex => vec![home.join(".codex")],
            Self::Cargo => {
                let cargo_home = std::env::var_os("CARGO_HOME")
                    .map_or_else(|| home.join(".cargo"), PathBuf::from);
                vec![cargo_home]
            }
            Self::Node => vec![
                home.join(".npm"),
                home.join(".pnpm-store"),
                home.join(".cache"),
            ],
        }
    }
}

/// 沙箱执行配置
#[derive(Debug, Clone)]
pub struct SandboxConfig {
    pub origin_dir: PathBuf,
    pub shadow_dir: PathBuf,
    pub enabled: bool,
    pub network_disabled: bool,
    pub deny_secrets: bool,
    pub profile: SandboxProfile,
    pub extra_allow_write: Vec<PathBuf>,
    /// 若为 true 则捕获 stdout/stderr（用于 MCP / JSON 模式）；否则直接继承终端 TTY
    pub capture_output: bool,
}

impl SandboxConfig {
    pub fn all_allowed_write_paths(&self) -> Vec<PathBuf> {
        let mut paths = vec![self.shadow_dir.clone()];
        paths.extend(self.profile.extra_write_paths());
        paths.extend(self.extra_allow_write.iter().cloned());
        paths
    }

    pub fn secret_paths() -> Vec<PathBuf> {
        let Some(home) = dirs::home_dir() else {
            return Vec::new();
        };
        vec![
            home.join(".ssh"),
            home.join(".aws"),
            home.join(".gnupg"),
            home.join(".kube"),
            home.join(".docker").join("config.json"),
            home.join(".netrc"),
        ]
    }
}

/// 沙箱命令执行结果
#[derive(Debug, Clone)]
pub struct SpawnOutcome {
    pub exit_code: i32,
    pub engine: SandboxEngine,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
}

/// 探测当前操作系统可用的内核沙箱引擎
pub fn probe_sandbox_engine() -> SandboxEngine {
    #[cfg(target_os = "macos")]
    {
        if macos::is_available() {
            return SandboxEngine::MacosSeatbelt;
        }
        SandboxEngine::Disabled
    }

    #[cfg(target_os = "linux")]
    {
        if linux::is_available() {
            return SandboxEngine::LinuxLandlock;
        }
        SandboxEngine::Disabled
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        SandboxEngine::Disabled
    }
}

/// 在影子目录中执行目标命令（启用平台内核写隔离）
pub fn execute_in_shadow(cmd: &[String], config: &SandboxConfig) -> Result<SpawnOutcome> {
    if cmd.is_empty() {
        return Err(crate::error::VeilError::EmptyCommand);
    }

    if !config.enabled {
        return run_unsandboxed(cmd, config);
    }

    #[cfg(target_os = "macos")]
    {
        macos::execute(cmd, config)
    }

    #[cfg(target_os = "linux")]
    {
        linux::execute(cmd, config)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        fallback::execute(cmd, config)
    }
}

pub(crate) fn run_unsandboxed(cmd: &[String], config: &SandboxConfig) -> Result<SpawnOutcome> {
    use std::process::{Command, Stdio};

    let mut command = Command::new(&cmd[0]);
    command
        .args(&cmd[1..])
        .current_dir(&config.shadow_dir)
        .env("VEIL_ACTIVE", "1")
        .env("VEIL_SHADOW_DIR", &config.shadow_dir)
        .env("VEIL_ORIGIN_DIR", &config.origin_dir);

    if config.capture_output {
        let out = command.output()?;
        Ok(SpawnOutcome {
            exit_code: out.status.code().unwrap_or(-1),
            engine: SandboxEngine::Disabled,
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
            engine: SandboxEngine::Disabled,
            stdout: None,
            stderr: None,
        })
    }
}
