use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::Result;
use crate::model::SandboxEngine;
use crate::sandbox::{SandboxConfig, SpawnOutcome, run_unsandboxed};

const SANDBOX_EXEC_BIN: &str = "/usr/bin/sandbox-exec";

pub fn is_available() -> bool {
    Path::new(SANDBOX_EXEC_BIN).exists()
}

pub fn execute(cmd: &[String], config: &SandboxConfig) -> Result<SpawnOutcome> {
    if !is_available() {
        return run_unsandboxed(cmd, config);
    }

    let profile = build_sbpl_profile(config);
    let mut command = Command::new(SANDBOX_EXEC_BIN);
    command
        .arg("-p")
        .arg(&profile)
        .arg("--")
        .arg(&cmd[0])
        .args(&cmd[1..])
        .current_dir(&config.shadow_dir)
        .env("VEIL_ACTIVE", "1")
        .env("VEIL_SANDBOX", "macos-seatbelt")
        .env("VEIL_SHADOW_DIR", &config.shadow_dir)
        .env("VEIL_ORIGIN_DIR", &config.origin_dir);

    if config.capture_output {
        let out = command.output()?;
        Ok(SpawnOutcome {
            exit_code: out.status.code().unwrap_or(-1),
            engine: SandboxEngine::MacosSeatbelt,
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
            engine: SandboxEngine::MacosSeatbelt,
            stdout: None,
            stderr: None,
        })
    }
}

/// 生成 macOS Seatbelt SBPL 策略：
/// 1. 默认允许读取和进程执行（保持本地工具链 100% 兼容）
/// 2. 强制拒绝全盘文件写入（`deny file-write*`）
/// 3. 仅放行影子目录、临时目录、标准设备节点与白名单目录
/// 4. 在末尾再次显式拒绝真实工作区写入（Seatbelt 后置规则优先，彻底杜绝误放行覆盖原目录）
pub fn build_sbpl_profile(config: &SandboxConfig) -> String {
    let mut sb = String::from("(version 1)\n(allow default)\n(deny file-write*)\n");

    // 放行影子目录及白名单目录（规范化真实路径，处理 /var -> /private/var）
    for raw_path in config.all_allowed_write_paths() {
        for p in expand_canonical_variants(&raw_path) {
            let escaped = escape_sbpl(&p.to_string_lossy());
            let _ = writeln!(sb, "(allow file-write* (subpath \"{escaped}\"))");
            let _ = writeln!(sb, "(allow file-write* (literal \"{escaped}\"))");
        }
    }

    // 放行系统临时目录与设备节点（保证 Shell 重定向、编译器临时文件、交互式 TTY 正常运作）
    for sys_dir in [
        "/tmp",
        "/private/tmp",
        "/var/folders",
        "/private/var/folders",
    ] {
        let _ = writeln!(sb, "(allow file-write* (subpath \"{sys_dir}\"))");
    }
    if let Ok(tmpdir) = std::env::var("TMPDIR") {
        for p in expand_canonical_variants(Path::new(&tmpdir)) {
            let escaped = escape_sbpl(&p.to_string_lossy());
            let _ = writeln!(sb, "(allow file-write* (subpath \"{escaped}\"))");
        }
    }
    sb.push_str(
        "(allow file-write*\n  (literal \"/dev/null\")\n  (literal \"/dev/zero\")\n  (literal \"/dev/tty\")\n  (literal \"/dev/random\")\n  (literal \"/dev/urandom\")\n  (literal \"/dev/dtracehelper\")\n  (subpath \"/dev/fd\")\n  (regex #\"^/dev/ttys[0-9]+$\")\n  (regex #\"^/dev/pty\"))\n",
    );

    // 兜底硬规则：绝对禁止向真实工作目录写入任何字节
    for p in expand_canonical_variants(&config.origin_dir) {
        let escaped = escape_sbpl(&p.to_string_lossy());
        let _ = writeln!(sb, "(deny file-write* (subpath \"{escaped}\"))");
        let _ = writeln!(sb, "(deny file-write* (literal \"{escaped}\"))");
    }

    // 可选：禁止 IP 网络通信（保留本机 Unix Domain Socket IPC 以免破坏系统服务/编译器）
    if config.network_disabled {
        sb.push_str("(deny network* (remote ip))\n(deny network* (local ip))\n");
    }

    // 可选：屏蔽本地敏感凭据读取（防提示词注入窃取 SSH / AWS / GPG 密钥）
    if config.deny_secrets {
        for secret in SandboxConfig::secret_paths() {
            for p in expand_canonical_variants(&secret) {
                let escaped = escape_sbpl(&p.to_string_lossy());
                let _ = writeln!(sb, "(deny file-read* (subpath \"{escaped}\"))");
                let _ = writeln!(sb, "(deny file-read* (literal \"{escaped}\"))");
            }
        }
    }

    sb
}

fn expand_canonical_variants(path: &Path) -> Vec<PathBuf> {
    let mut out = vec![path.to_path_buf()];
    if let Ok(canon) = path.canonicalize()
        && canon != path
    {
        out.push(canon);
    }
    out
}

fn escape_sbpl(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
