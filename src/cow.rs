use std::fs;
use std::path::Path;
use std::time::Instant;

use crate::error::Result;
use crate::model::CloneStrategy;

/// 将源工作区通过最优 Copy-on-Write 策略克隆到影子目录
/// 返回 `(使用的策略, 耗时毫秒)`
pub fn clone_workspace(origin: &Path, shadow: &Path) -> Result<(CloneStrategy, u128)> {
    let start = Instant::now();
    if let Some(parent) = shadow.parent() {
        fs::create_dir_all(parent)?;
    }

    // 严防将父目录（如 $HOME 或 /）克隆进自身子目录引发无限递归打满磁盘
    let canon_origin = origin
        .canonicalize()
        .unwrap_or_else(|_| origin.to_path_buf());
    if let Some(parent) = shadow.parent()
        && let Ok(canon_parent) = parent.canonicalize()
        && canon_parent.starts_with(&canon_origin)
    {
        return Err(crate::error::VeilError::InvalidWorkspace(
            origin.to_path_buf(),
        ));
    }

    if shadow.exists() {
        fs::remove_dir_all(shadow)?;
    }

    #[cfg(target_os = "macos")]
    {
        if try_apfs_clonefile(origin, shadow)? {
            return Ok((CloneStrategy::ApfsClonefile, start.elapsed().as_millis()));
        }
    }

    let used_reflink = clone_tree_recursive(origin, shadow, shadow, false)?;
    let strategy = if used_reflink {
        CloneStrategy::Reflink
    } else {
        CloneStrategy::StandardCopy
    };
    Ok((strategy, start.elapsed().as_millis()))
}

/// 探测当前工作目录所在卷是否支持原生 CoW（供 `veil doctor` 使用）
pub fn probe_cow_capability(workspace: &Path) -> CloneStrategy {
    let Some(probe_dir) = tempfile_dir_next_to(workspace) else {
        return CloneStrategy::StandardCopy;
    };

    let src = probe_dir.join("src");
    let result = (|| -> std::io::Result<CloneStrategy> {
        fs::create_dir_all(&src)?;
        fs::write(src.join("probe.txt"), b"veil-cow-probe")?;

        #[cfg(target_os = "macos")]
        {
            let dst = probe_dir.join("dst");
            if try_apfs_clonefile(&src, &dst).unwrap_or(false) {
                return Ok(CloneStrategy::ApfsClonefile);
            }
        }

        if reflink_copy::reflink(src.join("probe.txt"), probe_dir.join("probe_reflink.txt")).is_ok()
        {
            return Ok(CloneStrategy::Reflink);
        }

        Ok(CloneStrategy::StandardCopy)
    })()
    .unwrap_or(CloneStrategy::StandardCopy);

    let _ = fs::remove_dir_all(&probe_dir);
    result
}

fn tempfile_dir_next_to(workspace: &Path) -> Option<std::path::PathBuf> {
    let base = dirs::cache_dir().map_or_else(
        || workspace.join(".veil-probe-tmp"),
        |d| d.join("veil").join("probe"),
    );
    let unique = format!(
        "p-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let dir = base.join(unique);
    fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn try_apfs_clonefile(src: &Path, dst: &Path) -> Result<bool> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    unsafe extern "C" {
        fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32)
        -> libc::c_int;
    }

    let c_src = CString::new(src.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "source path contains NUL byte",
        )
    })?;
    let c_dst = CString::new(dst.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "destination path contains NUL byte",
        )
    })?;

    // SAFETY: c_src 与 c_dst 均为以 NUL 结尾的有效 C 字符串指针，flags=0 为标准 APFS 克隆语义。
    let rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
    if rc == 0 {
        return Ok(true);
    }

    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        // 跨文件系统或非 APFS 卷时优雅降级到逐文件拷贝
        Some(libc::EXDEV | libc::ENOTSUP | libc::EOPNOTSUPP | libc::EINVAL) => Ok(false),
        _ => Err(err.into()),
    }
}

/// 递归克隆目录树：
/// - 优先尝试单文件 reflink（Btrfs/XFS）
/// - 在 `.git/objects` 不可变对象目录下自动优先使用硬链接，大幅加速 ext4 大仓库克隆且零额外磁盘占用
/// - 其余情况优雅回退到标准复制，同时严格保留符号链接与权限位，并跳过目标影子目录本身防自拷贝
fn clone_tree_recursive(
    src: &Path,
    dst: &Path,
    shadow_root: &Path,
    in_git_objects: bool,
) -> Result<bool> {
    fs::create_dir_all(dst)?;
    copy_dir_permissions(src, dst);

    let mut any_reflink = false;
    for entry_res in fs::read_dir(src)? {
        let entry = entry_res?;
        let file_name = entry.file_name();
        let src_path = entry.path();
        if src_path == shadow_root {
            continue;
        }
        let dst_path = dst.join(&file_name);
        let meta = fs::symlink_metadata(&src_path)?;
        let ft = meta.file_type();

        if ft.is_symlink() {
            let target = fs::read_link(&src_path)?;
            create_symlink(&target, &dst_path)?;
        } else if ft.is_dir() {
            let child_is_git_objects = in_git_objects
                || (file_name == "objects"
                    && src.file_name().is_some_and(|parent| parent == ".git"));
            if clone_tree_recursive(&src_path, &dst_path, shadow_root, child_is_git_objects)? {
                any_reflink = true;
            }
        } else if ft.is_file() {
            if reflink_copy::reflink(&src_path, &dst_path).is_ok() {
                any_reflink = true;
            } else if in_git_objects && fs::hard_link(&src_path, &dst_path).is_ok() {
                // `.git/objects` 内的 loose/pack 文件在 Git 协议中为内容寻址不可变对象，硬链接安全且零空间开销
            } else {
                fs::copy(&src_path, &dst_path)?;
            }
            if !in_git_objects {
                let _ = fs::set_permissions(&dst_path, meta.permissions());
            }
        }
    }
    Ok(any_reflink)
}

fn copy_dir_permissions(src: &Path, dst: &Path) {
    if let Ok(meta) = fs::metadata(src) {
        let _ = fs::set_permissions(dst, meta.permissions());
    }
}

#[cfg(unix)]
pub fn create_symlink(target: &Path, link_path: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link_path)
}

#[cfg(windows)]
pub fn create_symlink(target: &Path, link_path: &Path) -> std::io::Result<()> {
    if target.is_dir() {
        std::os::windows::fs::symlink_dir(target, link_path)
    } else {
        std::os::windows::fs::symlink_file(target, link_path)
    }
}
