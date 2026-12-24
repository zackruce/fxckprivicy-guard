use anyhow::{Context, Result};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_path(target: &Path, attempt: u32) -> PathBuf {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let base_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("fpg_file");
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".{base_name}.{pid}.{nanos}.{seq}.{attempt}.tmp"))
}

#[cfg(unix)]
fn replace_file_atomic(tmp: &Path, dest: &Path) -> std::io::Result<()> {
    fs::rename(tmp, dest)
}

#[cfg(windows)]
fn replace_file_atomic(tmp: &Path, dest: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;

    unsafe extern "system" {
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }

    let src_wide: Vec<u16> = tmp
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst_wide: Vec<u16> = dest
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: Both pointers are valid null-terminated UTF-16 buffers for the duration of the call.
    let ok = unsafe {
        MoveFileExW(
            src_wide.as_ptr(),
            dst_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Atomically writes `data` to `path` using a unique same-directory temporary file created
/// with `create_new(true)` and Unix mode `0o600` from creation.
pub fn write_private_atomic(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create parent directory {}", parent.display()))?;
    }

    let mut tmp_path = None;
    let mut file = None;
    for attempt in 0..32u32 {
        let candidate = unique_temp_path(path, attempt);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => {
                tmp_path = Some(candidate);
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("Failed to create temporary file {}", candidate.display())
                });
            }
        }
    }

    let tmp_path = tmp_path
        .ok_or_else(|| anyhow::anyhow!("Could not allocate unique temporary file for {}", path.display()))?;
    let mut file = file.expect("file opened");

    let write_res = (|| -> Result<()> {
        file.write_all(data)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();

    drop(file);

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e).with_context(|| format!("Failed writing temporary file {}", tmp_path.display()));
    }

    if let Err(e) = replace_file_atomic(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e).with_context(|| format!("Failed replacing destination file {}", path.display()));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_private_atomic_creates_and_overwrites_file() {
        let dir = std::env::temp_dir().join(format!("fpg_fs_safe_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let target = dir.join("secret.json");

        write_private_atomic(&target, b"first").expect("initial write");
        assert_eq!(fs::read_to_string(&target).unwrap(), "first");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "private file must have 0o600 permissions");
        }

        write_private_atomic(&target, b"second").expect("overwrite");
        assert_eq!(fs::read_to_string(&target).unwrap(), "second");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn create_new_refuses_preexisting_symlink() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("fpg_fs_symlink_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let outside = dir.join("outside.txt");
        fs::write(&outside, "untouched").unwrap();
        let link = dir.join("occupied.tmp");
        symlink(&outside, &link).unwrap();

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        let res = opts.open(&link);
        assert!(res.is_err(), "create_new must fail if symlink occupies path");
        assert_eq!(fs::read_to_string(&outside).unwrap(), "untouched");

        let _ = fs::remove_dir_all(&dir);
    }
}
