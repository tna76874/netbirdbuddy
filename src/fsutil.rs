//! File helpers: atomic writes (never a half-written compose file), private files for
//! secrets, timestamped backups.

use anyhow::{Context, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Write `data` to `path` atomically (temp file in the same directory + rename).
/// `mode` (unix permissions) is set before the content is written, so a secret is never
/// readable by others, not even for a moment.
pub fn write_atomic(path: &Path, data: &[u8], mode: Option<u32>) -> Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode.unwrap_or(0o644));
        }
        #[cfg(not(unix))]
        let _ = mode;
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("cannot write {}", tmp.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path).with_context(|| format!("cannot replace {}", path.display()))?;
    Ok(())
}

/// unix: chmod (no-op elsewhere)
pub fn set_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

pub fn timestamp() -> String {
    let fmt = time::macros::format_description!("[year][month][day]-[hour][minute][second]");
    time::OffsetDateTime::now_utc()
        .format(&fmt)
        .unwrap_or_else(|_| "now".into())
}

pub fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// Copy `file` into `backup_dir` as `<name>.<timestamp>`; returns the copy's path.
pub fn backup(file: &Path, backup_dir: &Path) -> Result<PathBuf> {
    fs::create_dir_all(backup_dir)?;
    let name = file
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".into());
    let mut dest = backup_dir.join(format!("{name}.{}", timestamp()));
    let mut n = 1;
    while dest.exists() {
        dest = backup_dir.join(format!("{name}.{}-{n}", timestamp()));
        n += 1;
    }
    fs::copy(file, &dest).with_context(|| format!("backup of {} failed", file.display()))?;
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_and_backup() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("a.yml");
        write_atomic(&f, b"one", None).unwrap();
        write_atomic(&f, b"two", Some(0o600)).unwrap();
        assert_eq!(fs::read_to_string(&f).unwrap(), "two");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&f).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let b1 = backup(&f, &d.path().join("bak")).unwrap();
        let b2 = backup(&f, &d.path().join("bak")).unwrap();
        assert_ne!(b1, b2);
        assert_eq!(fs::read_to_string(b2).unwrap(), "two");
    }
}
