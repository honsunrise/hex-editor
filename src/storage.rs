//! Memory-mapped original file storage and atomic sibling-file persistence.
//!
//! This is the only module in `hex-editor` permitted to invoke `unsafe` code, isolated strictly to
//! `memmap2::Mmap::map` with explicit invariants.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use memmap2::Mmap;

use crate::error::{HexError, Result};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Backing read-only storage for the original unmodified bytes of a [`crate::HexDocument`].
pub(crate) enum OriginalBuffer {
    /// Empty document (0 bytes); avoids OS errors on zero-length `mmap`.
    Empty,
    /// Heap-allocated immutable bytes (from `from_bytes` / `from_hex`).
    Owned(Arc<[u8]>),
    /// Read-only OS memory map of an on-disk file.
    Mapped(Mmap),
}

impl OriginalBuffer {
    /// Opens `path` as a read-only memory map (or `Empty` if the file has 0 bytes).
    ///
    /// Callers must ensure external processes do not concurrently truncate or mutate `path`
    /// while the mapping is active.
    pub(crate) fn open_file(path: &Path) -> Result<Self> {
        // Inspect metadata via stat(2) before open(2) so non-regular files such as Unix FIFOs
        // cannot block `File::open` indefinitely.
        let pre_meta = std::fs::metadata(path)?;
        if !pre_meta.is_file() {
            return Err(HexError::InvalidArgument(format!("`{}` is not a regular file", path.display())));
        }
        let file = File::open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(HexError::InvalidArgument(format!("`{}` is not a regular file", path.display())));
        }
        let file_len = metadata.len();
        if file_len == 0 {
            return Ok(Self::Empty);
        }
        let mmap = map_file_readonly(&file)?;
        Ok(Self::Mapped(mmap))
    }

    /// Creates an in-memory backing buffer from owned bytes.
    pub(crate) fn from_bytes(bytes: Vec<u8>) -> Self {
        if bytes.is_empty() {
            Self::Empty
        } else {
            Self::Owned(Arc::from(bytes))
        }
    }

    /// Returns the original bytes as a read-only slice.
    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Empty => &[],
            Self::Owned(buf) => buf,
            Self::Mapped(mmap) => mmap,
        }
    }

    /// Returns the byte length of the original buffer.
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.as_slice().len()
    }
}

/// Creates a read-only memory mapping for a non-empty regular file.
fn map_file_readonly(file: &File) -> Result<Mmap> {
    // SAFETY:
    // - `file` has been verified as a non-empty regular file opened read-only.
    // - `memmap2::Mmap` produces an immutable `&[u8]` view; `hex-editor` never mutates mapped pages
    //   and documents the standard single-writer assumption on `HexDocument::open`.
    // - On drop, `Mmap` unmaps the address range cleanly.
    unsafe { Mmap::map(file) }.map_err(HexError::from)
}

/// Writes `stream_fn` output into a sibling temporary file next to `target_path`, syncs both
/// data and metadata to disk, and returns the temporary file path ready for atomic rename.
pub(crate) fn write_synced_temp_file<F>(target_path: &Path, mut stream_fn: F) -> Result<PathBuf>
where
    F: FnMut(&mut File) -> Result<()>,
{
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let raw_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("document");
    let file_name: String = raw_name.chars().take(64).collect();

    #[cfg(unix)]
    let existing_permissions = std::fs::metadata(target_path).ok().map(|m| m.permissions());

    let pid = std::process::id();
    let mut attempt = 0u32;
    let (tmp_path, mut tmp_file) = loop {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{file_name}.hex-editor.{pid}.{seq}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && attempt < 64 => {
                attempt += 1;
            },
            Err(err) => return Err(HexError::from(err)),
        }
    };

    let write_res = (|| -> Result<()> {
        stream_fn(&mut tmp_file)?;
        tmp_file.flush()?;
        #[cfg(unix)]
        if let Some(perms) = existing_permissions {
            tmp_file.set_permissions(perms)?;
        }
        tmp_file.sync_all()?;
        Ok(())
    })();

    drop(tmp_file);

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(tmp_path)
}

/// Atomically replaces `target_path` with `tmp_path` and syncs the parent directory on Unix.
pub(crate) fn commit_temp_file(tmp_path: &Path, target_path: &Path) -> Result<()> {
    if let Err(err) = std::fs::rename(tmp_path, target_path) {
        let _ = std::fs::remove_file(tmp_path);
        return Err(HexError::from(err));
    }

    #[cfg(unix)]
    if let Some(parent) = target_path.parent().filter(|p| !p.as_os_str().is_empty())
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }

    Ok(())
}
