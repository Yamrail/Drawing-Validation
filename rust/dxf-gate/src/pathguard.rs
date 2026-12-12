//! Path-safety and file-identity primitives shared by every command that reads or writes a file.
//!
//! The Python reference implements the same rules in `python/pathguard.py`.
//! Rules (all deterministic, no heuristics):
//! - `hostile_reason`: syntactic / link-based refusal of an output path (exit 13).
//! - `paths_alias`: two paths name the same location (lexical, case-folded on Windows,
//!   or the same file identity: hard link, symlink or junction target).
//! - `write_atomic`: exclusive-create temp file in the destination directory + atomic
//!   replace; never writes through an existing name.
//! - `read_capped`: regular files only, bounded size.

use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Largest input file (DXF / geometry) read into memory.
pub const MAX_INPUT_BYTES: u64 = 1 << 30;
/// Largest receipt / JSON control file read into memory.
pub const MAX_RECEIPT_BYTES: u64 = 16 << 20;
/// Largest evidence artifact read into memory.
pub const MAX_ARTIFACT_BYTES: u64 = 256 << 20;
/// Largest child stdout / stderr captured.
pub const MAX_CHILD_OUTPUT_BYTES: u64 = 16 << 20;
/// JSON documents are parsed into an in-memory tree (tens of bytes per input byte): a lower cap.
pub const MAX_JSON_BYTES: u64 = 16 << 20;

pub enum ReadErr {
    TooLarge(u64),
    NotRegular,
    Reserved,
    Io(String),
}

impl ReadErr {
    pub fn describe(&self) -> String {
        match self {
            ReadErr::TooLarge(cap) => format!("file exceeds the {} byte limit", cap),
            ReadErr::NotRegular => "not a regular file".to_string(),
            ReadErr::Reserved => "reserved device name".to_string(),
            ReadErr::Io(e) => e.clone(),
        }
    }
}

/// Windows reserved device names (stem before the first dot, trailing spaces ignored).
pub fn reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ');
    let up = stem.to_uppercase();
    if matches!(up.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$") {
        return true;
    }
    for prefix in ["COM", "LPT"] {
        if let Some(rest) = up.strip_prefix(prefix) {
            let mut it = rest.chars();
            if let (Some(c), None) = (it.next(), it.next()) {
                if matches!(c, '0'..='9' | '\u{00b9}' | '\u{00b2}' | '\u{00b3}') {
                    return true;
                }
            }
        }
    }
    false
}

fn has_link_component(p: &Path) -> bool {
    let mut cur = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir | Component::CurDir | Component::ParentDir => {
                cur.push(comp.as_os_str());
            }
            Component::Normal(_) => {
                cur.push(comp.as_os_str());
                if let Ok(m) = fs::symlink_metadata(&cur) {
                    if m.file_type().is_symlink() {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Refuse an output path that could write somewhere other than the name the caller gave.
pub fn hostile_reason(p: &Path) -> Option<&'static str> {
    let s = p.to_string_lossy();
    if s.starts_with(r"\\?\") || s.starts_with(r"\\.\") || s.starts_with(r"\??\") {
        return Some("NT/device namespace path prohibited");
    }
    if s.starts_with(r"\\") || s.starts_with("//") || s.starts_with(r"\/") || s.starts_with(r"/\") {
        return Some("UNC or mixed-separator network path prohibited");
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || (bytes[2] != b'\\' && bytes[2] != b'/'))
    {
        return Some("Windows drive-relative path prohibited");
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir) {
            return Some("Parent directory traversal ('..') prohibited");
        }
        #[cfg(windows)]
        if let Component::Normal(name) = comp {
            let n = name.to_string_lossy();
            if n.ends_with('.') || n.ends_with(' ') || n.contains(':') {
                return Some("Ambiguous Windows file name (trailing dot/space or ':') prohibited");
            }
            if n.chars().any(|c| (c as u32) < 0x20 || matches!(c, '<' | '>' | '"' | '|' | '?' | '*')) {
                return Some("Windows-invalid character in file name prohibited");
            }
            if reserved_device_name(&n) {
                return Some("Windows reserved device name prohibited");
            }
        }
    }
    if has_link_component(p) {
        return Some("Symbolic link or junction in path prohibited");
    }
    None
}

/// F-06: Detect hard links (and symlink/junction targets) via volume serial + file index.
#[cfg(windows)]
pub fn same_file_identity(a: &Path, b: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS,
    };

    let open = |p: &Path| {
        fs::OpenOptions::new()
            .read(true)
            .share_mode(7)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(p)
    };
    let (Ok(fa), Ok(fb)) = (open(a), open(b)) else {
        return false;
    };
    // SAFETY: BY_HANDLE_FILE_INFORMATION is a plain C struct of integers, for which the all-zero bit pattern is valid.
    #[allow(unsafe_code)]
    let mut ia: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: same as above.
    #[allow(unsafe_code)]
    let mut ib: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `fa` is an open file whose handle stays valid for this call; `&mut ia` points to a live, writable struct.
    #[allow(unsafe_code)]
    let ok_a = unsafe { GetFileInformationByHandle(fa.as_raw_handle() as _, &mut ia) };
    // SAFETY: same as above, for `fb` and `ib`.
    #[allow(unsafe_code)]
    let ok_b = unsafe { GetFileInformationByHandle(fb.as_raw_handle() as _, &mut ib) };
    ok_a != 0
        && ok_b != 0
        && ia.dwVolumeSerialNumber == ib.dwVolumeSerialNumber
        && ia.nFileIndexHigh == ib.nFileIndexHigh
        && ia.nFileIndexLow == ib.nFileIndexLow
}

#[cfg(unix)]
pub fn same_file_identity(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
        _ => false,
    }
}

/// N-02: Normalize any path (even when it does not exist yet) by anchoring to cwd,
/// canonicalizing the nearest existing ancestor, and resolving `.` / `..` segments.
fn normalize_path_for_compare(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(p)
    };
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    let mut prefix_or_root = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(pr) => prefix_or_root.push(pr.as_os_str()),
            Component::RootDir => prefix_or_root.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                stack.pop();
            }
            Component::Normal(s) => stack.push(s.to_os_string()),
        }
    }
    let mut resolved = prefix_or_root;
    for s in &stack {
        resolved.push(s);
    }
    let mut cur = resolved.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(cur) {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return out;
        }
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        match cur.parent() {
            Some(parent) if parent != cur => cur = parent,
            _ => return resolved,
        }
    }
}

fn strip_verbatim(s: &str) -> &str {
    s.strip_prefix(r"\\?\").unwrap_or(s)
}

/// Two paths name the same location: identical, same file identity, or equal after
/// normalization (case-insensitive on Windows).
pub fn paths_alias(a: &Path, b: &Path) -> bool {
    if a == b || same_file_identity(a, b) {
        return true;
    }
    let na = normalize_path_for_compare(a);
    let nb = normalize_path_for_compare(b);
    let (sa, sb) = (na.to_string_lossy(), nb.to_string_lossy());
    let (sa, sb) = (strip_verbatim(&sa), strip_verbatim(&sb));
    #[cfg(windows)]
    {
        sa.to_lowercase() == sb.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        sa == sb
    }
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Create a fresh, exclusively-created temp file in `parent`; never reuses an existing name.
fn create_exclusive_tmp(parent: &Path) -> Result<(fs::File, PathBuf), String> {
    for _ in 0..16 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = format!(".yr_tmp_{}_{}_{}", std::process::id(), nanos, n);
        let path = parent.join(name);
        match fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(f) => return Ok((f, path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("temp create failed: {}", e)),
        }
    }
    Err("temp create failed: no unused temp name".to_string())
}

/// Atomic write: exclusive temp file in the destination directory, then atomic replace.
/// An existing destination (or a pre-planted `*.tmp` link next to it) is never written through.
pub fn write_atomic(dst: &Path, data: &[u8]) -> Result<(), String> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {}", e))?;
    let (mut f, tmp_path) = create_exclusive_tmp(parent)?;
    let write_res = f.write_all(data).and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("temp write failed: {}", e));
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING};
        let src_w: Vec<u16> = tmp_path.as_os_str().encode_wide().chain(Some(0)).collect();
        let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: `src_w` and `dst_w` are NUL-terminated UTF-16 buffers that live until the call returns.
        #[allow(unsafe_code)]
        let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_REPLACE_EXISTING) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("atomic MoveFileExW failed: {}", err));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        if let Err(e) = fs::rename(&tmp_path, dst) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("atomic rename failed: {}", e));
        }
        Ok(())
    }
}

/// Read a regular file of at most `cap` bytes. Devices, pipes, directories and reserved
/// device names are refused instead of blocking.
pub fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, ReadErr> {
    #[cfg(windows)]
    if let Some(name) = path.file_name() {
        if reserved_device_name(&name.to_string_lossy()) {
            return Err(ReadErr::Reserved);
        }
    }
    let meta = fs::metadata(path).map_err(|e| ReadErr::Io(e.to_string()))?;
    if !meta.is_file() {
        return Err(ReadErr::NotRegular);
    }
    if meta.len() > cap {
        return Err(ReadErr::TooLarge(cap));
    }
    let f = fs::File::open(path).map_err(|e| ReadErr::Io(e.to_string()))?;
    let mut buf = Vec::with_capacity(meta.len().min(cap) as usize);
    f.take(cap + 1)
        .read_to_end(&mut buf)
        .map_err(|e| ReadErr::Io(e.to_string()))?;
    if buf.len() as u64 > cap {
        return Err(ReadErr::TooLarge(cap));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_names() {
        for n in ["CON", "con", "NUL", "nul.json", "Aux.txt", "COM1", "lpt9.x", "COM\u{00b9}", "CON .x", "CONIN$"] {
            assert!(reserved_device_name(n), "{}", n);
        }
        for n in ["CONSOLE", "COM10", "COM", "LPT", "a.con", "nulx", "out.json"] {
            assert!(!reserved_device_name(n), "{}", n);
        }
    }

    #[test]
    fn syntactic_hostile_paths() {
        for p in [r"\\?\C:\x", r"\\.\NUL", r"\??\C:\x", r"\\host\share\x", "//host/x", r"\/host\x", "C:x", "a/../b"] {
            assert!(hostile_reason(Path::new(p)).is_some(), "{}", p);
        }
        assert!(hostile_reason(Path::new("out/receipt.json")).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn windows_name_rules() {
        for p in ["out.json.", "out.json ", "out.json:s", "NUL", "dir/CON.json", "a<b.json", "a?.json"] {
            assert!(hostile_reason(Path::new(p)).is_some(), "{}", p);
        }
    }

    #[test]
    fn write_atomic_never_writes_through_preplanted_tmp_name() {
        let d = std::env::temp_dir().join(format!("yr_pg_{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let victim = d.join("victim.txt");
        fs::write(&victim, b"ORIG").unwrap();
        let out = d.join("out.json");
        // pre-plant a hard link at the legacy predictable name
        let _ = fs::hard_link(&victim, d.join("out.json.tmp"));
        write_atomic(&out, b"{}\n").unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"ORIG");
        assert_eq!(fs::read(&out).unwrap(), b"{}\n");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn hard_link_is_same_identity() {
        let d = std::env::temp_dir().join(format!("yr_pg_hl_{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let a = d.join("a.txt");
        fs::write(&a, b"x").unwrap();
        let b = d.join("b.txt");
        fs::hard_link(&a, &b).unwrap();
        assert!(paths_alias(&a, &b));
        let c = d.join("c.txt");
        fs::write(&c, b"x").unwrap();
        assert!(!paths_alias(&a, &c));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn read_capped_refuses_oversize_and_directories() {
        let d = std::env::temp_dir().join(format!("yr_pg_rc_{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let f = d.join("f.bin");
        fs::write(&f, vec![0u8; 100]).unwrap();
        assert!(matches!(read_capped(&f, 99), Err(ReadErr::TooLarge(_))));
        assert!(read_capped(&f, 100).is_ok());
        assert!(matches!(read_capped(&d, 100), Err(ReadErr::NotRegular)));
        fs::remove_dir_all(&d).unwrap();
    }
}
