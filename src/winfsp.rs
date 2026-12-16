//! Windows user-mode filesystem backend powered by WinFsp.
//!
//! Maps WinFsp's [`FileSystemContext`] callbacks directly onto [`VirtualFs`],
//! avoiding Windows Client for NFS (`NfsClnt`/`NfsRdr`), port 111, Scheduled
//! Tasks, and cross-session drive-mapping hacks.

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tracing::{info, warn};
use windows::Win32::Foundation::{
    CloseHandle, HANDLE, NTSTATUS, STATUS_ACCESS_DENIED, STATUS_DIRECTORY_NOT_EMPTY,
    STATUS_DISK_FULL, STATUS_END_OF_FILE, STATUS_FILE_IS_A_DIRECTORY,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
    STATUS_MEDIA_WRITE_PROTECTED, STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_COLLISION,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND, STATUS_UNSUCCESSFUL,
};
use windows::Win32::Storage::FileSystem::{
    FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
    FILE_WRITE_DATA,
};
use windows::Win32::System::Console::SetConsoleCtrlHandler;
use windows::Win32::System::Threading::{
    CreateEventW, INFINITE, ResetEvent, SetEvent, WaitForSingleObject,
};
use windows::core::{BOOL, HSTRING};
use winfsp::constants::FspCleanupFlags;
use winfsp::filesystem::{
    DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext, OpenFileInfo,
    VolumeInfo, WideNameInfo,
};
use winfsp::host::{FileSystemHost, FineGuard, VolumeParams};
use winfsp::{FspError, Result as FspResult, U16CStr};

use crate::daemon::DaemonGuard;
use crate::setup::{FS_NAME, MountSetup};
use crate::virtual_fs::inode::InodeKind;
use crate::virtual_fs::{VirtualFs, VirtualFsAttr};

/// Difference between Windows FILETIME epoch (1601-01-01) and Unix epoch (1970-01-01)
/// in 100-nanosecond intervals.
const WINDOWS_TICK_EPOCH_DIFF: u64 = 116_444_736_000_000_000;
const SECTOR_SIZE: u64 = 4096;
const VIRTUAL_TOTAL_SIZE: u64 = 1024 * 1024 * 1024 * 1024; // 1 TiB
const VIRTUAL_FREE_SIZE: u64 = 512 * 1024 * 1024 * 1024; // 512 GiB
/// NT CreateOptions flags (`wdm.h`).
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
/// Maximum symlink dereference depth to prevent cycles.
const MAX_SYMLINK_DEPTH: usize = 8;

fn system_time_to_filetime(t: SystemTime) -> u64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => {
            let ticks = (d.as_secs() as u128) * 10_000_000 + (d.subsec_nanos() as u128) / 100;
            (ticks as u64).saturating_add(WINDOWS_TICK_EPOCH_DIFF)
        }
        Err(_) => WINDOWS_TICK_EPOCH_DIFF,
    }
}

fn filetime_to_system_time(ft: u64) -> Option<SystemTime> {
    // 0, u64::MAX (-1), and u64::MAX - 1 (-2) are Windows sentinels meaning "do not change".
    if ft == 0 || ft >= u64::MAX - 1 || ft < WINDOWS_TICK_EPOCH_DIFF {
        return None;
    }
    let ticks = ft - WINDOWS_TICK_EPOCH_DIFF;
    let secs = ticks / 10_000_000;
    let nanos = ((ticks % 10_000_000) * 100) as u32;
    Some(UNIX_EPOCH + Duration::new(secs, nanos))
}

fn errno_to_ntstatus(errno: i32) -> NTSTATUS {
    match errno {
        libc::ENOENT => STATUS_OBJECT_NAME_NOT_FOUND,
        libc::ENOTDIR => STATUS_NOT_A_DIRECTORY,
        libc::EISDIR => STATUS_FILE_IS_A_DIRECTORY,
        libc::EEXIST => STATUS_OBJECT_NAME_COLLISION,
        libc::ENOTEMPTY => STATUS_DIRECTORY_NOT_EMPTY,
        libc::EACCES | libc::EPERM => STATUS_ACCESS_DENIED,
        libc::EROFS => STATUS_MEDIA_WRITE_PROTECTED,
        libc::EINVAL => STATUS_INVALID_PARAMETER,
        libc::ENOSPC => STATUS_DISK_FULL,
        libc::EBADF => STATUS_INVALID_HANDLE,
        libc::ENOMEM => STATUS_INSUFFICIENT_RESOURCES,
        _ => STATUS_UNSUCCESSFUL,
    }
}

fn errno_to_fsp(errno: i32) -> FspError {
    FspError::NTSTATUS(errno_to_ntstatus(errno).0)
}

fn nt_err(status: NTSTATUS) -> FspError {
    FspError::NTSTATUS(status.0)
}

fn align_alloc_size(size: u64) -> u64 {
    if size == 0 {
        0
    } else {
        size.div_ceil(SECTOR_SIZE) * SECTOR_SIZE
    }
}

fn file_attributes_for(attr: &VirtualFsAttr, read_only: bool) -> u32 {
    let mut flags = match attr.kind {
        InodeKind::Directory => FILE_ATTRIBUTE_DIRECTORY.0,
        InodeKind::File | InodeKind::Symlink => FILE_ATTRIBUTE_NORMAL.0,
    };
    if read_only && attr.kind != InodeKind::Directory {
        flags |= FILE_ATTRIBUTE_READONLY.0;
    }
    flags
}

fn fill_file_info(dst: &mut FileInfo, attr: &VirtualFsAttr, read_only: bool) {
    dst.file_attributes = file_attributes_for(attr, read_only);
    dst.reparse_tag = 0;
    dst.file_size = if attr.kind == InodeKind::Directory { 0 } else { attr.size };
    dst.allocation_size = align_alloc_size(dst.file_size);
    dst.creation_time = system_time_to_filetime(attr.ctime);
    dst.last_access_time = system_time_to_filetime(attr.atime);
    dst.last_write_time = system_time_to_filetime(attr.mtime);
    dst.change_time = system_time_to_filetime(attr.ctime);
    dst.index_number = attr.ino;
    dst.hard_links = 0;
    dst.ea_size = 0;
}

fn split_win_path(file_name: &U16CStr) -> Vec<String> {
    let s = file_name.to_string_lossy();
    s.split(['\\', '/'])
        .filter(|c| !c.is_empty())
        .map(|c| c.to_string())
        .collect()
}

/// Apply a symlink target string relative to `base_components` (or root if target starts with `/`).
fn resolve_symlink_components(base_components: &[String], target: &str) -> Vec<String> {
    let mut out: Vec<String> = if target.starts_with('/') || target.starts_with('\\') {
        Vec::new()
    } else {
        base_components.to_vec()
    };
    for part in target.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            seg => out.push(seg.to_string()),
        }
    }
    out
}

/// Compute the deterministic Windows Named Event name used to signal graceful unmount
/// when running detached without a console (`Local\hf_mount_winfsp_<TAG>_stop`).
pub fn stop_event_name_for_mount(mount_str: &str) -> String {
    let normalized = mount_str.trim().replace('/', "\\");
    let trimmed = normalized.trim_end_matches('\\');
    let tag: String = if trimmed.len() == 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
    {
        trimmed[..1].to_ascii_uppercase()
    } else {
        let mut h: u32 = 0x811C_9DC5;
        for b in trimmed.to_ascii_lowercase().as_bytes() {
            h = (h ^ (*b as u32)).wrapping_mul(0x0100_0193);
        }
        format!("{h:08x}")
    };
    format!("Local\\hf_mount_winfsp_{tag}_stop")
}

#[derive(Clone, Copy)]
struct OpenHandle {
    fh: u64,
    writable: bool,
}

/// Per-open handle state held by WinFsp.
pub struct WinFspFileContext {
    ino: u64,
    parent_ino: AtomicU64,
    is_dir: bool,
    /// True if the opened path's final component is a symlink (so delete uses `unlink`
    /// on the link itself rather than checking/removing the target directory).
    is_symlink: bool,
    /// Lazily opened `VirtualFs` file handle guarded by an `RwLock`:
    /// - Shared read lock is held for the entire duration of `read()`, `write()`, and `flush()`
    ///   so the handle can never be released concurrently while another thread is using it.
    /// - Exclusive write lock is taken only when opening, upgrading to writable, overwriting, or closing.
    fh: RwLock<Option<OpenHandle>>,
    /// Fallback path components (updated on rename) used only if `cleanup` receives `file_name == None`.
    components: RwLock<Vec<String>>,
    dir_buffer: DirBuffer,
}

pub struct WinFspAdapter {
    runtime: tokio::runtime::Handle,
    virtual_fs: Arc<VirtualFs>,
    read_only: bool,
    advanced_writes: bool,
    metadata_ttl: Duration,
    volume_label: String,
    /// Serializes `write_to_eof` (`getattr` + `write`) across concurrent handles so
    /// simultaneous appends never compute the same EOF offset and overwrite each other.
    append_lock: Mutex<()>,
    /// Per-directory lowercase -> actual-name index for O(1) case-insensitive lookups
    /// without rescanning `readdir()` on every missing-file probe or `create()`.
    dir_case_index: RwLock<HashMap<u64, (Instant, HashMap<String, String>)>>,
}

impl WinFspAdapter {
    pub fn new(
        runtime: tokio::runtime::Handle,
        virtual_fs: Arc<VirtualFs>,
        read_only: bool,
        advanced_writes: bool,
        metadata_ttl: Duration,
        volume_label: String,
    ) -> Self {
        Self {
            runtime,
            virtual_fs,
            read_only,
            advanced_writes,
            metadata_ttl,
            volume_label,
            append_lock: Mutex::new(()),
            dir_case_index: RwLock::new(HashMap::new()),
        }
    }

    fn record_dir_entry(&self, parent: u64, name: &str) {
        if let Ok(mut map) = self.dir_case_index.write()
            && let Some((_, entries)) = map.get_mut(&parent)
        {
            entries.insert(name.to_lowercase(), name.to_string());
        }
    }

    fn remove_dir_entry(&self, parent: u64, name: &str) {
        if let Ok(mut map) = self.dir_case_index.write()
            && let Some((_, entries)) = map.get_mut(&parent)
        {
            entries.remove(&name.to_lowercase());
        }
    }

    fn lookup_case_index(&self, parent: u64, needle_lower: &str) -> std::result::Result<Option<String>, i32> {
        let now = Instant::now();
        {
            if let Ok(map) = self.dir_case_index.read()
                && let Some((fetched_at, entries)) = map.get(&parent)
                && now.duration_since(*fetched_at) <= self.metadata_ttl
            {
                return Ok(entries.get(needle_lower).cloned());
            }
        }
        let dir_entries = self.runtime.block_on(self.virtual_fs.readdir(parent))?;
        let mut index = HashMap::with_capacity(dir_entries.len());
        for entry in dir_entries {
            if entry.name != "." && entry.name != ".." {
                index.insert(entry.name.to_lowercase(), entry.name);
            }
        }
        let found = index.get(needle_lower).cloned();
        if let Ok(mut map) = self.dir_case_index.write() {
            map.insert(parent, (Instant::now(), index));
        }
        Ok(found)
    }

    /// Return the canonical path components of `ino` from `VirtualFs` (used to resolve
    /// relative symlink targets against the real parent directory rather than an aliased path).
    fn canonical_components(&self, ino: u64) -> Vec<String> {
        if ino == 1 {
            return Vec::new();
        }
        self.virtual_fs
            .full_path(ino)
            .map(|p| {
                p.split(['/', '\\'])
                    .filter(|c| !c.is_empty())
                    .map(|c| c.to_string())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Case-insensitive component lookup: tries exact match first (O(1)), then checks the
    /// cached per-directory lowercase index (O(1) amortized) and returns `(actual_name, attr)`.
    fn lookup_component(&self, parent: u64, name: &str) -> std::result::Result<(String, VirtualFsAttr), i32> {
        match self.runtime.block_on(self.virtual_fs.lookup(parent, name)) {
            Ok(attr) => {
                self.record_dir_entry(parent, name);
                Ok((name.to_string(), attr))
            }
            Err(libc::ENOENT) => {
                let needle = name.to_lowercase();
                if let Some(actual_name) = self.lookup_case_index(parent, &needle)? {
                    if actual_name != name {
                        match self.runtime.block_on(self.virtual_fs.lookup(parent, &actual_name)) {
                            Ok(attr) => return Ok((actual_name, attr)),
                            Err(libc::ENOENT) => {
                                self.remove_dir_entry(parent, &actual_name);
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }
                Err(libc::ENOENT)
            }
            Err(e) => Err(e),
        }
    }

    /// Resolve a path to `(parent_ino, attr)`, following symlinks up to [`MAX_SYMLINK_DEPTH`].
    /// Root `\` returns `(1, root_attr)`.
    fn resolve_path(&self, components: &[String]) -> FspResult<(u64, VirtualFsAttr)> {
        self.resolve_path_depth(components, 0)
    }

    fn resolve_path_depth(&self, components: &[String], depth: usize) -> FspResult<(u64, VirtualFsAttr)> {
        if depth > MAX_SYMLINK_DEPTH {
            return Err(nt_err(STATUS_OBJECT_PATH_NOT_FOUND));
        }
        if components.is_empty() {
            let attr = self.virtual_fs.getattr(1).map_err(errno_to_fsp)?;
            return Ok((1, attr));
        }
        let mut parent = 1u64;
        let last_idx = components.len() - 1;
        for (idx, comp) in components.iter().enumerate() {
            match self.lookup_component(parent, comp) {
                Ok((_actual_name, attr)) => {
                    if attr.kind == InodeKind::Symlink {
                        let target = self
                            .virtual_fs
                            .readlink(attr.ino)
                            .map_err(errno_to_fsp)?;
                        let base = self.canonical_components(parent);
                        let mut resolved = resolve_symlink_components(&base, &target);
                        resolved.extend_from_slice(&components[idx + 1..]);
                        return self.resolve_path_depth(&resolved, depth + 1);
                    }
                    if idx == last_idx {
                        return Ok((parent, attr));
                    }
                    if attr.kind != InodeKind::Directory {
                        return Err(nt_err(STATUS_NOT_A_DIRECTORY));
                    }
                    parent = attr.ino;
                }
                Err(libc::ENOENT) => {
                    return if idx < last_idx {
                        Err(nt_err(STATUS_OBJECT_PATH_NOT_FOUND))
                    } else {
                        Err(nt_err(STATUS_OBJECT_NAME_NOT_FOUND))
                    };
                }
                Err(e) => return Err(errno_to_fsp(e)),
            }
        }
        Err(nt_err(STATUS_OBJECT_NAME_NOT_FOUND))
    }

    /// Look up `components` without failing on a broken/looping final symlink.
    /// Returns `(parent_ino, effective_attr, is_symlink)` where `effective_attr` is the
    /// resolved target's attributes when the symlink resolves cleanly, or the symlink's own
    /// attributes when dangling/looping (so `get_security_by_name`, `open`, and `del` work).
    fn lookup_entry(&self, comps: &[String]) -> FspResult<(u64, VirtualFsAttr, bool)> {
        if comps.is_empty() {
            let root = self.virtual_fs.getattr(1).map_err(errno_to_fsp)?;
            return Ok((1, root, false));
        }
        let (p_ino, leaf) = self.resolve_parent(comps)?;
        let (_actual_name, entry_attr) = self.lookup_component(p_ino, &leaf).map_err(errno_to_fsp)?;
        if entry_attr.kind == InodeKind::Symlink {
            let resolved_attr = match self.virtual_fs.readlink(entry_attr.ino) {
                Ok(target) => {
                    let base = self.canonical_components(p_ino);
                    let target_comps = resolve_symlink_components(&base, &target);
                    self.resolve_path(&target_comps).map(|(_, a)| a).unwrap_or(entry_attr)
                }
                Err(_) => entry_attr,
            };
            Ok((p_ino, resolved_attr, true))
        } else {
            Ok((p_ino, entry_attr, false))
        }
    }

    /// Resolve the parent directory of a path, returning `(parent_ino, leaf_name)`.
    fn resolve_parent(&self, components: &[String]) -> FspResult<(u64, String)> {
        let Some((leaf, parent_comps)) = components.split_last() else {
            return Err(nt_err(STATUS_INVALID_PARAMETER));
        };
        let (_, parent_attr) = self.resolve_path(parent_comps)?;
        if parent_attr.kind != InodeKind::Directory {
            return Err(nt_err(STATUS_NOT_A_DIRECTORY));
        }
        Ok((parent_attr.ino, leaf.clone()))
    }

    /// Execute `op(fh)` while holding a shared read lock on `ctx.fh`, lazily opening
    /// (or upgrading to writable) under an exclusive write lock first if needed.
    /// Holding the read lock across `op` prevents any concurrent `overwrite`, upgrade,
    /// or `close` from releasing `fh` while it is in use.
    fn with_open_handle<R>(
        &self,
        ctx: &WinFspFileContext,
        need_write: bool,
        op: impl FnOnce(u64) -> FspResult<R>,
    ) -> FspResult<R> {
        if need_write && self.read_only {
            return Err(nt_err(STATUS_MEDIA_WRITE_PROTECTED));
        }
        loop {
            {
                let guard = ctx.fh.read().expect("fh rwlock poisoned");
                if let Some(h) = *guard {
                    if !need_write || h.writable {
                        return op(h.fh);
                    }
                }
            }
            // Need to open or upgrade under exclusive write lock (waits for in-flight reads/writes).
            let mut guard = ctx.fh.write().expect("fh rwlock poisoned");
            let already_ok = matches!(*guard, Some(h) if !need_write || h.writable);
            if !already_ok {
                if let Some(old) = guard.take() {
                    let _ = self.runtime.block_on(self.virtual_fs.release(old.fh));
                }
                let fh = self
                    .runtime
                    .block_on(self.virtual_fs.open(ctx.ino, need_write, false, None))
                    .map_err(errno_to_fsp)?;
                *guard = Some(OpenHandle {
                    fh,
                    writable: need_write,
                });
            }
        }
    }
}

impl FileSystemContext for WinFspAdapter {
    type FileContext = WinFspFileContext;

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> FspResult<()> {
        out_volume_info.total_size = VIRTUAL_TOTAL_SIZE;
        out_volume_info.free_size = VIRTUAL_FREE_SIZE;
        out_volume_info.set_volume_label(&self.volume_label);
        Ok(())
    }

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        _security_descriptor: Option<&mut [c_void]>,
        _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> FspResult<FileSecurity> {
        let comps = split_win_path(file_name);
        let (_, attr, _) = self.lookup_entry(&comps)?;
        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: 0,
            attributes: file_attributes_for(&attr, self.read_only),
        })
    }

    fn get_security(
        &self,
        _context: &Self::FileContext,
        _security_descriptor: Option<&mut [c_void]>,
    ) -> FspResult<u64> {
        Ok(0)
    }

    fn open(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        granted_access: u32,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Self::FileContext> {
        let comps = split_win_path(file_name);
        let (parent_ino, attr, is_symlink) = self.lookup_entry(&comps)?;
        let is_dir = attr.kind == InodeKind::Directory;

        if (create_options & FILE_DIRECTORY_FILE) != 0 && !is_dir {
            return Err(nt_err(STATUS_NOT_A_DIRECTORY));
        }
        if (create_options & FILE_NON_DIRECTORY_FILE) != 0 && is_dir {
            return Err(nt_err(STATUS_FILE_IS_A_DIRECTORY));
        }

        let _wants_write = (granted_access & (FILE_WRITE_DATA.0 | FILE_APPEND_DATA.0)) != 0;
        fill_file_info(file_info.as_mut(), &attr, self.read_only);

        Ok(WinFspFileContext {
            ino: attr.ino,
            parent_ino: AtomicU64::new(parent_ino),
            is_dir,
            is_symlink,
            fh: RwLock::new(None),
            components: RwLock::new(comps),
            dir_buffer: DirBuffer::new(),
        })
    }

    fn create(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: u32,
        _file_attributes: u32,
        _security_descriptor: Option<&[c_void]>,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        _extra_buffer_is_reparse_point: bool,
        file_info: &mut OpenFileInfo,
    ) -> FspResult<Self::FileContext> {
        if self.read_only {
            return Err(nt_err(STATUS_MEDIA_WRITE_PROTECTED));
        }
        let comps = split_win_path(file_name);
        let (parent_ino, leaf) = self.resolve_parent(&comps)?;
        // Enforce case-insensitive uniqueness so creating `Data` next to `data` does not
        // produce duplicate entries that Windows cannot distinguish.
        if self.lookup_component(parent_ino, &leaf).is_ok() {
            return Err(nt_err(STATUS_OBJECT_NAME_COLLISION));
        }
        let uid = self.virtual_fs.default_uid();
        let gid = self.virtual_fs.default_gid();

        if (create_options & FILE_DIRECTORY_FILE) != 0 {
            let attr = self
                .runtime
                .block_on(self.virtual_fs.mkdir(parent_ino, &leaf, 0o755, uid, gid))
                .map_err(errno_to_fsp)?;
            self.record_dir_entry(parent_ino, &leaf);
            fill_file_info(file_info.as_mut(), &attr, self.read_only);
            Ok(WinFspFileContext {
                ino: attr.ino,
                parent_ino: AtomicU64::new(parent_ino),
                is_dir: true,
                is_symlink: false,
                fh: RwLock::new(None),
                components: RwLock::new(comps),
                dir_buffer: DirBuffer::new(),
            })
        } else {
            let (attr, fh) = self
                .runtime
                .block_on(self.virtual_fs.create(parent_ino, &leaf, 0o644, uid, gid, None))
                .map_err(errno_to_fsp)?;
            self.record_dir_entry(parent_ino, &leaf);
            fill_file_info(file_info.as_mut(), &attr, self.read_only);
            Ok(WinFspFileContext {
                ino: attr.ino,
                parent_ino: AtomicU64::new(parent_ino),
                is_dir: false,
                is_symlink: false,
                fh: RwLock::new(Some(OpenHandle { fh, writable: true })),
                components: RwLock::new(comps),
                dir_buffer: DirBuffer::new(),
            })
        }
    }

    fn overwrite(
        &self,
        context: &Self::FileContext,
        _file_attributes: u32,
        _replace_file_attributes: bool,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        if self.read_only {
            return Err(nt_err(STATUS_MEDIA_WRITE_PROTECTED));
        }
        if context.is_dir {
            return Err(nt_err(STATUS_FILE_IS_A_DIRECTORY));
        }
        // Exclusive write lock ensures no concurrent read/write is using the old handle.
        let mut guard = context.fh.write().expect("fh rwlock poisoned");
        if let Some(old) = guard.take() {
            let _ = self.runtime.block_on(self.virtual_fs.release(old.fh));
        }
        let fh = self
            .runtime
            .block_on(self.virtual_fs.open(context.ino, true, true, None))
            .map_err(errno_to_fsp)?;
        *guard = Some(OpenHandle { fh, writable: true });
        drop(guard);

        let attr = self.virtual_fs.getattr(context.ino).map_err(errno_to_fsp)?;
        fill_file_info(file_info, &attr, self.read_only);
        Ok(())
    }

    fn get_file_info(&self, context: &Self::FileContext, file_info: &mut FileInfo) -> FspResult<()> {
        let attr = self.virtual_fs.getattr(context.ino).map_err(errno_to_fsp)?;
        fill_file_info(file_info, &attr, self.read_only);
        Ok(())
    }

    fn read(&self, context: &Self::FileContext, buffer: &mut [u8], offset: u64) -> FspResult<u32> {
        if context.is_dir {
            return Err(nt_err(STATUS_FILE_IS_A_DIRECTORY));
        }
        if buffer.is_empty() {
            return Ok(0);
        }
        let size = buffer.len().min(u32::MAX as usize) as u32;
        self.with_open_handle(context, false, |fh| {
            let (bytes, _eof) = self
                .runtime
                .block_on(self.virtual_fs.read(fh, offset, size))
                .map_err(errno_to_fsp)?;
            if bytes.is_empty() {
                return Err(nt_err(STATUS_END_OF_FILE));
            }
            let n = bytes.len().min(buffer.len());
            buffer[..n].copy_from_slice(&bytes[..n]);
            Ok(n as u32)
        })
    }

    fn write(
        &self,
        context: &Self::FileContext,
        buffer: &[u8],
        offset: u64,
        write_to_eof: bool,
        constrained_io: bool,
        file_info: &mut FileInfo,
    ) -> FspResult<u32> {
        if self.read_only {
            return Err(nt_err(STATUS_MEDIA_WRITE_PROTECTED));
        }
        if context.is_dir {
            return Err(nt_err(STATUS_FILE_IS_A_DIRECTORY));
        }
        self.with_open_handle(context, true, |fh| {
            let _append_guard = if write_to_eof {
                Some(self.append_lock.lock().expect("append_lock poisoned"))
            } else {
                None
            };
            let cur_attr = self.virtual_fs.getattr(context.ino).map_err(errno_to_fsp)?;
            let write_offset = if write_to_eof { cur_attr.size } else { offset };

            let slice = if constrained_io {
                if write_offset >= cur_attr.size {
                    fill_file_info(file_info, &cur_attr, self.read_only);
                    return Ok(0);
                }
                let max_len = (cur_attr.size - write_offset).min(buffer.len() as u64) as usize;
                &buffer[..max_len]
            } else {
                buffer
            };

            let written = self
                .virtual_fs
                .write(context.ino, fh, write_offset, slice)
                .map_err(errno_to_fsp)?;
            let attr = self.virtual_fs.getattr(context.ino).map_err(errno_to_fsp)?;
            fill_file_info(file_info, &attr, self.read_only);
            Ok(written)
        })
    }

    fn flush(&self, context: Option<&Self::FileContext>, file_info: &mut FileInfo) -> FspResult<()> {
        let Some(ctx) = context else {
            return Ok(());
        };
        // On streaming-write mounts (`!advanced_writes`), VirtualFs::flush commits and closes
        // the upload, so a mid-write FlushFileBuffers would truncate the file. Defer commit to
        // `cleanup()` on close unless `advanced_writes` is enabled.
        if self.advanced_writes && !ctx.is_dir {
            let guard = ctx.fh.read().expect("fh rwlock poisoned");
            if let Some(h) = *guard {
                if h.writable {
                    self.runtime
                        .block_on(self.virtual_fs.flush(ctx.ino, h.fh, None))
                        .map_err(errno_to_fsp)?;
                }
            }
        }
        let attr = self.virtual_fs.getattr(ctx.ino).map_err(errno_to_fsp)?;
        fill_file_info(file_info, &attr, self.read_only);
        Ok(())
    }

    fn set_file_size(
        &self,
        context: &Self::FileContext,
        new_size: u64,
        set_allocation_size: bool,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        if self.read_only {
            return Err(nt_err(STATUS_MEDIA_WRITE_PROTECTED));
        }
        if context.is_dir {
            return Err(nt_err(STATUS_FILE_IS_A_DIRECTORY));
        }
        let attr = if set_allocation_size {
            let cur = self.virtual_fs.getattr(context.ino).map_err(errno_to_fsp)?;
            if new_size < cur.size {
                self.runtime
                    .block_on(self.virtual_fs.setattr(context.ino, Some(new_size), None, None, None, None, None))
                    .map_err(errno_to_fsp)?
            } else {
                cur
            }
        } else {
            self.runtime
                .block_on(self.virtual_fs.setattr(context.ino, Some(new_size), None, None, None, None, None))
                .map_err(errno_to_fsp)?
        };
        fill_file_info(file_info, &attr, self.read_only);
        Ok(())
    }

    fn set_basic_info(
        &self,
        context: &Self::FileContext,
        _file_attributes: u32,
        _creation_time: u64,
        last_access_time: u64,
        last_write_time: u64,
        _last_change_time: u64,
        file_info: &mut FileInfo,
    ) -> FspResult<()> {
        if self.read_only {
            return Err(nt_err(STATUS_MEDIA_WRITE_PROTECTED));
        }
        let atime = filetime_to_system_time(last_access_time);
        let mtime = filetime_to_system_time(last_write_time);
        let attr = if atime.is_some() || mtime.is_some() {
            self.runtime
                .block_on(self.virtual_fs.setattr(context.ino, None, None, None, None, atime, mtime))
                .map_err(errno_to_fsp)?
        } else {
            self.virtual_fs.getattr(context.ino).map_err(errno_to_fsp)?
        };
        fill_file_info(file_info, &attr, self.read_only);
        Ok(())
    }

    fn read_directory(
        &self,
        context: &Self::FileContext,
        _pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> FspResult<u32> {
        if !context.is_dir {
            return Err(nt_err(STATUS_NOT_A_DIRECTORY));
        }
        if let Ok(lock) = context.dir_buffer.acquire(marker.is_none(), None) {
            let mut dir_info = DirInfo::<255>::new();

            // Non-root directories include `.` and `..`.
            if context.ino != 1 {
                if let Ok(self_attr) = self.virtual_fs.getattr(context.ino) {
                    dir_info.reset();
                    fill_file_info(dir_info.file_info_mut(), &self_attr, self.read_only);
                    if dir_info.set_name(".").is_ok() {
                        let _ = lock.write(&mut dir_info);
                    }
                }
                let parent_ino = context.parent_ino.load(Ordering::Acquire);
                if let Ok(parent_attr) = self.virtual_fs.getattr(parent_ino) {
                    dir_info.reset();
                    fill_file_info(dir_info.file_info_mut(), &parent_attr, self.read_only);
                    if dir_info.set_name("..").is_ok() {
                        let _ = lock.write(&mut dir_info);
                    }
                }
            }

            let entries = self
                .runtime
                .block_on(self.virtual_fs.readdir(context.ino))
                .map_err(errno_to_fsp)?;
            let parent_comps = self.canonical_components(context.ino);
            for entry in entries {
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                let mut attr = match self.virtual_fs.getattr(entry.ino) {
                    Ok(a) => a,
                    Err(_) => match self.runtime.block_on(self.virtual_fs.lookup(context.ino, &entry.name)) {
                        Ok(a) => a,
                        Err(_) => continue,
                    },
                };
                // Resolve symlinks to their target attributes when possible so Explorer/dir
                // show accurate type and size.
                if attr.kind == InodeKind::Symlink {
                    if let Ok(target) = self.virtual_fs.readlink(attr.ino) {
                        let target_comps = resolve_symlink_components(&parent_comps, &target);
                        if let Ok((_, resolved_attr)) = self.resolve_path(&target_comps) {
                            attr = resolved_attr;
                        }
                    }
                }
                dir_info.reset();
                fill_file_info(dir_info.file_info_mut(), &attr, self.read_only);
                if dir_info.set_name(&entry.name).is_ok() && lock.write(&mut dir_info).is_err() {
                    break;
                }
            }
        }
        Ok(context.dir_buffer.read(marker, buffer))
    }

    fn rename(
        &self,
        context: &Self::FileContext,
        file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_exists: bool,
    ) -> FspResult<()> {
        if self.read_only {
            return Err(nt_err(STATUS_MEDIA_WRITE_PROTECTED));
        }
        let old_comps = split_win_path(file_name);
        let new_comps = split_win_path(new_file_name);
        let (old_parent, old_name_raw) = self.resolve_parent(&old_comps)?;
        let (old_name, old_attr) = self.lookup_component(old_parent, &old_name_raw).map_err(errno_to_fsp)?;
        let (new_parent, new_name) = self.resolve_parent(&new_comps)?;

        let mut same_entry_case_rename = false;
        let mut old_case_variant_to_remove: Option<String> = None;
        if let Ok((existing_name, target_attr)) = self.lookup_component(new_parent, &new_name) {
            // Compare against `old_attr.ino` (the entry's own inode, including symlinks)
            // rather than `context.ino` (which may be a symlink target's inode).
            if target_attr.ino == old_attr.ino && old_parent == new_parent {
                same_entry_case_rename = true;
            } else {
                if target_attr.kind == InodeKind::Directory {
                    return Err(nt_err(STATUS_ACCESS_DENIED));
                }
                if !replace_if_exists {
                    return Err(nt_err(STATUS_OBJECT_NAME_COLLISION));
                }
                // Defer removing a different-case existing target until AFTER `rename` succeeds
                // so a failed rename never deletes the file it was supposed to replace.
                if existing_name != new_name {
                    old_case_variant_to_remove = Some(existing_name);
                }
            }
        }

        self.runtime
            .block_on(self.virtual_fs.rename(
                old_parent,
                &old_name,
                new_parent,
                &new_name,
                !replace_if_exists && !same_entry_case_rename,
            ))
            .map_err(errno_to_fsp)?;

        if let Some(existing_name) = old_case_variant_to_remove {
            if let Err(e) = self.runtime.block_on(self.virtual_fs.unlink(new_parent, &existing_name)) {
                warn!("winfsp rename cleanup of replaced case variant '{}' failed: errno={}", existing_name, e);
            }
        }
        self.remove_dir_entry(old_parent, &old_name);
        self.record_dir_entry(new_parent, &new_name);
        context.parent_ino.store(new_parent, Ordering::Release);
        if let Ok(mut guard) = context.components.write() {
            *guard = new_comps;
        }
        Ok(())
    }

    fn set_delete(
        &self,
        context: &Self::FileContext,
        _file_name: &U16CStr,
        delete_file: bool,
    ) -> FspResult<()> {
        if self.read_only {
            return Err(nt_err(STATUS_MEDIA_WRITE_PROTECTED));
        }
        if context.ino == 1 {
            return Err(nt_err(STATUS_ACCESS_DENIED));
        }
        if delete_file && context.is_dir && !context.is_symlink {
            let entries = self
                .runtime
                .block_on(self.virtual_fs.readdir(context.ino))
                .map_err(errno_to_fsp)?;
            let has_children = entries.iter().any(|e| e.name != "." && e.name != "..");
            if has_children {
                return Err(nt_err(STATUS_DIRECTORY_NOT_EMPTY));
            }
        }
        Ok(())
    }

    fn cleanup(&self, context: &Self::FileContext, file_name: Option<&U16CStr>, flags: u32) {
        // Delete ONLY when WinFsp sets `FspCleanupDelete` (guaranteed to fire only on the
        // final handle when delete-on-close has not been cancelled).
        let deleting = FspCleanupFlags::FspCleanupDelete.is_flagged(flags);

        // Skip flushing when the file is being deleted on close (avoids uploading temp files).
        if !deleting && !context.is_dir {
            let guard = context.fh.read().expect("fh rwlock poisoned");
            if let Some(h) = *guard {
                if h.writable {
                    if let Err(e) = self.runtime.block_on(self.virtual_fs.flush(context.ino, h.fh, None)) {
                        warn!("winfsp cleanup flush failed for ino={}: errno={}", context.ino, e);
                    }
                }
            }
        }

        if deleting {
            let comps = file_name
                .map(split_win_path)
                .unwrap_or_else(|| context.components.read().map(|c| c.clone()).unwrap_or_default());
            if let Ok((parent_ino, leaf_raw)) = self.resolve_parent(&comps) {
                let leaf = self
                    .lookup_component(parent_ino, &leaf_raw)
                    .map(|(actual, _)| actual)
                    .unwrap_or(leaf_raw);
                let res = if context.is_dir && !context.is_symlink {
                    self.runtime.block_on(self.virtual_fs.rmdir(parent_ino, &leaf))
                } else {
                    self.runtime.block_on(self.virtual_fs.unlink(parent_ino, &leaf))
                };
                if let Err(e) = res {
                    warn!("winfsp cleanup delete ino={} failed: errno={}", context.ino, e);
                } else {
                    self.remove_dir_entry(parent_ino, &leaf);
                }
            }
        }
    }

    fn close(&self, context: Self::FileContext) {
        if let Some(h) = context.fh.write().expect("fh rwlock poisoned").take() {
            if let Err(e) = self.runtime.block_on(self.virtual_fs.release(h.fh)) {
                warn!("winfsp close release failed for ino={}: errno={}", context.ino, e);
            }
        }
    }
}

/// Normalize a Windows mount point for WinFsp (e.g. `W:\` -> `W:`).
/// Only `X:` or `X:\` is treated as a drive letter; a bare single-letter folder name like `x`
/// is kept as a relative folder path.
fn normalize_winfsp_mount_point(mount_point: &std::path::Path) -> String {
    let s = mount_point.to_string_lossy();
    let trimmed = s.trim().trim_end_matches(['\\', '/']);
    if trimmed.len() == 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
    {
        trimmed.to_ascii_uppercase()
    } else {
        trimmed.to_string()
    }
}

/// Spawn a lightweight waiter thread on a Windows Named Event so detached processes
/// (without a console) can be signaled to flush dirty writes and unmount cleanly.
fn spawn_named_stop_event_listener(
    event_name: String,
    shutdown_pair: Arc<(Mutex<bool>, Condvar)>,
    vfs_shutdown: Arc<VirtualFs>,
) -> std::result::Result<(HANDLE, std::thread::JoinHandle<()>), Box<dyn std::error::Error>> {
    let wide_name = HSTRING::from(&event_name);
    // Auto-reset event (`bManualReset = false`) + explicit `ResetEvent` so a new mount on the
    // same drive letter never inherits a stale signaled state from a previous stop.
    let handle = unsafe { CreateEventW(None, false, false, &wide_name) }?;
    unsafe {
        let _ = ResetEvent(handle);
    }
    let raw_handle = handle.0 as usize;
    let join_handle = std::thread::spawn(move || {
        let h = HANDLE(raw_handle as *mut c_void);
        unsafe {
            let _ = WaitForSingleObject(h, INFINITE);
        }
        vfs_shutdown.signal_shutting_down();
        let (lock, cvar) = &*shutdown_pair;
        if let Ok(mut done) = lock.lock() {
            *done = true;
            cvar.notify_all();
        }
    });
    Ok((handle, join_handle))
}

struct ConsoleShutdownState {
    shutdown_pair: Arc<(Mutex<bool>, Condvar)>,
    shutdown_done_pair: Arc<(Mutex<bool>, Condvar)>,
    vfs_shutdown: Arc<VirtualFs>,
}

static CONSOLE_SHUTDOWN: OnceLock<Mutex<Option<ConsoleShutdownState>>> = OnceLock::new();

/// Direct Win32 `SetConsoleCtrlHandler` callback that blocks inline until the main thread
/// finishes unmounting and flushing pending writes (up to 15 s), so console close, logoff,
/// and system shutdown do not terminate the process mid-flush.
unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> BOOL {
    let state = CONSOLE_SHUTDOWN
        .get()
        .and_then(|m| m.lock().ok())
        .and_then(|g| g.as_ref().map(|s| (s.shutdown_pair.clone(), s.shutdown_done_pair.clone(), s.vfs_shutdown.clone())));
    if let Some((shutdown_pair, shutdown_done_pair, vfs_shutdown)) = state {
        vfs_shutdown.signal_shutting_down();
        if let Ok(mut stop) = shutdown_pair.0.lock() {
            *stop = true;
            shutdown_pair.1.notify_all();
        }
        if let Ok(mut finished) = shutdown_done_pair.0.lock() {
            let deadline = std::time::Instant::now() + Duration::from_secs(15);
            while !*finished {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match shutdown_done_pair.1.wait_timeout(finished, remaining) {
                    Ok((guard, timeout_res)) => {
                        finished = guard;
                        if timeout_res.timed_out() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }
    BOOL(1)
}

/// Mount a [`VirtualFs`] on Windows using WinFsp and block until Ctrl+C or stop event.
pub fn mount_winfsp(
    setup: &MountSetup,
    daemon_guard: Option<&mut DaemonGuard>,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let _init = winfsp::winfsp_init_or_die();

    let mount_str = normalize_winfsp_mount_point(&setup.mount_point);
    let volume_label = std::env::var("HF_MOUNT_VOLUME_LABEL")
        .or_else(|_| std::env::var("ACCLI_VOLUME_LABEL"))
        .unwrap_or_else(|_| FS_NAME.to_string());

    let shutdown_pair = Arc::new((Mutex::new(false), Condvar::new()));
    let shutdown_done_pair = Arc::new((Mutex::new(false), Condvar::new()));
    let slot = CONSOLE_SHUTDOWN.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = Some(ConsoleShutdownState {
            shutdown_pair: shutdown_pair.clone(),
            shutdown_done_pair: shutdown_done_pair.clone(),
            vfs_shutdown: setup.virtual_fs.clone(),
        });
    }
    unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), true) }
        .map_err(|e| format!("Failed to install Windows console control handler: {e}"))?;

    let mut volume_params = VolumeParams::new();
    volume_params
        .sector_size(SECTOR_SIZE as u16)
        .sectors_per_allocation_unit(1)
        .max_component_length(255)
        .case_sensitive_search(false)
        .case_preserved_names(true)
        .unicode_on_disk(true)
        .persistent_acls(false)
        .post_cleanup_when_modified_only(false)
        .file_info_timeout(setup.metadata_ttl_ms.min(u32::MAX as u64) as u32)
        .filesystem_name(FS_NAME);

    let adapter = WinFspAdapter::new(
        setup.runtime.clone(),
        setup.virtual_fs.clone(),
        setup.read_only,
        setup.advanced_writes,
        setup.metadata_ttl,
        volume_label,
    );

    let cleanup_console_handler = || {
        unsafe {
            let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), false);
        }
        if let Some(slot) = CONSOLE_SHUTDOWN.get()
            && let Ok(mut guard) = slot.lock()
        {
            *guard = None;
        }
    };

    let mut host: FileSystemHost<WinFspAdapter, FineGuard> = match FileSystemHost::new(volume_params, adapter) {
        Ok(h) => h,
        Err(e) => {
            cleanup_console_handler();
            setup.virtual_fs.shutdown();
            return Err(e.into());
        }
    };
    if let Err(e) = host.mount(&mount_str) {
        cleanup_console_handler();
        setup.virtual_fs.shutdown();
        return Err(e.into());
    }
    if let Err(e) = host.start() {
        host.unmount();
        cleanup_console_handler();
        setup.virtual_fs.shutdown();
        return Err(e.into());
    }

    // Create & reset the Named Stop Event AFTER host.start() succeeds (so callers can use it
    // as a readiness signal) and BEFORE notify_ready() (so an immediate stop is never lost).
    // If creating the event fails, tear down the running filesystem cleanly before returning.
    let stop_event_name = std::env::var("HF_MOUNT_STOP_EVENT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| stop_event_name_for_mount(&mount_str));
    let (stop_event_handle, stop_listener_thread) = match spawn_named_stop_event_listener(
        stop_event_name.clone(),
        shutdown_pair.clone(),
        setup.virtual_fs.clone(),
    ) {
        Ok(pair) => pair,
        Err(e) => {
            host.unmount();
            host.stop();
            cleanup_console_handler();
            setup.virtual_fs.shutdown();
            return Err(e);
        }
    };

    info!(
        "WinFsp filesystem mounted at {} (read_only={}, stop_event={})",
        mount_str, setup.read_only, stop_event_name
    );
    if let Some(guard) = daemon_guard {
        guard.notify_ready();
    }

    let (lock, cvar) = &*shutdown_pair;
    let mut done = lock.lock().expect("shutdown mutex poisoned");
    while !*done {
        done = cvar.wait(done).expect("shutdown condvar poisoned");
    }

    info!("Unmounting WinFsp filesystem at {}...", mount_str);
    host.unmount();
    host.stop();
    setup.virtual_fs.shutdown();
    if let Ok(mut finished) = shutdown_done_pair.0.lock() {
        *finished = true;
        shutdown_done_pair.1.notify_all();
    }
    cleanup_console_handler();
    // Wake the stop-event listener thread (in case shutdown came from Ctrl+C), join it,
    // and only then close the Win32 event handle.
    unsafe {
        let _ = SetEvent(stop_event_handle);
    }
    let _ = stop_listener_thread.join();
    unsafe {
        let _ = CloseHandle(stop_event_handle);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn filetime_roundtrip_and_sentinels() {
        let ts = UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_700);
        let ft = system_time_to_filetime(ts);
        assert_eq!(filetime_to_system_time(ft), Some(ts));
        assert_eq!(filetime_to_system_time(0), None);
        assert_eq!(filetime_to_system_time(u64::MAX), None);
        assert_eq!(filetime_to_system_time(u64::MAX - 1), None);
        assert_eq!(filetime_to_system_time(WINDOWS_TICK_EPOCH_DIFF - 1), None);
    }

    #[test]
    fn normalize_mount_point_formats_drive_letters_and_paths() {
        assert_eq!(normalize_winfsp_mount_point(Path::new("x")), "x");
        assert_eq!(normalize_winfsp_mount_point(Path::new("w:")), "W:");
        assert_eq!(normalize_winfsp_mount_point(Path::new(r"w:\")), "W:");
        assert_eq!(normalize_winfsp_mount_point(Path::new(r"C:\mnt\acc\")), r"C:\mnt\acc");
    }

    #[test]
    fn resolve_symlink_components_handles_relative_and_absolute_targets() {
        let base = vec!["a".to_string(), "b".to_string()];
        assert_eq!(resolve_symlink_components(&base, "../c/file.txt"), vec!["a", "c", "file.txt"]);
        assert_eq!(resolve_symlink_components(&base, "/root/file.txt"), vec!["root", "file.txt"]);
        assert_eq!(resolve_symlink_components(&base, "./same.txt"), vec!["a", "b", "same.txt"]);
    }

    #[test]
    fn stop_event_name_is_deterministic_for_drives_and_slashes() {
        assert_eq!(stop_event_name_for_mount("W:"), "Local\\hf_mount_winfsp_W_stop");
        assert_eq!(stop_event_name_for_mount("w:\\"), "Local\\hf_mount_winfsp_W_stop");
        assert_eq!(
            stop_event_name_for_mount("C:/mnt/acc/"),
            stop_event_name_for_mount(r"C:\mnt\acc")
        );
    }

    #[test]
    fn align_alloc_size_rounds_up_to_sector_size() {
        assert_eq!(align_alloc_size(0), 0);
        assert_eq!(align_alloc_size(1), SECTOR_SIZE);
        assert_eq!(align_alloc_size(SECTOR_SIZE), SECTOR_SIZE);
        assert_eq!(align_alloc_size(SECTOR_SIZE + 1), SECTOR_SIZE * 2);
    }

    #[test]
    fn errno_maps_to_expected_ntstatus() {
        assert_eq!(errno_to_ntstatus(libc::ENOENT), STATUS_OBJECT_NAME_NOT_FOUND);
        assert_eq!(errno_to_ntstatus(libc::EEXIST), STATUS_OBJECT_NAME_COLLISION);
        assert_eq!(errno_to_ntstatus(libc::ENOTEMPTY), STATUS_DIRECTORY_NOT_EMPTY);
        assert_eq!(errno_to_ntstatus(libc::EROFS), STATUS_MEDIA_WRITE_PROTECTED);
        assert_eq!(errno_to_ntstatus(libc::EISDIR), STATUS_FILE_IS_A_DIRECTORY);
        assert_eq!(errno_to_ntstatus(libc::ENOTDIR), STATUS_NOT_A_DIRECTORY);
    }
}
