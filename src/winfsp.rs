//! Windows user-mode filesystem backend powered by WinFsp.
//!
//! Maps WinFsp's [`FileSystemContext`] callbacks directly onto [`VirtualFs`],
//! avoiding Windows Client for NFS (`NfsClnt`/`NfsRdr`), port 111, Scheduled
//! Tasks, and cross-session drive-mapping hacks.

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tracing::{debug, info, warn};
use windows::Win32::Foundation::{
    NTSTATUS, STATUS_ACCESS_DENIED, STATUS_DIRECTORY_NOT_EMPTY, STATUS_DISK_FULL,
    STATUS_END_OF_FILE, STATUS_FILE_IS_A_DIRECTORY, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_MEDIA_WRITE_PROTECTED,
    STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_PATH_NOT_FOUND, STATUS_UNSUCCESSFUL,
};
use windows::Win32::Storage::FileSystem::{
    FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
    FILE_WRITE_DATA,
};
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

/// Per-open handle state held by WinFsp.
pub struct WinFspFileContext {
    ino: u64,
    parent_ino: u64,
    is_dir: bool,
    /// Lazily opened `VirtualFs` file handle (opened on first read/write or on create).
    fh: Mutex<Option<u64>>,
    writable: AtomicBool,
    delete_on_close: AtomicBool,
    /// Current path components (updated on rename so `cleanup` delete uses the latest name).
    components: RwLock<Vec<String>>,
    dir_buffer: DirBuffer,
}

pub struct WinFspAdapter {
    runtime: tokio::runtime::Handle,
    virtual_fs: Arc<VirtualFs>,
    read_only: bool,
    volume_label: String,
}

impl WinFspAdapter {
    pub fn new(
        runtime: tokio::runtime::Handle,
        virtual_fs: Arc<VirtualFs>,
        read_only: bool,
        volume_label: String,
    ) -> Self {
        Self {
            runtime,
            virtual_fs,
            read_only,
            volume_label,
        }
    }

    /// Resolve a path to `(parent_ino, attr)`. Root `\` returns `(1, root_attr)`.
    fn resolve_path(&self, components: &[String]) -> FspResult<(u64, VirtualFsAttr)> {
        if components.is_empty() {
            let attr = self.virtual_fs.getattr(1).map_err(errno_to_fsp)?;
            return Ok((1, attr));
        }
        let mut parent = 1u64;
        let last_idx = components.len() - 1;
        for (idx, comp) in components.iter().enumerate() {
            match self.runtime.block_on(self.virtual_fs.lookup(parent, comp)) {
                Ok(attr) => {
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

    /// Ensure a `VirtualFs` file handle is open on `ctx`, upgrading to writable if needed.
    fn ensure_open_handle(&self, ctx: &WinFspFileContext, need_write: bool) -> FspResult<u64> {
        if need_write && self.read_only {
            return Err(nt_err(STATUS_MEDIA_WRITE_PROTECTED));
        }
        let mut guard = ctx.fh.lock().expect("fh mutex poisoned");
        if let Some(fh) = *guard {
            if !need_write || ctx.writable.load(Ordering::Acquire) {
                return Ok(fh);
            }
            // Upgrade read-only handle to writable.
            let _ = self.runtime.block_on(self.virtual_fs.release(fh));
            *guard = None;
        }
        let fh = self
            .runtime
            .block_on(self.virtual_fs.open(ctx.ino, need_write, false, None))
            .map_err(errno_to_fsp)?;
        ctx.writable.store(need_write, Ordering::Release);
        *guard = Some(fh);
        Ok(fh)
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
        let (_, attr) = self.resolve_path(&comps)?;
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
        let (parent_ino, attr) = self.resolve_path(&comps)?;
        let is_dir = attr.kind == InodeKind::Directory;

        if (create_options & FILE_DIRECTORY_FILE) != 0 && !is_dir {
            return Err(nt_err(STATUS_NOT_A_DIRECTORY));
        }
        if (create_options & FILE_NON_DIRECTORY_FILE) != 0 && is_dir {
            return Err(nt_err(STATUS_FILE_IS_A_DIRECTORY));
        }

        let wants_write = (granted_access & (FILE_WRITE_DATA.0 | FILE_APPEND_DATA.0)) != 0;
        fill_file_info(file_info.as_mut(), &attr, self.read_only);

        Ok(WinFspFileContext {
            ino: attr.ino,
            parent_ino,
            is_dir,
            fh: Mutex::new(None),
            writable: AtomicBool::new(wants_write && !self.read_only),
            delete_on_close: AtomicBool::new(false),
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
        let uid = self.virtual_fs.default_uid();
        let gid = self.virtual_fs.default_gid();

        if (create_options & FILE_DIRECTORY_FILE) != 0 {
            let attr = self
                .runtime
                .block_on(self.virtual_fs.mkdir(parent_ino, &leaf, 0o755, uid, gid))
                .map_err(errno_to_fsp)?;
            fill_file_info(file_info.as_mut(), &attr, self.read_only);
            Ok(WinFspFileContext {
                ino: attr.ino,
                parent_ino,
                is_dir: true,
                fh: Mutex::new(None),
                writable: AtomicBool::new(false),
                delete_on_close: AtomicBool::new(false),
                components: RwLock::new(comps),
                dir_buffer: DirBuffer::new(),
            })
        } else {
            let (attr, fh) = self
                .runtime
                .block_on(self.virtual_fs.create(parent_ino, &leaf, 0o644, uid, gid, None))
                .map_err(errno_to_fsp)?;
            fill_file_info(file_info.as_mut(), &attr, self.read_only);
            Ok(WinFspFileContext {
                ino: attr.ino,
                parent_ino,
                is_dir: false,
                fh: Mutex::new(Some(fh)),
                writable: AtomicBool::new(true),
                delete_on_close: AtomicBool::new(false),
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
        let mut guard = context.fh.lock().expect("fh mutex poisoned");
        if let Some(old_fh) = guard.take() {
            let _ = self.runtime.block_on(self.virtual_fs.release(old_fh));
        }
        let fh = self
            .runtime
            .block_on(self.virtual_fs.open(context.ino, true, true, None))
            .map_err(errno_to_fsp)?;
        context.writable.store(true, Ordering::Release);
        *guard = Some(fh);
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
        let fh = self.ensure_open_handle(context, false)?;
        let size = buffer.len().min(u32::MAX as usize) as u32;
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
        let fh = self.ensure_open_handle(context, true)?;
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
    }

    fn flush(&self, context: Option<&Self::FileContext>, file_info: &mut FileInfo) -> FspResult<()> {
        let Some(ctx) = context else {
            return Ok(());
        };
        if !ctx.is_dir && ctx.writable.load(Ordering::Acquire) {
            let fh_opt = *ctx.fh.lock().expect("fh mutex poisoned");
            if let Some(fh) = fh_opt {
                self.runtime
                    .block_on(self.virtual_fs.flush(ctx.ino, fh, None))
                    .map_err(errno_to_fsp)?;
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
                if let Ok(parent_attr) = self.virtual_fs.getattr(context.parent_ino) {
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
            for entry in entries {
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                let attr = match self.virtual_fs.getattr(entry.ino) {
                    Ok(a) => a,
                    Err(_) => continue,
                };
                dir_info.reset();
                fill_file_info(dir_info.file_info_mut(), &attr, self.read_only);
                if dir_info.set_name(&entry.name).is_ok() {
                    if lock.write(&mut dir_info).is_err() {
                        break;
                    }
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
        let old_comps = context
            .components
            .read()
            .map(|c| c.clone())
            .unwrap_or_else(|_| split_win_path(file_name));
        let new_comps = split_win_path(new_file_name);
        let (old_parent, old_name) = self.resolve_parent(&old_comps)?;
        let (new_parent, new_name) = self.resolve_parent(&new_comps)?;

        if !replace_if_exists
            && self
                .runtime
                .block_on(self.virtual_fs.lookup(new_parent, &new_name))
                .is_ok()
        {
            return Err(nt_err(STATUS_OBJECT_NAME_COLLISION));
        }

        self.runtime
            .block_on(self.virtual_fs.rename(
                old_parent,
                &old_name,
                new_parent,
                &new_name,
                !replace_if_exists,
            ))
            .map_err(errno_to_fsp)?;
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
        if delete_file && context.is_dir {
            let entries = self
                .runtime
                .block_on(self.virtual_fs.readdir(context.ino))
                .map_err(errno_to_fsp)?;
            let has_children = entries.iter().any(|e| e.name != "." && e.name != "..");
            if has_children {
                return Err(nt_err(STATUS_DIRECTORY_NOT_EMPTY));
            }
        }
        context.delete_on_close.store(delete_file, Ordering::Release);
        Ok(())
    }

    fn cleanup(&self, context: &Self::FileContext, file_name: Option<&U16CStr>, flags: u32) {
        if !context.is_dir && context.writable.load(Ordering::Acquire) {
            let fh_opt = *context.fh.lock().expect("fh mutex poisoned");
            if let Some(fh) = fh_opt {
                if let Err(e) = self.runtime.block_on(self.virtual_fs.flush(context.ino, fh, None)) {
                    warn!("winfsp cleanup flush failed for ino={}: errno={}", context.ino, e);
                }
            }
        }

        if FspCleanupFlags::FspCleanupDelete.is_flagged(flags)
            || context.delete_on_close.load(Ordering::Acquire)
        {
            let comps = file_name
                .map(split_win_path)
                .unwrap_or_else(|| context.components.read().map(|c| c.clone()).unwrap_or_default());
            if let Ok((parent_ino, leaf)) = self.resolve_parent(&comps) {
                let res = if context.is_dir {
                    self.runtime.block_on(self.virtual_fs.rmdir(parent_ino, &leaf))
                } else {
                    self.runtime.block_on(self.virtual_fs.unlink(parent_ino, &leaf))
                };
                if let Err(e) = res {
                    debug!("winfsp cleanup delete ino={} failed: errno={}", context.ino, e);
                }
            }
        }
    }

    fn close(&self, context: Self::FileContext) {
        if let Some(fh) = context.fh.lock().expect("fh mutex poisoned").take() {
            if let Err(e) = self.runtime.block_on(self.virtual_fs.release(fh)) {
                warn!("winfsp close release failed for ino={}: errno={}", context.ino, e);
            }
        }
    }
}

/// Normalize a Windows mount point for WinFsp (e.g. `W:\` -> `W:`).
fn normalize_winfsp_mount_point(mount_point: &std::path::Path) -> String {
    let s = mount_point.to_string_lossy();
    let trimmed = s.trim().trim_end_matches(['\\', '/']);
    if trimmed.len() == 1 && trimmed.as_bytes()[0].is_ascii_alphabetic() {
        format!("{}:", trimmed.to_ascii_uppercase())
    } else if trimmed.len() == 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
    {
        trimmed.to_ascii_uppercase()
    } else {
        trimmed.to_string()
    }
}

/// Mount a [`VirtualFs`] on Windows using WinFsp and block until Ctrl+C / termination.
pub fn mount_winfsp(
    setup: &MountSetup,
    daemon_guard: Option<&mut DaemonGuard>,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let _init = winfsp::winfsp_init_or_die();

    let mount_str = normalize_winfsp_mount_point(&setup.mount_point);
    let volume_label = std::env::var("HF_MOUNT_VOLUME_LABEL")
        .or_else(|_| std::env::var("ACCLI_VOLUME_LABEL"))
        .unwrap_or_else(|_| FS_NAME.to_string());

    let mut volume_params = VolumeParams::new();
    volume_params
        .sector_size(SECTOR_SIZE as u16)
        .sectors_per_allocation_unit(1)
        .max_component_length(255)
        .case_sensitive_search(true)
        .case_preserved_names(true)
        .unicode_on_disk(true)
        .persistent_acls(false)
        .post_cleanup_when_modified_only(true)
        .file_info_timeout(setup.metadata_ttl_ms.min(u32::MAX as u64) as u32)
        .filesystem_name(FS_NAME);

    let adapter = WinFspAdapter::new(
        setup.runtime.clone(),
        setup.virtual_fs.clone(),
        setup.read_only,
        volume_label,
    );

    let mut host: FileSystemHost<WinFspAdapter, FineGuard> = FileSystemHost::new(volume_params, adapter)?;
    host.mount(&mount_str)?;
    host.start()?;

    info!("WinFsp filesystem mounted at {} (read_only={})", mount_str, setup.read_only);
    if let Some(guard) = daemon_guard {
        guard.notify_ready();
    }

    // Wait until Ctrl+C / termination signal.
    let shutdown_pair = Arc::new((Mutex::new(false), Condvar::new()));
    let pair_clone = shutdown_pair.clone();
    let vfs_shutdown = setup.virtual_fs.clone();
    let _ = ctrlc::set_handler(move || {
        vfs_shutdown.signal_shutting_down();
        let (lock, cvar) = &*pair_clone;
        if let Ok(mut done) = lock.lock() {
            *done = true;
            cvar.notify_all();
        }
    });

    let (lock, cvar) = &*shutdown_pair;
    let mut done = lock.lock().expect("shutdown mutex poisoned");
    while !*done {
        done = cvar.wait(done).expect("shutdown condvar poisoned");
    }

    info!("Unmounting WinFsp filesystem at {}...", mount_str);
    host.unmount();
    host.stop();
    setup.virtual_fs.shutdown();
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
        assert_eq!(normalize_winfsp_mount_point(Path::new("w")), "W:");
        assert_eq!(normalize_winfsp_mount_point(Path::new("w:")), "W:");
        assert_eq!(normalize_winfsp_mount_point(Path::new(r"w:\")), "W:");
        assert_eq!(normalize_winfsp_mount_point(Path::new(r"C:\mnt\acc\")), r"C:\mnt\acc");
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
