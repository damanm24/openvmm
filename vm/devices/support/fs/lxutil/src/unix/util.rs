// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::SetAttributes;
use crate::SetTime;
use std::ffi;
use std::mem;
use std::os::unix::prelude::*;
use std::path::Path;
use std::path::PathBuf;
use std::ptr;

const SYS_FCHMODAT2: libc::c_long = cfg_select! {
    // libc does not yet expose the generic Linux syscall number on AArch64.
    // xtask-fmt allow-target-arch sys-crate
    target_arch = "aarch64" => 452,
    _ => libc::SYS_fchmodat2,
};

// Wrapper around a C DIR* used for Unix file enumeration.
pub struct DirectoryEnumerator {
    dir: ptr::NonNull<libc::DIR>,
}

unsafe impl Send for DirectoryEnumerator {}
unsafe impl Sync for DirectoryEnumerator {}

impl DirectoryEnumerator {
    // Create a new enumerator by taking ownership of a file descriptor.
    pub fn new(fd: impl Into<OwnedFd>) -> lx::Result<Self> {
        let fd = fd.into();
        // SAFETY: fd is a valid, owned descriptor. fdopendir takes ownership only on success; on failure the
        // OwnedFd is dropped here and closes it, so a non-directory fd (ENOTDIR) does not leak.
        let dir = check_lx_ptr(unsafe { libc::fdopendir(fd.as_raw_fd()) })?;
        // fdopendir succeeded and now owns the descriptor; closedir in Drop will close it.
        let _ = fd.into_raw_fd();
        Ok(Self { dir })
    }

    // Seek to a specific offset.
    pub fn seek(&mut self, offset: lx::off_t) {
        // BUGBUG: offset can not be an arbitrary number, it must be a value returned from previous filesystem calls.
        unsafe {
            if offset == 0 {
                libc::rewinddir(self.dir.as_mut());
            } else {
                libc::seekdir(self.dir.as_mut(), offset);
            }
        }
    }
}

impl AsFd for DirectoryEnumerator {
    fn as_fd(&self) -> BorrowedFd<'_> {
        // SAFETY: Safe because we are returning a borrowed fd, the DIR structure still owns it.
        unsafe { BorrowedFd::borrow_raw(libc::dirfd(self.dir.as_ptr())) }
    }
}

impl Iterator for DirectoryEnumerator {
    type Item = lx::Result<lx::DirEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        // SAFETY: Following the contract for readdir (setting errno to 0 before calling, validating return value).
        // We are only looking for our set errno value within this function, so thread-safety is not a concern.
        let entry = unsafe {
            // Errno must be reset so the end of enumeration can be detected.
            set_errno(0);
            let entry = libc::readdir(self.dir.as_mut());
            if entry.is_null() {
                // If errno is still zero, it's not an error but the end of the directory.
                let errno = lx::Error::last_os_error();
                if errno.value() == 0 {
                    return None;
                } else {
                    return Some(Err(errno));
                }
            }
            *entry
        };

        // Find the NULL terminator and convert into an LxString.
        let index = entry.d_name.iter().position(|c| *c == 0);
        let name = if let Some(index) = index {
            lx::LxString::from_vec(entry.d_name[..index].iter().map(|c| *c as _).collect())
        } else {
            // The name must have a NULL terminator.
            return Some(Err(lx::Error::EIO));
        };

        Some(Ok(lx::DirEntry {
            name,
            inode_nr: entry.d_ino,
            offset: entry.d_off,
            file_type: entry.d_type,
        }))
    }
}

impl Drop for DirectoryEnumerator {
    fn drop(&mut self) {
        // SAFETY: Calling C API as documented, with no special requirements.
        unsafe {
            libc::closedir(self.dir.as_mut());
        }
    }
}

// Helper to create a CString from a Path.
pub fn path_to_cstr(path: &Path) -> lx::Result<ffi::CString> {
    create_cstr(path.as_os_str().as_bytes())
}

// Helper to create a CString from a utf-8 vector and return an lx::Result if it fails.
pub fn create_cstr(value: impl Into<Vec<u8>>) -> lx::Result<ffi::CString> {
    ffi::CString::new(value).map_err(|_| lx::Error::EINVAL)
}

// Return an lx::Result if a libc return value is negative. Otherwise, return the value.
pub fn check_lx_errno<T: PartialOrd<T> + Default>(result: T) -> lx::Result<T> {
    if result < Default::default() {
        Err(lx::Error::last_os_error())
    } else {
        Ok(result)
    }
}

// Checks if a pointer returned from a libc function is NULL, and returns an lx::Result if it is.
pub fn check_lx_ptr<T>(result: *mut T) -> lx::Result<ptr::NonNull<T>> {
    ptr::NonNull::new(result).ok_or_else(lx::Error::last_os_error)
}

/// Change the value of errno.
/// # Safety
///
/// Errno is thread-local, the caller must be sure they are not attempting to observe their set value on a different thread.
pub unsafe fn set_errno(error: i32) {
    // SAFETY: Calling C API as documented, with no special requirements.
    unsafe {
        *libc::__errno_location() = error;
    }
}

pub fn stat_fs(file: &std::fs::File) -> lx::Result<lx::StatFs> {
    // SAFETY: Calling C API as documented, with no special requirements.
    let stat_fs = unsafe {
        let mut stat_fs = mem::zeroed();
        check_lx_errno(libc::fstatfs(file.as_raw_fd(), &mut stat_fs))?;
        stat_fs
    };

    // SAFETY: lx::StatFs is identical to libc's version, and padding bytes are not exposed, so just transmute it.
    // N.B. This call won't compile if the two aren't the same size.
    Ok(unsafe { mem::transmute::<libc::statfs, lx::StatFs>(stat_fs) })
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

// An empty path denotes the already captured volume root.
pub fn openat(
    dirfd: &std::fs::File,
    path: &Path,
    flags: i32,
    options: Option<crate::LxCreateOptions>,
) -> lx::Result<std::fs::File> {
    crate::path::validate_relative_path(path)?;
    let path = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    let path = path_to_cstr(path)?;
    let creating = flags & libc::O_CREAT != 0 || flags & libc::O_TMPFILE == libc::O_TMPFILE;
    // O_PATH opens reject data-open flags.
    let flags = if flags & libc::O_PATH == 0 {
        // Avoid waiting for a peer if the final component is a FIFO.
        // TODO: Retain O_PATH handles at lookup to reject special files before data opens.
        flags | libc::O_NOCTTY | libc::O_NONBLOCK
    } else {
        flags
    };
    let how = OpenHow {
        flags: (flags | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u32 as u64,
        mode: if creating {
            u64::from(options.unwrap_or_default().mode & 0o7777)
        } else {
            0
        },
        // RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH.
        resolve: 0x04 | 0x08,
    };

    // SAFETY: The pathname and open_how buffer remain valid throughout the syscall.
    unsafe {
        let fd = check_lx_errno(libc::syscall(
            libc::SYS_openat2,
            dirfd.as_raw_fd(),
            path.as_ptr(),
            &how,
            size_of::<OpenHow>(),
        ))? as libc::c_int;
        Ok(std::fs::File::from_raw_fd(fd))
    }
}

pub struct Parent<'a> {
    root: &'a std::fs::File,
    directory: Option<std::fs::File>,
    pub name: &'a Path,
}

impl<'a> Parent<'a> {
    pub fn new(root: &'a std::fs::File, path: &'a Path) -> lx::Result<Self> {
        crate::path::validate_relative_path(path)?;
        let parent = path.parent().unwrap_or(Path::new(""));
        let name = path.file_name().map(Path::new).unwrap_or(Path::new(""));
        let directory = if parent.as_os_str().is_empty() {
            None
        } else {
            Some(openat(
                root,
                parent,
                libc::O_PATH | libc::O_DIRECTORY,
                None,
            )?)
        };
        Ok(Self {
            root,
            directory,
            name,
        })
    }

    pub fn directory(&self) -> &std::fs::File {
        self.directory.as_ref().unwrap_or(self.root)
    }

    pub fn proc_path(&self) -> lx::Result<ffi::CString> {
        let name = if self.name.as_os_str().is_empty() {
            Path::new(".")
        } else {
            self.name
        };
        path_to_cstr(&get_proc_fd_path(self.directory()).join(name))
    }
}

// Get the path to a file descriptor in /proc/self/fd.
pub fn get_proc_fd_path(fd: &std::fs::File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

const MAX_HANDLE_SZ: usize = 128;

#[repr(C)]
struct FileHandleBuf {
    handle_bytes: u32,
    handle_type: i32,
    f_handle: [u8; MAX_HANDLE_SZ],
}

/// Calls `name_to_handle_at(fd, "", ..., AT_EMPTY_PATH)` to capture an
/// exportable kernel file handle for `fd`.
pub fn name_to_handle_at(fd: &std::fs::File) -> lx::Result<(i32, Vec<u8>)> {
    let mut buf = FileHandleBuf {
        handle_bytes: MAX_HANDLE_SZ as u32,
        handle_type: 0,
        f_handle: [0u8; MAX_HANDLE_SZ],
    };
    let mut mount_id: libc::c_int = 0;
    let empty = c"";
    // SAFETY: `buf`, `mount_id`, and `empty` are valid for the duration of the syscall.
    unsafe {
        check_lx_errno(libc::syscall(
            libc::SYS_name_to_handle_at,
            fd.as_raw_fd(),
            empty.as_ptr(),
            &mut buf,
            &mut mount_id,
            libc::AT_EMPTY_PATH,
        ))?;
    }
    let len = (buf.handle_bytes as usize).min(MAX_HANDLE_SZ);
    Ok((buf.handle_type, buf.f_handle[..len].to_vec()))
}

/// Reopens a kernel file handle via `open_by_handle_at` as an `O_PATH` fd.
pub fn open_by_handle_at(
    mount_fd: &std::fs::File,
    handle_type: i32,
    bytes: &[u8],
) -> lx::Result<std::fs::File> {
    if bytes.len() > MAX_HANDLE_SZ {
        return Err(lx::Error::EINVAL);
    }
    let mut buf = FileHandleBuf {
        handle_bytes: bytes.len() as u32,
        handle_type,
        f_handle: [0u8; MAX_HANDLE_SZ],
    };
    buf.f_handle[..bytes.len()].copy_from_slice(bytes);
    // SAFETY: `buf` is valid for the duration of the syscall and the returned fd is owned.
    unsafe {
        let fd = check_lx_errno(libc::syscall(
            libc::SYS_open_by_handle_at,
            mount_fd.as_raw_fd(),
            &buf,
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        ))? as libc::c_int;
        Ok(std::fs::File::from_raw_fd(fd))
    }
}

/// Computes a conservative per-volume cap on retained `O_PATH` inode fds from
/// `RLIMIT_NOFILE`, raising the soft limit best-effort up to `rlim_max`
/// (matching `virtiofsd`/`cloud-hypervisor`) while leaving headroom for VMM
/// sockets, eventfds, and open files (mitigating CVE-2020-10717 FD exhaustion).
pub fn max_inode_fds_from_rlimit() -> usize {
    const MAX_CAP: usize = 65_536;
    const RESERVED_HEADROOM: usize = 256;
    const TARGET_SOFT: libc::rlim_t = (MAX_CAP + RESERVED_HEADROOM) as libc::rlim_t;
    // SAFETY: `rlim` is a valid out-parameter for `getrlimit`/`setrlimit`.
    let soft = unsafe {
        let mut rlim: libc::rlimit = mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) == 0 {
            if rlim.rlim_cur < TARGET_SOFT && rlim.rlim_cur < rlim.rlim_max {
                let raised = libc::rlimit {
                    rlim_cur: TARGET_SOFT.min(rlim.rlim_max),
                    rlim_max: rlim.rlim_max,
                };
                if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                    rlim.rlim_cur = raised.rlim_cur;
                }
            }
            rlim.rlim_cur as usize
        } else {
            1024
        }
    };
    let headroom = RESERVED_HEADROOM.min(soft / 4);
    soft.saturating_sub(headroom).clamp(16, MAX_CAP)
}

/// Reopens an `O_PATH` file descriptor as a regular data/directory fd via
/// `/proc/self/fd/<fd>`. Callers must reject symlinks (`ELOOP`) before calling.
pub fn reopen_opath_no_symlink(fd: &std::fs::File, flags: i32) -> lx::Result<std::fs::File> {
    let path = path_to_cstr(&get_proc_fd_path(fd))?;
    let flags = (flags & !(libc::O_CREAT | libc::O_EXCL))
        | libc::O_CLOEXEC
        | libc::O_NOCTTY
        | libc::O_NONBLOCK;
    // SAFETY: `path` is a valid NUL-terminated string and the returned fd is owned.
    unsafe {
        let new_fd = check_lx_errno(libc::open(path.as_ptr(), flags))?;
        Ok(std::fs::File::from_raw_fd(new_fd))
    }
}

/// Reopens an `O_PATH` file descriptor as a regular data/directory fd via
/// `/proc/self/fd/<fd>`. Rejects symlinks with `ELOOP` to match `O_NOFOLLOW`.
pub fn reopen_opath(fd: &std::fs::File, flags: i32) -> lx::Result<std::fs::File> {
    let stat = stat_at(fd, Path::new(""))?;
    if lx::s_islnk(stat.mode.into()) {
        return Err(lx::Error::ELOOP);
    }
    reopen_opath_no_symlink(fd, flags)
}

/// Applies `SetAttributes` to an `O_PATH` file descriptor without walking paths.
pub fn set_attr_opath(fd: &std::fs::File, attr: &SetAttributes) -> lx::Result<()> {
    let stat = stat_at(fd, Path::new(""))?;
    let is_symlink = lx::s_islnk(stat.mode.into());
    let mut need_ctime_update = !attr.ctime.is_omit();

    if let Some(size) = attr.size {
        if is_symlink {
            return Err(lx::Error::ELOOP);
        }
        let file = reopen_opath(fd, libc::O_WRONLY)?;
        // SAFETY: `file` is a valid writable fd.
        unsafe {
            check_lx_errno(libc::ftruncate(file.as_raw_fd(), size))?;
        }
        need_ctime_update = false;
    }

    if let Some(mode) = attr.mode {
        if is_symlink {
            return Err(lx::Error::ENOTSUP);
        }
        let proc_path = path_to_cstr(&get_proc_fd_path(fd))?;
        // SAFETY: `proc_path` refers to the pinned non-symlink object.
        unsafe {
            check_lx_errno(libc::chmod(proc_path.as_ptr(), mode))?;
        }
        need_ctime_update = false;
    }

    if attr.uid.is_some() || attr.gid.is_some() {
        let uid = attr.uid.unwrap_or(lx::UID_INVALID);
        let gid = attr.gid.unwrap_or(lx::GID_INVALID);
        let empty = c"";
        // SAFETY: `fchownat` with `AT_EMPTY_PATH` works directly on `O_PATH` fds.
        unsafe {
            check_lx_errno(libc::fchownat(
                fd.as_raw_fd(),
                empty.as_ptr(),
                uid,
                gid,
                libc::AT_EMPTY_PATH,
            ))?;
        }
        need_ctime_update = false;
    }

    if !attr.atime.is_omit() || !attr.mtime.is_omit() {
        if is_symlink {
            return Err(lx::Error::ENOTSUP);
        }
        let times = [
            set_time_to_timespec(&attr.atime),
            set_time_to_timespec(&attr.mtime),
        ];
        let proc_path = path_to_cstr(&get_proc_fd_path(fd))?;
        // SAFETY: `proc_path` refers to the pinned non-symlink object.
        unsafe {
            check_lx_errno(libc::utimensat(
                libc::AT_FDCWD,
                proc_path.as_ptr(),
                times.as_ptr(),
                0,
            ))?;
        }
        need_ctime_update = false;
    }

    if need_ctime_update {
        let empty = c"";
        // SAFETY: `fchownat` with `AT_EMPTY_PATH` works directly on `O_PATH` fds.
        unsafe {
            check_lx_errno(libc::fchownat(
                fd.as_raw_fd(),
                empty.as_ptr(),
                lx::UID_INVALID,
                lx::GID_INVALID,
                libc::AT_EMPTY_PATH,
            ))?;
        }
    }

    Ok(())
}

pub fn stat_at(fd: &std::fs::File, path: &Path) -> lx::Result<lx::StatEx> {
    let path = path_to_cstr(path)?;
    // SAFETY: The output buffer has the Linux statx layout and remains valid throughout the call.
    unsafe {
        let mut stat: lx::StatEx = mem::zeroed();
        check_lx_errno(libc::syscall(
            libc::SYS_statx,
            fd.as_raw_fd(),
            path.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_EMPTY_PATH,
            0x000007ff | 0x00000800, // STATX_BASIC_STATS | STATX_BTIME.
            &mut stat,
        ))?;
        Ok(stat)
    }
}

fn chmod_at(fd: &std::fs::File, path: &Path, mode: lx::mode_t) -> lx::Result<()> {
    let cpath = path_to_cstr(path)?;
    // SAFETY: Calling the no-follow chmod syscall with a valid pathname.
    let result = unsafe {
        libc::syscall(
            SYS_FCHMODAT2,
            fd.as_raw_fd(),
            cpath.as_ptr(),
            mode,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result < 0 && lx::Error::last_os_error() == lx::Error::ENOSYS {
        return chmod_at_fallback(fd, path, mode);
    }
    check_lx_errno(result)?;
    Ok(())
}

fn chmod_at_fallback(fd: &std::fs::File, path: &Path, mode: lx::mode_t) -> lx::Result<()> {
    let file = openat(fd, path, libc::O_PATH, None)?;
    if lx::s_islnk(stat_at(&file, Path::new(""))?.mode.into()) {
        return Err(lx::Error::ENOTSUP);
    }
    // Follow only the trusted procfs link to the pinned, non-symlink object.
    let path = path_to_cstr(&get_proc_fd_path(&file))?;
    // SAFETY: The descriptor and pathname remain valid until chmod completes.
    unsafe { check_lx_errno(libc::chmod(path.as_ptr(), mode))? };
    Ok(())
}

/// Apply attributes either to the fd, or to a subpath of the fd.
///
/// Linux will remove the set-user-ID and set-group-ID bits as appropriate, so unlike the Windows
/// version this doesn't need to be done explicitly.
pub fn set_attr(fd: &std::fs::File, path: Option<&Path>, attr: &SetAttributes) -> lx::Result<()> {
    unsafe {
        // Ctime is updated by most of the operations below, so don't explicitly
        // update it if not needed.
        let mut need_ctime_update = !attr.ctime.is_omit();

        if let Some(size) = attr.size {
            if let Some(path) = path {
                // We must open the file since truncate always follows symlinks.
                let file = openat(fd, path, libc::O_WRONLY | libc::O_NOFOLLOW, None)?;
                check_lx_errno(libc::ftruncate(file.as_raw_fd(), size))?;
            } else {
                check_lx_errno(libc::ftruncate(fd.as_raw_fd(), size))?;
            }

            need_ctime_update = false;
        }

        let cpath = if let Some(path) = path {
            path_to_cstr(path)?
        } else {
            ffi::CString::default()
        };

        if let Some(mode) = attr.mode {
            if let Some(path) = path {
                chmod_at(fd, path, mode)?;
            } else {
                check_lx_errno(libc::fchmod(fd.as_raw_fd(), mode))?;
            }

            need_ctime_update = false;
        }

        if attr.uid.is_some() || attr.gid.is_some() {
            let uid = attr.uid.unwrap_or(lx::UID_INVALID);
            let gid = attr.gid.unwrap_or(lx::GID_INVALID);
            if path.is_none() {
                check_lx_errno(libc::fchown(fd.as_raw_fd(), uid, gid))?;
            } else {
                check_lx_errno(libc::fchownat(
                    fd.as_raw_fd(),
                    cpath.as_ptr(),
                    uid,
                    gid,
                    libc::AT_SYMLINK_NOFOLLOW,
                ))?;
            }

            need_ctime_update = false;
        }

        if !attr.atime.is_omit() || !attr.mtime.is_omit() {
            let times = [
                set_time_to_timespec(&attr.atime),
                set_time_to_timespec(&attr.mtime),
            ];

            if path.is_none() {
                check_lx_errno(libc::futimens(fd.as_raw_fd(), times.as_ptr()))?;
            } else {
                check_lx_errno(libc::utimensat(
                    fd.as_raw_fd(),
                    cpath.as_ptr(),
                    times.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                ))?;
            }

            need_ctime_update = false;
        }

        // If a ctime update was requested and didn't already happen, perform a no-op operation that
        // has a ctime update as a side-effect.
        // N.B. There is no way to explicitly set ctime, so any SetTime::Some also sets the value to
        //      the current time.
        if need_ctime_update {
            if path.is_none() {
                check_lx_errno(libc::fchown(
                    fd.as_raw_fd(),
                    lx::UID_INVALID,
                    lx::GID_INVALID,
                ))?;
            } else {
                check_lx_errno(libc::fchownat(
                    fd.as_raw_fd(),
                    cpath.as_ptr(),
                    lx::UID_INVALID,
                    lx::GID_INVALID,
                    libc::AT_SYMLINK_NOFOLLOW,
                ))?;
            }
        }

        Ok(())
    }
}

/// Create a timespec with either omit, now or a value.
fn set_time_to_timespec(time: &SetTime) -> libc::timespec {
    match time {
        SetTime::Omit => libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        SetTime::Set(duration) => libc::timespec {
            tv_sec: duration.as_secs() as _,
            tv_nsec: duration.subsec_nanos() as _,
        },
        SetTime::Now => libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_NOW,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use test_with_tracing::test;

    #[test]
    fn chmod_fallback_preserves_no_follow_and_needs_no_read_access() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("file");
        std::fs::write(&file, b"unchanged").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o0)).unwrap();
        std::os::unix::fs::symlink("file", root.path().join("link")).unwrap();
        let directory = std::fs::File::open(root.path()).unwrap();
        chmod_at_fallback(&directory, Path::new("file"), 0o640).unwrap();
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(
            chmod_at_fallback(&directory, Path::new("link"), 0o777).unwrap_err(),
            lx::Error::ENOTSUP
        );
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o640
        );
    }

    fn open_fds() -> usize {
        std::fs::read_dir("/proc/self/fd").unwrap().count()
    }

    #[test]
    fn directory_enumerator_on_non_directory_does_not_leak_fd() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("file");
        std::fs::write(&file, b"data").unwrap();
        let before = open_fds();
        for _ in 0..200 {
            let fd = std::fs::File::open(&file).unwrap();
            assert_eq!(
                DirectoryEnumerator::new(fd).err().unwrap(),
                lx::Error::ENOTDIR
            );
        }
        let after = open_fds();
        assert!(
            after < before + 100,
            "200 failed enumerations: {before} -> {after} descriptors open"
        );
    }
}
