// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// UNSAFETY: Calling libc file APIs.
#![expect(unsafe_code)]
#![expect(clippy::undocumented_unsafe_blocks)]

pub(crate) mod path;
mod util;

use crate::CaptureIdentityError;
use crate::InodeIdentity;
use crate::RestoreInodeError;
use crate::SetAttributes;
use lx::StatEx;
use std::ffi;
use std::os::unix::prelude::*;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

// Unix implementation of LxVolume.
// See crate::LxVolume for more detailed comments.
pub struct LxVolume {
    root: std::fs::File,
    root_path: PathBuf,
    /// True when both `name_to_handle_at` and `open_by_handle_at` succeed on
    /// this volume (requires `CAP_DAC_READ_SEARCH` + exportable filesystem).
    /// Mirrors `virtiofsd --inode-file-handles=prefer`.
    supports_file_handles: bool,
    /// Active `O_PATH` inode fds held by `LxInode`s on this volume.
    open_inode_fds: Arc<AtomicUsize>,
    /// Conservative per-volume cap on retained `O_PATH` inode fds
    /// (mitigating CVE-2020-10717 FD exhaustion).
    max_inode_fds: usize,
}

impl LxVolume {
    pub fn new(
        root_path: &Path,
        _options: &super::LxVolumeOptions,
    ) -> Result<Self, super::VolumeError> {
        let path = util::path_to_cstr(root_path)?;

        // SAFETY: Calling C API as documented, with no special requirements.
        let root = unsafe {
            // Open a file descriptor to the root to use with "*at" functions.
            let fd = util::check_lx_errno(libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            ))?;

            std::fs::File::from_raw_fd(fd)
        };
        // Check the required syscall and resolution flags before exposing the volume.
        // A missing syscall or a seccomp denial must fail setup, not a later guest request.
        util::openat(&root, Path::new(""), libc::O_PATH | libc::O_DIRECTORY, None)
            .map_err(super::VolumeError::ConstrainedOpen)?;

        let canonical_root = std::fs::read_link(util::get_proc_fd_path(&root))
            .unwrap_or_else(|_| root_path.to_path_buf());
        let supports_file_handles = util::name_to_handle_at(&root)
            .and_then(|(htype, bytes)| util::open_by_handle_at(&root, htype, &bytes))
            .is_ok();

        Ok(Self {
            root,
            root_path: canonical_root,
            supports_file_handles,
            open_inode_fds: Arc::new(AtomicUsize::new(0)),
            max_inode_fds: util::max_inode_fds_from_rlimit(),
        })
    }

    fn try_acquire_inode_fd_slot(&self) -> lx::Result<()> {
        let prev = self.open_inode_fds.fetch_add(1, Ordering::AcqRel);
        if prev >= self.max_inode_fds {
            self.open_inode_fds.fetch_sub(1, Ordering::AcqRel);
            return Err(lx::Error::EMFILE);
        }
        Ok(())
    }

    fn inode_from_opath(&self, fd: std::fs::File) -> lx::Result<(LxInode, lx::Stat)> {
        let stat: lx::Stat = util::stat_at(&fd, Path::new(""))?.into();
        let inode_nr = stat.inode_nr;
        let file_type = stat.mode & lx::S_IFMT;
        if self.supports_file_handles {
            if let Ok((handle_type, bytes)) = util::name_to_handle_at(&fd) {
                // Drop `fd` immediately so zero FDs are held per cached inode.
                drop(fd);
                return Ok((
                    LxInode {
                        backing: UnixInodeBacking::FileHandle { handle_type, bytes },
                        inode_nr,
                        file_type,
                    },
                    stat,
                ));
            }
        }
        self.try_acquire_inode_fd_slot()?;
        Ok((
            LxInode {
                backing: UnixInodeBacking::PathFd {
                    fd,
                    counter: Arc::clone(&self.open_inode_fds),
                },
                inode_nr,
                file_type,
            },
            stat,
        ))
    }

    pub fn root_inode(&self) -> lx::Result<(LxInode, lx::Stat)> {
        let fd = util::openat(
            &self.root,
            Path::new(""),
            libc::O_PATH | libc::O_DIRECTORY,
            None,
        )?;
        self.inode_from_opath(fd)
    }

    pub fn reopen_inode(
        &self,
        identity: &InodeIdentity,
    ) -> Result<(LxInode, lx::Stat), RestoreInodeError> {
        let fd = match identity {
            InodeIdentity::LinuxFileHandle {
                handle_type, bytes, ..
            } => util::open_by_handle_at(&self.root, *handle_type, bytes)?,
            InodeIdentity::RelativePath { path, .. } => {
                util::openat(&self.root, path, libc::O_PATH, None)?
            }
            InodeIdentity::WindowsFileId { .. } => {
                return Err(RestoreInodeError::UnsupportedIdentity);
            }
        };
        let stat: lx::Stat = util::stat_at(&fd, Path::new(""))?.into();
        if stat.inode_nr != identity.inode_nr() {
            return Err(RestoreInodeError::IdentityMismatch {
                expected_ino: identity.inode_nr(),
                actual_ino: stat.inode_nr,
            });
        }
        if stat.mode & lx::S_IFMT != identity.file_type() {
            return Err(RestoreInodeError::FileTypeMismatch);
        }
        Ok(self.inode_from_opath(fd)?)
    }

    pub fn supports_stable_file_id(&self) -> bool {
        true
    }

    pub fn is_sandbox(&self) -> bool {
        false
    }

    pub fn lstat(&self, path: &Path) -> lx::Result<StatEx> {
        let parent = util::Parent::new(&self.root, path)?;
        util::stat_at(parent.directory(), parent.name)
    }

    pub fn set_attr(&self, path: &Path, attr: SetAttributes) -> lx::Result<()> {
        let parent = util::Parent::new(&self.root, path)?;
        util::set_attr(
            parent.directory(),
            (!parent.name.as_os_str().is_empty()).then_some(parent.name),
            &attr,
        )
    }

    pub fn set_attr_stat(&self, path: &Path, attr: SetAttributes) -> lx::Result<lx::Stat> {
        let parent = util::Parent::new(&self.root, path)?;
        util::set_attr(
            parent.directory(),
            (!parent.name.as_os_str().is_empty()).then_some(parent.name),
            &attr,
        )?;
        util::stat_at(parent.directory(), parent.name).map(|x| x.into())
    }

    pub fn open(
        &self,
        path: &Path,
        flags: i32,
        options: Option<super::LxCreateOptions>,
    ) -> lx::Result<LxFile> {
        let fd = util::openat(&self.root, path, flags, options)?;

        Ok(LxFile {
            fd,
            enumerator: None,
        })
    }

    pub fn mkdir(&self, path: &Path, options: super::LxCreateOptions) -> lx::Result<()> {
        let parent = util::Parent::new(&self.root, path)?;
        Self::mkdir_at(&parent, options)
    }

    fn mkdir_at(parent: &util::Parent<'_>, options: super::LxCreateOptions) -> lx::Result<()> {
        let path = util::path_to_cstr(parent.name)?;

        // SAFETY: Calling C API as documented, with no special requirements.
        unsafe {
            util::check_lx_errno(libc::mkdirat(
                parent.directory().as_raw_fd(),
                path.as_ptr(),
                options.mode,
            ))?;
        }

        Ok(())
    }

    pub fn mkdir_stat(&self, path: &Path, options: super::LxCreateOptions) -> lx::Result<lx::Stat> {
        let parent = util::Parent::new(&self.root, path)?;
        Self::mkdir_at(&parent, options)?;
        util::stat_at(parent.directory(), parent.name).map(|x| x.into())
    }

    // The options are entirely ignored on Unix, because uid/gid are never used, and mode isn't
    // used for symlinks.
    pub fn symlink(
        &self,
        path: &Path,
        target: &lx::LxStr,
        _: super::LxCreateOptions,
    ) -> lx::Result<()> {
        let parent = util::Parent::new(&self.root, path)?;
        Self::symlink_at(&parent, target)
    }

    fn symlink_at(parent: &util::Parent<'_>, target: &lx::LxStr) -> lx::Result<()> {
        let path = util::path_to_cstr(parent.name)?;
        let target = util::create_cstr(target.as_bytes())?;

        // SAFETY: Calling C API as documented, with no special requirements.
        unsafe {
            util::check_lx_errno(libc::symlinkat(
                target.as_ptr(),
                parent.directory().as_raw_fd(),
                path.as_ptr(),
            ))?;
        }

        Ok(())
    }

    pub fn symlink_stat(
        &self,
        path: &Path,
        target: &lx::LxStr,
        _options: super::LxCreateOptions,
    ) -> lx::Result<lx::Stat> {
        let parent = util::Parent::new(&self.root, path)?;
        Self::symlink_at(&parent, target)?;
        util::stat_at(parent.directory(), parent.name).map(|x| x.into())
    }

    pub fn read_link(&self, path: &Path) -> lx::Result<lx::LxString> {
        let parent = util::Parent::new(&self.root, path)?;
        let mut buffer = [0u8; libc::PATH_MAX as usize];
        let path = util::path_to_cstr(parent.name)?;

        // SAFETY: Calling C API as documented, with no special requirements.
        let size = unsafe {
            util::check_lx_errno(libc::readlinkat(
                parent.directory().as_raw_fd(),
                path.as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            ))?
        };

        // Size is guaranteed to be positive after check_lx_errno.
        Ok(lx::LxString::from_vec(Vec::from(&buffer[..size as usize])))
    }

    pub fn unlink(&self, path: &Path, flags: i32) -> lx::Result<()> {
        let parent = util::Parent::new(&self.root, path)?;
        let path = util::path_to_cstr(parent.name)?;

        // SAFETY: Calling C API as documented, with no special requirements.
        unsafe {
            util::check_lx_errno(libc::unlinkat(
                parent.directory().as_raw_fd(),
                path.as_ptr(),
                flags,
            ))?;
        }

        Ok(())
    }

    pub fn mknod(
        &self,
        path: &Path,
        options: super::LxCreateOptions,
        device_id: lx::dev_t,
    ) -> lx::Result<()> {
        let parent = util::Parent::new(&self.root, path)?;
        Self::mknod_at(&parent, options, device_id)
    }

    fn mknod_at(
        parent: &util::Parent<'_>,
        options: super::LxCreateOptions,
        device_id: lx::dev_t,
    ) -> lx::Result<()> {
        let path = util::path_to_cstr(parent.name)?;

        // SAFETY: Calling C API as documented, with no special requirements.
        unsafe {
            util::check_lx_errno(libc::mknodat(
                parent.directory().as_raw_fd(),
                path.as_ptr(),
                options.mode,
                device_id as u64,
            ))?;
        }

        Ok(())
    }

    pub fn mknod_stat(
        &self,
        path: &Path,
        options: super::LxCreateOptions,
        device_id: lx::dev_t,
    ) -> lx::Result<lx::Stat> {
        let parent = util::Parent::new(&self.root, path)?;
        Self::mknod_at(&parent, options, device_id)?;
        util::stat_at(parent.directory(), parent.name).map(|x| x.into())
    }

    pub fn rename(&self, path: &Path, new_path: &Path, flags: u32) -> lx::Result<()> {
        let parent = util::Parent::new(&self.root, path)?;
        let new_parent = util::Parent::new(&self.root, new_path)?;
        Self::rename_at(&parent, &new_parent, flags)
    }

    fn rename_at(
        parent: &util::Parent<'_>,
        new_parent: &util::Parent<'_>,
        flags: u32,
    ) -> lx::Result<()> {
        let path = util::path_to_cstr(parent.name)?;
        let new_path = util::path_to_cstr(new_parent.name)?;

        // renameat2 does not have a wrapper in musl, though it does in glibc. Call it using syscall directly instead.
        // SAFETY: Our arguments are valid for this syscall. We are passing arguments in the
        // correct order and as the correct types. We are casting the return value to the correct type.
        unsafe {
            util::check_lx_errno(libc::syscall(
                libc::SYS_renameat2,
                parent.directory().as_raw_fd(),
                path.as_ptr(),
                new_parent.directory().as_raw_fd(),
                new_path.as_ptr(),
                flags,
            ) as libc::c_int)?;
        }

        Ok(())
    }

    pub fn link(&self, path: &Path, new_path: &Path) -> lx::Result<()> {
        let parent = util::Parent::new(&self.root, path)?;
        let new_parent = util::Parent::new(&self.root, new_path)?;
        Self::link_at(&parent, &new_parent)
    }

    fn link_at(parent: &util::Parent<'_>, new_parent: &util::Parent<'_>) -> lx::Result<()> {
        let path = util::path_to_cstr(parent.name)?;
        let new_path = util::path_to_cstr(new_parent.name)?;

        // SAFETY: Calling C API as documented, with no special requirements.
        unsafe {
            util::check_lx_errno(libc::linkat(
                parent.directory().as_raw_fd(),
                path.as_ptr(),
                new_parent.directory().as_raw_fd(),
                new_path.as_ptr(),
                0,
            ))?;
        }

        Ok(())
    }

    pub fn link_stat(&self, path: &Path, new_path: &Path) -> lx::Result<lx::Stat> {
        let parent = util::Parent::new(&self.root, path)?;
        let new_parent = util::Parent::new(&self.root, new_path)?;
        Self::link_at(&parent, &new_parent)?;
        util::stat_at(new_parent.directory(), new_parent.name).map(|x| x.into())
    }

    pub fn stat_fs(&self, path: &Path) -> lx::Result<lx::StatFs> {
        let file = if path.as_os_str().is_empty() {
            None
        } else {
            Some(util::openat(&self.root, path, libc::O_PATH, None)?)
        };
        let file = file.as_ref().unwrap_or(&self.root);
        util::stat_fs(file)
    }

    pub fn set_xattr(
        &self,
        path: &Path,
        name: &lx::LxStr,
        value: &[u8],
        flags: i32,
    ) -> lx::Result<()> {
        let parent = util::Parent::new(&self.root, path)?;
        let path = parent.proc_path()?;
        let name = util::create_cstr(name.as_bytes())?;

        // SAFETY: Calling C API as documented, with no special requirements.
        unsafe {
            util::check_lx_errno(libc::lsetxattr(
                path.as_ptr(),
                name.as_ptr(),
                value.as_ptr().cast::<ffi::c_void>(),
                value.len(),
                flags,
            ))?;
        }

        Ok(())
    }

    pub fn get_xattr(
        &self,
        path: &Path,
        name: &lx::LxStr,
        value: Option<&mut [u8]>,
    ) -> lx::Result<usize> {
        let parent = util::Parent::new(&self.root, path)?;
        let path = parent.proc_path()?;
        let name = util::create_cstr(name.as_bytes())?;

        // Set the pointer to NULL if no value buffer is provided, to query the attribute's size.
        let (value_ptr, size) = if let Some(value) = value {
            (value.as_mut_ptr(), value.len())
        } else {
            (std::ptr::null_mut(), 0)
        };

        // SAFETY: Calling C API as documented, with no special requirements.
        let size = unsafe {
            util::check_lx_errno(libc::lgetxattr(
                path.as_ptr(),
                name.as_ptr(),
                value_ptr.cast::<ffi::c_void>(),
                size,
            ))?
        };

        // Size is guaranteed positive after the check.
        Ok(size as usize)
    }

    pub fn list_xattr(&self, path: &Path, list: Option<&mut [u8]>) -> lx::Result<usize> {
        let parent = util::Parent::new(&self.root, path)?;
        let path = parent.proc_path()?;

        // Set the list pointer to NULL if no list buffer was provided, to query the size.
        let (list_ptr, size) = if let Some(list) = list {
            (list.as_mut_ptr(), list.len())
        } else {
            (std::ptr::null_mut(), 0)
        };

        // SAFETY: Calling C API as documented, with no special requirements.
        let size = unsafe {
            util::check_lx_errno(libc::llistxattr(path.as_ptr(), list_ptr.cast(), size))?
        };

        // Size is guaranteed positive after the check.
        Ok(size as usize)
    }

    pub fn remove_xattr(&self, path: &Path, name: &lx::LxStr) -> lx::Result<()> {
        let parent = util::Parent::new(&self.root, path)?;
        let path = parent.proc_path()?;
        let name = util::create_cstr(name.as_bytes())?;

        // SAFETY: Calling C API as documented, with no special requirements.
        unsafe {
            util::check_lx_errno(libc::lremovexattr(path.as_ptr(), name.as_ptr()))?;
        }

        Ok(())
    }
}

enum UnixInodeBacking {
    /// Zero-FD file handle (`virtiofsd --inode-file-handles=prefer`).
    FileHandle { handle_type: i32, bytes: Vec<u8> },
    /// Unprivileged fallback: bounded `O_PATH` fd counted against
    /// `LxVolume::open_inode_fds`.
    PathFd {
        fd: std::fs::File,
        counter: Arc<AtomicUsize>,
    },
}

impl Drop for UnixInodeBacking {
    fn drop(&mut self) {
        if let Self::PathFd { counter, .. } = self {
            counter.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Borrowed or temporarily reopened `O_PATH` fd for an [`LxInode`] operation.
enum InodeFd<'a> {
    Borrowed(&'a std::fs::File),
    Owned(std::fs::File),
}

impl InodeFd<'_> {
    fn as_file(&self) -> &std::fs::File {
        match self {
            Self::Borrowed(f) => f,
            Self::Owned(f) => f,
        }
    }
}

pub struct LxInode {
    backing: UnixInodeBacking,
    inode_nr: lx::ino_t,
    file_type: lx::mode_t,
}

impl LxInode {
    fn acquire_fd<'a>(&'a self, volume: &LxVolume) -> lx::Result<InodeFd<'a>> {
        match &self.backing {
            UnixInodeBacking::PathFd { fd, .. } => Ok(InodeFd::Borrowed(fd)),
            UnixInodeBacking::FileHandle { handle_type, bytes } => Ok(InodeFd::Owned(
                util::open_by_handle_at(&volume.root, *handle_type, bytes)?,
            )),
        }
    }

    fn validate_child_name(name: &lx::LxStr) -> lx::Result<(&Path, ffi::CString)> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
            return Err(lx::Error::EINVAL);
        }
        let cstr = util::create_cstr(bytes)?;
        let path = Path::new(ffi::OsStr::from_bytes(bytes));
        Ok((path, cstr))
    }

    pub fn lookup(&self, volume: &LxVolume, name: &lx::LxStr) -> lx::Result<(Self, lx::Stat)> {
        let (path, _) = Self::validate_child_name(name)?;
        let dir = self.acquire_fd(volume)?;
        let child_fd = util::openat(dir.as_file(), path, libc::O_PATH, None)?;
        volume.inode_from_opath(child_fd)
    }

    pub fn open(&self, volume: &LxVolume, flags: i32) -> lx::Result<LxFile> {
        if lx::s_islnk(self.file_type) {
            return Err(lx::Error::ELOOP);
        }
        let fd = self.acquire_fd(volume)?;
        let file = util::reopen_opath_no_symlink(fd.as_file(), flags)?;
        Ok(LxFile {
            fd: file,
            enumerator: None,
        })
    }

    pub fn create(
        &self,
        volume: &LxVolume,
        name: &lx::LxStr,
        flags: i32,
        options: super::LxCreateOptions,
    ) -> lx::Result<(Self, lx::Stat, LxFile)> {
        let (path, _) = Self::validate_child_name(name)?;
        let dir = self.acquire_fd(volume)?;
        let file = util::openat(dir.as_file(), path, flags | libc::O_CREAT, Some(options))?;
        let opath_fd = util::openat(dir.as_file(), path, libc::O_PATH, None)?;
        let (inode, stat) = volume.inode_from_opath(opath_fd)?;
        Ok((
            inode,
            stat,
            LxFile {
                fd: file,
                enumerator: None,
            },
        ))
    }

    pub fn mkdir(
        &self,
        volume: &LxVolume,
        name: &lx::LxStr,
        options: super::LxCreateOptions,
    ) -> lx::Result<(Self, lx::Stat)> {
        let (path, cstr) = Self::validate_child_name(name)?;
        let dir = self.acquire_fd(volume)?;
        // SAFETY: Calling libc `mkdirat` with valid dirfd and NUL-terminated name.
        unsafe {
            util::check_lx_errno(libc::mkdirat(
                dir.as_file().as_raw_fd(),
                cstr.as_ptr(),
                options.mode,
            ))?;
        }
        let child_fd = util::openat(dir.as_file(), path, libc::O_PATH, None)?;
        volume.inode_from_opath(child_fd)
    }

    pub fn mknod(
        &self,
        volume: &LxVolume,
        name: &lx::LxStr,
        options: super::LxCreateOptions,
        device_id: lx::dev_t,
    ) -> lx::Result<(Self, lx::Stat)> {
        let (path, cstr) = Self::validate_child_name(name)?;
        let dir = self.acquire_fd(volume)?;
        // SAFETY: Calling libc `mknodat` with valid dirfd and NUL-terminated name.
        unsafe {
            util::check_lx_errno(libc::mknodat(
                dir.as_file().as_raw_fd(),
                cstr.as_ptr(),
                options.mode,
                device_id as u64,
            ))?;
        }
        let child_fd = util::openat(dir.as_file(), path, libc::O_PATH, None)?;
        volume.inode_from_opath(child_fd)
    }

    pub fn symlink(
        &self,
        volume: &LxVolume,
        name: &lx::LxStr,
        target: &lx::LxStr,
        _options: super::LxCreateOptions,
    ) -> lx::Result<(Self, lx::Stat)> {
        let (path, cstr) = Self::validate_child_name(name)?;
        let target = util::create_cstr(target.as_bytes())?;
        let dir = self.acquire_fd(volume)?;
        // SAFETY: Calling libc `symlinkat` with valid dirfd and NUL-terminated strings.
        unsafe {
            util::check_lx_errno(libc::symlinkat(
                target.as_ptr(),
                dir.as_file().as_raw_fd(),
                cstr.as_ptr(),
            ))?;
        }
        let child_fd = util::openat(dir.as_file(), path, libc::O_PATH, None)?;
        volume.inode_from_opath(child_fd)
    }

    pub fn link(&self, volume: &LxVolume, name: &lx::LxStr, target: &Self) -> lx::Result<lx::Stat> {
        let (_, cstr) = Self::validate_child_name(name)?;
        let dir = self.acquire_fd(volume)?;
        let target_fd = target.acquire_fd(volume)?;
        let empty = c"";
        // SAFETY: Try `AT_EMPTY_PATH` first (works with CAP_DAC_READ_SEARCH);
        // fall back to linking via `/proc/self/fd/<fd>` with `AT_SYMLINK_FOLLOW`
        // (same technique as `virtiofsd`) for unprivileged callers.
        let res = unsafe {
            libc::linkat(
                target_fd.as_file().as_raw_fd(),
                empty.as_ptr(),
                dir.as_file().as_raw_fd(),
                cstr.as_ptr(),
                libc::AT_EMPTY_PATH,
            )
        };
        if res < 0 {
            let err = lx::Error::last_os_error();
            if err == lx::Error::ENOENT || err == lx::Error::EPERM {
                let proc_path = util::path_to_cstr(&util::get_proc_fd_path(target_fd.as_file()))?;
                // SAFETY: `proc_path` and `cstr` are valid NUL-terminated strings.
                unsafe {
                    util::check_lx_errno(libc::linkat(
                        libc::AT_FDCWD,
                        proc_path.as_ptr(),
                        dir.as_file().as_raw_fd(),
                        cstr.as_ptr(),
                        libc::AT_SYMLINK_FOLLOW,
                    ))?;
                }
            } else {
                return Err(err);
            }
        }
        util::stat_at(target_fd.as_file(), Path::new("")).map(|s| s.into())
    }

    pub fn unlink(&self, volume: &LxVolume, name: &lx::LxStr, flags: i32) -> lx::Result<()> {
        let (_, cstr) = Self::validate_child_name(name)?;
        let dir = self.acquire_fd(volume)?;
        // SAFETY: Calling libc `unlinkat` with valid dirfd and NUL-terminated name.
        unsafe {
            util::check_lx_errno(libc::unlinkat(
                dir.as_file().as_raw_fd(),
                cstr.as_ptr(),
                flags,
            ))?;
        }
        Ok(())
    }

    pub fn rename(
        &self,
        volume: &LxVolume,
        name: &lx::LxStr,
        new_parent: &Self,
        new_name: &lx::LxStr,
        flags: u32,
    ) -> lx::Result<()> {
        let (_, cstr) = Self::validate_child_name(name)?;
        let (_, new_cstr) = Self::validate_child_name(new_name)?;
        let dir = self.acquire_fd(volume)?;
        let new_dir = new_parent.acquire_fd(volume)?;
        // SAFETY: Calling `SYS_renameat2` with valid dirfds and NUL-terminated names.
        unsafe {
            util::check_lx_errno(libc::syscall(
                libc::SYS_renameat2,
                dir.as_file().as_raw_fd(),
                cstr.as_ptr(),
                new_dir.as_file().as_raw_fd(),
                new_cstr.as_ptr(),
                flags,
            ) as libc::c_int)?;
        }
        Ok(())
    }

    pub fn stat(&self, volume: &LxVolume) -> lx::Result<lx::Stat> {
        self.statx(volume).map(Into::into)
    }

    pub fn statx(&self, volume: &LxVolume) -> lx::Result<StatEx> {
        let fd = self.acquire_fd(volume)?;
        util::stat_at(fd.as_file(), Path::new(""))
    }

    pub fn set_attr(&self, volume: &LxVolume, attr: SetAttributes) -> lx::Result<lx::Stat> {
        let fd = self.acquire_fd(volume)?;
        util::set_attr_opath(fd.as_file(), &attr)?;
        util::stat_at(fd.as_file(), Path::new("")).map(Into::into)
    }

    pub fn read_link(&self, volume: &LxVolume) -> lx::Result<lx::LxString> {
        let fd = self.acquire_fd(volume)?;
        let empty = c"";
        let mut buffer = [0u8; libc::PATH_MAX as usize];
        // SAFETY: `readlinkat(fd, "", ...)` works directly on `O_PATH` symlink fds.
        let size = unsafe {
            util::check_lx_errno(libc::readlinkat(
                fd.as_file().as_raw_fd(),
                empty.as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            ))?
        };
        Ok(lx::LxString::from_vec(Vec::from(&buffer[..size as usize])))
    }

    pub fn stat_fs(&self, volume: &LxVolume) -> lx::Result<lx::StatFs> {
        let fd = self.acquire_fd(volume)?;
        util::stat_fs(fd.as_file())
    }

    pub fn get_xattr(
        &self,
        volume: &LxVolume,
        name: &lx::LxStr,
        value: Option<&mut [u8]>,
    ) -> lx::Result<usize> {
        let fd = self.acquire_fd(volume)?;
        if lx::s_islnk(self.file_type) {
            return Err(lx::Error::ENODATA);
        }
        let path = util::path_to_cstr(&util::get_proc_fd_path(fd.as_file()))?;
        let name = util::create_cstr(name.as_bytes())?;
        let (value_ptr, size) = if let Some(value) = value {
            (value.as_mut_ptr(), value.len())
        } else {
            (std::ptr::null_mut(), 0)
        };
        // SAFETY: `path` and `name` are valid NUL-terminated strings.
        let size = unsafe {
            util::check_lx_errno(libc::getxattr(
                path.as_ptr(),
                name.as_ptr(),
                value_ptr.cast::<ffi::c_void>(),
                size,
            ))?
        };
        Ok(size as usize)
    }

    pub fn set_xattr(
        &self,
        volume: &LxVolume,
        name: &lx::LxStr,
        value: &[u8],
        flags: i32,
    ) -> lx::Result<()> {
        let fd = self.acquire_fd(volume)?;
        if lx::s_islnk(self.file_type) {
            return Err(lx::Error::EPERM);
        }
        let path = util::path_to_cstr(&util::get_proc_fd_path(fd.as_file()))?;
        let name = util::create_cstr(name.as_bytes())?;
        // SAFETY: `path`, `name`, and `value` are valid for the duration of the syscall.
        unsafe {
            util::check_lx_errno(libc::setxattr(
                path.as_ptr(),
                name.as_ptr(),
                value.as_ptr().cast::<ffi::c_void>(),
                value.len(),
                flags,
            ))?;
        }
        Ok(())
    }

    pub fn list_xattr(&self, volume: &LxVolume, list: Option<&mut [u8]>) -> lx::Result<usize> {
        let fd = self.acquire_fd(volume)?;
        if lx::s_islnk(self.file_type) {
            return Ok(0);
        }
        let path = util::path_to_cstr(&util::get_proc_fd_path(fd.as_file()))?;
        let (list_ptr, size) = if let Some(list) = list {
            (list.as_mut_ptr(), list.len())
        } else {
            (std::ptr::null_mut(), 0)
        };
        // SAFETY: `path` is a valid NUL-terminated string.
        let size =
            unsafe { util::check_lx_errno(libc::listxattr(path.as_ptr(), list_ptr.cast(), size))? };
        Ok(size as usize)
    }

    pub fn remove_xattr(&self, volume: &LxVolume, name: &lx::LxStr) -> lx::Result<()> {
        let fd = self.acquire_fd(volume)?;
        if lx::s_islnk(self.file_type) {
            return Err(lx::Error::EPERM);
        }
        let path = util::path_to_cstr(&util::get_proc_fd_path(fd.as_file()))?;
        let name = util::create_cstr(name.as_bytes())?;
        // SAFETY: `path` and `name` are valid NUL-terminated strings.
        unsafe {
            util::check_lx_errno(libc::removexattr(path.as_ptr(), name.as_ptr()))?;
        }
        Ok(())
    }

    pub fn capture_identity(
        &self,
        volume: &LxVolume,
    ) -> Result<InodeIdentity, CaptureIdentityError> {
        if let UnixInodeBacking::FileHandle { handle_type, bytes } = &self.backing {
            // Verify the object still has a surviving link on disk.
            let fd = self.acquire_fd(volume)?;
            let stat = util::stat_at(fd.as_file(), Path::new(""))?;
            if stat.link_count == 0 {
                return Err(CaptureIdentityError::Unlinked);
            }
            return Ok(InodeIdentity::LinuxFileHandle {
                handle_type: *handle_type,
                bytes: bytes.clone(),
                inode_nr: self.inode_nr,
                file_type: self.file_type,
            });
        }

        let fd = self.acquire_fd(volume)?;
        let stat = util::stat_at(fd.as_file(), Path::new(""))?;
        if stat.link_count == 0 {
            return Err(CaptureIdentityError::Unlinked);
        }

        // Prefer kernel file handles when supported for restore.
        if volume.supports_file_handles {
            if let Ok((handle_type, bytes)) = util::name_to_handle_at(fd.as_file()) {
                return Ok(InodeIdentity::LinuxFileHandle {
                    handle_type,
                    bytes,
                    inode_nr: self.inode_nr,
                    file_type: self.file_type,
                });
            }
        }

        // Unprivileged fallback: resolve current path from `/proc/self/fd/<fd>`.
        let link = std::fs::read_link(util::get_proc_fd_path(fd.as_file()))
            .map_err(|e| CaptureIdentityError::Io(lx::Error::from(e)))?;
        if link.as_os_str().as_bytes().ends_with(b" (deleted)") {
            return Err(CaptureIdentityError::Unlinked);
        }
        let rel = link
            .strip_prefix(&volume.root_path)
            .map_err(|_| CaptureIdentityError::OutsideVolume)?;
        Ok(InodeIdentity::RelativePath {
            path: rel.to_path_buf(),
            inode_nr: self.inode_nr,
            file_type: self.file_type,
        })
    }
}

// Unix implementation of LxFile.
// See crate::LxFile for more detailed comments.
pub struct LxFile {
    fd: std::fs::File,
    enumerator: Option<util::DirectoryEnumerator>,
}

impl LxFile {
    pub fn stat_fs(&self) -> lx::Result<lx::StatFs> {
        util::stat_fs(&self.fd)
    }

    pub fn fstat(&self) -> lx::Result<StatEx> {
        util::stat_at(&self.fd, Path::new(""))
    }

    pub fn set_attr(&self, attr: SetAttributes) -> lx::Result<()> {
        util::set_attr(&self.fd, None, &attr)
    }

    pub fn pread(&self, buffer: &mut [u8], offset: lx::off_t) -> lx::Result<usize> {
        // SAFETY: Calling C API as documented, with no special requirements.
        let size = unsafe {
            util::check_lx_errno(libc::pread(
                self.fd.as_raw_fd(),
                buffer.as_mut_ptr().cast::<ffi::c_void>(),
                buffer.len(),
                offset,
            ))?
        };

        // After checking for error, size is guaranteed positive.
        Ok(size as usize)
    }

    pub fn pwrite(&self, buffer: &[u8], offset: lx::off_t, _: lx::uid_t) -> lx::Result<usize> {
        // Linux will clear the set-user-ID and set-group-ID version on write, so unlike the
        // Windows version, that doesn't need to be done here explicitly.
        // SAFETY: Calling C API as documented, with no special requirements.
        let size = unsafe {
            util::check_lx_errno(libc::pwrite(
                self.fd.as_raw_fd(),
                buffer.as_ptr() as *mut ffi::c_void,
                buffer.len(),
                offset,
            ))?
        };

        // After checking for error, size is guaranteed positive.
        Ok(size as usize)
    }

    pub fn read_dir<F>(&mut self, offset: lx::off_t, mut callback: F) -> lx::Result<()>
    where
        F: FnMut(lx::DirEntry) -> lx::Result<bool>,
    {
        if self.enumerator.is_none() {
            // The fd must be cloned because fdopendir takes ownership of the fd. This could be
            // avoided by moving the fd out of self.fd.
            // TODO: Use an enum with an "invalid" state to allow this.
            self.enumerator = Some(util::DirectoryEnumerator::new(self.fd.try_clone()?)?);
        }

        let enumerator = self.enumerator.as_mut().unwrap();
        enumerator.seek(offset);
        for entry in enumerator {
            let result = callback(entry?)?;
            if !result {
                break;
            }
        }

        Ok(())
    }

    pub fn fsync(&self, data_only: bool) -> lx::Result<()> {
        // SAFETY: Calling C APIs as documented, with no special requirements.
        unsafe {
            if data_only {
                util::check_lx_errno(libc::fdatasync(self.fd.as_raw_fd()))?;
            } else {
                util::check_lx_errno(libc::fsync(self.fd.as_raw_fd()))?;
            }
        }

        Ok(())
    }

    pub fn fsync_dir(&self, data_only: bool) -> lx::Result<()> {
        self.fsync(data_only)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use test_with_tracing::test;

    #[test]
    fn opens_do_not_acquire_a_controlling_terminal() {
        const CHILD: &str = "LXUTIL_TEST_NOCTTY";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "unix::tests::opens_do_not_acquire_a_controlling_terminal",
                    "--no-capture",
                ])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success(), "{status}");
            return;
        }

        // SAFETY: Session and signal changes are isolated to this child process.
        unsafe {
            assert_ne!(libc::signal(libc::SIGHUP, libc::SIG_IGN), libc::SIG_ERR);
            assert!(libc::setsid() >= 0);
        }
        // SAFETY: Calling the PTY APIs with a valid owned descriptor and output pointer.
        let (_master, number) = unsafe {
            let fd = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
            assert!(fd >= 0);
            let master = OwnedFd::from_raw_fd(fd);
            assert_eq!(libc::grantpt(master.as_raw_fd()), 0);
            assert_eq!(libc::unlockpt(master.as_raw_fd()), 0);
            let mut number = 0u32;
            assert_eq!(
                libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN, &mut number),
                0
            );
            (master, number)
        };
        let name = number.to_string();
        let volume =
            LxVolume::new(Path::new("/dev/pts"), &super::super::LxVolumeOptions::new()).unwrap();
        let _file = volume.open(Path::new(&name), lx::O_RDWR, None).unwrap();
        // SAFETY: The strings are valid and each successful descriptor is owned below.
        unsafe {
            assert_eq!(
                libc::open(c"/dev/tty".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC),
                -1
            );
            assert_eq!(lx::Error::last_os_error(), lx::Error::ENXIO);

            // Prove this PTY can become the controlling terminal without O_NOCTTY.
            let path = util::path_to_cstr(&Path::new("/dev/pts").join(name)).unwrap();
            let control = libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
            assert!(control >= 0);
            let _control = OwnedFd::from_raw_fd(control);
            let tty = libc::open(c"/dev/tty".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
            assert!(tty >= 0);
            let _tty = OwnedFd::from_raw_fd(tty);
        }
    }

    #[test]
    fn fifo_data_opens_do_not_wait_for_peers() {
        let root = tempfile::tempdir().unwrap();
        let volume = LxVolume::new(root.path(), &super::super::LxVolumeOptions::new()).unwrap();
        let options = super::super::LxCreateOptions::new(lx::S_IFIFO | 0o600, 0, 0);
        volume.mknod(Path::new("fifo"), options, 0).unwrap();

        // Keep a peer while checking flags so a regression fails without hanging.
        let peer = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.path().join("fifo"))
            .unwrap();
        for flags in [lx::O_RDONLY, lx::O_WRONLY, lx::O_RDWR] {
            let file = volume.open(Path::new("fifo"), flags, None).unwrap();
            // SAFETY: The descriptor is valid and F_GETFL takes no additional argument.
            let actual = unsafe { libc::fcntl(file.fd.as_raw_fd(), libc::F_GETFL) };
            assert!(actual >= 0);
            assert_ne!(actual & libc::O_NONBLOCK, 0);
        }
        drop(peer);

        for flags in [lx::O_RDONLY, lx::O_RDWR] {
            drop(volume.open(Path::new("fifo"), flags, None).unwrap());
        }
        for flags in [lx::O_WRONLY, lx::O_WRONLY | lx::O_CREAT] {
            assert_eq!(
                volume
                    .open(Path::new("fifo"), flags, Some(options))
                    .err()
                    .unwrap(),
                lx::Error::ENXIO
            );
        }
    }

    #[test]
    fn open_options_preserve_linux_io_flags() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("file"), b"data").unwrap();
        let volume = LxVolume::new(root.path(), &super::super::LxVolumeOptions::new()).unwrap();
        for (sync, expected_sync) in [
            (lx::O_RDONLY, 0),
            (lx::O_DSYNC, libc::O_DSYNC),
            (lx::O_SYNC, libc::O_SYNC),
            (lx::O_SYNC & !lx::O_DSYNC, libc::O_SYNC),
        ] {
            let file = volume
                .open(
                    Path::new("file"),
                    lx::O_RDWR | lx::O_APPEND | lx::O_NONBLOCK | lx::O_NOATIME | sync,
                    None,
                )
                .unwrap();
            // SAFETY: The descriptor is valid and F_GETFL takes no additional argument.
            let flags = unsafe { libc::fcntl(file.fd.as_raw_fd(), libc::F_GETFL) };
            assert!(flags >= 0);
            assert_eq!(
                flags & (libc::O_APPEND | libc::O_NONBLOCK | libc::O_NOATIME),
                libc::O_APPEND | libc::O_NONBLOCK | libc::O_NOATIME
            );
            assert_eq!(flags & libc::O_SYNC, expected_sync);
        }
    }

    #[test]
    fn volume_creation_checks_openat2() {
        const CHILD_ERRNO: &str = "LXUTIL_TEST_OPENAT2_ERRNO";
        if let Some(errno) = std::env::var_os(CHILD_ERRNO) {
            let errno: u32 = errno.to_str().unwrap().parse().unwrap();
            let root = tempfile::tempdir().unwrap();
            let filter = [
                libc::sock_filter {
                    code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
                    jt: 0,
                    jf: 0,
                    k: 0, // seccomp_data.nr.
                },
                libc::sock_filter {
                    code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
                    jt: 0,
                    jf: 1,
                    k: libc::SYS_openat2 as u32,
                },
                libc::sock_filter {
                    code: (libc::BPF_RET | libc::BPF_K) as u16,
                    jt: 0,
                    jf: 0,
                    k: libc::SECCOMP_RET_ERRNO | errno,
                },
                libc::sock_filter {
                    code: (libc::BPF_RET | libc::BPF_K) as u16,
                    jt: 0,
                    jf: 0,
                    k: libc::SECCOMP_RET_ALLOW,
                },
            ];
            let program = libc::sock_fprog {
                len: filter.len() as u16,
                filter: filter.as_ptr().cast_mut(),
            };
            // SAFETY: In this child only, install a valid filter on the current thread.
            // It allows all syscalls except openat2, which returns the selected errno.
            unsafe {
                util::check_lx_errno(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)).unwrap();
                util::check_lx_errno(libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &program,
                ))
                .unwrap();
            }
            for result in [
                super::super::LxVolume::new(root.path()),
                super::super::LxVolumeOptions::new().new_volume(root.path()),
            ] {
                let error = result
                    .err()
                    .expect("volume setup must reject unavailable constrained opens");
                assert!(matches!(
                    error,
                    super::super::VolumeError::ConstrainedOpen(_)
                ));
                assert!(error.to_string().contains("openat2"));
                assert!(error.to_string().contains("seccomp"));
                let cause = std::error::Error::source(&error)
                    .unwrap()
                    .downcast_ref::<lx::Error>()
                    .expect("the setup error must retain its errno source");
                assert_eq!(cause.value(), errno as i32);
            }
            return;
        }

        for errno in [libc::ENOSYS, libc::EPERM] {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "unix::tests::volume_creation_checks_openat2",
                    "--no-capture",
                ])
                .env(CHILD_ERRNO, errno.to_string())
                .status()
                .unwrap();
            assert!(status.success(), "openat2 errno {errno}: {status}");
        }
    }

    #[test]
    fn namespace_operations_keep_captured_parents() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("dir")).unwrap();
        std::fs::write(root.path().join("source"), b"rename").unwrap();
        std::fs::write(root.path().join("link_source"), b"link").unwrap();
        std::fs::write(root.path().join("dir/file"), b"inside").unwrap();
        let volume = LxVolume::new(root.path(), &super::super::LxVolumeOptions::new()).unwrap();
        let source = util::Parent::new(&volume.root, Path::new("source")).unwrap();
        let link_source = util::Parent::new(&volume.root, Path::new("link_source")).unwrap();
        let destination = util::Parent::new(&volume.root, Path::new("dir/renamed")).unwrap();
        let link = util::Parent::new(&volume.root, Path::new("dir/linked")).unwrap();
        let directory = util::Parent::new(&volume.root, Path::new("dir/newdir")).unwrap();
        let file = util::Parent::new(&volume.root, Path::new("dir/file")).unwrap();
        std::fs::rename(root.path().join("dir"), root.path().join("original")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("dir")).unwrap();

        LxVolume::rename_at(&source, &destination, 0).unwrap();
        LxVolume::link_at(&link_source, &link).unwrap();
        LxVolume::mkdir_at(&directory, super::super::LxCreateOptions::default()).unwrap();
        let path = file.proc_path().unwrap();
        // SAFETY: All pathname, attribute-name, and value buffers are valid for the call.
        unsafe {
            util::check_lx_errno(libc::lsetxattr(
                path.as_ptr(),
                c"user.test".as_ptr(),
                b"inside".as_ptr().cast(),
                6,
                0,
            ))
            .unwrap();
        }
        assert_eq!(
            std::fs::read(root.path().join("original/renamed")).unwrap(),
            b"rename"
        );
        assert_eq!(
            std::fs::read(root.path().join("original/linked")).unwrap(),
            b"link"
        );
        assert!(root.path().join("original/newdir").is_dir());
        assert_eq!(
            volume
                .get_xattr(Path::new("original/file"), "user.test".as_ref(), None)
                .unwrap(),
            6
        );
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
    }

    #[test]
    fn chmod_does_not_follow_final_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("file");
        std::fs::write(&target, b"outside").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&target, root.path().join("link")).unwrap();
        let volume = LxVolume::new(root.path(), &super::super::LxVolumeOptions::new()).unwrap();
        match volume.set_attr_stat(
            Path::new("link"),
            SetAttributes {
                mode: Some(0o400),
                ..Default::default()
            },
        ) {
            Ok(stat) => assert!(lx::s_islnk(stat.mode)),
            Err(error) => assert_eq!(error, lx::Error::ENOTSUP),
        }
        assert_eq!(
            std::fs::metadata(target).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn renamed_root_is_not_reopened_by_host_path() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let share = root.path().join("share");
        std::fs::create_dir(&share).unwrap();
        std::fs::write(share.join("file"), b"inside").unwrap();
        std::fs::write(outside.path().join("file"), b"outside").unwrap();
        let volume = LxVolume::new(&share, &super::super::LxVolumeOptions::new()).unwrap();
        std::fs::rename(&share, root.path().join("original")).unwrap();
        std::os::unix::fs::symlink(outside.path(), &share).unwrap();
        let original_inode = volume.lstat(Path::new("")).unwrap().inode_id;
        let reopened = volume.open(Path::new(""), lx::O_DIRECTORY, None).unwrap();
        assert_eq!(reopened.fstat().unwrap().inode_id, original_inode);
        let file = volume.open(Path::new("file"), lx::O_RDONLY, None).unwrap();
        let mut buffer = [0; 6];
        assert_eq!(file.pread(&mut buffer, 0).unwrap(), 6);
        assert_eq!(&buffer, b"inside");
        volume
            .set_xattr(Path::new(""), "user.test".as_ref(), b"root", 0)
            .unwrap();
        assert_eq!(
            volume
                .get_xattr(Path::new(""), "user.test".as_ref(), None)
                .unwrap(),
            4
        );
    }
}
