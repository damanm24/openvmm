// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! A Windows [`DiskIo`] implementation backed by the executor's kernel IoRing
//! (`IORING_VERSION_3`) via [`pal_async::driver::Driver::io_ring_submit`].

#![cfg(windows)]

pub use disk_file::Metadata;

use disk_backend::DiskError;
use disk_backend::DiskIo;
use guestmem::MemoryRead;
use guestmem::MemoryWrite;
use inspect::Inspect;
use pal_async::driver::Driver;
use pal_async::windows::ioring::IoRingOp;
use scsi_buffers::BounceBuffer;
use scsi_buffers::RequestBuffers;
use std::fs;
use std::io;
use std::os::windows::io::AsHandle;
use std::os::windows::io::AsRawHandle;
use std::os::windows::io::BorrowedHandle;
use std::sync::Arc;
use std::sync::atomic::AtomicU8;

/// Maximum number of zero-copy segments submitted for one request before
/// falling back to a single contiguous bounce buffer.
///
/// Covers 256 KiB even when every 4 KiB guest page is discontiguous (contiguous
/// guest RAM collapses to 1 segment regardless of I/O size) while keeping one
/// fragmented request from dominating the 256-entry IoRing submission queue.
const MAX_ZERO_COPY_SEGMENTS: usize = 64;
/// Inline `LockedIoBuffers` capacity stored inside the async future.
///
/// Kept at 16 (matching `disk_vmdk::io_uring`) so `IoRingDisk` and wrapper
/// futures fit inside `disk_backend::ASYNC_DISK_STACK_SIZE` (1,256 B) without
/// spilling `StackFuture` to the heap.
const INLINE_IOVEC_CAPACITY: usize = 16;
/// Maximum byte length of a single Windows IoRing read/write SQE (1 GiB,
/// sector-aligned).
const MAX_IO_CHUNK: usize = 1 << 30;

/// A disk backed by a Windows file handle using the executor's kernel IoRing
/// (`IORING_VERSION_3`) for deferred, batched asynchronous I/O.
pub struct IoRingDisk {
    file: Arc<fs::File>,
    driver: Box<dyn Driver>,
    metadata: Metadata,
    sector_shift: u32,
    supports_fua: bool,
}

impl std::fmt::Debug for IoRingDisk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IoRingDisk")
            .field("metadata", &self.metadata)
            .field("supports_fua", &self.supports_fua)
            .finish_non_exhaustive()
    }
}

impl Inspect for IoRingDisk {
    fn inspect(&self, req: inspect::Request<'_>) {
        req.respond()
            .field("file", &self.file)
            .field("metadata", self.metadata)
            .field("supports_fua", self.supports_fua);
    }
}

impl AsHandle for IoRingDisk {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.file.as_handle()
    }
}

impl IoRingDisk {
    /// Attempts to open `file` as an IoRing-backed disk using `driver`.
    ///
    /// Returns:
    /// - `Ok(Ok(disk))` on success,
    /// - `Ok(Err(file))` when `driver` does not support Windows IoRing v3
    ///   (returning `file` unchanged so callers can fall back to `FileDisk`),
    /// - `Err(err)` if `metadata.sector_size` exceeds
    ///   [`BounceBuffer::ALIGNMENT`].
    pub fn try_new(
        file: fs::File,
        metadata: Metadata,
        driver: impl Driver,
    ) -> io::Result<Result<Self, fs::File>> {
        assert!(metadata.sector_size.is_power_of_two());
        assert!(metadata.sector_size >= 512);
        if metadata.sector_size as usize > BounceBuffer::ALIGNMENT {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "sector size {} exceeds the bounce buffer alignment {}",
                    metadata.sector_size,
                    BounceBuffer::ALIGNMENT
                ),
            ));
        }
        if !driver.io_ring_probe() {
            return Ok(Err(file));
        }
        let sector_shift = metadata.sector_size.trailing_zeros();
        Ok(Ok(Self {
            file: Arc::new(file),
            driver: Box::new(driver),
            metadata,
            sector_shift,
            supports_fua: false,
        }))
    }

    /// Enables FUA (`FILE_WRITE_FLAGS_WRITE_THROUGH`) for writes.
    ///
    /// This is opt-in because regular Windows files opened for cached I/O
    /// reject `FILE_WRITE_FLAGS_WRITE_THROUGH` with
    /// `ERROR_NOT_SUPPORTED_WITH_CACHED_HANDLE`. Callers should only enable it
    /// for handles that accept write-through I/O (such as VHDMP handles or
    /// files opened with `FILE_FLAG_NO_BUFFERING`).
    pub fn with_fua(mut self) -> Self {
        self.supports_fua = true;
        self
    }

    /// Returns a shared reference to the underlying [`fs::File`].
    pub fn file(&self) -> &Arc<fs::File> {
        &self.file
    }

    /// Returns the underlying [`fs::File`].
    ///
    /// # Panics
    ///
    /// Panics if external [`Arc<fs::File>`] clones obtained from
    /// [`Self::file`] are still alive.
    pub fn into_inner(self) -> fs::File {
        Arc::try_unwrap(self.file).expect("no external file clones")
    }

    fn validate_range(&self, sector: u64, len: usize) -> Result<u64, DiskError> {
        let offset = sector
            .checked_mul(u64::from(self.metadata.sector_size))
            .ok_or(DiskError::IllegalBlock)?;
        let end = offset
            .checked_add(len as u64)
            .ok_or(DiskError::IllegalBlock)?;
        if end > self.metadata.disk_size {
            return Err(DiskError::IllegalBlock);
        }
        Ok(offset)
    }

    /// Submits a contiguous byte slice read (splitting at `MAX_IO_CHUNK` if
    /// needed) and checks for short reads.
    ///
    /// # Safety
    ///
    /// `buf` and `self.file` must remain valid even if the returned future is
    /// leaked while in flight.
    // UNSAFETY: Submits IoRing reads directly into `buf`.
    #[expect(unsafe_code)]
    async unsafe fn read_slice(&self, buf: &[AtomicU8], mut offset: u64) -> Result<(), DiskError> {
        let mut pos = 0;
        while pos < buf.len() {
            let chunk = (buf.len() - pos).min(MAX_IO_CHUNK);
            let op = IoRingOp::Read {
                handle: self.file.as_raw_handle(),
                buffer: buf[pos..].as_ptr().cast_mut().cast(),
                len: chunk as u32,
                offset,
            };
            // SAFETY: Caller guarantees `buf` and `self.file` remain valid
            // across the await (even if leaked).
            let n = unsafe { self.driver.io_ring_submit(op).await }.map_err(DiskError::Io)?;
            if n != chunk {
                return Err(DiskError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "short disk read",
                )));
            }
            pos += chunk;
            offset += chunk as u64;
        }
        Ok(())
    }

    /// Submits a contiguous byte slice write (splitting at `MAX_IO_CHUNK` if
    /// needed) and checks for short writes.
    ///
    /// # Safety
    ///
    /// `buf` and `self.file` must remain valid even if the returned future is
    /// leaked while in flight.
    // UNSAFETY: Submits IoRing writes directly from `buf`.
    #[expect(unsafe_code)]
    async unsafe fn write_slice(
        &self,
        buf: &[AtomicU8],
        mut offset: u64,
        write_through: bool,
    ) -> Result<(), DiskError> {
        let mut pos = 0;
        while pos < buf.len() {
            let chunk = (buf.len() - pos).min(MAX_IO_CHUNK);
            let op = IoRingOp::Write {
                handle: self.file.as_raw_handle(),
                buffer: buf[pos..].as_ptr().cast(),
                len: chunk as u32,
                offset,
                write_through,
            };
            // SAFETY: Caller guarantees `buf` and `self.file` remain valid
            // across the await (even if leaked).
            let n = unsafe { self.driver.io_ring_submit(op).await }.map_err(DiskError::Io)?;
            if n != chunk {
                return Err(DiskError::Io(io::Error::other("short disk write")));
            }
            pos += chunk;
            offset += chunk as u64;
        }
        Ok(())
    }

    /// Reads from the disk at `sector` into `buffers`.
    pub async fn read(&self, buffers: &RequestBuffers<'_>, sector: u64) -> Result<(), DiskError> {
        let len = buffers.len();
        let offset = self.validate_range(sector, len)?;
        if len == 0 {
            return Ok(());
        }

        let alignment = self.metadata.sector_size as usize;
        if buffers.is_aligned(alignment) && buffers.guest_memory().supports_kernel_lock() {
            // Retain an owning `GuestMemory` clone and `Arc<File>` inside this
            // async state machine so both stay alive even if the future is
            // leaked while kernel DMA is in flight.
            let _guest_memory = buffers.guest_memory().clone();
            let _file = self.file.clone();
            let locked = buffers.lock_with_capacity::<INLINE_IOVEC_CAPACITY>(true)?;
            let io_vecs = locked.io_vecs();
            if io_vecs.len() == 1 {
                // UNSAFETY: Zero-copy IoRing read into locked guest pages.
                #[expect(unsafe_code)]
                // SAFETY: `_guest_memory`, `_file`, and `locked` are owned by
                // this async fn state machine across the await (even if
                // leaked), and dropping `io_ring_submit` while in flight aborts.
                return unsafe { self.read_slice(&io_vecs[0], offset).await };
            } else if io_vecs.len() <= MAX_ZERO_COPY_SEGMENTS {
                // Multi-segment scatter read: polling all futures via
                // `try_join_all` queues all SQEs in one turn so the executor
                // submits them in a single `SubmitIoRing` syscall.
                let mut cur = offset;
                let futs = io_vecs.iter().map(|vec| {
                    let seg_off = cur;
                    cur += vec.len() as u64;
                    async move {
                        // UNSAFETY: Zero-copy IoRing read into locked guest pages.
                        #[expect(unsafe_code)]
                        // SAFETY: `_guest_memory`, `_file`, and `locked` outlive
                        // all futures in `try_join_all` (even if leaked).
                        unsafe {
                            self.read_slice(vec, seg_off).await
                        }
                    }
                });
                futures::future::try_join_all(futs).await?;
                return Ok(());
            }
        }

        // Bounce-buffered fallback (unaligned, non-lockable, or >64 segments).
        let _file = self.file.clone();
        let mut bounce = BounceBuffer::new(len);
        // UNSAFETY: Submitting IoRing read into owned `BounceBuffer`.
        #[expect(unsafe_code)]
        // SAFETY: `bounce` and `_file` are owned by this async fn state machine
        // across the await (even if leaked).
        unsafe { self.read_slice(&bounce.io_vecs()[0], offset).await }?;
        buffers.writer().write(bounce.as_mut_bytes())?;
        Ok(())
    }

    /// Writes `buffers` to the disk at `sector`.
    pub async fn write(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
        fua: bool,
    ) -> Result<(), DiskError> {
        let len = buffers.len();
        let offset = self.validate_range(sector, len)?;
        // The handle may be writable even when the disk is read-only, so the
        // disk has to enforce its own flag.
        if self.metadata.read_only {
            return Err(DiskError::ReadOnly);
        }
        if len == 0 {
            return Ok(());
        }

        let write_through = self.supports_fua && fua;
        let alignment = self.metadata.sector_size as usize;
        if buffers.is_aligned(alignment) && buffers.guest_memory().supports_kernel_lock() {
            let _guest_memory = buffers.guest_memory().clone();
            let _file = self.file.clone();
            let locked = buffers.lock_with_capacity::<INLINE_IOVEC_CAPACITY>(false)?;
            let io_vecs = locked.io_vecs();
            if io_vecs.len() == 1 {
                // UNSAFETY: Zero-copy IoRing write from locked guest pages.
                #[expect(unsafe_code)]
                // SAFETY: `_guest_memory`, `_file`, and `locked` are owned by
                // this async fn state machine across the await.
                return unsafe { self.write_slice(&io_vecs[0], offset, write_through).await };
            } else if io_vecs.len() <= MAX_ZERO_COPY_SEGMENTS {
                let mut cur = offset;
                let futs = io_vecs.iter().map(|vec| {
                    let seg_off = cur;
                    cur += vec.len() as u64;
                    async move {
                        // UNSAFETY: Zero-copy IoRing write from locked guest pages.
                        #[expect(unsafe_code)]
                        // SAFETY: `_guest_memory`, `_file`, and `locked` outlive
                        // all futures in `try_join_all`.
                        unsafe {
                            self.write_slice(vec, seg_off, write_through).await
                        }
                    }
                });
                futures::future::try_join_all(futs).await?;
                return Ok(());
            }
        }

        let _file = self.file.clone();
        let mut bounce = BounceBuffer::new(len);
        buffers.reader().read(bounce.as_mut_bytes())?;
        // UNSAFETY: Submitting IoRing write from owned `BounceBuffer`.
        #[expect(unsafe_code)]
        // SAFETY: `bounce` and `_file` are owned by this async fn state machine
        // across the await.
        unsafe {
            self.write_slice(&bounce.io_vecs()[0], offset, write_through)
                .await
        }
    }

    /// Flushes all buffered writes to stable storage.
    pub async fn flush(&self) -> Result<(), DiskError> {
        if self.metadata.read_only {
            return Ok(());
        }
        let _file = self.file.clone();
        let op = IoRingOp::Flush {
            handle: _file.as_raw_handle(),
        };
        // UNSAFETY: Submitting IoRing flush for owned `_file`.
        #[expect(unsafe_code)]
        // SAFETY: `_file` stays alive across the await (even if leaked).
        unsafe { self.driver.io_ring_submit(op).await }.map_err(DiskError::Io)?;
        Ok(())
    }
}

impl DiskIo for IoRingDisk {
    fn disk_type(&self) -> &str {
        "ioring"
    }

    fn sector_count(&self) -> u64 {
        self.metadata.disk_size >> self.sector_shift
    }

    fn sector_size(&self) -> u32 {
        self.metadata.sector_size
    }

    fn is_read_only(&self) -> bool {
        self.metadata.read_only
    }

    fn disk_id(&self) -> Option<[u8; 16]> {
        None
    }

    fn physical_sector_size(&self) -> u32 {
        self.metadata.physical_sector_size
    }

    fn is_fua_respected(&self) -> bool {
        self.supports_fua
    }

    async fn read_vectored(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
    ) -> Result<(), DiskError> {
        self.read(buffers, sector).await
    }

    async fn write_vectored(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
        fua: bool,
    ) -> Result<(), DiskError> {
        self.write(buffers, sector, fua).await
    }

    async fn sync_cache(&self) -> Result<(), DiskError> {
        self.flush().await
    }

    async fn unmap(
        &self,
        sector: u64,
        count: u64,
        _block_level_only: bool,
    ) -> Result<(), DiskError> {
        if sector
            .checked_add(count)
            .is_none_or(|end| end > self.sector_count())
        {
            return Err(DiskError::IllegalBlock);
        }
        if self.metadata.read_only {
            return Err(DiskError::ReadOnly);
        }
        Ok(())
    }

    fn unmap_behavior(&self) -> disk_backend::UnmapBehavior {
        disk_backend::UnmapBehavior::Ignored
    }
}

#[cfg(test)]
mod tests {
    use super::IoRingDisk;
    use super::MAX_ZERO_COPY_SEGMENTS;
    use super::Metadata;
    use disk_backend::Disk;
    use disk_backend::DiskError;
    use disk_backend::DiskIo;
    use guestmem::GuestMemory;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use pal_async::driver::Driver;
    use scsi_buffers::OwnedRequestBuffers;
    use std::io;
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_NO_BUFFERING;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED;

    const DISK_SIZE: u64 = 1024 * 1024;
    /// Mirrors `disk_backend::ASYNC_DISK_STACK_SIZE` so we catch `StackFuture`
    /// heap spills at test time.
    const ASYNC_DISK_STACK_SIZE: usize = 1256;

    fn open_test_disk(
        driver: DefaultDriver,
        unbuffered: bool,
    ) -> Option<(tempfile::TempDir, IoRingDisk)> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk.img");
        let flags = if unbuffered {
            FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING
        } else {
            FILE_FLAG_OVERLAPPED
        };
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(flags)
            .open(&path)
            .unwrap();
        file.set_len(DISK_SIZE).unwrap();
        let supported = driver.io_ring_probe();
        let mut disk = match IoRingDisk::try_new(
            file,
            Metadata {
                disk_size: DISK_SIZE,
                sector_size: 512,
                physical_sector_size: 4096,
                read_only: false,
            },
            driver,
        )
        .unwrap()
        {
            Ok(disk) => disk,
            Err(_) => {
                assert!(!supported);
                return None;
            }
        };
        if unbuffered {
            disk = disk.with_fua();
        }
        Some((dir, disk))
    }

    #[async_test]
    async fn rejects_sector_size_exceeding_bounce_alignment(driver: DefaultDriver) {
        let dir = tempfile::tempdir().unwrap();
        let file = std::fs::File::create(dir.path().join("big_sector.img")).unwrap();
        let err = IoRingDisk::try_new(
            file,
            Metadata {
                disk_size: DISK_SIZE,
                sector_size: 8192,
                physical_sector_size: 8192,
                read_only: false,
            },
            driver,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }

    #[async_test]
    async fn futures_fit_inline_in_disk_stack_future(driver: DefaultDriver) {
        let Some((_dir, disk)) = open_test_disk(driver, false) else {
            return;
        };
        let gm = GuestMemory::allocate(4096);
        let bufs = OwnedRequestBuffers::linear(0, 4096, true);
        let req = bufs.buffer(&gm);
        let read_size = size_of_val(&disk.read_vectored(&req, 0));
        let write_size = size_of_val(&disk.write_vectored(&req, 0, false));
        let flush_size = size_of_val(&disk.sync_cache());
        assert!(
            read_size <= ASYNC_DISK_STACK_SIZE,
            "read_vectored future ({read_size} B) exceeds ASYNC_DISK_STACK_SIZE ({ASYNC_DISK_STACK_SIZE} B)"
        );
        assert!(
            write_size <= ASYNC_DISK_STACK_SIZE,
            "write_vectored future ({write_size} B) exceeds ASYNC_DISK_STACK_SIZE ({ASYNC_DISK_STACK_SIZE} B)"
        );
        assert!(
            flush_size <= ASYNC_DISK_STACK_SIZE,
            "sync_cache future ({flush_size} B) exceeds ASYNC_DISK_STACK_SIZE ({ASYNC_DISK_STACK_SIZE} B)"
        );
    }

    #[async_test]
    async fn sector_range_conformance(driver: DefaultDriver) {
        for unbuffered in [false, true] {
            let Some((_dir, disk)) = open_test_disk(driver.clone(), unbuffered) else {
                return;
            };
            let disk = Disk::new(disk).unwrap();
            storage_tests::sector_range::test_disk_sector_range_conformance(&disk).await;
        }
    }

    #[async_test]
    async fn concurrent_rw_unaligned_fragmented_and_into_inner(driver: DefaultDriver) {
        let Some((_dir, disk)) = open_test_disk(driver, true) else {
            return;
        };
        assert!(disk.is_fua_respected());

        const COUNT: usize = 32;
        const IO_LEN: usize = 4096;
        let gm = GuestMemory::allocate(COUNT * IO_LEN);
        for i in 0..COUNT {
            gm.write_at((i * IO_LEN) as u64, &[i as u8 ^ 0x5a; IO_LEN])
                .unwrap();
        }

        futures::future::try_join_all((0..COUNT).map(|i| {
            let gm = &gm;
            let disk = &disk;
            async move {
                let bufs = OwnedRequestBuffers::linear((i * IO_LEN) as u64, IO_LEN, false);
                disk.write_vectored(&bufs.buffer(gm), (i * (IO_LEN / 512)) as u64, i % 2 == 0)
                    .await
            }
        }))
        .await
        .unwrap();
        disk.sync_cache().await.unwrap();

        // Unaligned read back into guest memory exercises BounceBuffer fallback.
        let unaligned_gm = GuestMemory::allocate(2 * IO_LEN);
        let bufs = OwnedRequestBuffers::new_unaligned(&[0, 1], 19, IO_LEN);
        disk.read_vectored(&bufs.buffer(&unaligned_gm), 0)
            .await
            .unwrap();
        let mut got = vec![0u8; IO_LEN];
        unaligned_gm.read_at(19, &mut got).unwrap();
        assert_eq!(got, vec![0x5a; IO_LEN]);

        // Fragmented request exceeding MAX_ZERO_COPY_SEGMENTS exercises bounce fallback.
        let frag_pages = MAX_ZERO_COPY_SEGMENTS + 2;
        let frag_gm = GuestMemory::allocate(frag_pages * 2 * IO_LEN);
        let write_gpns: Vec<u64> = (0..frag_pages).map(|p| (p * 2) as u64).collect();
        let read_gpns: Vec<u64> = (0..frag_pages).map(|p| (p * 2 + 1) as u64).collect();
        for (i, &gpn) in write_gpns.iter().enumerate() {
            frag_gm
                .write_at(gpn * IO_LEN as u64, &[i as u8; IO_LEN])
                .unwrap();
        }
        let frag_write = OwnedRequestBuffers::new(&write_gpns);
        disk.write_vectored(&frag_write.buffer(&frag_gm), 0, false)
            .await
            .unwrap();
        let frag_read = OwnedRequestBuffers::new(&read_gpns);
        disk.read_vectored(&frag_read.buffer(&frag_gm), 0)
            .await
            .unwrap();
        for (i, &gpn) in read_gpns.iter().enumerate() {
            let mut page = vec![0u8; IO_LEN];
            frag_gm.read_at(gpn * IO_LEN as u64, &mut page).unwrap();
            assert_eq!(page, vec![i as u8; IO_LEN]);
        }

        let file = disk.into_inner();
        assert_eq!(file.metadata().unwrap().len(), DISK_SIZE);
    }

    #[async_test]
    async fn read_only_enforced_and_short_read_returns_eof(driver: DefaultDriver) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("readonly.img");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(&path)
            .unwrap();
        // Truncate shorter than metadata.disk_size to trigger a short read.
        file.set_len(512 + 256).unwrap();
        let Ok(disk) = IoRingDisk::try_new(
            file,
            Metadata {
                disk_size: DISK_SIZE,
                sector_size: 512,
                physical_sector_size: 4096,
                read_only: true,
            },
            driver,
        )
        .unwrap() else {
            return;
        };

        let gm = GuestMemory::allocate(4096);
        let write_bufs = OwnedRequestBuffers::linear(0, 512, false);
        assert!(matches!(
            disk.write_vectored(&write_bufs.buffer(&gm), 0, false).await,
            Err(DiskError::ReadOnly)
        ));
        assert!(matches!(
            disk.unmap(0, 1, false).await,
            Err(DiskError::ReadOnly)
        ));
        disk.sync_cache().await.unwrap();

        let read_bufs = OwnedRequestBuffers::linear(0, 512, true);
        let res = disk.read_vectored(&read_bufs.buffer(&gm), 1).await;
        assert!(
            matches!(res, Err(DiskError::Io(ref e)) if e.kind() == io::ErrorKind::UnexpectedEof),
            "{res:?}"
        );
    }
}
