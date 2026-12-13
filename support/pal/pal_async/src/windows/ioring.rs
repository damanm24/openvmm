// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Windows IoRing (`IORING_VERSION_3`) submission traits and IOCP executor
//! integration.
//!
//! Mirrors Linux's `pal_async::io_uring` and `epoll_uring`:
//!
//! - [`IoRingDriver`] / [`IoRingSubmit`] expose Windows IoRing submission on
//!   [`crate::driver::Driver`].
//! - [`IocpIoRing`] lazily creates one kernel IoRing per IOCP executor,
//!   with zero extra OS threads. Completions wake the IOCP loop via a
//!   [`pal::windows::WaitPacket`] on the ring's completion event.
//! - SQEs are never submitted eagerly on each poll. On-thread callers push
//!   directly into the SQ with no lock and no syscall; `IocpBackend::run`
//!   flushes the entire turn's batch in a single `SubmitIoRing(0, 0)` right
//!   before sleeping and immediately drains synchronous CQEs (e.g. cached hits)
//!   before deciding whether to call `GetQueuedCompletionStatusEx`.
//! - Completion state is embedded intrusively inside each pinned `IoFuture`
//!   (`UserData = &Mutex<CompletionState> as usize`), avoiding per-I/O `Arc`,
//!   `Slab`, or `Vec` allocations and eliminating `UserData` reuse races.

// UNSAFETY: Interacts with Windows IoRing FFI, raw pointers for intrusive
// completion tracking, `WaitPacket` association, and `Pin` projections.
#![expect(unsafe_code)]

use crate::waker::WakerList;
use loan_cell::LoanCell;
use pal::windows::IoCompletionPort;
use pal::windows::WaitPacket;
use pal_event::Event;
use parking_lot::Mutex;
use std::cell::Cell;
use std::cell::RefCell;
use std::cell::RefMut;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::marker::PhantomPinned;
use std::os::windows::io::AsHandle;
use std::os::windows::io::AsRawHandle;
use std::os::windows::io::RawHandle;
use std::pin::Pin;
use std::process::abort;
use std::ptr::null_mut;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use windows_result::HRESULT;
use windows_sys::Win32::Foundation::S_FALSE;
use windows_sys::Win32::Storage::FileSystem::FILE_FLUSH_DEFAULT;
use windows_sys::Win32::Storage::FileSystem::FILE_FLUSH_MODE;
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_FLAGS;
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_FLAGS_NONE;
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_FLAGS_WRITE_THROUGH;
use windows_sys::Win32::Storage::FileSystem::HIORING;
use windows_sys::Win32::Storage::FileSystem::IORING_BUFFER_REF;
use windows_sys::Win32::Storage::FileSystem::IORING_BUFFER_REF_0;
use windows_sys::Win32::Storage::FileSystem::IORING_CAPABILITIES;
use windows_sys::Win32::Storage::FileSystem::IORING_CQE;
use windows_sys::Win32::Storage::FileSystem::IORING_CREATE_ADVISORY_FLAGS_NONE;
use windows_sys::Win32::Storage::FileSystem::IORING_CREATE_FLAGS;
use windows_sys::Win32::Storage::FileSystem::IORING_CREATE_REQUIRED_FLAGS_NONE;
use windows_sys::Win32::Storage::FileSystem::IORING_FEATURE_SET_COMPLETION_EVENT;
use windows_sys::Win32::Storage::FileSystem::IORING_HANDLE_REF;
use windows_sys::Win32::Storage::FileSystem::IORING_HANDLE_REF_0;
use windows_sys::Win32::Storage::FileSystem::IORING_INFO;
use windows_sys::Win32::Storage::FileSystem::IORING_OP_CODE;
use windows_sys::Win32::Storage::FileSystem::IORING_OP_FLUSH;
use windows_sys::Win32::Storage::FileSystem::IORING_OP_READ;
use windows_sys::Win32::Storage::FileSystem::IORING_OP_WRITE;
use windows_sys::Win32::Storage::FileSystem::IORING_REF_RAW;
use windows_sys::Win32::Storage::FileSystem::IORING_SQE_FLAGS;
use windows_sys::Win32::Storage::FileSystem::IORING_VERSION;
use windows_sys::Win32::Storage::FileSystem::IORING_VERSION_3;
use windows_sys::Win32::Storage::FileSystem::IOSQE_FLAGS_NONE;

/// Desired submission queue depth (clamped to host capabilities).
const DESIRED_SQ_SIZE: u32 = 256;
/// Desired completion queue depth (clamped to host capabilities).
const DESIRED_CQ_SIZE: u32 = 512;

/// Dynamically loaded Windows IoRing v3 APIs from `kernelbase.dll`.
///
/// Using `pal::delayload!` allows binaries to load on Windows 10 and Windows
/// Server 2022 where IoRing v3 exports (`BuildIoRingWriteFile`,
/// `BuildIoRingFlushFile`) are absent, letting callers fall back at runtime.
mod api {
    use super::*;
    use windows_sys::Win32::Foundation::HANDLE;

    pal::delayload! {"kernelbase.dll" {
        pub fn QueryIoRingCapabilities(capabilities: *mut IORING_CAPABILITIES) -> HRESULT;
        pub fn CreateIoRing(
            ioringversion: IORING_VERSION,
            flags: IORING_CREATE_FLAGS,
            submissionqueuesize: u32,
            completionqueuesize: u32,
            h: *mut HIORING,
        ) -> HRESULT;
        pub fn CloseIoRing(ioring: HIORING) -> HRESULT;
        pub fn GetIoRingInfo(ioring: HIORING, info: *mut IORING_INFO) -> HRESULT;
        pub fn IsIoRingOpSupported(ioring: HIORING, op: IORING_OP_CODE) -> i32;
        pub fn SetIoRingCompletionEvent(ioring: HIORING, hevent: HANDLE) -> HRESULT;
        pub fn BuildIoRingReadFile(
            ioring: HIORING,
            fileref: IORING_HANDLE_REF,
            dataref: IORING_BUFFER_REF,
            numberofbytestoread: u32,
            fileoffset: u64,
            userdata: usize,
            sqeflags: IORING_SQE_FLAGS,
        ) -> HRESULT;
        pub fn BuildIoRingWriteFile(
            ioring: HIORING,
            fileref: IORING_HANDLE_REF,
            bufferref: IORING_BUFFER_REF,
            numberofbytestowrite: u32,
            fileoffset: u64,
            writeflags: FILE_WRITE_FLAGS,
            userdata: usize,
            sqeflags: IORING_SQE_FLAGS,
        ) -> HRESULT;
        pub fn BuildIoRingFlushFile(
            ioring: HIORING,
            fileref: IORING_HANDLE_REF,
            flushmode: FILE_FLUSH_MODE,
            userdata: usize,
            sqeflags: IORING_SQE_FLAGS,
        ) -> HRESULT;
        pub fn SubmitIoRing(
            ioring: HIORING,
            waitoperations: u32,
            milliseconds: u32,
            submittedentries: *mut u32,
        ) -> HRESULT;
        pub fn PopIoRingCompletion(ioring: HIORING, cqe: *mut IORING_CQE) -> HRESULT;
    }}

    pub fn all_present() -> bool {
        is_supported::QueryIoRingCapabilities()
            && is_supported::CreateIoRing()
            && is_supported::CloseIoRing()
            && is_supported::GetIoRingInfo()
            && is_supported::IsIoRingOpSupported()
            && is_supported::SetIoRingCompletionEvent()
            && is_supported::BuildIoRingReadFile()
            && is_supported::BuildIoRingWriteFile()
            && is_supported::BuildIoRingFlushFile()
            && is_supported::SubmitIoRing()
            && is_supported::PopIoRingCompletion()
    }
}

fn check_hr(hr: HRESULT) -> io::Result<()> {
    hr.ok().map_err(io::Error::from)
}

/// Returns whether this Windows host supports IoRing v3 with completion
/// events.
pub fn is_supported() -> bool {
    if !api::all_present() {
        return false;
    }
    let mut caps = IORING_CAPABILITIES::default();
    // SAFETY: `caps` is valid for write.
    let hr = unsafe { api::QueryIoRingCapabilities(&mut caps) };
    hr.is_ok()
        && caps.MaxVersion >= IORING_VERSION_3
        && (caps.FeatureFlags & IORING_FEATURE_SET_COMPLETION_EVENT) != 0
}

/// A single Windows IoRing v3 file operation.
#[derive(Debug, Clone, Copy)]
pub enum IoRingOp {
    /// Asynchronous file read into `buffer[..len]` at `offset`.
    Read {
        /// Raw Win32 file handle.
        handle: RawHandle,
        /// Writable destination buffer pointer.
        buffer: *mut u8,
        /// Number of bytes to read.
        len: u32,
        /// File byte offset.
        offset: u64,
    },
    /// Asynchronous file write from `buffer[..len]` at `offset`.
    Write {
        /// Raw Win32 file handle.
        handle: RawHandle,
        /// Readable source buffer pointer.
        buffer: *const u8,
        /// Number of bytes to write.
        len: u32,
        /// File byte offset.
        offset: u64,
        /// When `true`, submits with `FILE_WRITE_FLAGS_WRITE_THROUGH`.
        write_through: bool,
    },
    /// Asynchronous file flush (`BuildIoRingFlushFile`).
    Flush {
        /// Raw Win32 file handle.
        handle: RawHandle,
    },
}

// SAFETY: `IoRingOp` is a plain descriptor of raw handle/buffer addresses;
// lifetime and thread-safety of the referenced handle and buffer are guaranteed
// by the `unsafe fn submit` contract (mirroring `io_uring::squeue::Entry`).
unsafe impl Send for IoRingOp {}

/// Component trait for Windows drivers that optionally support IoRing
/// submission.
///
/// All types that participate in the `Driver` blanket impl on Windows must
/// implement this trait. There is no default — implementors must explicitly
/// return `None` if they do not support IoRing, so wrapper types do not
/// silently drop the capability.
pub trait IoRingDriver {
    /// The type used to submit IoRing operations.
    ///
    /// Use [`NoIoRing`] if the driver does not support IoRing.
    type Submitter: IoRingSubmit;

    /// Returns an IoRing submitter if supported by this host and driver.
    fn io_ring_submitter(&self) -> Option<&Self::Submitter>;
}

/// A type that represents the absence of IoRing support.
pub enum NoIoRing {}

impl IoRingSubmit for NoIoRing {
    fn probe(&self) -> bool {
        match *self {}
    }

    unsafe fn submit(&self, _op: IoRingOp) -> impl Future<Output = io::Result<usize>> + Send + '_ {
        (match *self {}) as std::future::Pending<_>
    }
}

/// Trait for submitting Windows IoRing operations.
pub trait IoRingSubmit: Send + Sync {
    /// Returns whether Windows IoRing v3 (read, write, flush) is supported.
    fn probe(&self) -> bool;

    /// Submits an [`IoRingOp`] for deferred, batched asynchronous execution.
    ///
    /// Returns a future that resolves to the number of bytes transferred (or
    /// `0` for [`IoRingOp::Flush`]). The future **aborts the process** if
    /// dropped while the I/O is in flight, because the kernel holds pointers
    /// to the future's buffers and intrusive completion state.
    ///
    /// # Safety
    ///
    /// The file handle and any buffer referenced by `op` must remain valid for
    /// the lifetime of the returned future (and if the future is leaked, they
    /// must remain valid as well — e.g. owned inside the awaiting `async fn`
    /// state machine).
    unsafe fn submit(&self, op: IoRingOp) -> impl Future<Output = io::Result<usize>> + Send + '_;
}

/// Owned Windows `HIORING` handle closed on drop.
struct IoRingHandle(HIORING);

// SAFETY: SQ/CQ access is serialized onto the owning IOCP thread via
// `LocalIoRing`; ownership may transfer across threads on setup/teardown.
unsafe impl Send for IoRingHandle {}

impl IoRingHandle {
    fn create(sq_size: u32, cq_size: u32) -> io::Result<Self> {
        let flags = IORING_CREATE_FLAGS {
            Required: IORING_CREATE_REQUIRED_FLAGS_NONE,
            Advisory: IORING_CREATE_ADVISORY_FLAGS_NONE,
        };
        let mut handle: HIORING = null_mut();
        // SAFETY: `flags` is initialized and `handle` receives the created ring.
        check_hr(unsafe {
            api::CreateIoRing(IORING_VERSION_3, flags, sq_size, cq_size, &mut handle)
        })?;
        Ok(Self(handle))
    }

    fn info(&self) -> io::Result<IORING_INFO> {
        let mut info = IORING_INFO::default();
        // SAFETY: `self.0` is a valid ring handle and `info` is valid for write.
        check_hr(unsafe { api::GetIoRingInfo(self.0, &mut info) })?;
        Ok(info)
    }

    fn is_op_supported(&self, op: IORING_OP_CODE) -> bool {
        // SAFETY: `self.0` is a valid ring handle.
        unsafe { api::IsIoRingOpSupported(self.0, op) != 0 }
    }

    fn set_completion_event(&self, event: &Event) -> io::Result<()> {
        // SAFETY: `self.0` and `event` are valid; `event` outlives `self`.
        check_hr(unsafe {
            api::SetIoRingCompletionEvent(self.0, event.as_handle().as_raw_handle())
        })
    }

    /// # Safety
    ///
    /// Caller guarantees handle, buffer, and `user_data` validity through CQE
    /// completion.
    unsafe fn build_op(&self, op: IoRingOp, user_data: usize) -> io::Result<()> {
        let raw_file = |handle: RawHandle| IORING_HANDLE_REF {
            Kind: IORING_REF_RAW,
            Handle: IORING_HANDLE_REF_0 { Handle: handle },
        };
        let raw_buf = |addr: *mut core::ffi::c_void| IORING_BUFFER_REF {
            Kind: IORING_REF_RAW,
            Buffer: IORING_BUFFER_REF_0 { Address: addr },
        };
        match op {
            IoRingOp::Read {
                handle,
                buffer,
                len,
                offset,
            } => {
                // SAFETY: Caller guarantees buffer & handle validity.
                check_hr(unsafe {
                    api::BuildIoRingReadFile(
                        self.0,
                        raw_file(handle),
                        raw_buf(buffer.cast()),
                        len,
                        offset,
                        user_data,
                        IOSQE_FLAGS_NONE,
                    )
                })
            }
            IoRingOp::Write {
                handle,
                buffer,
                len,
                offset,
                write_through,
            } => {
                let flags = if write_through {
                    FILE_WRITE_FLAGS_WRITE_THROUGH
                } else {
                    FILE_WRITE_FLAGS_NONE
                };
                // SAFETY: Caller guarantees buffer & handle validity.
                check_hr(unsafe {
                    api::BuildIoRingWriteFile(
                        self.0,
                        raw_file(handle),
                        raw_buf(buffer.cast_mut().cast()),
                        len,
                        offset,
                        flags,
                        user_data,
                        IOSQE_FLAGS_NONE,
                    )
                })
            }
            IoRingOp::Flush { handle } => {
                // SAFETY: Caller guarantees handle validity.
                check_hr(unsafe {
                    api::BuildIoRingFlushFile(
                        self.0,
                        raw_file(handle),
                        FILE_FLUSH_DEFAULT,
                        user_data,
                        IOSQE_FLAGS_NONE,
                    )
                })
            }
        }
    }

    fn submit_nowait(&self) -> (io::Result<()>, u32) {
        let mut submitted = 0;
        // SAFETY: `self.0` is valid and `submitted` is valid for write.
        let res = check_hr(unsafe { api::SubmitIoRing(self.0, 0, 0, &mut submitted) });
        (res, submitted)
    }

    fn pop_completion(&self) -> io::Result<Option<IORING_CQE>> {
        let mut cqe = IORING_CQE::default();
        // SAFETY: `self.0` is valid and `cqe` is valid for write.
        let hr = unsafe { api::PopIoRingCompletion(self.0, &mut cqe) };
        if hr.0 == S_FALSE {
            return Ok(None);
        }
        check_hr(hr)?;
        Ok(Some(cqe))
    }
}

impl Drop for IoRingHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is owned and no other thread accesses it during drop.
        let _ = unsafe { api::CloseIoRing(self.0) };
    }
}

/// Thread-local proof of ownership for on-thread IoRing SQ/CQ access.
///
/// Lent by [`super::iocp::IocpBackend::run`] and borrowed by
/// [`IocpIoRing::queue_op`] to take the lock-free on-thread fast path.
pub(crate) struct IocpIoRingThreadState {
    ring: RefCell<*const IocpIoRing>,
}

impl IocpIoRingThreadState {
    pub(crate) fn new(ring: *const IocpIoRing) -> Self {
        Self {
            ring: RefCell::new(ring),
        }
    }

    /// Sets the active ring for this IOCP thread and returns a [`LocalIoRing`]
    /// granting exclusive SQ/CQ access.
    ///
    /// # Safety
    ///
    /// Must only be called from the single thread running the owning
    /// `IocpBackend` event loop.
    pub(crate) unsafe fn set_ring<'a>(&'a self, ring: &'a IocpIoRing) -> LocalIoRing<'a> {
        let mut r = self.ring.borrow_mut();
        *r = ring;
        LocalIoRing(r)
    }

    pub(crate) fn matching_ring(&self, ring: &IocpIoRing) -> Option<LocalIoRing<'_>> {
        let r = self.ring.borrow_mut();
        if !std::ptr::eq(*r, ring) {
            return None;
        }
        Some(LocalIoRing(r))
    }
}

// SAFETY: The raw pointer is only dereferenced on the thread that owns the
// loan, which is the owning `IocpBackend` thread.
unsafe impl Send for IocpIoRingThreadState {}
// SAFETY: Accessed only on the owning thread via `LoanCell`.
unsafe impl Sync for IocpIoRingThreadState {}

thread_local! {
    pub(crate) static IOCP_IORING_STATE: LoanCell<IocpIoRingThreadState> =
        const { LoanCell::new() };
}

struct QueuedOp {
    op: IoRingOp,
    user_data: usize,
}

// SAFETY: `IoRingOp` is `Send` and `user_data` is a pinned
// `*const Mutex<CompletionState>` guaranteed valid until completion.
unsafe impl Send for QueuedOp {}

/// An IoRing integrated directly into the IOCP executor backend.
///
/// Field drop order is load-bearing: `wait_packet` and `handle` (`CloseIoRing`)
/// MUST drop before `completion_event`.
pub struct IocpIoRing {
    /// Remote queue for off-thread submitters.
    remote_queue: Mutex<VecDeque<QueuedOp>>,
    /// Hint flag so `flush_and_drain` skips locking `remote_queue` when empty.
    has_remote: AtomicBool,
    /// On-thread overflow queue used when `in_flight` reaches `cq_size`.
    /// Only accessed on the IOCP thread via `LocalIoRing`.
    overflow_queue: RefCell<VecDeque<QueuedOp>>,
    /// Unsubmitted `UserData` pointers currently staged in the user-mode SQ
    /// awaiting the next `SubmitIoRing`, so a `SubmitIoRing` failure can
    /// cleanly fail unsubmitted entries without hanging their futures.
    /// Only accessed on the IOCP thread via `LocalIoRing`.
    staged_user_datas: RefCell<Vec<usize>>,
    /// Number of SQEs submitted to the kernel whose CQEs have not yet been
    /// popped. Only accessed on the IOCP thread via `LocalIoRing`.
    in_flight: Cell<u32>,
    /// Whether `wait_packet` is currently associated with the IOCP.
    /// Only accessed on the IOCP thread via `LocalIoRing`.
    wait_armed: Cell<bool>,
    /// Poison error if `SubmitIoRing` or `PopIoRingCompletion` fails.
    /// Only accessed on the IOCP thread via `LocalIoRing`.
    poisoned: RefCell<Option<String>>,
    /// NT wait completion packet delivering `completion_event` to the IOCP.
    wait_packet: WaitPacket,
    /// Owned `HIORING` handle. Only accessed on the IOCP thread via `LocalIoRing`.
    handle: IoRingHandle,
    /// Event signaled by Windows when CQEs are posted to the ring.
    completion_event: Event,
    sq_size: u32,
    cq_size: u32,
    /// Callback to post `KEY_WAKEUP` to the owning IOCP from off-thread
    /// submitters.
    wake_iocp: Box<dyn Fn() + Send + Sync>,
}

// SAFETY: `overflow_queue`, `staged_user_datas`, `in_flight`, `wait_armed`,
// `poisoned`, `wait_packet`, and `handle` are ONLY ever accessed on the single
// owning IOCP thread via `LocalIoRing` (which borrows `IOCP_IORING_STATE`).
// Off-thread callers touch only `remote_queue` (Mutex), `has_remote`
// (AtomicBool), and `wake_iocp` (Send + Sync).
unsafe impl Sync for IocpIoRing {}

impl std::fmt::Debug for IocpIoRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IocpIoRing")
            .field("sq_size", &self.sq_size)
            .field("cq_size", &self.cq_size)
            .finish_non_exhaustive()
    }
}

impl Drop for IocpIoRing {
    fn drop(&mut self) {
        // Disassociate the wait packet before closing the ring or event.
        if *self.wait_armed.get_mut() {
            self.wait_packet.cancel(true);
            *self.wait_armed.get_mut() = false;
        }
    }
}

impl IocpIoRing {
    /// Attempts to create a new IoRing bound to an `IocpBackend`.
    ///
    /// Returns `None` if Windows IoRing v3 (read, write, flush, completion
    /// events) is not supported on this host.
    pub(crate) fn try_new(wake_iocp: impl Fn() + Send + Sync + 'static) -> Option<Self> {
        if !is_supported() {
            return None;
        }

        let mut caps = IORING_CAPABILITIES::default();
        // SAFETY: `caps` is valid for write.
        if unsafe { api::QueryIoRingCapabilities(&mut caps) }.is_err() {
            return None;
        }

        let sq_req = DESIRED_SQ_SIZE.min(caps.MaxSubmissionQueueSize).max(1);
        let cq_req = DESIRED_CQ_SIZE.min(caps.MaxCompletionQueueSize).max(sq_req);
        let handle = IoRingHandle::create(sq_req, cq_req).ok()?;

        for op in [IORING_OP_READ, IORING_OP_WRITE, IORING_OP_FLUSH] {
            if !handle.is_op_supported(op) {
                return None;
            }
        }

        let info = handle.info().ok()?;
        let completion_event = Event::new();
        handle.set_completion_event(&completion_event).ok()?;
        let wait_packet = WaitPacket::new().ok()?;

        Some(Self {
            remote_queue: Mutex::new(VecDeque::new()),
            has_remote: AtomicBool::new(false),
            overflow_queue: RefCell::new(VecDeque::new()),
            staged_user_datas: RefCell::new(Vec::with_capacity(info.SubmissionQueueSize as usize)),
            in_flight: Cell::new(0),
            wait_armed: Cell::new(false),
            poisoned: RefCell::new(None),
            wait_packet,
            handle,
            completion_event,
            sq_size: info.SubmissionQueueSize,
            cq_size: info.CompletionQueueSize,
            wake_iocp: Box::new(wake_iocp),
        })
    }

    /// Queues `op` for deferred batched submission.
    ///
    /// On-thread: pushes directly into the SQ (zero locks, zero syscalls).
    /// Off-thread: pushes into `remote_queue` and posts `KEY_WAKEUP` to IOCP.
    ///
    /// # Safety
    ///
    /// `op` and `user_data` (`*const Mutex<CompletionState>`) must remain valid
    /// until the operation completes.
    unsafe fn queue_op(&self, op: IoRingOp, user_data: usize) {
        let queued = IOCP_IORING_STATE.with(|cell| {
            cell.borrow(|state| {
                if let Some(state) = state {
                    if let Some(mut local) = state.matching_ring(self) {
                        // SAFETY: Caller guarantees `op` and `user_data` validity.
                        unsafe { local.queue_op(op, user_data) };
                        return true;
                    }
                }
                false
            })
        });
        if queued {
            return;
        }

        // Off-thread (or first poll before `set_ring` has run): push into
        // `remote_queue` and wake the owning IOCP thread.
        let needs_wake = {
            let mut remote = self.remote_queue.lock();
            remote.push_back(QueuedOp { op, user_data });
            self.has_remote.store(true, Ordering::Relaxed);
            remote.len() == 1
        };
        if needs_wake {
            (self.wake_iocp)();
        }
    }
}

/// Proof-of-ownership token granting exclusive access to an [`IocpIoRing`]'s
/// SQ/CQ on the owning IOCP thread.
pub(crate) struct LocalIoRing<'a>(RefMut<'a, *const IocpIoRing>);

impl<'a> LocalIoRing<'a> {
    fn ring(&self) -> &'a IocpIoRing {
        // SAFETY: `set_ring`/`matching_ring` tie pointer validity to `'a`.
        unsafe { &**self.0 }
    }

    fn complete_user_data(user_data: usize, result: io::Result<usize>, wakers: &mut WakerList) {
        let ptr = user_data as *const Mutex<CompletionState>;
        // SAFETY: `IoFuture` aborts on drop if in flight, guaranteeing
        // `CompletionState` stays pinned and alive until completion.
        let completion = unsafe { &*ptr };
        let old = std::mem::replace(&mut *completion.lock(), CompletionState::Complete(result));
        match old {
            CompletionState::Waiting(waker) => wakers.push(waker),
            CompletionState::Complete(_) => {
                eprintln!("io_ring: double completion for user_data {user_data:#x}");
                abort();
            }
        }
    }

    fn poison(&mut self, err: &io::Error, wakers: &mut WakerList) {
        let ring = self.ring();
        let msg = {
            let mut poisoned = ring.poisoned.borrow_mut();
            poisoned
                .get_or_insert_with(|| format!("IoRing failed: {err}"))
                .clone()
        };
        let mut overflow = ring.overflow_queue.borrow_mut();
        while let Some(q) = overflow.pop_front() {
            Self::complete_user_data(q.user_data, Err(io::Error::other(msg.clone())), wakers);
        }
        drop(overflow);
        if ring.has_remote.load(Ordering::Relaxed) {
            let mut remote = ring.remote_queue.lock();
            ring.has_remote.store(false, Ordering::Relaxed);
            while let Some(q) = remote.pop_front() {
                Self::complete_user_data(q.user_data, Err(io::Error::other(msg.clone())), wakers);
            }
        }
    }

    /// Attempts to build `op` into the SQ, flushing first if SQ is full or
    /// deferring to `overflow_queue` if CQ capacity is full.
    ///
    /// # Safety
    ///
    /// Caller guarantees `op` and `user_data` validity until completion.
    unsafe fn queue_op(&mut self, op: IoRingOp, user_data: usize) {
        let ring = self.ring();
        if let Some(msg) = ring.poisoned.borrow().as_ref() {
            let mut wakers = WakerList::default();
            Self::complete_user_data(user_data, Err(io::Error::other(msg.clone())), &mut wakers);
            wakers.wake();
            return;
        }

        let staged_len = ring.staged_user_datas.borrow().len() as u32;
        if ring.in_flight.get() + staged_len >= ring.cq_size {
            ring.overflow_queue
                .borrow_mut()
                .push_back(QueuedOp { op, user_data });
            return;
        }

        if staged_len >= ring.sq_size {
            let mut wakers = WakerList::default();
            self.submit_staged(&mut wakers);
            self.process_completions(&mut wakers);
            wakers.wake();
            if ring.poisoned.borrow().is_some() {
                let mut w = WakerList::default();
                let msg = ring.poisoned.borrow().clone().unwrap();
                Self::complete_user_data(user_data, Err(io::Error::other(msg)), &mut w);
                w.wake();
                return;
            }
            let staged_now = ring.staged_user_datas.borrow().len() as u32;
            if ring.in_flight.get() + staged_now >= ring.cq_size || staged_now >= ring.sq_size {
                ring.overflow_queue
                    .borrow_mut()
                    .push_back(QueuedOp { op, user_data });
                return;
            }
        }

        // SAFETY: Caller guarantees `op` and `user_data` validity.
        match unsafe { ring.handle.build_op(op, user_data) } {
            Ok(()) => ring.staged_user_datas.borrow_mut().push(user_data),
            Err(err) => {
                let mut wakers = WakerList::default();
                Self::complete_user_data(user_data, Err(err), &mut wakers);
                wakers.wake();
            }
        }
    }

    fn stage_from_queues(&mut self, wakers: &mut WakerList) {
        let ring = self.ring();
        if ring.has_remote.load(Ordering::Relaxed) {
            let mut remote = ring.remote_queue.lock();
            ring.has_remote.store(false, Ordering::Relaxed);
            let mut overflow = ring.overflow_queue.borrow_mut();
            overflow.extend(remote.drain(..));
        }

        if let Some(msg) = ring.poisoned.borrow().as_ref().cloned() {
            let mut overflow = ring.overflow_queue.borrow_mut();
            while let Some(q) = overflow.pop_front() {
                Self::complete_user_data(q.user_data, Err(io::Error::other(msg.clone())), wakers);
            }
            return;
        }

        loop {
            let staged_len = ring.staged_user_datas.borrow().len() as u32;
            if staged_len >= ring.sq_size || ring.in_flight.get() + staged_len >= ring.cq_size {
                break;
            }
            let Some(q) = ring.overflow_queue.borrow_mut().pop_front() else {
                break;
            };
            // SAFETY: `QueuedOp` carries the safety proof from `queue_op`.
            match unsafe { ring.handle.build_op(q.op, q.user_data) } {
                Ok(()) => ring.staged_user_datas.borrow_mut().push(q.user_data),
                Err(err) => Self::complete_user_data(q.user_data, Err(err), wakers),
            }
        }
    }

    fn submit_staged(&mut self, wakers: &mut WakerList) {
        let ring = self.ring();
        let staged_len = ring.staged_user_datas.borrow().len();
        if staged_len == 0 {
            return;
        }
        let (res, submitted) = ring.handle.submit_nowait();
        let mut staged = ring.staged_user_datas.borrow_mut();
        match res {
            Ok(()) => {
                ring.in_flight
                    .set(ring.in_flight.get() + staged.len() as u32);
                staged.clear();
            }
            Err(err) => {
                let accepted = (submitted as usize).min(staged.len());
                ring.in_flight.set(ring.in_flight.get() + accepted as u32);
                let unsubmitted: Vec<usize> = staged.drain(accepted..).collect();
                staged.clear();
                drop(staged);
                for ud in unsubmitted {
                    Self::complete_user_data(
                        ud,
                        Err(io::Error::new(err.kind(), err.to_string())),
                        wakers,
                    );
                }
                self.poison(&err, wakers);
            }
        }
    }

    /// Drains all available CQEs from the ring, waking associated futures.
    pub(crate) fn process_completions(&mut self, wakers: &mut WakerList) {
        let ring = self.ring();
        loop {
            match ring.handle.pop_completion() {
                Ok(Some(cqe)) => {
                    let prev = ring.in_flight.get();
                    assert!(prev > 0, "io_ring: CQE received with no in-flight ops");
                    ring.in_flight.set(prev - 1);
                    let res = check_hr(HRESULT(cqe.ResultCode)).map(|()| cqe.Information);
                    Self::complete_user_data(cqe.UserData, res, wakers);
                }
                Ok(None) => break,
                Err(err) => {
                    self.poison(&err, wakers);
                    break;
                }
            }
        }
    }

    /// Flushes all staged, overflow, and remote SQEs in a single
    /// `SubmitIoRing(0, 0)` syscall, then immediately drains any synchronous
    /// completions (such as cached hits) before returning.
    pub(crate) fn flush_and_drain(&mut self, wakers: &mut WakerList) {
        self.stage_from_queues(wakers);
        self.submit_staged(wakers);
        self.process_completions(wakers);
        if !self.ring().overflow_queue.borrow().is_empty()
            && self.ring().poisoned.borrow().is_none()
        {
            self.stage_from_queues(wakers);
            self.submit_staged(wakers);
            self.process_completions(wakers);
        }
    }

    /// Associates the ring's `WaitPacket` with `port` if there are in-flight
    /// operations and the wait is not already armed.
    pub(crate) fn arm_wait(&mut self, port: &IoCompletionPort, key: usize) {
        let ring = self.ring();
        if ring.in_flight.get() > 0 && !ring.wait_armed.get() {
            // SAFETY: `completion_event` is valid and `wait_packet` is
            // cancelled before `completion_event` drops in `IocpIoRing::drop`.
            unsafe {
                ring.wait_packet.associate(
                    port,
                    ring.completion_event.as_handle().as_raw_handle(),
                    key,
                    0,
                    0,
                    0,
                );
            }
            ring.wait_armed.set(true);
        }
    }

    /// Marks the `WaitPacket` as no longer armed after `KEY_IORING` is
    /// dequeued from the IOCP.
    pub(crate) fn on_wait_complete(&mut self) {
        self.ring().wait_armed.set(false);
    }
}

impl IoRingSubmit for IocpIoRing {
    fn probe(&self) -> bool {
        true
    }

    unsafe fn submit(&self, op: IoRingOp) -> impl Future<Output = io::Result<usize>> + Send + '_ {
        IoFuture {
            state: IoFutureState::Init { ring: self, op },
        }
    }
}

/// Future returned by [`IocpIoRing::submit`].
///
/// The completion state is embedded intrusively in this pinned future and its
/// address is passed as `UserData` to Windows IoRing.
///
/// **Aborts on drop** if the I/O is in flight, because the kernel holds a
/// pointer into this future's memory and the caller's I/O buffers.
struct IoFuture<'a> {
    state: IoFutureState<'a>,
}

enum IoFutureState<'a> {
    Init {
        ring: &'a IocpIoRing,
        op: IoRingOp,
    },
    Submitted {
        completion: Mutex<CompletionState>,
        done: bool,
        _pin: PhantomPinned,
    },
}

enum CompletionState {
    Waiting(Waker),
    Complete(io::Result<usize>),
}

// SAFETY: All fields are `Send`; `Mutex<CompletionState>` is `Send + Sync`.
unsafe impl Send for IoFuture<'_> {}

impl Future for IoFuture<'_> {
    type Output = io::Result<usize>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        // SAFETY: We never move out of the pinned future once in `Submitted`.
        let this = unsafe { self.get_unchecked_mut() };

        match this.state {
            IoFutureState::Init { .. } => {
                let IoFutureState::Init { ring, op } = std::mem::replace(
                    &mut this.state,
                    IoFutureState::Submitted {
                        completion: Mutex::new(CompletionState::Waiting(cx.waker().clone())),
                        done: false,
                        _pin: PhantomPinned,
                    },
                ) else {
                    unreachable!()
                };
                let IoFutureState::Submitted { completion, .. } = &this.state else {
                    unreachable!()
                };
                let user_data = std::ptr::from_ref(completion) as usize;
                // SAFETY: Caller guarantees `op` validity and `completion` is
                // pinned inside `self` until `Complete` (or process abort on
                // premature drop).
                unsafe { ring.queue_op(op, user_data) };
                Poll::Pending
            }
            IoFutureState::Submitted {
                ref completion,
                ref mut done,
                ..
            } => {
                let mut state = completion.lock();
                match &mut *state {
                    CompletionState::Waiting(waker) => {
                        waker.clone_from(cx.waker());
                        Poll::Pending
                    }
                    CompletionState::Complete(_) => {
                        let CompletionState::Complete(res) =
                            std::mem::replace(&mut *state, CompletionState::Complete(Ok(0)))
                        else {
                            unreachable!()
                        };
                        *done = true;
                        Poll::Ready(res)
                    }
                }
            }
        }
    }
}

impl Drop for IoFuture<'_> {
    fn drop(&mut self) {
        match self.state {
            IoFutureState::Init { .. } | IoFutureState::Submitted { done: true, .. } => {}
            IoFutureState::Submitted {
                done: false,
                ref completion,
                ..
            } => match *completion.lock() {
                CompletionState::Waiting(_) => {
                    eprintln!("io_ring future dropped with IO in flight, aborting");
                    abort();
                }
                CompletionState::Complete(_) => {}
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::IoRingOp;
    use super::is_supported;
    use crate::DefaultDriver;
    use crate::driver::Driver;
    use pal_async_test::async_test;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_NO_BUFFERING;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED;

    #[async_test]
    async fn batched_read_write_flush_and_off_thread_submit(driver: DefaultDriver) {
        if !is_supported() {
            assert!(!driver.io_ring_probe());
            return;
        }
        assert!(driver.io_ring_probe());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("iocp_ioring.bin");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(&path)
            .unwrap();
        file.set_len(256 * 1024).unwrap();

        // Issue 64 concurrent writes in one poll turn (batched into 1 SubmitIoRing).
        const COUNT: usize = 64;
        const LEN: usize = 4096;
        let write_bufs: Vec<Vec<u8>> = (0..COUNT).map(|i| vec![i as u8 ^ 0x5a; LEN]).collect();
        let handle = file.as_raw_handle();
        let results =
            futures::future::try_join_all(write_bufs.iter().enumerate().map(|(i, buf)| {
                let driver = &driver;
                async move {
                    // SAFETY: `file` and `buf` live across the await.
                    unsafe {
                        driver
                            .io_ring_submit(IoRingOp::Write {
                                handle,
                                buffer: buf.as_ptr(),
                                len: LEN as u32,
                                offset: (i * LEN) as u64,
                                write_through: false,
                            })
                            .await
                    }
                }
            }))
            .await
            .unwrap();
        assert!(results.iter().all(|&n| n == LEN));

        // SAFETY: `file` lives across the await.
        unsafe {
            driver
                .io_ring_submit(IoRingOp::Flush { handle })
                .await
                .unwrap()
        };

        // Read back concurrently and verify every page.
        let mut read_bufs: Vec<Vec<u8>> = (0..COUNT).map(|_| vec![0u8; LEN]).collect();
        let results =
            futures::future::try_join_all(read_bufs.iter_mut().enumerate().map(|(i, buf)| {
                let driver = &driver;
                async move {
                    // SAFETY: `file` and `buf` live across the await.
                    unsafe {
                        driver
                            .io_ring_submit(IoRingOp::Read {
                                handle,
                                buffer: buf.as_mut_ptr(),
                                len: LEN as u32,
                                offset: (i * LEN) as u64,
                            })
                            .await
                    }
                }
            }))
            .await
            .unwrap();
        assert!(results.iter().all(|&n| n == LEN));
        for (i, buf) in read_bufs.iter().enumerate() {
            assert_eq!(*buf, write_bufs[i]);
        }

        // Off-thread submission onto `driver` exercises `remote_queue` + `wake_iocp`.
        let driver_bg = driver.clone();
        let handle_addr = handle as usize;
        let (tx, rx) = async_channel::bounded(1);
        let thread = std::thread::spawn(move || {
            let mut out = vec![0u8; LEN];
            // SAFETY: `file` stays open in the test until `thread.join()` returns.
            let fut = unsafe {
                driver_bg.io_ring_submit(IoRingOp::Read {
                    handle: handle_addr as std::os::windows::io::RawHandle,
                    buffer: out.as_mut_ptr(),
                    len: LEN as u32,
                    offset: 0,
                })
            };
            let n = futures::executor::block_on(fut).unwrap();
            assert_eq!(n, LEN);
            tx.send_blocking(out).unwrap();
        });
        let off_thread_data = rx.recv().await.unwrap();
        thread.join().unwrap();
        assert_eq!(off_thread_data, write_bufs[0]);
    }

    #[async_test]
    async fn unbuffered_write_through(driver: DefaultDriver) {
        if !driver.io_ring_probe() {
            return;
        }
        #[repr(C, align(4096))]
        #[derive(Clone, Copy)]
        struct Page([u8; 4096]);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ioring_unbuffered.bin");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING)
            .open(&path)
            .unwrap();
        file.set_len(64 * 1024).unwrap();
        let handle = file.as_raw_handle();

        let src = Box::new(Page([0x7b; 4096]));
        // SAFETY: `file` and `src` live across the await.
        let n = unsafe {
            driver
                .io_ring_submit(IoRingOp::Write {
                    handle,
                    buffer: src.0.as_ptr(),
                    len: 4096,
                    offset: 4096,
                    write_through: true,
                })
                .await
                .unwrap()
        };
        assert_eq!(n, 4096);

        let mut dst = Box::new(Page([0; 4096]));
        // SAFETY: `file` and `dst` live across the await.
        let n = unsafe {
            driver
                .io_ring_submit(IoRingOp::Read {
                    handle,
                    buffer: dst.0.as_mut_ptr(),
                    len: 4096,
                    offset: 4096,
                })
                .await
                .unwrap()
        };
        assert_eq!(n, 4096);
        assert_eq!(dst.0, src.0);
    }

    #[async_test]
    async fn overflow_queue_handles_more_ops_than_cq_size(driver: DefaultDriver) {
        if !driver.io_ring_probe() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ioring_overflow.bin");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(&path)
            .unwrap();
        file.set_len(64 * 1024).unwrap();
        let handle = file.as_raw_handle();

        // Submit 600 concurrent ops (exceeds 256 SQ and 512 CQ) to exercise
        // both SQ flush and `overflow_queue` backpressure.
        const COUNT: usize = 600;
        let mut bufs: Vec<[u8; 512]> = vec![[0u8; 512]; COUNT];
        let results = futures::future::try_join_all(bufs.iter_mut().enumerate().map(|(i, buf)| {
            let driver = &driver;
            async move {
                // SAFETY: `file` and `buf` live across the await.
                unsafe {
                    driver
                        .io_ring_submit(IoRingOp::Read {
                            handle,
                            buffer: buf.as_mut_ptr(),
                            len: 512,
                            offset: ((i % 128) * 512) as u64,
                        })
                        .await
                }
            }
        }))
        .await
        .unwrap();
        assert!(results.iter().all(|&n| n == 512));
    }
}
