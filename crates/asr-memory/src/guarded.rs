// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

// UNSAFE WRAPPER: [UNSAFE-0001] Guard pages around a secret buffer, and on Linux pages
// from memfd_secret, out of the kernel's direct map. Making a page inaccessible (mprotect),
// mapping and unmapping a descriptor (mmap, munmap), the memfd_secret system call, taking
// ownership of its descriptor and making a slice of a mapping have no safe API. Before any of them
// it checks the length, the page size, the alignment and that each range lies inside the holder's
// own mapping, and no address, pointer or mapping leaves this file.

//! Guarded and secret-memory buffers. Linux only, and only with the
//! `guarded-memory` feature.
//!
//! Both kinds have one layout, from [`Layout`]: a leading guard page, the data pages, a trailing
//! guard page. The bytes end where the trailing guard page starts, so the first byte past the end
//! faults; the slack of a length that is not a whole number of pages lies before the bytes.
//!
//! - A guarded buffer is an anonymous read-write mapping (`region::alloc`) whose first and last
//!   pages are then made inaccessible (`region::protect`, `PROT_NONE`).
//! - A secret-memory buffer is a `memfd_secret` descriptor, sized to the whole layout, mapped
//!   with `MAP_SHARED` at an address the kernel chooses (never `MAP_FIXED`), and closed; its first
//!   and last pages are then made inaccessible as a guarded buffer's are. A failed `mmap` maps nothing, so no failure leaves a
//!   gap in a range of ASR's for another thread to fill. The pages are locked by the kernel and,
//!   guard pages included, count against `RLIMIT_MEMLOCK`, which is checked first
//!   ([`SecretCharge`]). The kernel then writes every data page ([`fault_in`]) before the buffer is
//!   returned, so a page it will not give is an error here, never a `SIGBUS`.
//!
//! Dropping the holder unmaps the whole range with one `munmap`: the `region::Allocation`'s for a
//! guarded buffer, [`SecretRegion`]'s for a secret one. Zeroising, unlocking and accounting are
//! the owning [`crate::SecretBuf`]'s, which does them before.

use core::ffi::c_void;
use core::ops::Range;
use std::fs::File;
use std::io::Read;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use asr_core::{Capability, CapabilityStatus, Error, ErrorKind, UnavailableReason};
use region::Protection;
use zeroize::Zeroize;

/// Why a mapping could not be made: the error an allocation returns, and the status a probe
/// records, with the error's context as its reason.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Failure {
    pub(crate) reason: UnavailableReason,
    pub(crate) error: Error,
}

impl Failure {
    const fn new(reason: UnavailableReason, kind: ErrorKind, context: &'static str) -> Self {
        Self {
            reason,
            error: Error::new(kind, context),
        }
    }

    const fn capability(
        reason: UnavailableReason,
        capability: Capability,
        context: &'static str,
    ) -> Self {
        Self {
            reason,
            error: Error::capability_unavailable(capability, context),
        }
    }

    /// The status a probe records for this failure.
    pub(crate) const fn status(self) -> CapabilityStatus {
        CapabilityStatus::Unavailable(self.reason)
    }
}

/// Where everything lies in a mapping, as offsets from its start, for a buffer of `len` bytes. A
/// plain value, computed with checked arithmetic and no system call, so that Miri runs every test
/// of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Layout {
    /// The page size.
    page: usize,
    /// The bytes of the data pages, a whole number of pages, at least one.
    data: usize,
    /// The length of the mapping: the data pages and the two guard pages.
    total: usize,
    /// The buffer's length.
    len: usize,
}

impl Layout {
    /// The layout of a buffer of `len` bytes with pages of `page` bytes.
    fn new(len: usize, page: usize) -> Result<Self, Failure> {
        if len == 0 {
            return Err(Failure::new(
                UnavailableReason::ProbeFailed,
                ErrorKind::InvalidArgument,
                "a guarded buffer of no bytes maps nothing",
            ));
        }
        if page == 0 || !page.is_power_of_two() {
            return Err(Failure::new(
                UnavailableReason::ProbeFailed,
                ErrorKind::Platform,
                "the page size is not a power of two",
            ));
        }
        let too_large = Failure::new(
            UnavailableReason::ProbeFailed,
            ErrorKind::ResourceLimit,
            "a guarded buffer of this length does not fit the address space",
        );
        let data = len.checked_next_multiple_of(page).ok_or(too_large)?;
        let total = data
            .checked_add(page)
            .and_then(|t| t.checked_add(page))
            .filter(|t| isize::try_from(*t).is_ok())
            .ok_or(too_large)?;
        Ok(Self {
            page,
            data,
            total,
            len,
        })
    }

    /// The leading guard page.
    const fn front_guard(&self) -> Range<usize> {
        0..self.page
    }

    /// The data pages. `page + data <= total`, checked in [`Layout::new`]. Tests only: the code
    /// maps and protects whole mappings and guard pages.
    #[cfg(test)]
    const fn data_pages(&self) -> Range<usize> {
        self.page..self.page.wrapping_add(self.data)
    }

    /// The trailing guard page.
    const fn back_guard(&self) -> Range<usize> {
        self.page.wrapping_add(self.data)..self.total
    }

    /// The buffer's bytes: the end of the data pages, `len` long. `len <= data`, so the start is
    /// inside the data pages.
    const fn bytes(&self) -> Range<usize> {
        let end = self.page.wrapping_add(self.data);
        end.wrapping_sub(self.len)..end
    }

    /// Check that a mapping at `base`, `mapped` bytes long, is the one this layout is for: page
    /// aligned, exactly `total` long, and not wrapping the address space. Every range above then
    /// lies inside it.
    fn check_placement(&self, base: usize, mapped: usize) -> Result<(), Failure> {
        let misplaced = Failure::new(
            UnavailableReason::ProbeFailed,
            ErrorKind::Platform,
            "the mapping is not where its layout says",
        );
        if !base.is_multiple_of(self.page)
            || mapped != self.total
            || base.checked_add(mapped).is_none()
        {
            return Err(misplaced);
        }
        Ok(())
    }

    /// Check that `range` is one whole page of this layout's guard pages, and nothing else.
    fn check_guard(&self, range: &Range<usize>) -> Result<(), Failure> {
        if *range == self.front_guard() || *range == self.back_guard() {
            Ok(())
        } else {
            Err(Failure::new(
                UnavailableReason::ProbeFailed,
                ErrorKind::Platform,
                "a range given to protect is not a guard page",
            ))
        }
    }
}

/// What a holder has mapped.
enum Region {
    /// A guarded buffer's anonymous mapping; its drop is one `munmap` (`region`).
    Anonymous(region::Allocation),
    /// A secret-memory buffer's mapping of its `memfd_secret` file.
    Secret(SecretRegion),
}

impl Region {
    fn base(&self) -> *const u8 {
        match self {
            Self::Anonymous(alloc) => alloc.as_ptr::<u8>(),
            Self::Secret(secret) => secret.base.cast::<u8>().cast_const(),
        }
    }

    fn base_mut(&mut self) -> *mut u8 {
        match self {
            Self::Anonymous(alloc) => alloc.as_mut_ptr::<u8>(),
            Self::Secret(secret) => secret.base.cast::<u8>(),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Anonymous(alloc) => alloc.len(),
            Self::Secret(secret) => secret.len,
        }
    }
}

/// A `memfd_secret` file mapped whole, at the address `mmap` chose. Only [`map_secret_file`] makes
/// one, from a call that succeeded, and its drop unmaps exactly that.
struct SecretRegion {
    base: *mut c_void,
    len: usize,
}

impl Drop for SecretRegion {
    fn drop(&mut self) {
        // SAFETY: [UNSAFE-0001] `base` and `len` are what a successful `mmap` returned and was
        // given (`map_secret_file`), so the range is this holder's own mapping and nothing else:
        // it was made at an address the kernel chose, never over another mapping. Nothing refers
        // into it any more: the slices borrow the holder, which is being dropped.
        // It fails only for arguments `mmap` itself accepted. If it ever did, leaving the pages
        // mapped is the only safe course, so the result is not used.
        #[allow(unsafe_code)]
        let _unmapped = unsafe { rustix::mm::munmap(self.base, self.len) };
    }
}

/// A guarded or secret-memory buffer's mapping. It alone owns the mapping, and nothing else has
/// its address: no pointer, address or mapping leaves this file, and the slices it gives borrow
/// it.
pub(crate) struct Mapping {
    /// Dropped first (fields drop in order): one `munmap` of the whole range.
    region: Region,
    layout: Layout,
    /// A secret-memory buffer's share of the memory-lock limit, given back only after `region`
    /// is unmapped. `None` for a guarded buffer.
    _charge: Option<SecretCharge>,
}

impl Mapping {
    /// A guarded buffer of `len` bytes, `len > 0`, zero-filled by the kernel.
    pub(crate) fn guarded(len: usize) -> Result<Self, Failure> {
        let layout = Layout::new(len, region::page::size())?;
        let alloc = region::alloc(layout.total, Protection::READ_WRITE).map_err(|_| {
            Failure::new(
                UnavailableReason::ProbeFailed,
                ErrorKind::Platform,
                "mapping a guarded buffer failed",
            )
        })?;
        let mapping = Self::placed(Region::Anonymous(alloc), layout, None)?;
        mapping.protect_guard(mapping.layout.front_guard())?;
        mapping.protect_guard(mapping.layout.back_guard())?;
        Ok(mapping)
    }

    /// A secret-memory buffer of `len` bytes, `len > 0`, zero-filled, every page written.
    pub(crate) fn secret(len: usize) -> Result<Self, Failure> {
        let layout = Layout::new(len, region::page::size())?;
        // Both held until every page is written, so that nothing ASR locks in this process uses
        // the room the check below finds: no other secret buffer is checked against the limit
        // (`SECRET_SERIAL`), and no page is locked by `mlock` or `mlockall` (the page-lock
        // registry, which counts in the same `VmLck` on 6.12). Always taken in this order, and
        // `locks.rs` never takes `SECRET_SERIAL`, so the two cannot deadlock.
        let _serial = SECRET_SERIAL.lock().map_err(|_| {
            Failure::capability(
                UnavailableReason::ProbeFailed,
                Capability::SecretMemory,
                "an earlier secret-memory allocation panicked",
            )
        })?;
        let _page_locks = crate::locks::hold_registry().ok_or_else(|| {
            Failure::capability(
                UnavailableReason::ProbeFailed,
                Capability::SecretMemory,
                "page-lock registry is poisoned",
            )
        })?;
        // Taken before anything is mapped, and given back if anything below fails. The whole
        // mapping counts, guard pages included: Linux 6.12 checks the mapping's length.
        let charge = SecretCharge::take(layout.total)?;
        let mut zeros = zeros()?;
        let file = secret_file()?;
        let size = u64::try_from(layout.total).map_err(|_| {
            Failure::new(
                UnavailableReason::ProbeFailed,
                ErrorKind::ResourceLimit,
                "a secret-memory buffer of this length does not fit a file",
            )
        })?;
        file.set_len(size).map_err(|_| {
            Failure::capability(
                UnavailableReason::ProbeFailed,
                Capability::SecretMemory,
                "sizing the memfd_secret file failed",
            )
        })?;
        // A failure here maps nothing. From here on, any failure drops `mapping`, whose one
        // `munmap` removes all of it before the error returns.
        let secret = map_secret_file(&file, layout.total)?;
        // The mapping keeps the pages; the descriptor is not needed any more.
        drop(file);
        let mut mapping = Self::placed(Region::Secret(secret), layout, Some(charge))?;
        mapping.protect_guard(mapping.layout.front_guard())?;
        mapping.protect_guard(mapping.layout.back_guard())?;
        // Fault in every data page now, inside the allocation, and by the kernel's own write: the
        // first touch of a page the kernel will not give is a `SIGBUS` if this process makes it. The bytes reach into every data page. The guard pages are never touched.
        fault_in(mapping.bytes_mut(), &mut zeros)?;
        // Every page is there now, so this cannot fault. It makes the buffer zero whatever was read.
        mapping.bytes_mut().zeroize();
        Ok(mapping)
    }

    /// Hold `region` as the mapping of `layout`, after checking that it is. On a failure the
    /// region is dropped, which unmaps it.
    fn placed(
        region: Region,
        layout: Layout,
        charge: Option<SecretCharge>,
    ) -> Result<Self, Failure> {
        layout.check_placement(region.base().addr(), region.len())?;
        Ok(Self {
            region,
            layout,
            _charge: charge,
        })
    }

    /// The address of `offset` in the mapping, for this file's own calls. `offset` comes from the
    /// layout, which [`Mapping::placed`] checked against the mapping.
    fn at(&self, offset: usize) -> *const u8 {
        self.region.base().wrapping_add(offset)
    }

    /// The writable address of `offset`, as [`Mapping::at`].
    fn at_mut(&mut self, offset: usize) -> *mut u8 {
        self.region.base_mut().wrapping_add(offset)
    }

    /// Make one guard page inaccessible.
    fn protect_guard(&self, page: Range<usize>) -> Result<(), Failure> {
        #[cfg(test)]
        if hook::forced_protect() {
            return Err(Failure::new(
                UnavailableReason::ProbeFailed,
                ErrorKind::Platform,
                "making a guard page inaccessible failed",
            ));
        }
        self.layout.check_guard(&page)?;
        let start = self.at(page.start);
        // SAFETY: [UNSAFE-0001] `page` is the leading or trailing guard page of this mapping, one
        // whole page (checked just above against the layout, which `placed` checked against the
        // mapping, page-aligned and exactly `total` long). The holder made the mapping and still
        // owns it, so nothing else is mapped there, and no reference points into a guard page:
        // slices cover only the bytes, which end where the trailing guard begins. The protection
        // is NONE, never one with execute.
        #[allow(unsafe_code)]
        let protected = unsafe { region::protect(start, page.len(), Protection::NONE) };
        protected.map_err(|_| {
            Failure::new(
                UnavailableReason::ProbeFailed,
                ErrorKind::Platform,
                "making a guard page inaccessible failed",
            )
        })
    }

    /// The buffer's bytes.
    pub(crate) fn bytes(&self) -> &[u8] {
        let range = self.layout.bytes();
        let start = self.at(range.start);
        // SAFETY: [UNSAFE-0001] `start` is not null and lies in the data pages of this mapping, and
        // `start + len` is their end, where the trailing guard page begins (the layout, checked
        // against the `Allocation` by `placed`). Those pages are mapped readable and writable and
        // were zero-filled by the kernel for as long as the holder lives. The slice borrows the
        // holder, so it cannot outlive the mapping or alias a `&mut` from `bytes_mut`.
        #[allow(unsafe_code)]
        let bytes = unsafe { core::slice::from_raw_parts(start, range.len()) };
        bytes
    }

    /// The buffer's bytes, writable.
    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        let range = self.layout.bytes();
        let start = self.at_mut(range.start);
        // SAFETY: [UNSAFE-0001] As for `bytes`: `start` is not null, lies in the data pages, and
        // `start + len` is their end. The pages are mapped readable and writable for as long as the
        // holder lives. The slice borrows the holder exclusively, so no other slice of it exists
        // while this one does.
        #[allow(unsafe_code)]
        let bytes = unsafe { core::slice::from_raw_parts_mut(start, range.len()) };
        bytes
    }
}

// SAFETY: [UNSAFE-0001] The holder alone owns its mapping, and nothing else has its address: no
// pointer or address leaves this file. Moving it to another thread moves that sole ownership, and
// its drop (one munmap) is valid from any thread.
#[allow(unsafe_code)]
unsafe impl Send for Mapping {}

// SAFETY: [UNSAFE-0001] `&self` gives only reads of the bytes (`bytes`); every write needs
// `&mut self` (`bytes_mut`), so shared references from several threads only read, as for a
// `Box<[u8]>`.
#[allow(unsafe_code)]
unsafe impl Sync for Mapping {}

/// Map the whole of `file`, `len` bytes, readable and writable, at an address the kernel chooses.
/// A failure maps nothing.
fn map_secret_file(file: &File, len: usize) -> Result<SecretRegion, Failure> {
    // A forced failure returns before the call, as a real one would: with nothing mapped.
    #[cfg(test)]
    if let Some(errno) = hook::forced_mapping() {
        return Err(mmap_failure(errno));
    }
    // SAFETY: [UNSAFE-0001] No address is given and MAP_FIXED is not set, so the kernel places the
    // mapping where nothing in the process is mapped, and no mapping of anyone else's is replaced.
    // `len` is the layout's `total`, not zero, and exactly the file's length (`set_len` in
    // `Mapping::secret`). MAP_SHARED is the one mapping memfd_secret allows. Nothing refers into
    // the new range until `Mapping::placed` has checked it against the layout.
    #[allow(unsafe_code)]
    let mapped = unsafe {
        rustix::mm::mmap(
            core::ptr::null_mut(),
            len,
            rustix::mm::ProtFlags::READ | rustix::mm::ProtFlags::WRITE,
            rustix::mm::MapFlags::SHARED,
            file,
            0,
        )
    };
    mapped
        .map(|base| SecretRegion { base, len })
        .map_err(|errno| mmap_failure(errno.raw_os_error()))
}

/// Why [`fault_in`] failed when the kernel gave no page. `EFAULT` does not say which it was. On 6.12
/// the limit is checked at `mmap`, so there it is never the limit.
const NO_PAGES: &str = "the kernel gave no pages for this secret-memory buffer: no room under RLIMIT_MEMLOCK (newer kernels count it over all of the user's processes) or no free memory";

/// The device that [`fault_in`] reads.
fn zeros() -> Result<File, Failure> {
    File::open("/dev/zero").map_err(|error| zeros_failure(error.raw_os_error()))
}

/// What a failed open of `/dev/zero` means.
fn zeros_failure(errno: Option<i32>) -> Failure {
    let (reason, context) = match errno {
        Some(libc::EPERM | libc::EACCES) => (
            UnavailableReason::PermissionDenied,
            "opening /dev/zero, which a secret-memory buffer is first filled from, was refused",
        ),
        Some(libc::EMFILE | libc::ENFILE) => (
            UnavailableReason::ProbeFailed,
            "opening /dev/zero failed: no file descriptor is free",
        ),
        _ => (
            UnavailableReason::ProbeFailed,
            "cannot open /dev/zero, which a secret-memory buffer is first filled from",
        ),
    };
    Failure::capability(reason, Capability::SecretMemory, context)
}

/// Have the kernel write every page of `bytes`, by reading `source` into them.
///
/// Linux 7.3 lets a secret mapping go over the memory-lock limit and refuses its pages at the first
/// touch. If the process touches such a page, that is a `SIGBUS`, which safe code cannot turn into
/// an error. If the kernel does, inside `read(2)`, the read ends early or fails with `EFAULT`
/// (measured on 7.3.10). A page once given stays: secret pages are never swapped.
fn fault_in(bytes: &mut [u8], source: &mut impl Read) -> Result<(), Failure> {
    // A forced failure takes the place of the read, and goes through the same answer below.
    // The process must not have touched a page of a new buffer before this: that touch would be the
    // `SIGBUS`. Checked here on every kernel, since only a per-user one refuses the pages.
    #[cfg(test)]
    let forced = hook::forced_no_pages();
    #[cfg(test)]
    if forced {
        assert_eq!(hook::secret_kib_present(), 0, "a page was touched early");
    }
    #[cfg(not(test))]
    let forced = false;
    let filled = if forced {
        Err(std::io::Error::from_raw_os_error(libc::EFAULT))
    } else {
        source.read_exact(bytes)
    };
    filled.map_err(|error| {
        if error.raw_os_error() == Some(libc::EFAULT) {
            Failure::capability(
                UnavailableReason::PermissionDenied,
                Capability::SecretMemory,
                NO_PAGES,
            )
        } else {
            Failure::capability(
                UnavailableReason::ProbeFailed,
                Capability::SecretMemory,
                "filling a new secret-memory buffer from /dev/zero failed",
            )
        }
    })
}

/// The bytes of secret pages this process has mapped through this file and not yet unmapped.
static SECRET_BYTES: AtomicU64 = AtomicU64::new(0);

/// Held by [`Mapping::secret`] from its check of the memory-lock limit until every page of the new
/// buffer is written, with the page-lock registry (`locks::hold_registry`) taken after it. Without
/// them, two threads could read the same `VmLck`, both pass the check, and together go over the
/// limit, or a page locked by `mlock` on another thread could use the room the check found: on
/// 6.12 the `mmap` is then refused with `EAGAIN`, and on 7.3 the pages are refused in [`fault_in`]. Freeing a buffer does not take it: a reading taken before a
/// buffer is freed only overstates what is locked.
///
/// What they cannot hold back is memory locked by code outside ASR. On 6.12 that makes the `mmap`
/// fail, which maps nothing; on 7.3 [`fault_in`] fails, and the mapping is dropped. Either is an
/// error like any other.
static SECRET_SERIAL: Mutex<()> = Mutex::new(());

/// A secret-memory buffer's share of the memory-lock limit, counted in [`SECRET_BYTES`] from
/// before its pages are mapped until after they are unmapped.
///
/// Secret pages count against `RLIMIT_MEMLOCK`, and how depends on the kernel (checked on
/// 2026-12-16):
///
/// - Linux 6.12 (AlmaLinux 10.3): per process, with `mlock`'s pages, shown in `VmLck`; a mapping
///   over the limit is refused with `EAGAIN`.
/// - Linux 7.3.8 (Fedora): apart from `mlock`'s pages, not shown in `VmLck`, and per user: the
///   mapping is accepted, and a process that touches a page past the limit is killed with
///   `SIGBUS`, even when the pages that filled it are another process's.
///
/// So a new buffer must fit by both measures: what `VmLck` shows (all of it on 6.12) and what this
/// process has mapped through this file (all of its own secret pages on 7.3). Neither sees secret
/// memory that other code in the process maps itself, or, on 7.3, that other processes of the
/// same user hold: with those the kernel refuses the pages, and [`fault_in`] returns the error
/// (`docs/known-limitations.md`). A process with `CAP_IPC_LOCK` is held to the limit here too,
/// though 6.12 would not hold it: that fails closed.
struct SecretCharge {
    bytes: u64,
}

/// Why [`SecretCharge::take`] refused: ASR's own check, before anything is mapped.
const NO_ROOM: &str = "RLIMIT_MEMLOCK has no room for this secret-memory buffer";

impl SecretCharge {
    /// Count `bytes` more of secret pages, if they fit under the limit now.
    fn take(bytes: usize) -> Result<Self, Failure> {
        let no_room = Failure::capability(
            UnavailableReason::PermissionDenied,
            Capability::SecretMemory,
            NO_ROOM,
        );
        let bytes = u64::try_from(bytes).map_err(|_| no_room)?;
        let limit = memlock_limit();
        let locked = if limit.is_some() { locked_now()? } else { 0 };
        SECRET_BYTES
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |ours| {
                memlock_room(bytes, locked, ours, limit).then(|| ours.saturating_add(bytes))
            })
            .map_err(|_| no_room)?;
        Ok(Self { bytes })
    }
}

impl Drop for SecretCharge {
    fn drop(&mut self) {
        // `take` added exactly this, and only this drop takes it away.
        SECRET_BYTES.fetch_sub(self.bytes, Ordering::SeqCst);
    }
}

/// Whether `bytes` more of secret pages fit under `limit` (`None`: unlimited), given what `VmLck`
/// shows as `locked` and what this process has mapped as secret pages already, `ours`: by each
/// measure on its own ([`SecretCharge`]).
fn memlock_room(bytes: u64, locked: u64, ours: u64, limit: Option<u64>) -> bool {
    let Some(limit) = limit else {
        return true;
    };
    let fits = |already: u64| bytes.checked_add(already).is_some_and(|need| need <= limit);
    fits(locked) && fits(ours)
}

/// The soft memory-lock limit, `None` when unlimited.
fn memlock_limit() -> Option<u64> {
    rustix::process::getrlimit(rustix::process::Resource::Memlock).current
}

/// The memory this process has locked now, in bytes: `VmLck` from `/proc/self/status`.
fn locked_now() -> Result<u64, Failure> {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .as_deref()
        .and_then(vm_lck)
        .ok_or(Failure::capability(
            UnavailableReason::ProbeFailed,
            Capability::SecretMemory,
            "cannot read how much memory the process has locked (VmLck)",
        ))
}

/// `VmLck` from the text of `/proc/self/status`, in bytes. The kernel writes it in KiB, with the
/// unit `kB`.
fn vm_lck(status: &str) -> Option<u64> {
    let line = status.lines().find_map(|l| l.strip_prefix("VmLck:"))?;
    let mut words = line.split_whitespace();
    let kib: u64 = words.next()?.parse().ok()?;
    if words.next()? != "kB" || words.next().is_some() {
        return None;
    }
    kib.checked_mul(1024)
}

/// A new `memfd_secret` descriptor, as a `File`.
fn secret_file() -> Result<File, Failure> {
    let fd = memfd_secret().map_err(memfd_failure)?;
    // SAFETY: [UNSAFE-0001] `fd` is the descriptor `memfd_secret` has just returned: not negative
    // (a negative result is an error in `memfd_secret` and never reaches here) and owned by
    // nothing else, so the `OwnedFd` is its one owner and closes it once.
    #[allow(unsafe_code)]
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    Ok(File::from(owned))
}

/// The `memfd_secret(O_CLOEXEC)` system call: a descriptor, or the errno it failed with.
fn memfd_secret() -> Result<RawFd, i32> {
    #[cfg(any(test, feature = "test-hooks"))]
    if let Some(errno) = hook::forced() {
        return Err(errno);
    }
    // The flag goes as a `c_long`, the width `syscall(2)` reads each argument at; the kernel takes
    // it as an unsigned int.
    let flags = libc::c_long::from(libc::O_CLOEXEC);
    // SAFETY: [UNSAFE-0001] memfd_secret takes one integer flag and reads or writes no memory of
    // the process; the number and the flag are the libc constants for this target. The result is
    // checked below before anything uses it.
    #[allow(unsafe_code)]
    let result = unsafe { libc::syscall(libc::SYS_memfd_secret, flags) };
    if result < 0 {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL));
    }
    // A descriptor fits in an int; one that did not could not be closed safely, but the kernel
    // never returns one.
    RawFd::try_from(result).map_err(|_| libc::EBADF)
}

/// What a failed `memfd_secret` means. `ENOSYS` cannot tell an old kernel from
/// secretmem being off, so its reason names both.
fn memfd_failure(errno: i32) -> Failure {
    let (reason, context) = match errno {
        libc::ENOSYS => (
            UnavailableReason::UnsupportedPlatform,
            "memfd_secret is missing: the kernel is older than 5.14 or secretmem is off (secretmem.enable)",
        ),
        libc::EPERM | libc::EACCES => (
            UnavailableReason::PermissionDenied,
            "memfd_secret was refused: a seccomp filter or a security module blocks it",
        ),
        libc::EMFILE | libc::ENFILE => (
            UnavailableReason::ProbeFailed,
            "memfd_secret failed: no file descriptor is free",
        ),
        libc::ENOMEM => (
            UnavailableReason::ProbeFailed,
            "memfd_secret failed: the kernel is out of memory",
        ),
        _ => (UnavailableReason::ProbeFailed, "memfd_secret failed"),
    };
    Failure::capability(reason, Capability::SecretMemory, context)
}

/// What a failed `mmap` of the secret pages means. `EAGAIN` is the memory-lock limit, on kernels
/// that check it at `mmap` (6.12); the check above normally refuses first.
fn mmap_failure(errno: i32) -> Failure {
    let (reason, context) = match errno {
        libc::EAGAIN | libc::EPERM => (
            UnavailableReason::PermissionDenied,
            "mapping secret memory was refused: RLIMIT_MEMLOCK",
        ),
        libc::ENOMEM => (
            UnavailableReason::ProbeFailed,
            "mapping secret memory failed: the kernel is out of memory",
        ),
        _ => (
            UnavailableReason::ProbeFailed,
            "mapping secret memory failed",
        ),
    };
    Failure::capability(reason, Capability::SecretMemory, context)
}

/// Whether a guarded buffer can be made here now: one is made, written, read back and dropped.
pub(crate) fn probe_guarded() -> Result<(), Failure> {
    probe_with(Mapping::guarded(1)?)
}

/// Whether a secret-memory buffer can be made here now, as [`probe_guarded`].
pub(crate) fn probe_secret() -> Result<(), Failure> {
    probe_with(Mapping::secret(1)?)
}

fn probe_with(mut mapping: Mapping) -> Result<(), Failure> {
    mapping.bytes_mut().fill(0xA5);
    let written = mapping.bytes().iter().all(|b| *b == 0xA5);
    mapping.bytes_mut().zeroize();
    if written && mapping.bytes().iter().all(|b| *b == 0) {
        Ok(())
    } else {
        Err(Failure::new(
            UnavailableReason::ProbeFailed,
            ErrorKind::Platform,
            "a guarded buffer did not read back what was written",
        ))
    }
}

/// A test-only way to make `memfd_secret` fail with a chosen errno, on the calling thread only.
#[cfg(any(test, feature = "test-hooks"))]
pub(crate) mod hook {
    use std::cell::Cell;

    /// A failure to give `memfd_secret`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SecretMemoryFault {
        /// `ENOSYS`: the kernel is older than 5.14 or secretmem is off.
        NoSystemCall,
        /// `EPERM`: a seccomp filter or a security module refused it.
        NotPermitted,
        /// `EMFILE`: the process has no descriptor free.
        NoDescriptor,
        /// `ENOMEM`: the kernel is out of memory.
        NoMemory,
    }

    thread_local! {
        static FORCED: Cell<Option<i32>> = const { Cell::new(None) };
    }

    /// From now on, on this thread, `memfd_secret` fails with `fault` (or works, for `None`).
    pub fn fail_secret_memory(fault: Option<SecretMemoryFault>) {
        let errno = fault.map(|f| match f {
            SecretMemoryFault::NoSystemCall => libc::ENOSYS,
            SecretMemoryFault::NotPermitted => libc::EPERM,
            SecretMemoryFault::NoDescriptor => libc::EMFILE,
            SecretMemoryFault::NoMemory => libc::ENOMEM,
        });
        FORCED.with(|f| f.set(errno));
    }

    pub(super) fn forced() -> Option<i32> {
        FORCED.with(Cell::get)
    }

    #[cfg(test)]
    thread_local! {
        static FORCED_MAPPING: Cell<Option<i32>> = const { Cell::new(None) };
    }

    /// From now on, on this thread, mapping the secret pages fails with `errno` before the call
    /// is made (or is made, for `None`). Tests only.
    #[cfg(test)]
    pub(super) fn fail_secret_mapping(errno: Option<i32>) {
        FORCED_MAPPING.with(|f| f.set(errno));
    }

    #[cfg(test)]
    pub(super) fn forced_mapping() -> Option<i32> {
        FORCED_MAPPING.with(Cell::get)
    }

    #[cfg(test)]
    thread_local! {
        static FORCED_PROTECT: Cell<bool> = const { Cell::new(false) };
    }

    /// From now on, on this thread, making a guard page inaccessible fails before the call (or is
    /// done, for `false`). Tests only.
    #[cfg(test)]
    pub(super) fn fail_guard_protect(fail: bool) {
        FORCED_PROTECT.with(|f| f.set(fail));
    }

    #[cfg(test)]
    pub(super) fn forced_protect() -> bool {
        FORCED_PROTECT.with(Cell::get)
    }

    #[cfg(test)]
    thread_local! {
        static FORCED_NO_PAGES: Cell<bool> = const { Cell::new(false) };
    }

    /// From now on, on this thread, the kernel gives a new secret buffer no pages, as Linux 7.3
    /// does over the limit (or gives them, for `false`). Tests only.
    #[cfg(test)]
    pub(super) fn fail_pages(fail: bool) {
        FORCED_NO_PAGES.with(|f| f.set(fail));
    }

    #[cfg(test)]
    pub(super) fn forced_no_pages() -> bool {
        FORCED_NO_PAGES.with(Cell::get)
    }

    /// How much of this process's `memfd_secret` mappings, all of them together, has pages: the
    /// `Rss` lines of `/proc/self/smaps`, in KiB. Tests only.
    #[cfg(test)]
    pub(super) fn secret_kib_present() -> u64 {
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut secret = false;
        let mut kib = 0;
        for line in smaps.lines() {
            // A mapping starts with its address range; the lines after it are `Name: value`.
            if line.split(' ').next().is_some_and(|w| !w.ends_with(':')) {
                secret = line.contains("secretmem");
            } else if let Some(rss) = line.strip_prefix("Rss:").filter(|_| secret) {
                let value = rss.trim().strip_suffix(" kB").unwrap();
                kib += value.parse::<u64>().unwrap();
            }
        }
        kib
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::hook::{SecretMemoryFault, fail_secret_memory};
    use super::*;

    const CHILD: &str = "ASR_MEMORY_GUARDED_CHILD";
    const CASE: &str = "ASR_MEMORY_GUARDED_CASE";

    /// Whether secret memory can be had here. Under `ASR_REQUIRE_SECRET_MEMORY=1` (CI) a host
    /// without it fails the test instead of skipping it.
    fn secret_memory_here() -> bool {
        match probe_secret() {
            Ok(()) => true,
            Err(failure) => {
                assert!(
                    std::env::var_os("ASR_REQUIRE_SECRET_MEMORY").is_none_or(|v| v != "1"),
                    "ASR_REQUIRE_SECRET_MEMORY=1 and secret memory is unavailable: {}",
                    failure.error.context()
                );
                crate::to_log("SKIPPED, in whole or in part: secret memory unavailable here");
                false
            }
        }
    }

    /// How to make a buffer of one kind.
    type Make = fn(usize) -> Result<Mapping, Failure>;

    fn both_kinds() -> Vec<(&'static str, Make)> {
        let mut kinds: Vec<(&'static str, Make)> = vec![("guarded", Mapping::guarded)];
        if secret_memory_here() {
            kinds.push(("secret", Mapping::secret));
        }
        kinds
    }

    // The layout: plain arithmetic, so these run under Miri too.

    #[test]
    fn the_layout_puts_the_bytes_against_the_trailing_guard() {
        let _secret_pages = crate::test_secret_pages::shared();
        let page = 4096;
        for (len, data) in [
            (1, 4096),
            (32, 4096),
            (4095, 4096),
            (4096, 4096),
            (4097, 8192),
            (3 * 4096, 3 * 4096),
        ] {
            let layout = Layout::new(len, page).unwrap();
            assert_eq!(layout.data, data, "{len}");
            assert_eq!(layout.total, data + 2 * page, "{len}");
            assert_eq!(layout.front_guard(), 0..page);
            assert_eq!(layout.data_pages(), page..page + data);
            assert_eq!(layout.back_guard(), page + data..data + 2 * page);
            let bytes = layout.bytes();
            assert_eq!(bytes.len(), len);
            assert_eq!(
                bytes.end,
                layout.back_guard().start,
                "the last byte is before the guard"
            );
            assert!(
                bytes.start >= layout.data_pages().start,
                "the slack lies before the bytes"
            );
            assert_eq!(bytes.start - page, data - len);
        }
    }

    #[test]
    fn the_layout_refuses_what_it_cannot_map() {
        let _secret_pages = crate::test_secret_pages::shared();
        assert_eq!(
            Layout::new(0, 4096).unwrap_err().error.kind(),
            ErrorKind::InvalidArgument
        );
        for page in [0, 3, 4095, 4097] {
            assert_eq!(
                Layout::new(1, page).unwrap_err().error.kind(),
                ErrorKind::Platform,
                "{page}"
            );
        }
        for len in [usize::MAX, usize::MAX - 4096, isize::MAX.unsigned_abs()] {
            assert_eq!(
                Layout::new(len, 4096).unwrap_err().error.kind(),
                ErrorKind::ResourceLimit,
                "{len}"
            );
        }
        // The largest that fits: total exactly isize::MAX rounded down to pages.
        let largest = (isize::MAX.unsigned_abs() / 4096 - 2) * 4096;
        let layout = Layout::new(largest, 4096).unwrap();
        assert!(isize::try_from(layout.total).is_ok());
        assert!(Layout::new(largest + 1, 4096).is_err());
    }

    #[test]
    fn a_mapping_must_be_where_the_layout_says() {
        let _secret_pages = crate::test_secret_pages::shared();
        let layout = Layout::new(10, 4096).unwrap();
        assert!(layout.check_placement(4096 * 7, layout.total).is_ok());
        assert!(layout.check_placement(4096 * 7 + 1, layout.total).is_err());
        assert!(
            layout
                .check_placement(4096 * 7, layout.total + 4096)
                .is_err()
        );
        assert!(
            layout
                .check_placement(4096 * 7, layout.total - 4096)
                .is_err()
        );
        assert!(
            layout
                .check_placement(usize::MAX - 4095, layout.total)
                .is_err()
        );
    }

    #[test]
    fn only_a_guard_page_is_ever_protected() {
        let _secret_pages = crate::test_secret_pages::shared();
        let layout = Layout::new(5000, 4096).unwrap();
        assert!(layout.check_guard(&layout.front_guard()).is_ok());
        assert!(layout.check_guard(&layout.back_guard()).is_ok());
        assert!(layout.check_guard(&layout.data_pages()).is_err());
        assert!(layout.check_guard(&(0..layout.total)).is_err());
        assert!(layout.check_guard(&(4096..8192)).is_err());
        assert!(layout.check_guard(&(0..4095)).is_err());
    }

    #[test]
    fn vm_lck_is_read_in_bytes_and_anything_else_is_refused() {
        let _secret_pages = crate::test_secret_pages::shared();
        let status = "Name:\ttest\nVmLck:\t     12 kB\nVmPin:\t 0 kB\n";
        assert_eq!(vm_lck(status), Some(12 * 1024));
        assert_eq!(vm_lck("VmLck:\t0 kB\n"), Some(0));
        for bad in [
            "",
            "VmLck:\n",
            "VmLck:\t12\n",
            "VmLck:\t12 MB\n",
            "VmLck:\t12 kB x\n",
            "VmLck:\t-1 kB\n",
            "VmLck:\t18446744073709551615 kB\n",
        ] {
            assert_eq!(vm_lck(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_memory_lock_limit_is_checked_by_both_measures() {
        let _secret_pages = crate::test_secret_pages::shared();
        assert!(memlock_room(4096, 0, 0, None));
        assert!(memlock_room(4096, u64::MAX, u64::MAX, None));
        assert!(memlock_room(4096, 4096, 4096, Some(8192)));
        // Over by what VmLck shows (6.12 counts secret pages there).
        assert!(!memlock_room(4096, 4097, 0, Some(8192)));
        // Over by this process's own secret pages (7.3 does not show them in VmLck).
        assert!(!memlock_room(4096, 0, 4097, Some(8192)));
        assert!(!memlock_room(1, u64::MAX, 0, Some(u64::MAX)));
        assert!(!memlock_room(1, 0, u64::MAX, Some(u64::MAX)));
    }

    #[test]
    #[cfg_attr(miri, ignore = "getrlimit is a system call (rustix's inline assembly)")]
    fn each_failure_of_memfd_secret_gives_its_status_and_reason() {
        let _secret_pages = crate::test_secret_pages::shared();
        for (fault, reason, context) in [
            (
                SecretMemoryFault::NoSystemCall,
                UnavailableReason::UnsupportedPlatform,
                "memfd_secret is missing: the kernel is older than 5.14 or secretmem is off (secretmem.enable)",
            ),
            (
                SecretMemoryFault::NotPermitted,
                UnavailableReason::PermissionDenied,
                "memfd_secret was refused: a seccomp filter or a security module blocks it",
            ),
            (
                SecretMemoryFault::NoDescriptor,
                UnavailableReason::ProbeFailed,
                "memfd_secret failed: no file descriptor is free",
            ),
            (
                SecretMemoryFault::NoMemory,
                UnavailableReason::ProbeFailed,
                "memfd_secret failed: the kernel is out of memory",
            ),
        ] {
            fail_secret_memory(Some(fault));
            let failure = probe_secret().unwrap_err();
            assert_eq!(failure.reason, reason, "{fault:?}");
            assert_eq!(failure.error.kind(), ErrorKind::CapabilityUnavailable);
            assert_eq!(failure.error.capability(), Some(Capability::SecretMemory));
            assert_eq!(failure.error.context(), context);
            assert_eq!(failure.status(), CapabilityStatus::Unavailable(reason));
        }
        fail_secret_memory(None);
    }

    #[test]
    #[cfg_attr(miri, ignore = "memfd_secret is a system call")]
    fn each_failure_of_the_secret_mapping_gives_its_status_and_reason_and_gives_back_its_charge() {
        let _secret_pages = crate::test_secret_pages::alone();
        if !secret_memory_here() {
            return;
        }
        let before = SECRET_BYTES.load(Ordering::SeqCst);
        for (errno, reason, context) in [
            (
                libc::EAGAIN,
                UnavailableReason::PermissionDenied,
                "mapping secret memory was refused: RLIMIT_MEMLOCK",
            ),
            (
                libc::EPERM,
                UnavailableReason::PermissionDenied,
                "mapping secret memory was refused: RLIMIT_MEMLOCK",
            ),
            (
                libc::ENOMEM,
                UnavailableReason::ProbeFailed,
                "mapping secret memory failed: the kernel is out of memory",
            ),
            (
                libc::EINVAL,
                UnavailableReason::ProbeFailed,
                "mapping secret memory failed",
            ),
        ] {
            super::hook::fail_secret_mapping(Some(errno));
            let failure = probe_secret().unwrap_err();
            super::hook::fail_secret_mapping(None);
            assert_eq!(failure.reason, reason, "errno {errno}");
            assert_eq!(failure.error.kind(), ErrorKind::CapabilityUnavailable);
            assert_eq!(failure.error.capability(), Some(Capability::SecretMemory));
            assert_eq!(failure.error.context(), context);
            assert_eq!(failure.status(), CapabilityStatus::Unavailable(reason));
            assert_eq!(
                SECRET_BYTES.load(Ordering::SeqCst),
                before,
                "errno {errno}: the charge is given back"
            );
        }
        assert!(Mapping::secret(10).is_ok(), "the next call works");
    }

    /// A source whose first read gives `given` bytes and whose next one fails with `errno`, as a
    /// `read(2)` into pages does when the kernel gives some of them and no more.
    struct EndsWith {
        given: usize,
        errno: i32,
    }

    impl Read for EndsWith {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.given == 0 {
                return Err(std::io::Error::from_raw_os_error(self.errno));
            }
            let n = self.given.min(buf.len());
            buf[..n].fill(0);
            self.given -= n;
            Ok(n)
        }
    }

    #[test]
    fn pages_the_kernel_does_not_give_are_an_error_with_its_reason() {
        let _secret_pages = crate::test_secret_pages::shared();
        let mut bytes = [0xA5u8; 64];
        for given in [0, 1, 63] {
            let errno = libc::EFAULT;
            let failure = fault_in(&mut bytes, &mut EndsWith { given, errno }).unwrap_err();
            assert_eq!(failure.reason, UnavailableReason::PermissionDenied);
            assert_eq!(failure.error.kind(), ErrorKind::CapabilityUnavailable);
            assert_eq!(failure.error.capability(), Some(Capability::SecretMemory));
            assert_eq!(failure.error.context(), NO_PAGES);
        }
        // Any other failure, and a source that ends, as a `/dev/zero` that is not the device would.
        let errno = libc::EIO;
        let failed = fault_in(&mut bytes, &mut EndsWith { given: 1, errno }).unwrap_err();
        let ended = fault_in(&mut bytes, &mut std::io::empty()).unwrap_err();
        for failure in [failed, ended] {
            assert_eq!(failure.reason, UnavailableReason::ProbeFailed);
            assert_eq!(
                failure.error.context(),
                "filling a new secret-memory buffer from /dev/zero failed"
            );
        }
        assert!(fault_in(&mut bytes, &mut std::io::repeat(0)).is_ok());
        assert_eq!(bytes, [0; 64]);
    }

    #[test]
    fn each_failure_to_open_dev_zero_gives_its_reason() {
        let _secret_pages = crate::test_secret_pages::shared();
        let refused =
            "opening /dev/zero, which a secret-memory buffer is first filled from, was refused";
        let full = "opening /dev/zero failed: no file descriptor is free";
        let other = "cannot open /dev/zero, which a secret-memory buffer is first filled from";
        for (errno, reason, context) in [
            (
                Some(libc::EPERM),
                UnavailableReason::PermissionDenied,
                refused,
            ),
            (
                Some(libc::EACCES),
                UnavailableReason::PermissionDenied,
                refused,
            ),
            (Some(libc::EMFILE), UnavailableReason::ProbeFailed, full),
            (Some(libc::ENFILE), UnavailableReason::ProbeFailed, full),
            (Some(libc::ENOENT), UnavailableReason::ProbeFailed, other),
            (None, UnavailableReason::ProbeFailed, other),
        ] {
            let failure = zeros_failure(errno);
            assert_eq!(failure.reason, reason, "errno {errno:?}");
            assert_eq!(failure.error.capability(), Some(Capability::SecretMemory));
            assert_eq!(failure.error.context(), context);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "starts a child process")]
    fn secret_buffers_made_at_once_fill_the_limit_and_no_more() {
        let _secret_pages = crate::test_secret_pages::alone();
        if !secret_memory_here() {
            return;
        }
        let output = run_limit_child("guarded::tests::child_makes_secret_buffers_at_once", "race");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("CHILD-DONE"),
            "the child failed ({:?}):\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Eight threads ask at once for a one-byte secret buffer. Two heap pages are locked first, so
    /// that the two measures `SecretCharge` checks differ, and the limit leaves room for three
    /// more buffers by `VmLck`.
    ///
    /// - On a kernel that counts secret pages in `VmLck` (Linux 6.12), `VmLck` is the measure that
    ///   binds: exactly three buffers are made. Without `SECRET_SERIAL`, threads that read `VmLck`
    ///   before another's buffer was mapped pass the check together, and the ones past the limit
    ///   are refused by the `mmap` (`EAGAIN`, which maps nothing), with its context.
    /// - On one that does not (Linux 7.3), only this process's count of its own secret pages
    ///   binds, which is updated atomically: as many buffers are made as the limit has room for. There
    ///   this shows the count, not the lock; `a_secret_buffer_waits_while_the_page_lock_registry_is_held`
    ///   shows the other half of the lock on every kernel.
    ///
    /// Every thread that is refused must be refused by the check, never by the `mmap`.
    ///
    /// Under a sanitizer, whose runtime makes `mlock` a stub that locks nothing, the two heap
    /// pages are not counted and the two measures coincide (`crate::under_a_sanitizer`).
    #[test]
    #[ignore = "runs only as a child of secret_buffers_made_at_once_fill_the_limit_and_no_more"]
    fn child_makes_secret_buffers_at_once() {
        let _secret_pages = crate::test_secret_pages::shared();
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

        if in_child().is_none() {
            return;
        }
        const ROOM: u64 = 3;
        const THREADS: usize = 8;
        let page_size = region::page::size();
        let page = u64::try_from(page_size).unwrap();
        // What one one-byte buffer counts against the limit: its whole mapping.
        let cost = u64::try_from(Layout::new(1, page_size).unwrap().total).unwrap();
        // Does this kernel count a secret buffer in `VmLck`?
        let before = locked_now().unwrap();
        let probe = undisturbed(Mapping::secret(1)).unwrap();
        let counted = locked_now().unwrap() > before;
        drop(probe);
        // Lock two heap pages, so `VmLck` is above this process's own secret pages.
        let heap = vec![0u8; 2 * page_size];
        let before_heap = locked_now().unwrap();
        let _held = region::lock(heap.as_ptr(), heap.len()).unwrap();
        let locked = locked_now().unwrap();
        // Under AddressSanitizer or ThreadSanitizer `mlock` is the runtime's stub, which returns
        // 0 and locks nothing (sanitizer_common's interceptor), so `VmLck` does not move. There,
        // and only where `VmLck` really did not move, the heap pages go uncounted: the two
        // measures then coincide, and the rest of the test still holds. A native run always
        // locks them.
        let mlock_is_a_stub = crate::under_a_sanitizer() && locked == before_heap;
        if mlock_is_a_stub {
            say("mlock is the sanitizer runtime's stub: the heap pages are not locked");
        } else {
            assert!(locked >= 2 * page, "the heap pages are locked");
        }
        let limit = locked + ROOM * cost;
        let maximum = getrlimit(Resource::Memlock).maximum;
        setrlimit(
            Resource::Memlock,
            Rlimit {
                current: Some(limit),
                maximum,
            },
        )
        .unwrap();
        let expected = if counted { ROOM } else { limit / cost };
        assert!(
            expected < u64::try_from(THREADS).unwrap(),
            "some threads are refused"
        );

        let start = std::sync::Barrier::new(THREADS);
        let results: Vec<Result<Mapping, Failure>> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..THREADS)
                .map(|_| {
                    s.spawn(|| {
                        start.wait();
                        Mapping::secret(1)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let mut made = Vec::new();
        for result in results {
            match undisturbed(result) {
                Ok(mapping) => made.push(mapping),
                Err(failure) => {
                    assert_eq!(failure.reason, UnavailableReason::PermissionDenied);
                    assert_eq!(
                        failure.error.context(),
                        NO_ROOM,
                        "refused by the check, not by the mmap"
                    );
                }
            }
        }
        assert_eq!(
            u64::try_from(made.len()).unwrap(),
            expected,
            "exactly as many as fit (secret pages counted in VmLck: {counted})"
        );
        for (k, mapping) in made.iter_mut().enumerate() {
            mapping.bytes_mut().fill(u8::try_from(k).unwrap());
        }
        assert_eq!(SECRET_BYTES.load(Ordering::SeqCst), expected * cost);
        drop(made);
        assert_eq!(SECRET_BYTES.load(Ordering::SeqCst), 0);
        say("CHILD-DONE");
    }

    #[test]
    #[cfg_attr(miri, ignore = "memfd_secret is a system call")]
    fn a_secret_buffer_waits_while_the_page_lock_registry_is_held() {
        let _secret_pages = crate::test_secret_pages::alone();
        if !secret_memory_here() {
            return;
        }
        let held = crate::locks::hold_registry().unwrap();
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            s.spawn(move || done.send(Mapping::secret(1).is_ok()).unwrap());
            // While the registry is held, no page can be locked, so no secret buffer is made.
            assert!(
                finished
                    .recv_timeout(std::time::Duration::from_millis(200))
                    .is_err(),
                "a secret buffer was made while the page-lock registry was held"
            );
            drop(held);
            assert!(finished.recv().unwrap(), "and once it is free, it is made");
        });
    }

    // The mappings themselves: system calls Miri does not run.

    #[test]
    #[cfg_attr(miri, ignore = "mmap, mprotect and memfd_secret are system calls")]
    fn guard_pages_are_inaccessible_and_the_data_pages_are_not() {
        let _secret_pages = crate::test_secret_pages::shared();
        for (kind, make) in both_kinds() {
            for len in [1, 100, 4096, 5000] {
                let mapping = make(len).unwrap();
                let layout = mapping.layout;
                let protection =
                    |offset: usize| region::query(mapping.at(offset)).unwrap().protection();
                assert_eq!(
                    protection(0),
                    Protection::NONE,
                    "{kind} {len}: leading guard"
                );
                assert_eq!(
                    protection(layout.back_guard().start),
                    Protection::NONE,
                    "{kind} {len}: trailing guard"
                );
                for offset in layout.data_pages().step_by(layout.page) {
                    assert_eq!(
                        protection(offset),
                        Protection::READ_WRITE,
                        "{kind} {len}: data page at {offset}"
                    );
                }
                // The last byte is the one before the trailing guard page.
                let bytes = mapping.bytes();
                let end = bytes.as_ptr().wrapping_add(bytes.len());
                assert_eq!(end, mapping.at(layout.back_guard().start), "{kind} {len}");
                assert_eq!(region::query(end).unwrap().protection(), Protection::NONE);
                let last = bytes.as_ptr().wrapping_add(bytes.len() - 1);
                assert_eq!(
                    region::query(last).unwrap().protection(),
                    Protection::READ_WRITE
                );
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "mmap, mprotect and memfd_secret are system calls")]
    fn a_new_buffer_is_zero_and_every_byte_reads_back() {
        let _secret_pages = crate::test_secret_pages::shared();
        for (kind, make) in both_kinds() {
            for len in [1, 31, 4096, 3 * 4096 + 7] {
                let mut mapping = make(len).unwrap();
                assert_eq!(mapping.bytes().len(), len);
                assert!(mapping.bytes().iter().all(|b| *b == 0), "{kind} {len}");
                for (i, b) in mapping.bytes_mut().iter_mut().enumerate() {
                    *b = (i % 251) as u8;
                }
                assert!(
                    mapping
                        .bytes()
                        .iter()
                        .enumerate()
                        .all(|(i, b)| *b == (i % 251) as u8),
                    "{kind} {len}"
                );
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "mmap, mprotect and memfd_secret are system calls")]
    fn the_probes_agree_with_the_host() {
        let _secret_pages = crate::test_secret_pages::shared();
        assert!(probe_guarded().is_ok());
        let secret = probe_secret();
        if std::env::var_os("ASR_REQUIRE_SECRET_MEMORY").is_some_and(|v| v == "1") {
            assert!(
                secret.is_ok(),
                "{:?}",
                secret.map_err(|f| f.error.context())
            );
        }
        if secret.is_ok() {
            let mut mapping = Mapping::secret(10).unwrap();
            mapping.bytes_mut().fill(7);
            assert!(mapping.bytes().iter().all(|b| *b == 7));
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "threads over mmap'd memory")]
    fn buffers_move_between_threads_and_are_read_from_several() {
        let _secret_pages = crate::test_secret_pages::shared();
        for (kind, make) in both_kinds() {
            let mut mapping = make(64).unwrap();
            mapping.bytes_mut().fill(0x3C);
            // Moved to another thread, written there, and moved back.
            let mut mapping = std::thread::spawn(move || {
                mapping.bytes_mut()[..32].fill(0x5D);
                mapping
            })
            .join()
            .unwrap();
            mapping.bytes_mut()[63] = 1;
            // Read from several threads at once through shared references.
            let shared = &mapping;
            std::thread::scope(|scope| {
                for _ in 0..4 {
                    scope.spawn(move || {
                        let bytes = shared.bytes();
                        assert!(bytes[..32].iter().all(|b| *b == 0x5D), "{kind}");
                        assert!(bytes[32..63].iter().all(|b| *b == 0x3C), "{kind}");
                        assert_eq!(bytes[63], 1);
                    });
                }
            });
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "memfd_secret is a system call")]
    fn a_forced_failure_leaves_nothing_mapped_and_the_next_call_works() {
        let _secret_pages = crate::test_secret_pages::shared();
        fail_secret_memory(Some(SecretMemoryFault::NoSystemCall));
        assert!(Mapping::secret(10).is_err());
        fail_secret_memory(None);
        if secret_memory_here() {
            assert!(Mapping::secret(10).is_ok());
        }
    }

    /// What a caller is told that a buffer takes of the limit is what `Mapping::secret` counts.
    #[test]
    fn a_buffer_takes_what_secret_buffer_locks_says() {
        let page = region::page::size();
        for len in [1, 32, page - 1, page, page + 1, 1 << 20] {
            let layout = Layout::new(len, page).unwrap();
            assert_eq!(crate::secret_buffer_locks(len), layout.total, "{len}");
        }
        assert_eq!(crate::secret_buffer_locks(32), 3 * page);
        assert_eq!(crate::secret_buffer_locks(usize::MAX), usize::MAX);
        assert_eq!(crate::secret_buffer_locks(usize::MAX - page), usize::MAX);
    }

    /// How many mappings of `memfd_secret` files this process has (`/secretmem` in its maps).
    fn secret_mappings() -> usize {
        std::fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .filter(|line| line.contains("secretmem"))
            .count()
    }

    #[test]
    #[cfg_attr(miri, ignore = "mmap, mprotect and memfd_secret are system calls")]
    fn a_failure_after_the_secret_file_is_mapped_unmaps_all_of_it() {
        let _secret_pages = crate::test_secret_pages::alone();
        if !secret_memory_here() {
            return;
        }
        let mappings = secret_mappings();
        let charged = SECRET_BYTES.load(Ordering::SeqCst);
        // The mapping is made, then the first guard page cannot be protected.
        hook::fail_guard_protect(true);
        let failure = Mapping::secret(10).err();
        hook::fail_guard_protect(false);
        assert_eq!(
            failure.map(|f| f.error.context()),
            Some("making a guard page inaccessible failed")
        );
        assert_eq!(secret_mappings(), mappings, "nothing is left mapped");
        assert_eq!(
            SECRET_BYTES.load(Ordering::SeqCst),
            charged,
            "the charge is given back"
        );
        // The guard pages are made, then the kernel gives no page. Linux 6.12, which CI runs on,
        // never refuses one for the limit, so there only this reaches the failure.
        hook::fail_pages(true);
        let failure = Mapping::secret(10).err();
        hook::fail_pages(false);
        assert_eq!(failure.map(|f| f.error.context()), Some(NO_PAGES));
        assert_eq!(secret_mappings(), mappings, "nothing is left mapped");
        assert_eq!(
            SECRET_BYTES.load(Ordering::SeqCst),
            charged,
            "the charge is given back"
        );
        // A mapping that worked shows up in the same count, so the count above means something.
        let made = Mapping::secret(10).unwrap();
        assert!(secret_mappings() > mappings);
        // And its one data page is present, so the check of `fault_in` that none was means something.
        let page_kib = u64::try_from(region::page::size() / 1024).unwrap();
        assert_eq!(hook::secret_kib_present(), page_kib);
        drop(made);
        assert_eq!(secret_mappings(), mappings);
    }

    // In child processes: a read that must kill the process, and checks of process-wide state
    // (descriptors, the memory-lock limit) that other tests running at the same time would upset.

    /// Run the ignored test `name` in a child process with `case`, and return its output.
    fn run_child(name: &str, case: &str) -> std::process::Output {
        let exe = std::env::current_exe().unwrap();
        Command::new(exe)
            .args([
                "--exact",
                name,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .env(CASE, case)
            .output()
            .unwrap()
    }

    /// What a child prints when another process of this user was in its way ([`undisturbed`]).
    const BUSY: &str = "CHILD-BUSY";

    /// [`run_child`] for a child that sets itself a small memory-lock limit, started again while
    /// other processes of this user are in its way ([`undisturbed`]). It gives up, and fails the
    /// test, after ten seconds.
    ///
    /// Trying again cannot hide a fault of ASR's own check. The pages a child touches, all of its
    /// buffers' together, always fit under the limit it sets, even if ASR refused none of them: 2
    /// pages of 3, and 8 of 11. So its own pages never make the kernel refuse one, and a broken
    /// check fails an assertion instead. Keep that true if the sizes change.
    fn run_limit_child(name: &str, case: &str) -> std::process::Output {
        let start = std::time::Instant::now();
        loop {
            let output = run_child(name, case);
            if !String::from_utf8_lossy(&output.stdout).contains(BUSY) {
                return output;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(10),
                "the kernel refused the child's secret pages every time for ten seconds: other \
                 processes of this user hold the room, or the host has no free memory"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// In a child of [`run_limit_child`]: `result`, unless the kernel gave no pages after ASR's
    /// check had found room. Linux 7.3 counts secret pages per user, so any other process of this
    /// user, another run of these tests included, can use up the child's small limit. The child then ends, and says why. On a kernel that counts per process
    /// (6.12) the pages are never refused for the limit, so there nothing is tried again for it.
    fn undisturbed(result: Result<Mapping, Failure>) -> Result<Mapping, Failure> {
        if let Err(failure) = &result
            && failure.error.context() == NO_PAGES
        {
            say(BUSY);
            std::process::exit(0);
        }
        result
    }

    fn in_child() -> Option<String> {
        std::env::var_os(CHILD)?;
        std::env::var(CASE).ok()
    }

    /// Print `line` and flush it now, before anything that may kill the process.
    fn say(line: &str) {
        use std::io::Write;
        println!("{line}");
        std::io::stdout().flush().unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore = "starts a child process")]
    fn a_read_past_either_end_kills_the_process() {
        let _secret_pages = crate::test_secret_pages::shared();
        use std::os::unix::process::ExitStatusExt;

        let secret = secret_memory_here();
        for case in [
            "guarded-past-end",
            "guarded-before-start",
            "secret-past-end",
            "secret-before-start",
        ] {
            if case.starts_with("secret") && !secret {
                continue;
            }
            let output = run_child("guarded::tests::child_reads_a_guard_page", case);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stdout.contains("CHILD-READING"),
                "{case}: the child did not reach the read:\n{stdout}\n{stderr}"
            );
            assert!(
                !stdout.contains("CHILD-SURVIVED"),
                "{case}: the read did not fault:\n{stdout}\n{stderr}"
            );
            // A fault, or under a sanitizer its own handler's failing exit, which names the fault
            // (Sanitizers and Miri). ThreadSanitizer's handler acts as AddressSanitizer's
            // does: it reports the deadly signal and exits, so the child does not die by it.
            let by_signal = matches!(output.status.signal(), Some(libc::SIGSEGV | libc::SIGBUS));
            let by_sanitizer = !output.status.success()
                && (stderr.contains("AddressSanitizer") || stderr.contains("ThreadSanitizer"))
                && (stderr.contains("SEGV") || stderr.contains("BUS"));
            assert!(
                by_signal || by_sanitizer,
                "{case}: the child ended with {:?}:\n{stdout}\n{stderr}",
                output.status
            );
        }
    }

    #[test]
    #[ignore = "runs only as a child of a_read_past_either_end_kills_the_process"]
    fn child_reads_a_guard_page() {
        let _secret_pages = crate::test_secret_pages::shared();
        let Some(case) = in_child() else {
            return;
        };
        // No core file from the fault below.
        crate::process::suppress_core_dumps().unwrap();
        let (kind, end) = case.split_once('-').unwrap();
        let mapping = match kind {
            "guarded" => Mapping::guarded(100).unwrap(),
            _ => Mapping::secret(100).unwrap(),
        };
        let offset = match end {
            // The first byte past the end: the trailing guard page's first.
            "past-end" => mapping.layout.back_guard().start,
            // The last byte before the data pages: the leading guard page's last.
            _ => mapping.layout.data_pages().start - 1,
        };
        let address = mapping.at(offset);
        say("CHILD-READING");
        // SAFETY: [UNSAFE-0001] Test only, in a child process that is expected to die. `address`
        // lies inside the `Allocation` this test made and still holds (a guard page of it), so the
        // read touches no memory outside the mapping; it faults, which is what the parent checks.
        #[allow(unsafe_code)]
        let byte = unsafe { core::ptr::read_volatile(address) };
        say(&format!("CHILD-SURVIVED {byte}"));
    }

    #[test]
    #[cfg_attr(miri, ignore = "starts a child process")]
    fn no_descriptor_is_left_open_by_a_secret_buffer() {
        let _secret_pages = crate::test_secret_pages::shared();
        if !secret_memory_here() {
            return;
        }
        let output = run_child("guarded::tests::child_counts_descriptors", "fds");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("CHILD-DONE"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    #[ignore = "runs only as a child of no_descriptor_is_left_open_by_a_secret_buffer"]
    fn child_counts_descriptors() {
        let _secret_pages = crate::test_secret_pages::shared();
        fn open_descriptors() -> Vec<std::ffi::OsString> {
            let mut names: Vec<_> = std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            names.sort();
            names
        }
        if in_child().is_none() {
            return;
        }
        let before = open_descriptors();
        let mapping = Mapping::secret(64).unwrap();
        assert_eq!(open_descriptors(), before, "while the buffer lives");
        drop(mapping);
        assert_eq!(open_descriptors(), before, "after it is dropped");
        say("CHILD-DONE");
    }

    #[test]
    #[cfg_attr(miri, ignore = "starts a child process")]
    fn a_secret_buffer_over_the_memory_lock_limit_fails_and_the_process_lives() {
        let _secret_pages = crate::test_secret_pages::alone();
        if !secret_memory_here() {
            return;
        }
        let output = run_limit_child(
            "guarded::tests::child_over_the_memory_lock_limit",
            "memlock",
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("CHILD-DONE"),
            "the child did not live through it ({:?}):\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    #[ignore = "runs only as a child of a_secret_buffer_over_the_memory_lock_limit_fails_and_the_process_lives"]
    fn child_over_the_memory_lock_limit() {
        let _secret_pages = crate::test_secret_pages::shared();
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

        if in_child().is_none() {
            return;
        }
        let page_size = region::page::size();
        // A one-byte buffer's mapping: one data page and two guard pages, all of which count.
        let cost = u64::try_from(Layout::new(1, page_size).unwrap().total).unwrap();
        // Room for exactly one such buffer more than the process has locked now.
        let limit = locked_now().unwrap() + cost;
        let maximum = getrlimit(Resource::Memlock).maximum;
        setrlimit(
            Resource::Memlock,
            Rlimit {
                current: Some(limit),
                maximum,
            },
        )
        .unwrap();
        // One page fits, and every page of it was written inside the allocation.
        let mut one = undisturbed(Mapping::secret(1)).unwrap();
        one.bytes_mut().fill(1);
        // The next does not: refused before mapping, with the process alive.
        let failure = Mapping::secret(1).err().unwrap();
        assert_eq!(failure.reason, UnavailableReason::PermissionDenied);
        assert_eq!(failure.error.capability(), Some(Capability::SecretMemory));
        // By ASR's check, not by the kernel once it was mapped.
        assert_eq!(failure.error.context(), NO_ROOM);
        // Nor does a larger one that would pass the limit part way through.
        drop(one);
        let failure = Mapping::secret(2 * page_size).err().unwrap();
        assert_eq!(failure.reason, UnavailableReason::PermissionDenied);
        assert_eq!(failure.error.context(), NO_ROOM);
        // And after the refusals a buffer that fits still works.
        let mut again = undisturbed(Mapping::secret(1)).unwrap();
        again.bytes_mut().fill(2);
        assert_eq!(again.bytes()[0], 2);
        say("CHILD-DONE");
    }

    /// Linux 7.3 counts secret pages per user, so another process can use up the limit where ASR's
    /// check cannot see it. This process is that other one here: it holds more secret pages than
    /// the child's whole limit. Before ASR had the kernel write the pages first, the child died of `SIGBUS` every time.
    #[test]
    #[cfg_attr(miri, ignore = "starts a child process")]
    fn secret_pages_of_another_process_never_kill_this_one() {
        let _secret_pages = crate::test_secret_pages::alone();
        if !secret_memory_here() {
            return;
        }
        let _held = Mapping::secret(16 * region::page::size()).unwrap();
        let output = run_child("guarded::tests::child_beside_a_full_limit", "beside");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("CHILD-DONE"),
            "the child did not live through it ({:?}):\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    #[ignore = "runs only as a child of secret_pages_of_another_process_never_kill_this_one"]
    fn child_beside_a_full_limit() {
        let _secret_pages = crate::test_secret_pages::shared();
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

        if in_child().is_none() {
            return;
        }
        let page_size = region::page::size();
        // Does this kernel count a secret buffer in `VmLck`, per process? The limit is not yet
        // lowered, so this one is made.
        let before = locked_now().unwrap();
        let probe = Mapping::secret(1).unwrap();
        let per_process = locked_now().unwrap() > before;
        drop(probe);
        // Room, by all that this process can see, for a buffer of two data pages.
        let cost = u64::try_from(Layout::new(2 * page_size, page_size).unwrap().total).unwrap();
        let limit = locked_now().unwrap() + cost;
        let maximum = getrlimit(Resource::Memlock).maximum;
        setrlimit(
            Resource::Memlock,
            Rlimit {
                current: Some(limit),
                maximum,
            },
        )
        .unwrap();
        for _ in 0..20 {
            match Mapping::secret(2 * page_size) {
                Ok(mut mapping) => {
                    assert!(
                        per_process,
                        "the parent's pages fill a limit counted per user"
                    );
                    mapping.bytes_mut().fill(1);
                }
                Err(failure) => {
                    assert!(!per_process, "the parent's pages do not count here");
                    assert_eq!(failure.reason, UnavailableReason::PermissionDenied);
                    assert_eq!(failure.error.context(), NO_PAGES);
                }
            }
            // Either way nothing is left behind.
            assert_eq!(secret_mappings(), 0);
            assert_eq!(SECRET_BYTES.load(Ordering::SeqCst), 0);
        }
        say(if per_process {
            "secret pages are counted per process: the buffers were made"
        } else {
            "secret pages are counted per user: the buffers were refused"
        });
        say("CHILD-DONE");
    }
}
