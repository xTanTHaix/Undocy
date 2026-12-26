//! Shared-memory edge coverage bitmap (`65,536` bytes) for grey-box target instrumentation.
//!
//! All reads and writes to the mapped file go exclusively through [`AtomicU8`] operations via a
//! retained raw pointer captured from [`MmapMut::as_mut_ptr`]. No `&[u8]` or `&mut [u8]` slice
//! references are ever formed over the shared mapping, preventing aliasing and non-atomic data
//! race UB across concurrent writer processes or threads (`BUG-RS-011`).

use std::fs::{File, OpenOptions};
use std::io::{Error, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU8, Ordering, fence};

use memmap2::{MmapMut, MmapOptions};
use tempfile::NamedTempFile;

use crate::HarnessError;

/// Fixed size (in bytes) of the shared edge coverage bitmap (`65,536` buckets).
pub const COVERAGE_MAP_SIZE: usize = 65_536;

const _: () = {
    assert!(COVERAGE_MAP_SIZE > 0);
    assert!(COVERAGE_MAP_SIZE <= isize::MAX as usize);
    assert!(std::mem::size_of::<AtomicU8>() == 1);
    assert!(std::mem::align_of::<AtomicU8>() == 1);
};

/// Cross-process shared-memory edge coverage bitmap paired with a per-driver virgin map.
///
/// When constructed via [`CoverageShm::create`], the underlying [`NamedTempFile`] stays alive
/// until [`CoverageShm`] is dropped, unlinking the SHM path cleanly after the mapping closes.
pub struct CoverageShm {
    path: PathBuf,
    map_ptr: NonNull<AtomicU8>,
    map_len: usize,
    virgin_bits: Vec<u8>,
    // Declared before `_temp_file` so the OS mapping is always unmapped before `NamedTempFile`
    // closes and unlinks the backing file (required on Windows to avoid sharing violations).
    _mmap: MmapMut,
    _temp_file: Option<NamedTempFile>,
}

// SAFETY: `map_ptr` points exclusively into `_mmap`, which owns the OS virtual memory mapping
// for the entire lifetime of `CoverageShm`. All mapped-byte accesses use `AtomicU8` (`BUG-RS-011`),
// and `_mmap`, `_temp_file`, `path`, and `virgin_bits` are all `Send`.
unsafe impl Send for CoverageShm {}

// SAFETY: Shared references (`&CoverageShm`) only read immutable metadata (`path`, `map_len`),
// scan owned `virgin_bits`, or perform atomic RMW updates through `AtomicU8` in `write_edge_hit`.
// No aliasing `&[u8]` or `&mut [u8]` reference to the shared mapping is ever created.
unsafe impl Sync for CoverageShm {}

impl CoverageShm {
    /// Allocate a new zero-initialized `65,536`-byte temporary file and map it as shared memory.
    ///
    /// # Errors
    /// Returns [`HarnessError::Io`] if temp-file creation, zero initialization, validation, or
    /// memory mapping fails.
    pub fn create() -> Result<Self, HarnessError> {
        let mut temp_file = tempfile::Builder::new().prefix("undocy_shm_").tempfile()?;
        let zeros = vec![0u8; COVERAGE_MAP_SIZE];
        temp_file.write_all(&zeros)?;
        temp_file.flush()?;

        let path = temp_file.path().to_path_buf();
        let (mmap, map_ptr, map_len) = validate_and_map(temp_file.as_file())?;

        Ok(Self {
            path,
            map_ptr,
            map_len,
            virgin_bits: vec![0u8; COVERAGE_MAP_SIZE],
            _mmap: mmap,
            _temp_file: Some(temp_file),
        })
    }

    /// Open and map an existing shared-memory coverage file after strict length validation.
    ///
    /// # Errors
    /// Returns [`HarnessError::Io`] if the file cannot be opened, its length does not equal
    /// [`COVERAGE_MAP_SIZE`] (or exceeds `isize::MAX`), or mapping fails.
    pub fn open_existing(path: &Path) -> Result<Self, HarnessError> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let (mmap, map_ptr, map_len) = validate_and_map(&file)?;

        Ok(Self {
            path: path.to_path_buf(),
            map_ptr,
            map_len,
            virgin_bits: vec![0u8; COVERAGE_MAP_SIZE],
            _mmap: mmap,
            _temp_file: None,
        })
    }

    /// Filesystem path passed via `UNDOCY_SHM_PATH` to instrumented child targets.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Atomically zero all `65,536` shared trace bytes prior to starting a probe step or run.
    pub fn clear_trace_bits(&mut self) {
        for idx in 0..self.map_len {
            self.atomic_byte(idx).store(0, Ordering::Relaxed);
        }
        // Single release fence publishes the cleared bitmap without issuing 65,536 per-byte
        // release barriers on weakly ordered architectures.
        fence(Ordering::Release);
    }

    /// Consume all non-zero trace bytes atomically, update `virgin_bits`, clear hit bytes, and
    /// return the count of newly discovered edge buckets.
    pub fn consume_new_edges(&mut self) -> usize {
        fence(Ordering::Acquire);
        let map_ptr = self.map_ptr;
        let map_len = self.map_len;
        let mut new_edges = 0usize;
        for (idx, virgin) in self.virgin_bits.iter_mut().enumerate() {
            debug_assert!(idx < map_len);
            // SAFETY: `idx < map_len == COVERAGE_MAP_SIZE <= isize::MAX`, disjoint from `self.virgin_bits`.
            let slot = unsafe { &*map_ptr.as_ptr().add(idx) };
            // Fast read-only check avoids dirtying untouched zero cache lines with `swap`.
            if slot.load(Ordering::Relaxed) != 0 {
                let observed = slot.swap(0, Ordering::AcqRel);
                if observed != 0 && *virgin == 0 {
                    *virgin = 1;
                    new_edges += 1;
                }
            }
        }
        new_edges
    }

    /// Return the cumulative number of edge buckets ever marked non-zero in `virgin_bits`.
    #[must_use]
    pub fn covered_bucket_count(&self) -> usize {
        self.virgin_bits.iter().filter(|&&b| b != 0).count()
    }

    /// Return cumulative bucket coverage as a percentage in `0.0..=100.0`.
    #[must_use]
    pub fn coverage_pct(&self) -> f64 {
        (self.covered_bucket_count() as f64 / COVERAGE_MAP_SIZE as f64) * 100.0
    }

    /// Atomically saturating-increment the bucket `edge_id % COVERAGE_MAP_SIZE`.
    ///
    /// Intended for unit tests and in-process instrumented Rust targets sharing this bitmap.
    pub fn write_edge_hit(&self, edge_id: usize) {
        let idx = edge_id % self.map_len;
        let slot = self.atomic_byte(idx);
        let mut cur = slot.load(Ordering::Relaxed);
        while cur < u8::MAX {
            match slot.compare_exchange_weak(cur, cur + 1, Ordering::Release, Ordering::Relaxed) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    fn atomic_byte(&self, index: usize) -> &AtomicU8 {
        debug_assert!(index < self.map_len);
        // SAFETY: `index < self.map_len == COVERAGE_MAP_SIZE <= isize::MAX`. `self.map_ptr` points
        // into the live `_mmap` allocation for the lifetime of `&self`, `AtomicU8` has identical
        // size and alignment (1 byte) to `u8`, and atomic accesses prevent aliasing/data-race UB
        // (`BUG-RS-011`).
        unsafe { &*self.map_ptr.as_ptr().add(index) }
    }
}

/// Validate backing file length (`== COVERAGE_MAP_SIZE` and `<= isize::MAX`) before mapping.
fn validate_and_map(file: &File) -> Result<(MmapMut, NonNull<AtomicU8>, usize), HarnessError> {
    let file_len = file.metadata()?.len();
    // Enforce the `isize::MAX` upper bound before constructing any mapping view (`BUG-RS-013`).
    if file_len > isize::MAX as u64 {
        return Err(HarnessError::Io(Error::new(
            ErrorKind::InvalidData,
            format!("coverage SHM file length {file_len} exceeds isize::MAX"),
        )));
    }
    let expected_len = u64::try_from(COVERAGE_MAP_SIZE).map_err(|_| {
        HarnessError::Io(Error::new(
            ErrorKind::InvalidInput,
            "coverage map size exceeds u64 range",
        ))
    })?;
    if file_len != expected_len {
        return Err(HarnessError::Io(Error::new(
            ErrorKind::InvalidData,
            format!(
                "coverage SHM file length mismatch: expected {COVERAGE_MAP_SIZE} bytes, got {file_len}"
            ),
        )));
    }

    // SAFETY: `file_len` equals `COVERAGE_MAP_SIZE` (65,536 bytes, <= `isize::MAX`). The mapped
    // region is accessed exclusively through `AtomicU8` via the raw pointer returned by
    // `MmapMut::as_mut_ptr`, never through `&[u8]` or `&mut [u8]`. Callers must not truncate the
    // backing file while this mapping remains alive.
    let mut mmap = unsafe { MmapOptions::new().len(COVERAGE_MAP_SIZE).map_mut(file)? };
    let map_len = mmap.len();
    if map_len != COVERAGE_MAP_SIZE || map_len > isize::MAX as usize {
        return Err(HarnessError::Io(Error::new(
            ErrorKind::InvalidData,
            format!(
                "mapped coverage SHM length mismatch: expected {COVERAGE_MAP_SIZE} bytes, got {map_len}"
            ),
        )));
    }

    let map_ptr = NonNull::new(mmap.as_mut_ptr().cast::<AtomicU8>()).ok_or_else(|| {
        HarnessError::Io(Error::other(
            "OS returned null pointer for coverage SHM mapping",
        ))
    })?;

    Ok((mmap, map_ptr, map_len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn create_open_existing_and_consume_new_edges_delta() {
        let mut owner = CoverageShm::create().expect("create SHM");
        let peer = CoverageShm::open_existing(owner.path()).expect("open existing SHM");

        assert_eq!(owner.covered_bucket_count(), 0);
        assert_eq!(owner.coverage_pct(), 0.0);
        assert_eq!(owner.consume_new_edges(), 0);

        peer.write_edge_hit(42);
        peer.write_edge_hit(1024);
        assert_eq!(owner.consume_new_edges(), 2);
        assert_eq!(owner.covered_bucket_count(), 2);

        let expected_pct = (2.0 / COVERAGE_MAP_SIZE as f64) * 100.0;
        assert!((owner.coverage_pct() - expected_pct).abs() < 1e-12);

        // Repeat consume without new hits returns 0.
        assert_eq!(owner.consume_new_edges(), 0);

        // Re-hitting an already-seen bucket (directly or wrapped mod COVERAGE_MAP_SIZE) adds 0.
        peer.write_edge_hit(42);
        peer.write_edge_hit(42 + COVERAGE_MAP_SIZE);
        assert_eq!(owner.consume_new_edges(), 0);
        assert_eq!(owner.covered_bucket_count(), 2);

        // Hitting one new bucket alongside a seen bucket reports strictly 1 new edge.
        peer.write_edge_hit(42);
        peer.write_edge_hit(9001);
        assert_eq!(owner.consume_new_edges(), 1);
        assert_eq!(owner.covered_bucket_count(), 3);
    }

    #[test]
    fn clear_trace_bits_discards_pending_hits() {
        let mut shm = CoverageShm::create().expect("create SHM");
        shm.write_edge_hit(7);
        shm.write_edge_hit(1234);

        shm.clear_trace_bits();
        assert_eq!(shm.consume_new_edges(), 0);
        assert_eq!(shm.covered_bucket_count(), 0);
    }

    #[test]
    fn write_edge_hit_saturates_without_wrapping_to_zero() {
        let mut shm = CoverageShm::create().expect("create SHM");
        let edge = 13;
        for _ in 0..300 {
            shm.write_edge_hit(edge);
        }
        assert_eq!(shm.atomic_byte(edge).load(Ordering::Acquire), u8::MAX);
        assert_eq!(shm.consume_new_edges(), 1);
        assert_eq!(shm.atomic_byte(edge).load(Ordering::Acquire), 0);
    }

    #[test]
    fn open_existing_rejects_truncated_oversized_and_missing_files() {
        for bad_len in [0usize, 128, COVERAGE_MAP_SIZE - 1, COVERAGE_MAP_SIZE + 1] {
            let mut file = NamedTempFile::new().expect("create temp file");
            if bad_len > 0 {
                file.write_all(&vec![0u8; bad_len]).expect("write bytes");
                file.flush().expect("flush bytes");
            }
            let result = CoverageShm::open_existing(file.path());
            assert!(result.is_err(), "expected error for file length {bad_len}");
        }

        let dir = tempfile::tempdir().expect("create tempdir");
        let missing = dir.path().join("does_not_exist.shm");
        assert!(CoverageShm::open_existing(&missing).is_err());
    }

    #[test]
    fn drop_unlinks_created_shm_file() {
        let shm = CoverageShm::create().expect("create SHM");
        let path = shm.path().to_path_buf();
        assert!(path.exists());
        drop(shm);
        assert!(!path.exists());
    }

    #[test]
    fn concurrent_writers_record_all_unique_buckets() {
        let mut owner = CoverageShm::create().expect("create SHM");
        let writer = Arc::new(CoverageShm::open_existing(owner.path()).expect("open peer SHM"));
        let mut handles = Vec::new();
        let threads = 4usize;
        let per_thread = 256usize;

        for tid in 0..threads {
            let shared = Arc::clone(&writer);
            handles.push(thread::spawn(move || {
                let base = tid * per_thread;
                for offset in 0..per_thread {
                    shared.write_edge_hit(base + offset);
                }
            }));
        }
        for handle in handles {
            handle.join().expect("writer thread panicked");
        }

        assert_eq!(owner.consume_new_edges(), threads * per_thread);
        assert_eq!(owner.consume_new_edges(), 0);
    }
}
