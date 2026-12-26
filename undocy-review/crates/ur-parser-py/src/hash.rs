//! Deterministic FNV-1a hashing helpers for symbol IDs, file IDs, and body hashes.

use ur_core::{FileId, SymId};

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

/// Incremental deterministic 64-bit FNV-1a hasher.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Fnv1a64 {
    state: u64,
}

impl Fnv1a64 {
    /// Creates a new hasher initialized with the standard FNV-1a offset basis.
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            state: FNV_OFFSET_BASIS,
        }
    }

    /// Feeds raw bytes into the hasher.
    #[inline]
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.state ^= u64::from(b);
            self.state = self.state.wrapping_mul(FNV_PRIME);
        }
    }

    /// Feeds a length-delimited field so boundaries cannot collide.
    #[inline]
    pub(crate) fn update_field(&mut self, bytes: &[u8]) {
        let len = (bytes.len() as u64).to_le_bytes();
        self.update(&len);
        self.update(bytes);
    }

    /// Returns the finalized 64-bit digest.
    #[inline]
    pub(crate) const fn finish(self) -> u64 {
        self.state
    }

    /// Formats the finalized 64-bit digest as 16 lowercase hexadecimal characters.
    #[inline]
    pub(crate) fn finish_hex(self) -> String {
        format!("{:016x}", self.state)
    }
}

/// Computes a deterministic [`FileId`] from a normalized path and content hash.
pub(crate) fn compute_file_id(rel_path: &str, sha256: &str) -> FileId {
    let mut h = Fnv1a64::new();
    h.update_field(rel_path.as_bytes());
    h.update_field(sha256.as_bytes());
    let digest = h.finish();
    FileId((digest ^ (digest >> 32)) as u32)
}

/// Computes a deterministic [`SymId`] from a file path and qualified symbol name.
pub(crate) fn compute_sym_id(rel_path: &str, qualified_name: &str) -> SymId {
    let mut h = Fnv1a64::new();
    h.update_field(rel_path.as_bytes());
    h.update_field(b"::");
    h.update_field(qualified_name.as_bytes());
    let digest = h.finish();
    SymId((digest ^ (digest >> 32)) as u32)
}
