//! Pure-Rust FIPS 180-4 SHA-256 hashing utilities with zero external dependencies.
//!
//! Provides both one-shot helpers ([`sha256_bytes`], [`sha256_hex`], [`sha256_str`],
//! [`sha256_prefix`], [`sha256_file`]) and the streaming [`Sha256`] hasher.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// SHA-256 block size in bytes (512 bits).
const BLOCK_SIZE: usize = 64;

/// Maximum number of bytes before the 8-byte big-endian bit length field in the final block.
const PADDING_THRESHOLD: usize = 56;

/// Output digest size in bytes (256 bits).
const DIGEST_SIZE: usize = 32;

/// Output digest length when lowercase hex-encoded.
const DIGEST_HEX_LEN: usize = DIGEST_SIZE * 2;

/// Streaming buffer size used by [`sha256_file`] (64 KiB).
const FILE_BUFFER_SIZE: usize = 64 * 1024;

/// Lowercase hexadecimal digit table.
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// FIPS 180-4 §5.3.3 initial hash values (`H_0`..`H_7`).
///
/// Derived from the first 32 bits of the fractional parts of the square roots
/// of the first 8 prime numbers (2..=19).
const INITIAL_STATE: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// FIPS 180-4 §4.2.2 round constants (`K_0`..`K_63`).
///
/// Derived from the first 32 bits of the fractional parts of the cube roots
/// of the first 64 prime numbers (2..=311).
const ROUND_CONSTANTS: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Streaming FIPS 180-4 SHA-256 hasher.
///
/// Cloning a `Sha256` value captures a deterministic snapshot of the absorbed
/// input so callers can branch digests from a shared prefix.
#[derive(Clone, Debug)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; BLOCK_SIZE],
    /// Invariant: `buffer_len < BLOCK_SIZE` between public method calls.
    buffer_len: usize,
    /// Total absorbed input length in bytes; converted to bits mod 2^64 on finalize.
    total_bytes: u64,
}

impl Default for Sha256 {
    /// Returns a fresh hasher initialized with the FIPS 180-4 initial hash values.
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Creates a new SHA-256 hasher initialized to the FIPS 180-4 IV.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: INITIAL_STATE,
            buffer: [0u8; BLOCK_SIZE],
            buffer_len: 0,
            total_bytes: 0,
        }
    }

    /// Absorbs `data` into the hasher state in arbitrary chunk sizes.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);

        // Drain any partial block left by a prior update before scanning full blocks.
        if self.buffer_len > 0 {
            let needed = BLOCK_SIZE - self.buffer_len;
            if data.len() < needed {
                let end = self.buffer_len + data.len();
                self.buffer[self.buffer_len..end].copy_from_slice(data);
                self.buffer_len = end;
                return;
            }
            self.buffer[self.buffer_len..BLOCK_SIZE].copy_from_slice(&data[..needed]);
            compress(&mut self.state, &self.buffer);
            self.buffer_len = 0;
            data = &data[needed..];
        }

        let mut chunks = data.chunks_exact(BLOCK_SIZE);
        for chunk in &mut chunks {
            let mut block = [0u8; BLOCK_SIZE];
            block.copy_from_slice(chunk);
            compress(&mut self.state, &block);
        }

        let remainder = chunks.remainder();
        if !remainder.is_empty() {
            self.buffer[..remainder.len()].copy_from_slice(remainder);
            self.buffer_len = remainder.len();
        }
    }

    /// Consumes the hasher, applies FIPS 180-4 §5.1.1 padding, and returns the 32-byte digest.
    #[must_use]
    pub fn finalize(mut self) -> [u8; DIGEST_SIZE] {
        // FIPS 180-4 encodes message length in bits as a 64-bit big-endian integer.
        let bit_len = self.total_bytes.wrapping_mul(8);

        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if self.buffer_len > PADDING_THRESHOLD {
            self.buffer[self.buffer_len..BLOCK_SIZE].fill(0);
            compress(&mut self.state, &self.buffer);
            self.buffer_len = 0;
        }

        self.buffer[self.buffer_len..PADDING_THRESHOLD].fill(0);
        self.buffer[PADDING_THRESHOLD..BLOCK_SIZE].copy_from_slice(&bit_len.to_be_bytes());
        compress(&mut self.state, &self.buffer);

        let mut digest = [0u8; DIGEST_SIZE];
        for (word, slot) in self.state.iter().zip(digest.chunks_exact_mut(4)) {
            slot.copy_from_slice(&word.to_be_bytes());
        }
        digest
    }

    /// Consumes the hasher and returns the 64-character lowercase hexadecimal digest.
    #[must_use]
    pub fn finalize_hex(self) -> String {
        hex_encode(&self.finalize())
    }
}

/// Computes the raw 32-byte SHA-256 digest of `data`.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> [u8; DIGEST_SIZE] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// Computes the 64-character lowercase hexadecimal SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256_bytes(data))
}

/// Computes the 64-character lowercase hexadecimal SHA-256 digest of a UTF-8 string.
#[must_use]
pub fn sha256_str(s: &str) -> String {
    sha256_hex(s.as_bytes())
}

/// Computes a lowercase hexadecimal SHA-256 digest prefix clamped safely to `0..=64` characters.
#[must_use]
pub fn sha256_prefix(data: &[u8], hex_len: usize) -> String {
    let clamped = hex_len.min(DIGEST_HEX_LEN);
    if clamped == 0 {
        return String::new();
    }
    let mut hex = sha256_hex(data);
    hex.truncate(clamped);
    hex
}

/// Computes the lowercase hexadecimal SHA-256 digest of a file using a 64 KiB streaming buffer.
///
/// # Errors
///
/// Returns any `std::io::Error` encountered while opening or reading `path`
/// (retrying transparently on [`io::ErrorKind::Interrupted`]).
pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    // Heap-allocate the 64 KiB scratch buffer to keep worker thread stacks small.
    let mut buf = vec![0u8; FILE_BUFFER_SIZE];
    let mut hasher = Sha256::new();

    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }

    Ok(hasher.finalize_hex())
}

/// Encodes `bytes` as a lowercase hexadecimal `String`.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(HEX_LOWER[(byte >> 4) as usize] as char);
        out.push(HEX_LOWER[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Applies the FIPS 180-4 §6.2.2 compression function to one 64-byte block.
fn compress(state: &mut [u32; 8], block: &[u8; BLOCK_SIZE]) {
    let mut schedule = [0u32; 64];
    for (word, bytes) in schedule[..16].iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    }

    for i in 16..64 {
        let s0 = schedule[i - 15].rotate_right(7)
            ^ schedule[i - 15].rotate_right(18)
            ^ (schedule[i - 15] >> 3);
        let s1 = schedule[i - 2].rotate_right(17)
            ^ schedule[i - 2].rotate_right(19)
            ^ (schedule[i - 2] >> 10);
        schedule[i] = schedule[i - 16]
            .wrapping_add(s0)
            .wrapping_add(schedule[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for i in 0..64 {
        let big_s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(big_s1)
            .wrapping_add(ch)
            .wrapping_add(ROUND_CONSTANTS[i])
            .wrapping_add(schedule[i]);
        let big_s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = big_s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    /// Removes a temporary test file on drop so cleanup runs even if assertions fail.
    struct TempFileGuard {
        path: PathBuf,
    }

    impl TempFileGuard {
        fn create(label: &str, contents: &[u8]) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let name = format!("ur_sha256_{}_{}_{}.tmp", std::process::id(), seq, label);
            let path = std::env::temp_dir().join(name);
            fs::write(&path, contents).expect("write temp test file");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    #[test]
    fn crate_version_is_populated() {
        assert!(!CRATE_VERSION.is_empty());
    }

    #[test]
    fn nist_empty_vector() {
        let expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(sha256_str(""), expected);
        assert_eq!(sha256_hex(b""), expected);
        assert_eq!(Sha256::default().finalize_hex(), expected);
        assert_eq!(Sha256::new().finalize_hex(), expected);
    }

    #[test]
    fn nist_abc_vector() {
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(sha256_str("abc"), expected);
        assert_eq!(hex_encode(&sha256_bytes(b"abc")), expected);
    }

    #[test]
    fn nist_56_byte_vector() {
        let input = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(input.len(), 56);
        let expected = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
        assert_eq!(sha256_str(input), expected);
    }

    #[test]
    fn nist_112_byte_vector() {
        let input = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assert_eq!(input.len(), 112);
        let expected = "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1";
        assert_eq!(sha256_str(input), expected);
    }

    #[test]
    fn nist_one_million_a_vector() {
        let expected = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
        let mut hasher = Sha256::new();
        let chunk = [b'a'; 1000];
        for _ in 0..1000 {
            hasher.update(&chunk);
        }
        assert_eq!(hasher.finalize_hex(), expected);
    }

    #[test]
    fn streaming_matches_oneshot_across_chunk_sizes() {
        let chunk_sizes = [1usize, 7, 55, 56, 63, 64, 65, 128];
        let payload: Vec<u8> = (0..513usize)
            .map(|i| ((i * 37 + 13) & 0xff) as u8)
            .collect();
        let lengths = [
            0usize, 1, 54, 55, 56, 57, 63, 64, 65, 119, 120, 128, 255, 513,
        ];

        for &len in &lengths {
            let slice = &payload[..len];
            let expected = sha256_bytes(slice);
            for &chunk_size in &chunk_sizes {
                let mut hasher = Sha256::new();
                for chunk in slice.chunks(chunk_size) {
                    hasher.update(chunk);
                }
                assert_eq!(
                    hasher.finalize(),
                    expected,
                    "mismatch for len={len}, chunk_size={chunk_size}"
                );
            }
        }
    }

    #[test]
    fn clone_snapshots_intermediate_state() {
        let mut base = Sha256::new();
        base.update(b"hello ");
        let mut branch_a = base.clone();
        let mut branch_b = base.clone();

        branch_a.update(b"world");
        branch_b.update(b"rust");

        assert_eq!(base.finalize_hex(), sha256_str("hello "));
        assert_eq!(branch_a.finalize_hex(), sha256_str("hello world"));
        assert_eq!(branch_b.finalize_hex(), sha256_str("hello rust"));
    }

    #[test]
    fn sha256_prefix_clamps_bounds() {
        let full = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(sha256_prefix(b"abc", 0), "");
        assert_eq!(sha256_prefix(b"abc", 1), "b");
        assert_eq!(sha256_prefix(b"abc", 16), &full[..16]);
        assert_eq!(sha256_prefix(b"abc", 63), &full[..63]);
        assert_eq!(sha256_prefix(b"abc", 64), full);
        assert_eq!(sha256_prefix(b"abc", 65), full);
        assert_eq!(sha256_prefix(b"abc", 1024), full);
        assert_eq!(sha256_prefix(b"abc", usize::MAX), full);
    }

    #[test]
    fn hex_encode_formats_lowercase() {
        assert_eq!(hex_encode(&[]), "");
        assert_eq!(
            hex_encode(&[0x00, 0x0f, 0x10, 0xab, 0xcd, 0xff]),
            "000f10abcdff"
        );
    }

    #[test]
    fn sha256_file_empty_exact_buffer_and_large() {
        let empty = TempFileGuard::create("empty", b"");
        let empty_digest = sha256_file(empty.path()).expect("hash empty file");
        assert_eq!(empty_digest, sha256_hex(b""));

        let exact_buf: Vec<u8> = (0..(64 * 1024))
            .map(|i| ((i * 17 + 3) & 0xff) as u8)
            .collect();
        let exact = TempFileGuard::create("exact64k", &exact_buf);
        let exact_digest = sha256_file(exact.path()).expect("hash 64 KiB file");
        assert_eq!(exact_digest, sha256_hex(&exact_buf));

        let large_buf: Vec<u8> = (0..(64 * 1024 + 513))
            .map(|i| ((i * 29 + 7) & 0xff) as u8)
            .collect();
        let large = TempFileGuard::create("large", &large_buf);
        let large_digest = sha256_file(large.path()).expect("hash >64 KiB file");
        assert_eq!(large_digest, sha256_hex(&large_buf));

        let missing_path = std::env::temp_dir().join(format!(
            "ur_sha256_nonexistent_{}_{}.tmp",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        assert!(sha256_file(&missing_path).is_err());
    }
}
