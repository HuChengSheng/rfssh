//! Secret storage owns one allocation. The public API cannot grow the
//! allocation or expose discarded bytes after shrinking.
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// An owned credential buffer with explicit shortening and release semantics.
/// Construction takes over the supplied allocation. It cannot undo previous
/// allocations, copies made by the caller, or backups made outside rfssh.
pub struct SecretBytes {
    bytes: Zeroizing<Vec<u8>>,
    len: usize,
}

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        let len = bytes.len();
        Self {
            bytes: Zeroizing::new(bytes),
            len,
        }
    }

    /// Wipe the suffix before shortening the visible slice. A larger value
    /// is a no-op, so previously discarded material cannot be re-exposed.
    pub fn truncate(&mut self, len: usize) {
        if len < self.len {
            self.bytes[len..self.len].zeroize();
            self.len = len;
        }
    }

    pub fn clear(&mut self) {
        self.truncate(0);
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shrink_and_clear_wipe_before_hiding_bytes() {
        let data = b"private-value".to_vec();
        let ptr = data.as_ptr();
        let mut secret = SecretBytes::new(data);
        assert_eq!(secret.as_bytes().as_ptr(), ptr);
        assert_eq!(format!("{secret:?}"), "SecretBytes(<redacted>)");
        secret.truncate(7);
        assert_eq!(&secret.bytes[..], b"private\0\0\0\0\0\0");
        secret.truncate(usize::MAX);
        assert_eq!(secret.as_bytes(), b"private");
        secret.clear();
        assert!(secret.bytes.iter().all(|b| *b == 0));
        assert!(secret.as_bytes().is_empty());
        assert_eq!(secret.bytes.as_ptr(), ptr);
    }
}
