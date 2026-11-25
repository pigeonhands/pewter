use crate::vec::Vec;

/// Writes fields with the file's byte order and word size — the mirror of
/// [`super::ElfReader`]. Appends to an in-memory buffer.
pub(crate) struct ElfWriter {
    pub(crate) data: Vec<u8>,
    pub(crate) little_endian: bool,
    pub(crate) is_64: bool,
}

impl ElfWriter {
    pub(crate) fn new(little_endian: bool, is_64: bool) -> Self {
        Self {
            data: Vec::new(),
            little_endian,
            is_64,
        }
    }

    pub(crate) fn u8(&mut self, value: u8) {
        self.data.push(value);
    }

    pub(crate) fn u16(&mut self, value: u16) {
        let bytes = if self.little_endian {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        };
        self.data.extend_from_slice(&bytes);
    }

    pub(crate) fn u32(&mut self, value: u32) {
        let bytes = if self.little_endian {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        };
        self.data.extend_from_slice(&bytes);
    }

    pub(crate) fn u64(&mut self, value: u64) {
        let bytes = if self.little_endian {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        };
        self.data.extend_from_slice(&bytes);
    }

    /// An address or offset sized for the file's class.
    pub(crate) fn word(&mut self, value: u64) {
        if self.is_64 {
            self.u64(value);
        } else {
            self.u32(value as u32);
        }
    }

    pub(crate) fn bytes(&mut self, data: &[u8]) {
        self.data.extend_from_slice(data);
    }

    /// Zero-pad up to `offset` (a no-op if already past it).
    pub(crate) fn pad_to(&mut self, offset: usize) {
        if self.data.len() < offset {
            self.data.resize(offset, 0);
        }
    }
}
