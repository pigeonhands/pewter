//! The load configuration structure (Image Only)
//!
//! `IMAGE_LOAD_CONFIG_DIRECTORY` holds the security cookie, the SafeSEH
//! handler table (x86) and the Control Flow Guard fields. The CFG function
//! table lists every function an indirect call may reach, which makes it a
//! list of function starts.

use crate::{error::Result, io::Reader, vec::Vec, PEFile};

/// The load config fields up to `GuardFlags`; fields past the structure's
/// `size` are 0. Pointer fields are VAs.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
pub struct LoadConfig {
    /// The structure's size, which says which fields are present.
    pub size: u32,
    pub time_date_stamp: u32,
    pub major_version: u16,
    pub minor_version: u16,
    pub security_cookie: u64,
    /// VA of the SafeSEH handler RVAs (x86 only).
    pub se_handler_table: u64,
    pub se_handler_count: u64,
    pub guard_cf_check_function_pointer: u64,
    pub guard_cf_dispatch_function_pointer: u64,
    /// VA of the CFG function table.
    pub guard_cf_function_table: u64,
    pub guard_cf_function_count: u64,
    /// `IMAGE_GUARD_*` flags; the top nibble is the extra bytes per table entry.
    pub guard_flags: u32,
}

impl LoadConfig {
    /// `IMAGE_GUARD_CF_INSTRUMENTED`: the image uses Control Flow Guard.
    pub const GUARD_CF_INSTRUMENTED: u32 = 0x100;

    /// Reads the structure; `is_64` picks the PE32+ layout.
    pub fn parse(data: &[u8], is_64: bool) -> Result<Self> {
        let mut head = data;
        let size: u32 = head.read()?;
        let data = &data[..(size as usize).clamp(4, data.len())];
        let field = |offset: usize, width: usize| -> u64 {
            match data.get(offset..offset + width) {
                Some(b) if width == 8 => u64::from_le_bytes(b.try_into().unwrap_or_default()),
                Some(b) if width == 4 => {
                    u32::from_le_bytes(b.try_into().unwrap_or_default()) as u64
                }
                Some(b) if width == 2 => {
                    u16::from_le_bytes(b.try_into().unwrap_or_default()) as u64
                }
                _ => 0,
            }
        };
        // (cookie, seh table, seh count, cf check, cf dispatch, cf table, cf count, flags)
        let (w, offsets) = if is_64 {
            (8, [88, 96, 104, 112, 120, 128, 136, 144])
        } else {
            (4, [60, 64, 68, 72, 76, 80, 84, 88])
        };
        Ok(Self {
            size,
            time_date_stamp: field(4, 4) as u32,
            major_version: field(8, 2) as u16,
            minor_version: field(10, 2) as u16,
            security_cookie: field(offsets[0], w),
            se_handler_table: field(offsets[1], w),
            se_handler_count: field(offsets[2], w),
            guard_cf_check_function_pointer: field(offsets[3], w),
            guard_cf_dispatch_function_pointer: field(offsets[4], w),
            guard_cf_function_table: field(offsets[5], w),
            guard_cf_function_count: field(offsets[6], w),
            guard_flags: field(offsets[7], 4) as u32,
        })
    }

    /// The size of one CFG function table entry: an RVA plus the extra
    /// bytes `GuardFlags` asks for.
    pub fn guard_cf_stride(&self) -> usize {
        4 + (self.guard_flags >> 28) as usize
    }
}

/// Reads `count` entries of `stride` bytes from `table`, each starting with an RVA.
pub fn read_rva_table(table: &[u8], count: usize, stride: usize) -> Vec<u32> {
    table
        .chunks_exact(stride.max(4))
        .take(count)
        .map(|entry| u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]))
        .collect()
}

impl<'a> PEFile<'a> {
    /// The load config directory, if the image has one.
    pub fn read_load_config(&self) -> Result<Option<LoadConfig>> {
        let Some(optional_header) = &self.optional_header else {
            return Ok(None);
        };
        let dir = &optional_header.data_directories.load_config_table;
        if dir.virtual_address == 0 {
            return Ok(None);
        }
        let Some(start) = self.rva_to_offset(dir.virtual_address) else {
            return Ok(None);
        };
        let is_64 = optional_header.windows_specific_fields.is_pe32_plus();
        LoadConfig::parse(&self.file_bytes()[start..], is_64).map(Some)
    }

    /// The bytes of a `count` × `stride` table at virtual address `va`.
    fn va_table(&self, va: u64, count: u64, stride: usize) -> Option<&'a [u8]> {
        let base = self
            .optional_header
            .as_ref()?
            .windows_specific_fields
            .image_base();
        let rva = u32::try_from(va.checked_sub(base)?).ok()?;
        let start = self.rva_to_offset(rva)?;
        let len = usize::try_from(count).ok()?.checked_mul(stride)?;
        let file = self.file_bytes();
        file.get(start..start.checked_add(len)?.min(file.len()))
    }

    /// The RVAs in the Control Flow Guard function table: function starts.
    pub fn read_guard_cf_functions(&self) -> Result<Vec<u32>> {
        let Some(config) = self.read_load_config()? else {
            return Ok(Vec::new());
        };
        let stride = config.guard_cf_stride();
        Ok(self
            .va_table(
                config.guard_cf_function_table,
                config.guard_cf_function_count,
                stride,
            )
            .map(|table| read_rva_table(table, config.guard_cf_function_count as usize, stride))
            .unwrap_or_default())
    }

    /// The RVAs in the SafeSEH handler table (x86): exception handlers.
    pub fn read_se_handlers(&self) -> Result<Vec<u32>> {
        let Some(config) = self.read_load_config()? else {
            return Ok(Vec::new());
        };
        Ok(self
            .va_table(config.se_handler_table, config.se_handler_count, 4)
            .map(|table| read_rva_table(table, config.se_handler_count as usize, 4))
            .unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vec;

    #[test]
    fn reads_the_guard_fields_of_both_layouts() {
        let mut data = vec![0u8; 0x94];
        data[..4].copy_from_slice(&0x94u32.to_le_bytes());
        data[128..136].copy_from_slice(&0x1_4000_3000u64.to_le_bytes());
        data[136..144].copy_from_slice(&3u64.to_le_bytes());
        data[144..148].copy_from_slice(&0x1000_0500u32.to_le_bytes());
        let config = LoadConfig::parse(&data, true).unwrap();
        assert_eq!(config.guard_cf_function_table, 0x1_4000_3000);
        assert_eq!(config.guard_cf_function_count, 3);
        assert_eq!(config.guard_cf_stride(), 5);

        // a short PE32 structure: the guard fields are past its size
        let mut data = vec![0u8; 0x60];
        data[..4].copy_from_slice(&0x48u32.to_le_bytes());
        data[64..68].copy_from_slice(&0x40_2000u32.to_le_bytes());
        data[68..72].copy_from_slice(&2u32.to_le_bytes());
        data[80..84].copy_from_slice(&0x40_3000u32.to_le_bytes());
        let config = LoadConfig::parse(&data, false).unwrap();
        assert_eq!(config.se_handler_table, 0x40_2000);
        assert_eq!(config.se_handler_count, 2);
        assert_eq!(config.guard_cf_function_table, 0);
    }

    #[test]
    fn reads_rva_tables_with_a_stride() {
        let table = [0x10, 0, 0, 0, 0xAA, 0x20, 0, 0, 0, 0xBB, 0x30, 0, 0, 0];
        assert_eq!(read_rva_table(&table, 3, 5), vec![0x10, 0x20]);
        assert_eq!(read_rva_table(&table, 1, 5), vec![0x10]);
    }
}
