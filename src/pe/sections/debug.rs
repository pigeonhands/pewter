//! The .debug Section: the debug directory (Image Only)
//!
//! The debug data directory points at an array of `IMAGE_DEBUG_DIRECTORY`
//! entries. Each describes a blob of debug data somewhere in the file, such as
//! the CodeView record that names the image's PDB.

use strum::FromRepr;

use crate::{error::Result, io::Reader, string::String, vec::Vec, PEFile};

/// The format of a debug directory entry's data.
#[derive(Default, Copy, Clone, Debug, PartialEq, Eq, FromRepr)]
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
#[repr(u32)]
pub enum DebugType {
    #[default]
    Unknown = 0,
    Coff = 1,
    /// A CodeView record, usually `RSDS` naming the PDB.
    CodeView = 2,
    Fpo = 3,
    Misc = 4,
    Exception = 5,
    Fixup = 6,
    OmapToSrc = 7,
    OmapFromSrc = 8,
    Borland = 9,
    Reserved10 = 10,
    Clsid = 11,
    VcFeature = 12,
    /// Profile guided optimisation data.
    Pogo = 13,
    Iltcg = 14,
    Mpx = 15,
    /// A hash identifying a reproducible build.
    Repro = 16,
    /// Extended DLL characteristics.
    ExDllCharacteristics = 20,
    /// Another value.
    Other(u32) = 0xFFFF_FFFF,
}

impl DebugType {
    pub fn from_u32(value: u32) -> Self {
        Self::from_repr(value).unwrap_or(Self::Other(value))
    }
}

/// One `IMAGE_DEBUG_DIRECTORY` entry and the bytes it points at.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
pub struct DebugEntry<'a> {
    pub characteristics: u32,
    pub time_date_stamp: u32,
    pub major_version: u16,
    pub minor_version: u16,
    pub debug_type: DebugType,
    pub size_of_data: u32,
    /// The RVA of the data when it is mapped, otherwise 0.
    pub address_of_raw_data: u32,
    /// The file offset of the data.
    pub pointer_to_raw_data: u32,
    /// The entry's data from the file, empty when it is outside the file.
    pub data: &'a [u8],
}

/// A CodeView 7.0 (`RSDS`) record: what identifies the PDB that matches an image.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
pub struct CodeViewPdb70 {
    /// The PDB's GUID, as stored (the first three fields little endian).
    pub guid: [u8; 16],
    /// The PDB's age; it must match the PDB's DBI age.
    pub age: u32,
    /// The path of the PDB when the image was linked.
    pub path: String,
}

impl CodeViewPdb70 {
    pub const SIGNATURE: [u8; 4] = *b"RSDS";

    /// Reads an `RSDS` record; `None` for other CodeView formats or short data.
    pub fn parse(data: &[u8]) -> Option<Self> {
        let mut reader = data;
        let signature: [u8; 4] = reader.read().ok()?;
        if signature != Self::SIGNATURE {
            return None;
        }
        let guid: [u8; 16] = reader.read().ok()?;
        let age: u32 = reader.read().ok()?;
        let end = reader.iter().position(|b| *b == 0).unwrap_or(reader.len());
        let path = String::from_utf8_lossy(&reader[..end]).into();
        Some(Self { guid, age, path })
    }

    /// The GUID in its usual text form, `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`.
    pub fn guid_string(&self) -> String {
        use core::fmt::Write;
        let g = &self.guid;
        let mut out = String::new();
        let _ = write!(
            out,
            "{:08X}-{:04X}-{:04X}-",
            u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
            u16::from_le_bytes([g[4], g[5]]),
            u16::from_le_bytes([g[6], g[7]])
        );
        for (i, b) in g[8..].iter().enumerate() {
            if i == 2 {
                out.push('-');
            }
            let _ = write!(out, "{b:02X}");
        }
        out
    }
}

impl DebugEntry<'_> {
    /// The size of one `IMAGE_DEBUG_DIRECTORY` entry.
    pub const SIZE: usize = 28;

    /// The PDB this entry names, when it is a CodeView `RSDS` record.
    pub fn codeview(&self) -> Option<CodeViewPdb70> {
        (self.debug_type == DebugType::CodeView)
            .then(|| CodeViewPdb70::parse(self.data))
            .flatten()
    }
}

/// Reads the entries in `directory`; `file` is the whole file, which the
/// entries' `pointer_to_raw_data` index.
pub fn read_debug_entries<'a>(directory: &[u8], file: &'a [u8]) -> Result<Vec<DebugEntry<'a>>> {
    let mut reader = directory;
    let mut entries = Vec::with_capacity(directory.len() / DebugEntry::SIZE);
    while reader.len() >= DebugEntry::SIZE {
        let mut entry = DebugEntry {
            characteristics: reader.read()?,
            time_date_stamp: reader.read()?,
            major_version: reader.read()?,
            minor_version: reader.read()?,
            debug_type: DebugType::from_u32(reader.read()?),
            size_of_data: reader.read()?,
            address_of_raw_data: reader.read()?,
            pointer_to_raw_data: reader.read()?,
            data: &[],
        };
        let start = entry.pointer_to_raw_data as usize;
        entry.data = start
            .checked_add(entry.size_of_data as usize)
            .and_then(|end| file.get(start..end))
            .unwrap_or(&[]);
        entries.push(entry);
    }
    Ok(entries)
}

impl<'a> PEFile<'a> {
    /// The debug directory's entries; empty when the image has none.
    pub fn read_debug_directory(&self) -> Result<Vec<DebugEntry<'a>>> {
        let Some(optional_header) = &self.optional_header else {
            return Ok(Vec::new());
        };
        let dir = &optional_header.data_directories.debug;
        if dir.virtual_address == 0 || dir.size == 0 {
            return Ok(Vec::new());
        }
        let file = self.file_bytes();
        let Some(start) = self.rva_to_offset(dir.virtual_address) else {
            return Ok(Vec::new());
        };
        let end = start.saturating_add(dir.size as usize).min(file.len());
        read_debug_entries(&file[start..end], file)
    }

    /// The `RSDS` CodeView record naming the image's PDB, if any.
    pub fn read_codeview(&self) -> Result<Option<CodeViewPdb70>> {
        Ok(self
            .read_debug_directory()?
            .iter()
            .find_map(DebugEntry::codeview))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vec;

    fn entry(debug_type: u32, size: u32, pointer: u32) -> Vec<u8> {
        let mut out = Vec::new();
        for v in [0u32, 0x1234] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&[0, 0, 0, 0]);
        for v in [debug_type, size, 0, pointer] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }

    #[test]
    fn reads_entries_and_the_rsds_record() {
        let mut file = vec![0u8; 64];
        let rsds_at = file.len() as u32;
        file.extend_from_slice(b"RSDS");
        file.extend_from_slice(&[
            0x78, 0x56, 0x34, 0x12, 0xBC, 0x9A, 0xF0, 0xDE, 1, 2, 3, 4, 5, 6, 7, 8,
        ]);
        file.extend_from_slice(&3u32.to_le_bytes());
        file.extend_from_slice(b"C:\\out\\app.pdb\0");
        let rsds_len = file.len() as u32 - rsds_at;

        let mut dir = entry(2, rsds_len, rsds_at);
        dir.extend(entry(13, 4, 0));
        dir.extend(entry(99, 0x1000, 0xFFFF_0000)); // outside the file
        let entries = read_debug_entries(&dir, &file).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[1].debug_type, DebugType::Pogo);
        assert_eq!(entries[2].debug_type, DebugType::Other(99));
        assert!(entries[2].data.is_empty());

        let pdb = entries[0].codeview().unwrap();
        assert_eq!(pdb.age, 3);
        assert_eq!(pdb.path, "C:\\out\\app.pdb");
        assert_eq!(pdb.guid_string(), "12345678-9ABC-DEF0-0102-030405060708");
        assert!(entries[1].codeview().is_none());
    }
}
