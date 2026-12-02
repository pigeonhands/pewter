//! RVA <-> file offset conversion for a parsed [`PEFile`].

use super::PEFile;
use crate::pe::sections::SectionTableRow;

/// The bytes of a section the loader maps from the file: its raw data,
/// cut to the virtual size when that is set and smaller.
fn mapped_raw_size(row: &SectionTableRow) -> u32 {
    match row.virtual_size {
        0 => row.size_of_raw_data,
        virtual_size => row.size_of_raw_data.min(virtual_size),
    }
}

impl<'a> PEFile<'a> {
    /// The size of the headers mapped at RVA 0: `SizeOfHeaders`, or the
    /// first section's file offset without an optional header.
    fn mapped_headers_size(&self) -> u32 {
        match &self.optional_header {
            Some(optional_header) => optional_header.windows_specific_fields.size_of_headers(),
            None => self
                .sections
                .0
                .iter()
                .map(|section| section.row.pointer_to_raw_data)
                .filter(|&offset| offset != 0)
                .min()
                .unwrap_or(0),
        }
    }

    /// The file offset holding the byte at `rva`, or `None` when that byte
    /// has no file data (an unmapped RVA or a section's zero-filled tail).
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        let file_len = self.file_bytes().len();
        if rva < self.mapped_headers_size() {
            return ((rva as usize) < file_len).then_some(rva as usize);
        }
        self.sections.0.iter().find_map(|section| {
            let row = &section.row;
            let delta = rva.checked_sub(row.virtual_address)?;
            if delta >= mapped_raw_size(row) {
                return None;
            }
            let offset = (row.pointer_to_raw_data as usize).checked_add(delta as usize)?;
            (offset < file_len).then_some(offset)
        })
    }

    /// The RVA the byte at file `offset` is mapped to, or `None` when the
    /// offset is outside the headers and every section's mapped raw data.
    pub fn offset_to_rva(&self, offset: usize) -> Option<u32> {
        if offset >= self.file_bytes().len() {
            return None;
        }
        if offset < self.mapped_headers_size() as usize {
            return Some(offset as u32);
        }
        self.sections.0.iter().find_map(|section| {
            let row = &section.row;
            let delta = offset.checked_sub(row.pointer_to_raw_data as usize)?;
            if row.pointer_to_raw_data == 0 || delta >= mapped_raw_size(row) as usize {
                return None;
            }
            row.virtual_address.checked_add(delta as u32)
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::pe::coff::ImageFileMachine;
    use crate::pe::definition::PEImageDef;
    use crate::pe::sections::SectionFlags;
    use crate::{vec, PEFile};

    #[test]
    fn converts_between_rva_and_offset() {
        let mut def = PEImageDef::new_dll(ImageFileMachine::Amd64);
        let section = def.new_section(".data", SectionFlags::MEM_READ);
        section.data = vec![0x11; 0x30];
        section.virtual_size = 0x1000;
        let rva = section.virtual_address;
        let bytes = def.write_file().unwrap();
        let pe = PEFile::parse(&bytes).unwrap();
        let row = &pe
            .sections
            .0
            .iter()
            .find(|s| s.row.name_str() == ".data")
            .unwrap()
            .row;
        let raw = row.pointer_to_raw_data as usize;

        assert_eq!(pe.rva_to_offset(0), Some(0));
        assert_eq!(pe.rva_to_offset(rva + 0x10), Some(raw + 0x10));
        assert_eq!(pe.offset_to_rva(raw + 0x10), Some(rva + 0x10));
        assert_eq!(pe.offset_to_rva(0x40), Some(0x40));
        // zero-filled tail and unmapped addresses have no file bytes
        assert_eq!(pe.rva_to_offset(rva + 0x800), None);
        assert_eq!(pe.rva_to_offset(0x7FFF_0000), None);
        assert_eq!(pe.offset_to_rva(bytes.len()), None);
    }
}
