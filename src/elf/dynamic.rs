//! Reading the `.dynamic` section: its tag/value entries and `DT_NEEDED` dependencies.

use super::{c_str, ElfFile, SectionType, SegmentType};
use crate::{error::Result, vec::Vec};

/// `DT_NULL`: the end of the dynamic array.
pub const DT_NULL: u64 = 0;
/// `DT_NEEDED`: a string table offset naming a needed library.
pub const DT_NEEDED: u64 = 1;
/// `DT_STRTAB`: the address of the dynamic string table.
pub const DT_STRTAB: u64 = 5;
/// `DT_SONAME`: a string table offset naming this shared object.
pub const DT_SONAME: u64 = 14;

/// One `Elf_Dyn` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
pub struct DynamicEntry {
    /// The `DT_*` tag.
    pub tag: u64,
    /// The value or address (`d_un`).
    pub value: u64,
}

impl<'a> ElfFile<'a> {
    /// The entries of the dynamic array (from the `SHT_DYNAMIC` section, or the
    /// `PT_DYNAMIC` segment without section headers), up to `DT_NULL`.
    pub fn dynamic_entries(&self) -> Result<Vec<DynamicEntry>> {
        let (offset, size) = match self
            .sections
            .iter()
            .find(|s| s.header.section_type == SectionType::Dynamic)
        {
            Some(section) => (section.header.offset, section.data.len() as u64),
            None => match self
                .program_headers
                .iter()
                .find(|p| p.segment_type == SegmentType::Dynamic)
            {
                Some(segment) => (segment.offset, segment.file_size),
                None => return Ok(Vec::new()),
            },
        };
        let entry_size = if self.is_64() { 16 } else { 8 };
        let count = size / entry_size;
        let mut entries = Vec::new();
        let mut reader = self.reader(offset as usize);
        for _ in 0..count {
            let entry = DynamicEntry {
                tag: reader.word()?,
                value: reader.word()?,
            };
            if entry.tag == DT_NULL {
                break;
            }
            entries.push(entry);
        }
        Ok(entries)
    }

    /// The dynamic string table: the section `.dynamic` links to, else the
    /// bytes at `DT_STRTAB`.
    fn dynamic_strings(&self, entries: &[DynamicEntry]) -> &'a [u8] {
        let linked = self
            .sections
            .iter()
            .find(|s| s.header.section_type == SectionType::Dynamic)
            .and_then(|s| self.sections.get(s.header.link as usize))
            .map(|s| s.data);
        linked
            .or_else(|| {
                let strtab = entries.iter().find(|e| e.tag == DT_STRTAB)?;
                self.data_at_vaddr(strtab.value)
            })
            .unwrap_or(&[])
    }

    /// The `DT_NEEDED` library names, in order.
    pub fn needed_libraries(&self) -> Result<Vec<&'a str>> {
        let entries = self.dynamic_entries()?;
        let strings = self.dynamic_strings(&entries);
        Ok(entries
            .iter()
            .filter(|e| e.tag == DT_NEEDED)
            .map(|e| c_str(strings, e.value as usize))
            .collect())
    }

    /// The `DT_SONAME`, if set.
    pub fn soname(&self) -> Result<Option<&'a str>> {
        let entries = self.dynamic_entries()?;
        let strings = self.dynamic_strings(&entries);
        Ok(entries
            .iter()
            .find(|e| e.tag == DT_SONAME)
            .map(|e| c_str(strings, e.value as usize)))
    }
}
