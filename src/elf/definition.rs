//! An owned, writable ELF image ([`ElfImageDef`]) — the ELF counterpart to
//! [`crate::pe::file::definition::PEImageDef`].
//!
//! This first increment builds fresh shared objects (`ET_DYN`): add sections,
//! then [`ElfImageDef::write_file`] lays out their file offsets, synthesises the
//! `.shstrtab`, and emits a file that re-parses through [`ElfFile`]. The dynamic
//! machinery (`.dynsym`/`.dynstr`, hash, `PT_LOAD`/`PT_DYNAMIC`, re-export
//! thunks) lands in later increments.

use super::{
    ElfClass, ElfData, ElfHeader, ElfMachine, ElfType, ElfWriter, ProgramHeader, SectionFlags,
    SectionHeader, SectionType,
};
use crate::{error::Result, string::String, vec::Vec};

/// Round `value` up to the next multiple of `align` (a power of two). `align`
/// values of 0 or 1 impose no alignment.
fn align_up(value: u64, align: u64) -> u64 {
    if align <= 1 {
        value
    } else {
        (value + align - 1) & !(align - 1)
    }
}

/// A section to be written: like [`SectionHeader`] but owning its name and data,
/// with the file offset and name-table offset filled in at write time.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
pub struct SectionDef {
    pub name: String,
    pub section_type: SectionType,
    pub flags: SectionFlags,
    /// Virtual address once loaded (0 for non-`ALLOC` sections).
    pub addr: u64,
    pub data: Vec<u8>,
    /// Index of a related section (e.g. a symbol table's string table).
    pub link: u32,
    pub info: u32,
    pub addr_align: u64,
    /// Size of each entry for table sections (symbols, relocations), else 0.
    pub entry_size: u64,
}

impl SectionDef {
    /// The in-memory/file byte size of this section.
    fn size(&self) -> u64 {
        self.data.len() as u64
    }

    /// Whether this section occupies no file bytes (`SHT_NULL`, `SHT_NOBITS`).
    fn is_empty_in_file(&self) -> bool {
        matches!(self.section_type, SectionType::Null | SectionType::NoBits)
    }
}

/// An owned, writable ELF image.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
pub struct ElfImageDef {
    pub class: ElfClass,
    pub byte_order: ElfData,
    pub os_abi: u8,
    pub abi_version: u8,
    pub file_type: ElfType,
    pub machine: ElfMachine,
    pub entry: u64,
    pub flags: u32,
    pub program_headers: Vec<ProgramHeader>,
    /// Sections, index 0 the mandatory `SHT_NULL` entry.
    pub sections: Vec<SectionDef>,
}

impl ElfImageDef {
    /// A fresh shared object (`ET_DYN`) for `machine`, little-endian, SysV ABI,
    /// seeded with the required index-0 `SHT_NULL` section.
    pub fn new_shared(class: ElfClass, machine: ElfMachine) -> Self {
        Self {
            class,
            byte_order: ElfData::Little,
            os_abi: 0,
            abi_version: 0,
            file_type: ElfType::Dyn,
            machine,
            entry: 0,
            flags: 0,
            program_headers: Vec::new(),
            sections: Vec::from([SectionDef {
                name: String::new(),
                section_type: SectionType::Null,
                flags: SectionFlags::empty(),
                addr: 0,
                data: Vec::new(),
                link: 0,
                info: 0,
                addr_align: 0,
                entry_size: 0,
            }]),
        }
    }

    fn is_64(&self) -> bool {
        self.class == ElfClass::Elf64
    }

    /// Append a section and return its index.
    pub fn add_section(
        &mut self,
        name: &str,
        section_type: SectionType,
        flags: SectionFlags,
        data: Vec<u8>,
    ) -> usize {
        self.sections.push(SectionDef {
            name: name.into(),
            section_type,
            flags,
            addr: 0,
            data,
            link: 0,
            info: 0,
            addr_align: 1,
            entry_size: 0,
        });
        self.sections.len() - 1
    }

    /// The index of the section named `name`, if any.
    pub fn section_index(&self, name: &str) -> Option<usize> {
        self.sections.iter().position(|s| s.name == name)
    }

    /// Build the `.shstrtab` byte table and return it with each section's name
    /// offset (parallel to `self.sections`). The table opens with a NUL so that
    /// name offset 0 is the empty string, as the index-0 section expects.
    fn build_shstrtab(&self, extra_name: &str) -> (Vec<u8>, Vec<u32>) {
        let mut table = Vec::from([0u8]);
        let mut offsets = Vec::with_capacity(self.sections.len());
        for section in &self.sections {
            if section.name.is_empty() {
                offsets.push(0);
                continue;
            }
            offsets.push(table.len() as u32);
            table.extend_from_slice(section.name.as_bytes());
            table.push(0);
        }
        // The .shstrtab section's own name, appended last so it is in the table.
        let extra_offset = table.len() as u32;
        table.extend_from_slice(extra_name.as_bytes());
        table.push(0);
        offsets.push(extra_offset);
        (table, offsets)
    }

    /// Serialize the image to ELF bytes. Lays out section file offsets after the
    /// ELF header and program-header table, appends a generated `.shstrtab`, then
    /// writes the header, program headers, section data and section-header table.
    pub fn write_file(&self) -> Result<Vec<u8>> {
        let is_64 = self.is_64();
        let little_endian = self.byte_order == ElfData::Little;
        let word = if is_64 { 8 } else { 4 };

        // The .shstrtab is a real section; its name offset is the last entry.
        let (shstrtab_bytes, mut name_offsets) = self.build_shstrtab(".shstrtab");
        let shstrtab_name = name_offsets.pop().expect("extra name offset");

        // Full section list = the defs plus the synthesised .shstrtab.
        let shstrtab = SectionDef {
            name: ".shstrtab".into(),
            section_type: SectionType::StrTab,
            flags: SectionFlags::empty(),
            addr: 0,
            data: shstrtab_bytes,
            link: 0,
            info: 0,
            addr_align: 1,
            entry_size: 0,
        };
        let shstrndx = self.sections.len();

        let ehsize = ElfHeader::size_for(self.class) as u64;
        let phentsize = ProgramHeader::size_for(is_64) as u64;
        let phnum = self.program_headers.len() as u64;
        let phoff = if phnum == 0 { 0 } else { ehsize };

        // File offsets: sections follow the header and program-header table.
        let mut cursor = ehsize + phnum * phentsize;
        let mut offsets = Vec::with_capacity(self.sections.len() + 1);
        for section in self.sections.iter().chain(core::iter::once(&shstrtab)) {
            if section.is_empty_in_file() {
                offsets.push(0);
                continue;
            }
            cursor = align_up(cursor, section.addr_align);
            offsets.push(cursor);
            cursor += section.size();
        }

        // The section-header table is word-aligned after the section data.
        let shoff = align_up(cursor, word);
        let shentsize = SectionHeader::size_for(is_64);
        let shnum = (self.sections.len() + 1) as u16;

        let header = ElfHeader {
            class: self.class,
            byte_order: self.byte_order,
            os_abi: self.os_abi,
            abi_version: self.abi_version,
            file_type: self.file_type,
            machine: self.machine,
            version: 1,
            entry: self.entry,
            program_header_offset: phoff,
            section_header_offset: shoff,
            flags: self.flags,
            header_size: ehsize as u16,
            program_header_entry_size: phentsize as u16,
            program_header_count: phnum as u16,
            section_header_entry_size: shentsize,
            section_header_count: shnum,
            section_name_index: shstrndx as u16,
        };

        let mut w = ElfWriter::new(little_endian, is_64);
        header.write(&mut w);

        // Program headers immediately follow the header (phoff == ehsize).
        for ph in &self.program_headers {
            ph.write(&mut w);
        }

        // Section data at the offsets assigned above.
        for (section, &offset) in self
            .sections
            .iter()
            .chain(core::iter::once(&shstrtab))
            .zip(&offsets)
        {
            if section.is_empty_in_file() {
                continue;
            }
            w.pad_to(offset as usize);
            w.bytes(&section.data);
        }

        // Section-header table.
        w.pad_to(shoff as usize);
        for (i, section) in self
            .sections
            .iter()
            .chain(core::iter::once(&shstrtab))
            .enumerate()
        {
            let name = if i == shstrndx {
                shstrtab_name
            } else {
                name_offsets[i]
            };
            let sh = SectionHeader {
                name,
                section_type: section.section_type,
                flags: section.flags,
                addr: section.addr,
                offset: offsets[i],
                size: section.size(),
                link: section.link,
                info: section.info,
                addr_align: section.addr_align,
                entry_size: section.entry_size,
            };
            sh.write(&mut w);
        }

        Ok(w.data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::ElfFile;

    /// A fresh shared object round-trips through the reader: the sections, their
    /// names, flags and bytes survive write → parse.
    #[test]
    fn fresh_shared_object_round_trips() {
        let mut def = ElfImageDef::new_shared(ElfClass::Elf64, ElfMachine::X86_64);
        let text = def.add_section(
            ".text",
            SectionType::ProgBits,
            SectionFlags::ALLOC | SectionFlags::EXECINSTR,
            Vec::from([0x90, 0xC3]), // nop; ret
        );
        def.sections[text].addr = 0x1000;
        def.add_section(
            ".data",
            SectionType::ProgBits,
            SectionFlags::ALLOC | SectionFlags::WRITE,
            Vec::from(*b"hello"),
        );

        let bytes = def.write_file().unwrap();
        let elf = ElfFile::parse(&bytes).unwrap();

        assert_eq!(elf.header.file_type, ElfType::Dyn);
        assert_eq!(elf.header.machine, ElfMachine::X86_64);

        let text = elf.section_by_name(".text").expect(".text");
        assert_eq!(text.data, &[0x90, 0xC3]);
        assert!(text.header.flags.contains(SectionFlags::EXECINSTR));
        assert_eq!(text.header.addr, 0x1000);

        let data = elf.section_by_name(".data").expect(".data");
        assert_eq!(data.data, b"hello");

        // The index-0 section is the SHT_NULL entry with an empty name.
        assert_eq!(elf.sections[0].header.section_type, SectionType::Null);
        assert_eq!(elf.sections[0].name, "");
    }

    /// Writing is class/endian-aware: a 32-bit object re-parses as 32-bit with a
    /// 52-byte header and 40-byte section headers.
    #[test]
    fn writes_a_32_bit_object() {
        let mut def = ElfImageDef::new_shared(ElfClass::Elf32, ElfMachine::X86);
        def.add_section(
            ".text",
            SectionType::ProgBits,
            SectionFlags::ALLOC | SectionFlags::EXECINSTR,
            Vec::from([0xC3]),
        );
        let bytes = def.write_file().unwrap();
        let elf = ElfFile::parse(&bytes).unwrap();
        assert!(!elf.is_64());
        assert_eq!(elf.header.header_size, 52);
        assert_eq!(elf.header.section_header_entry_size, 40);
        assert_eq!(elf.section_by_name(".text").unwrap().data, &[0xC3]);
    }
}
