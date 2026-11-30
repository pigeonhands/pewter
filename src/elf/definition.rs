//! An owned, writable ELF image ([`ElfImageDef`]) — the ELF counterpart to
//! [`crate::pe::file::definition::PEImageDef`].
//!
//! `new_shared` + `add_section` build a fresh shared object (`ET_DYN`), and
//! [`ElfImageDef::write_file`] lays out the section file offsets, synthesises the
//! `.shstrtab`, and emits a file that re-parses through [`ElfFile`].
//! [`ElfImageDef::dynamic_proxy`] builds a complete, loadable `DT_NEEDED` proxy —
//! `.dynsym`/`.dynstr`/`.hash` plus `PT_LOAD`/`PT_DYNAMIC`/`PT_GNU_STACK`. Editing
//! an *existing* ELF in place (patch bytes, append sections, add `DT_NEEDED`)
//! lives on [`crate::elf::ElfImage`]; `.dynsym` re-export thunks are a follow-up.

use super::{
    ElfClass, ElfData, ElfHeader, ElfMachine, ElfType, ElfWriter, ProgramHeader, SectionFlags,
    SectionHeader, SectionType, SegmentFlags, SegmentType,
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

/// Dynamic-section tags (`d_tag`) used by the proxy builder.
mod dt {
    pub const NULL: u64 = 0;
    pub const NEEDED: u64 = 1;
    pub const HASH: u64 = 4;
    pub const STRTAB: u64 = 5;
    pub const SYMTAB: u64 = 6;
    pub const STRSZ: u64 = 10;
    pub const SYMENT: u64 = 11;
    pub const SONAME: u64 = 14;
}

/// Write one `.dynamic` entry: a tag word followed by a value/pointer word.
fn dyn_entry(w: &mut ElfWriter, tag: u64, value: u64) {
    w.word(tag);
    w.word(value);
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

    /// Build a minimal, loadable dynamic shared object whose only purpose is to
    /// pull in other libraries: it declares `soname` and a `DT_NEEDED` for each
    /// of `needed`, so the loader auto-loads them when this object is loaded.
    ///
    /// This is the ELF proxy's backbone. ELF symbol scope is flat, so a program
    /// linked against the proxy resolves the real library's symbols transitively
    /// through its `DT_NEEDED` — no per-symbol thunks required. (Thunks that also
    /// satisfy `dlopen`+`dlsym` on the proxy itself are a later increment.)
    ///
    /// The layout maps every allocated section at `vaddr == file offset` (base 0)
    /// inside one `R+W` `PT_LOAD`, with a `PT_DYNAMIC` over `.dynamic`.
    pub fn dynamic_proxy(
        class: ElfClass,
        machine: ElfMachine,
        soname: &str,
        needed: &[&str],
    ) -> Result<Vec<u8>> {
        let is_64 = class == ElfClass::Elf64;
        let little_endian = true;
        let word = if is_64 { 8u64 } else { 4 };
        let sym_size = if is_64 { 24u64 } else { 16 };

        // --- vaddr-independent section contents ---
        // .dynstr: leading NUL, then the soname and each needed name.
        let mut dynstr = Vec::from([0u8]);
        let soname_off = dynstr.len() as u64;
        dynstr.extend_from_slice(soname.as_bytes());
        dynstr.push(0);
        let needed_offs: Vec<u64> = needed
            .iter()
            .map(|name| {
                let off = dynstr.len() as u64;
                dynstr.extend_from_slice(name.as_bytes());
                dynstr.push(0);
                off
            })
            .collect();

        // .dynsym: just the required index-0 null symbol.
        let dynsym = Vec::from_iter(core::iter::repeat_n(0u8, sym_size as usize));

        // .hash (SysV): nbucket, nchain, bucket[0], chain[0]. One chain slot to
        // match the single (null) symbol; both slots point nowhere (0).
        let mut hash_w = ElfWriter::new(little_endian, is_64);
        for value in [1u32, 1, 0, 0] {
            hash_w.u32(value);
        }
        let hash = hash_w.data;

        // --- file/virtual layout (file offset == vaddr, base 0) ---
        let ehsize = ElfHeader::size_for(class) as u64;
        let phentsize = ProgramHeader::size_for(is_64) as u64;
        let phnum = 3u64; // PT_LOAD + PT_DYNAMIC + PT_GNU_STACK
        let phoff = ehsize;

        let mut cursor = ehsize + phnum * phentsize;
        let hash_off = align_up(cursor, 8);
        cursor = hash_off + hash.len() as u64;
        let dynsym_off = align_up(cursor, word);
        cursor = dynsym_off + dynsym.len() as u64;
        let dynstr_off = cursor;
        cursor = dynstr_off + dynstr.len() as u64;
        let dynamic_off = align_up(cursor, word);
        // Six fixed entries, one per DT_NEEDED, a DT_NULL terminator, and a few
        // spare DT_NULL slots (as real linkers pad .dynamic) so the proxy can
        // later take an extra DT_NEEDED in place (see ElfImage::add_needed).
        const DYNAMIC_SPARE: u64 = 5;
        let n_entries = 6 + needed.len() as u64 + 1 + DYNAMIC_SPARE;
        let dynamic_size = n_entries * 2 * word;
        let load_size = dynamic_off + dynamic_size;

        // .dynamic, now that the referenced vaddrs are known.
        let mut dyn_w = ElfWriter::new(little_endian, is_64);
        dyn_entry(&mut dyn_w, dt::HASH, hash_off);
        dyn_entry(&mut dyn_w, dt::STRTAB, dynstr_off);
        dyn_entry(&mut dyn_w, dt::SYMTAB, dynsym_off);
        dyn_entry(&mut dyn_w, dt::STRSZ, dynstr.len() as u64);
        dyn_entry(&mut dyn_w, dt::SYMENT, sym_size);
        dyn_entry(&mut dyn_w, dt::SONAME, soname_off);
        for &off in &needed_offs {
            dyn_entry(&mut dyn_w, dt::NEEDED, off);
        }
        // The terminator plus the spare slots (all DT_NULL / zero).
        for _ in 0..=DYNAMIC_SPARE {
            dyn_entry(&mut dyn_w, dt::NULL, 0);
        }
        let dynamic = dyn_w.data;
        debug_assert_eq!(dynamic.len() as u64, dynamic_size);

        // .shstrtab lives after the loadable region (it is not allocated).
        let names = [".hash", ".dynsym", ".dynstr", ".dynamic", ".shstrtab"];
        let mut shstrtab = Vec::from([0u8]);
        let mut name_offs = Vec::new();
        for name in names {
            name_offs.push(shstrtab.len() as u32);
            shstrtab.extend_from_slice(name.as_bytes());
            shstrtab.push(0);
        }
        let shstrtab_off = load_size;
        let shoff = align_up(shstrtab_off + shstrtab.len() as u64, word);

        // Section-header table: NULL, .hash, .dynsym, .dynstr, .dynamic, .shstrtab.
        let shnum = 6u16;
        let shstrndx = 5u16;
        // Section indices referenced by sh_link fields.
        let (dynsym_idx, dynstr_idx) = (2u32, 3u32);

        let header = ElfHeader {
            class,
            byte_order: ElfData::Little,
            os_abi: 0,
            abi_version: 0,
            file_type: ElfType::Dyn,
            machine,
            version: 1,
            entry: 0,
            program_header_offset: phoff,
            section_header_offset: shoff,
            flags: 0,
            header_size: ehsize as u16,
            program_header_entry_size: phentsize as u16,
            program_header_count: phnum as u16,
            section_header_entry_size: SectionHeader::size_for(is_64),
            section_header_count: shnum,
            section_name_index: shstrndx,
        };

        let rw = SegmentFlags::READ | SegmentFlags::WRITE;
        let load = ProgramHeader {
            segment_type: SegmentType::Load,
            flags: rw,
            offset: 0,
            vaddr: 0,
            paddr: 0,
            file_size: load_size,
            memory_size: load_size,
            align: 0x1000,
        };
        let dynamic_ph = ProgramHeader {
            segment_type: SegmentType::Dynamic,
            flags: rw,
            offset: dynamic_off,
            vaddr: dynamic_off,
            paddr: dynamic_off,
            file_size: dynamic_size,
            memory_size: dynamic_size,
            align: word,
        };
        // Marks the stack non-executable; without it the loader assumes an
        // executable stack is required and modern kernels reject the load.
        let gnu_stack = ProgramHeader {
            segment_type: SegmentType::GnuStack,
            flags: rw,
            offset: 0,
            vaddr: 0,
            paddr: 0,
            file_size: 0,
            memory_size: 0,
            align: 0,
        };

        let mut w = ElfWriter::new(little_endian, is_64);
        header.write(&mut w);
        load.write(&mut w);
        dynamic_ph.write(&mut w);
        gnu_stack.write(&mut w);

        w.pad_to(hash_off as usize);
        w.bytes(&hash);
        w.pad_to(dynsym_off as usize);
        w.bytes(&dynsym);
        w.pad_to(dynstr_off as usize);
        w.bytes(&dynstr);
        w.pad_to(dynamic_off as usize);
        w.bytes(&dynamic);
        w.pad_to(shstrtab_off as usize);
        w.bytes(&shstrtab);

        w.pad_to(shoff as usize);
        // Index 0: SHT_NULL.
        SectionHeader {
            name: 0,
            section_type: SectionType::Null,
            flags: SectionFlags::empty(),
            addr: 0,
            offset: 0,
            size: 0,
            link: 0,
            info: 0,
            addr_align: 0,
            entry_size: 0,
        }
        .write(&mut w);
        // .hash → links .dynsym.
        SectionHeader {
            name: name_offs[0],
            section_type: SectionType::Hash,
            flags: SectionFlags::ALLOC,
            addr: hash_off,
            offset: hash_off,
            size: hash.len() as u64,
            link: dynsym_idx,
            info: 0,
            addr_align: 4,
            entry_size: 4,
        }
        .write(&mut w);
        // .dynsym → links .dynstr; info = index of first global (1, past the null).
        SectionHeader {
            name: name_offs[1],
            section_type: SectionType::DynSym,
            flags: SectionFlags::ALLOC,
            addr: dynsym_off,
            offset: dynsym_off,
            size: dynsym.len() as u64,
            link: dynstr_idx,
            info: 1,
            addr_align: word,
            entry_size: sym_size,
        }
        .write(&mut w);
        // .dynstr.
        SectionHeader {
            name: name_offs[2],
            section_type: SectionType::StrTab,
            flags: SectionFlags::ALLOC,
            addr: dynstr_off,
            offset: dynstr_off,
            size: dynstr.len() as u64,
            link: 0,
            info: 0,
            addr_align: 1,
            entry_size: 0,
        }
        .write(&mut w);
        // .dynamic → links .dynstr (its strings).
        SectionHeader {
            name: name_offs[3],
            section_type: SectionType::Dynamic,
            flags: SectionFlags::ALLOC | SectionFlags::WRITE,
            addr: dynamic_off,
            offset: dynamic_off,
            size: dynamic_size,
            link: dynstr_idx,
            info: 0,
            addr_align: word,
            entry_size: 2 * word,
        }
        .write(&mut w);
        // .shstrtab.
        SectionHeader {
            name: name_offs[4],
            section_type: SectionType::StrTab,
            flags: SectionFlags::empty(),
            addr: 0,
            offset: shstrtab_off,
            size: shstrtab.len() as u64,
            link: 0,
            info: 0,
            addr_align: 1,
            entry_size: 0,
        }
        .write(&mut w);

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

    /// A dynamic proxy re-parses: it is an `ET_DYN` with a `PT_LOAD` and a
    /// `PT_DYNAMIC`, declares its soname, and `DT_NEEDED`s each dependency.
    #[test]
    fn dynamic_proxy_declares_needed() {
        use crate::elf::{SegmentType, SymbolType};

        let bytes = ElfImageDef::dynamic_proxy(
            ElfClass::Elf64,
            ElfMachine::X86_64,
            "libproxy.so",
            &["libreal_orig.so", "libpayload.so"],
        )
        .unwrap();
        let elf = ElfFile::parse(&bytes).unwrap();

        assert_eq!(elf.header.file_type, ElfType::Dyn);
        assert!(elf
            .program_headers
            .iter()
            .any(|p| p.segment_type == SegmentType::Load));
        assert!(elf
            .program_headers
            .iter()
            .any(|p| p.segment_type == SegmentType::Dynamic));

        // The dependency names live in .dynstr.
        let dynstr = elf.section_by_name(".dynstr").expect(".dynstr").data;
        for name in ["libproxy.so", "libreal_orig.so", "libpayload.so"] {
            assert!(
                dynstr.windows(name.len()).any(|w| w == name.as_bytes()),
                "{name} missing from .dynstr"
            );
        }

        // .dynamic parses: each entry is two 8-byte words (tag, value); count the
        // DT_NEEDED (tag 1) entries and confirm two.
        let dynamic = elf.section_by_name(".dynamic").expect(".dynamic").data;
        let needed = (0..dynamic.len())
            .step_by(16)
            .filter(|&i| u64::from_le_bytes(dynamic[i..i + 8].try_into().unwrap()) == 1)
            .count();
        assert_eq!(needed, 2, "two DT_NEEDED entries");

        // The symbol table holds exactly the index-0 null symbol.
        let symbols = elf.symbols().unwrap();
        assert_eq!(symbols.len(), 1);
        assert_eq!(symbols[0].symbol_type(), Some(SymbolType::NoType));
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
