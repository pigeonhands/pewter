//! A loaded ELF image view ([`ElfImage`]) — the ELF side of [`crate::image`].

use super::{
    ElfData, ElfFile, ElfImageDef, ElfWriter, ProgramHeader, RelocatedPointers, SectionDef,
    SectionFlags, SectionHeader, SectionType, SegmentFlags, SegmentType, SymbolBinding, SymbolType,
};
use crate::{
    error::{PewterError, Result},
    image::{c_str_bytes, Export, ExportLocation, LoadedImage, ProxyConfig, SectionPermissions},
    pe::coff::ImageFileMachine,
    string::String,
    vec::Vec,
};

/// Page size used to align appended loadable segments (so each `PT_LOAD` keeps
/// `p_offset ≡ p_vaddr` modulo the alignment).
const PAGE_SIZE: u64 = 0x1000;

/// Round `value` up to the next multiple of `align` (a power of two).
fn align_up(value: u64, align: u64) -> u64 {
    if align <= 1 {
        value
    } else {
        (value + align - 1) & !(align - 1)
    }
}

/// A loaded ELF image (e.g. a `.so`). Pointers are resolved through the
/// relocation table, since ELF stores relative relocations rather than absolute
/// addresses.
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
pub struct ElfImage<'a> {
    elf: ElfFile<'a>,
    pointers: RelocatedPointers,
    /// Pending in-place byte edits as `(file offset, bytes)`, applied by
    /// [`write_file`](Self::write_file). Recorded by [`write_at_vaddr`](Self::write_at_vaddr).
    patches: Vec<(u64, Vec<u8>)>,
    /// Sections to append at [`write_file`](Self::write_file), recorded by
    /// [`add_section`](Self::add_section).
    new_sections: Vec<SectionDef>,
}

impl<'a> ElfImage<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let elf = ElfFile::parse(data)?;
        let pointers = elf.relocated_pointers()?;
        Ok(Self {
            elf,
            pointers,
            patches: Vec::new(),
            new_sections: Vec::new(),
        })
    }

    /// The underlying parsed ELF.
    pub fn elf(&self) -> &ElfFile<'a> {
        &self.elf
    }

    /// Overwrite the bytes at virtual address `vaddr` (a patch applied by
    /// [`write_file`](Self::write_file)). Fails if `vaddr` is not backed by a
    /// `PT_LOAD` segment, or the write would run past the end of the file —
    /// adding or resizing sections isn't supported, only patching in place.
    ///
    /// The patch is recorded, not applied to this view: reads here still see the
    /// original bytes until the next load.
    pub fn write_at_vaddr(&mut self, vaddr: u64, data: &[u8]) -> Result<()> {
        let offset = self.elf.vaddr_to_offset(vaddr).ok_or_else(|| {
            PewterError::invalid_image_format("vaddr is not mapped by any PT_LOAD segment")
        })?;
        let fits = offset
            .checked_add(data.len())
            .is_some_and(|end| end <= self.elf.file_bytes().len());
        if !fits {
            return Err(PewterError::invalid_image_format(
                "patch runs past the end of the file",
            ));
        }
        self.patches.push((offset as u64, data.to_vec()));
        Ok(())
    }

    /// Append a readable, loaded section, returning its virtual address — the
    /// format-neutral form, matching [`PeImage::add_section`](crate::pe::image::PeImage::add_section)
    /// and [`AnyImage::add_section`]. For an ELF-specific section (a non-`ALLOC`
    /// note, a custom [`SectionType`], explicit `link`/`info`) use
    /// [`add_raw_section`](Self::add_raw_section).
    pub fn add_section(
        &mut self,
        name: &str,
        data: &[u8],
        perms: SectionPermissions,
    ) -> Result<u64> {
        let mut flags = SectionFlags::ALLOC;
        match perms {
            SectionPermissions::ReadOnly => {}
            SectionPermissions::ReadWrite => flags |= SectionFlags::WRITE,
            SectionPermissions::ReadExecute => flags |= SectionFlags::EXECINSTR,
        }
        self.add_raw_section(name, SectionType::ProgBits, flags, data.to_vec())
    }

    /// Append a section with full control over its [`SectionType`] and raw
    /// [`SectionFlags`], returning its virtual address (`0` for a non-`ALLOC`
    /// section). [`write_file`](Self::write_file) appends the section *after* the
    /// original content, so the original loaded image is preserved.
    ///
    /// A non-`ALLOC` section (metadata, notes, embedded data) is just appended.
    /// A loadable (`ALLOC`) section is also given a fresh page-aligned virtual
    /// address past everything mapped and a new `PT_LOAD` at `write_file`, so it
    /// is mapped when the file loads — the ELF counterpart of PE's `new_section`.
    pub fn add_raw_section(
        &mut self,
        name: &str,
        section_type: SectionType,
        flags: SectionFlags,
        data: Vec<u8>,
    ) -> Result<u64> {
        let (addr, addr_align) = if flags.contains(SectionFlags::ALLOC) {
            // A page-aligned vaddr past every existing and already-added mapping.
            let existing = self
                .elf
                .program_headers
                .iter()
                .filter(|p| p.segment_type == SegmentType::Load)
                .map(|p| p.vaddr + p.memory_size)
                .max()
                .unwrap_or(0);
            let pending = self
                .new_sections
                .iter()
                .filter(|s| s.flags.contains(SectionFlags::ALLOC))
                .map(|s| s.addr + s.data.len() as u64)
                .max()
                .unwrap_or(0);
            (align_up(existing.max(pending), PAGE_SIZE), PAGE_SIZE)
        } else {
            (0, 1)
        };
        self.new_sections.push(SectionDef {
            name: name.into(),
            section_type,
            flags,
            addr,
            data,
            link: 0,
            info: 0,
            addr_align,
            entry_size: 0,
        });
        Ok(addr)
    }

    /// Serialize back to bytes, applying any [`write_at_vaddr`](Self::write_at_vaddr)
    /// patches and appending any [`add_section`](Self::add_section) sections.
    pub fn write_file(&self) -> Result<Vec<u8>> {
        let patched = self.apply_patches()?;
        if self.new_sections.is_empty() {
            Ok(patched)
        } else {
            self.append_sections(patched)
        }
    }

    /// A copy of the source bytes with the recorded patches applied.
    fn apply_patches(&self) -> Result<Vec<u8>> {
        let mut bytes = self.elf.file_bytes().to_vec();
        for (offset, data) in &self.patches {
            let start = *offset as usize;
            let slot = bytes
                .get_mut(start..start + data.len())
                .ok_or_else(|| PewterError::invalid_image_format("patch is outside the file"))?;
            slot.copy_from_slice(data);
        }
        Ok(bytes)
    }

    /// Append `new_sections` to `buf` (the patched source): section data goes
    /// after the original content, each `ALLOC` section gets a new `PT_LOAD`,
    /// `.shstrtab` is rebuilt, and the program- and section-header tables are
    /// relocated to the end. The original program headers and loaded segments are
    /// untouched, so the file still loads.
    fn append_sections(&self, mut buf: Vec<u8>) -> Result<Vec<u8>> {
        /// Intern a section name into the string table, returning its offset
        /// (`0` for the empty name, which the table opens with).
        fn intern(table: &mut Vec<u8>, name: &str) -> u32 {
            if name.is_empty() {
                return 0;
            }
            let offset = table.len() as u32;
            table.extend_from_slice(name.as_bytes());
            table.push(0);
            offset
        }

        let elf = &self.elf;
        let header = &elf.header;
        let is_64 = elf.is_64();
        let little_endian = header.byte_order == ElfData::Little;
        let word = if is_64 { 8 } else { 4 };

        // Append each new section's bytes after the existing content. An ALLOC
        // section is page-aligned in the file (so p_offset ≡ p_vaddr) and gets a
        // PT_LOAD at the virtual address assigned in add_section.
        let mut new_headers: Vec<SectionHeader> = Vec::with_capacity(self.new_sections.len());
        let mut new_loads: Vec<ProgramHeader> = Vec::new();
        for section in &self.new_sections {
            let align = section.addr_align.max(1);
            let offset = align_up(buf.len() as u64, align);
            buf.resize(offset as usize, 0);
            buf.extend_from_slice(&section.data);
            if section.flags.contains(SectionFlags::ALLOC) {
                let mut flags = SegmentFlags::READ;
                if section.flags.contains(SectionFlags::WRITE) {
                    flags |= SegmentFlags::WRITE;
                }
                if section.flags.contains(SectionFlags::EXECINSTR) {
                    flags |= SegmentFlags::EXECUTE;
                }
                new_loads.push(ProgramHeader {
                    segment_type: SegmentType::Load,
                    flags,
                    offset,
                    vaddr: section.addr,
                    paddr: section.addr,
                    file_size: section.data.len() as u64,
                    memory_size: section.data.len() as u64,
                    align: PAGE_SIZE,
                });
            }
            new_headers.push(SectionHeader {
                name: 0,
                section_type: section.section_type,
                flags: section.flags,
                addr: section.addr,
                offset,
                size: section.data.len() as u64,
                link: section.link,
                info: section.info,
                addr_align: section.addr_align,
                entry_size: section.entry_size,
            });
        }

        // Rebuild .shstrtab with every section name (existing, then new). The
        // original .shstrtab section is repointed to this fresh table.
        let mut shstrtab = Vec::from([0u8]);
        let existing_names: Vec<u32> = elf
            .sections
            .iter()
            .map(|s| intern(&mut shstrtab, s.name))
            .collect();
        let new_names: Vec<u32> = self
            .new_sections
            .iter()
            .map(|s| intern(&mut shstrtab, &s.name))
            .collect();
        let shstrtab_off = buf.len() as u64;
        let shstrtab_size = shstrtab.len() as u64;
        buf.extend_from_slice(&shstrtab);

        // Assemble the full section-header table: existing headers (with updated
        // name offsets, and the .shstrtab header repointed) then the new ones.
        let shstrndx = header.section_name_index as usize;
        let mut headers: Vec<SectionHeader> = elf.sections.iter().map(|s| s.header).collect();
        for (i, h) in headers.iter_mut().enumerate() {
            h.name = existing_names[i];
            if i == shstrndx {
                h.offset = shstrtab_off;
                h.size = shstrtab_size;
            }
        }
        for (h, name) in new_headers.iter_mut().zip(new_names) {
            h.name = name;
        }
        headers.extend(new_headers);

        // If any loadable sections were added, relocate and grow the program-
        // header table (it can't grow in place without shifting mapped content).
        // The new table holds the originals plus a PT_LOAD per added section and a
        // final read-only PT_LOAD that maps the table itself.
        let (phoff, phnum) = if new_loads.is_empty() {
            (header.program_header_offset, header.program_header_count)
        } else {
            let phentsize = ProgramHeader::size_for(is_64) as u64;
            let count = header.program_header_count as u64 + new_loads.len() as u64 + 1;
            let phdr_size = count * phentsize;
            let phdr_offset = align_up(buf.len() as u64, PAGE_SIZE);
            let vmax = new_loads
                .iter()
                .map(|p| p.vaddr + p.memory_size)
                .max()
                .unwrap_or(0);
            let phdr_vaddr = align_up(vmax, PAGE_SIZE);
            let phdr_load = ProgramHeader {
                segment_type: SegmentType::Load,
                flags: SegmentFlags::READ,
                offset: phdr_offset,
                vaddr: phdr_vaddr,
                paddr: phdr_vaddr,
                file_size: phdr_size,
                memory_size: phdr_size,
                align: PAGE_SIZE,
            };

            let mut phdrs: Vec<ProgramHeader> = elf.program_headers.clone();
            // A PT_PHDR, if present, must point at the relocated table.
            for p in phdrs
                .iter_mut()
                .filter(|p| p.segment_type == SegmentType::Phdr)
            {
                p.offset = phdr_offset;
                p.vaddr = phdr_vaddr;
                p.paddr = phdr_vaddr;
                p.file_size = phdr_size;
                p.memory_size = phdr_size;
            }
            phdrs.extend(new_loads);
            phdrs.push(phdr_load);

            buf.resize(phdr_offset as usize, 0);
            let mut pw = ElfWriter::new(little_endian, is_64);
            for p in &phdrs {
                p.write(&mut pw);
            }
            buf.extend_from_slice(&pw.data);
            (phdr_offset, phdrs.len() as u16)
        };

        // Write the section-header table at the word-aligned end of the file.
        let shoff = align_up(buf.len() as u64, word);
        buf.resize(shoff as usize, 0);
        let mut table = ElfWriter::new(little_endian, is_64);
        for h in &headers {
            h.write(&mut table);
        }
        buf.extend_from_slice(&table.data);

        // Rewrite the ELF header with the relocated table locations and counts;
        // everything else (entry, flags, ...) is preserved.
        let mut new_header = *header;
        new_header.program_header_offset = phoff;
        new_header.program_header_count = phnum;
        new_header.section_header_offset = shoff;
        new_header.section_header_count = headers.len() as u16;
        let mut head = ElfWriter::new(little_endian, is_64);
        new_header.write(&mut head);
        buf[..head.data.len()].copy_from_slice(&head.data);

        Ok(buf)
    }

    /// Build a forwarding proxy `.so` for this image (see [`ProxyConfig`]).
    ///
    /// ELF symbol scope is flat, so a `DT_NEEDED` on the renamed real library
    /// (`forward_to`) brings its symbols into scope for anything linked against
    /// this proxy — the proxy both auto-loads the `payload` and keeps a linked
    /// program working, with no per-symbol thunks. (`config.reexport`, i.e.
    /// `.dynsym` thunks that also satisfy `dlopen`+`dlsym` on the proxy itself,
    /// is a follow-up — see [`ElfImageDef::dynamic_proxy`].)
    pub fn forwarding_proxy(&self, config: &ProxyConfig) -> Result<Vec<u8>> {
        let header = &self.elf.header;
        ElfImageDef::dynamic_proxy(
            header.class,
            header.machine,
            config.module_name,
            &[config.forward_to, config.payload],
        )
    }
}

impl LoadedImage for ElfImage<'_> {
    fn is_64(&self) -> bool {
        self.elf.is_64()
    }

    fn bytes(&self, vaddr: u64, len: usize) -> Option<&[u8]> {
        self.elf.data_at_vaddr(vaddr)?.get(..len)
    }

    fn c_str(&self, vaddr: u64) -> Option<String> {
        let data = self.elf.data_at_vaddr(vaddr)?;
        Some(String::from_utf8_lossy(c_str_bytes(data)).into())
    }

    fn pointer(&self, vaddr: u64) -> Option<u64> {
        let value = self.elf.read_pointer(vaddr, &self.pointers)?;
        Some(if self.is_64() {
            value
        } else {
            value & 0xFFFF_FFFF
        })
    }

    fn data_segments(&self) -> Vec<(u64, u64)> {
        self.elf
            .program_headers
            .iter()
            .filter(|p| {
                p.segment_type == SegmentType::Load && !p.flags.contains(SegmentFlags::EXECUTE)
            })
            .map(|p| (p.vaddr, p.vaddr + p.file_size))
            .collect()
    }

    fn exports(&self) -> Result<Vec<Export>> {
        let mut exports: Vec<Export> = self
            .elf
            .symbols()?
            .into_iter()
            .filter(|s| {
                s.dynamic
                    && s.is_defined()
                    && !s.name.is_empty()
                    && matches!(
                        s.binding(),
                        Some(SymbolBinding::Global | SymbolBinding::Weak)
                    )
                    && matches!(s.symbol_type(), Some(SymbolType::Func | SymbolType::Object))
            })
            .map(|s| Export {
                name: Some(s.name.into()),
                ordinal: None,
                location: ExportLocation::Address(s.value),
            })
            .collect();
        exports.sort_by(|a, b| a.name.cmp(&b.name));
        exports.dedup_by(|a, b| a.name == b.name);
        Ok(exports)
    }

    fn machine(&self) -> Option<ImageFileMachine> {
        ImageFileMachine::from_elf(self.elf.header.machine)
    }
}
