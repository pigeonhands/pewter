//! A loaded ELF image view ([`ElfImage`]) — the ELF side of [`crate::image`].

use super::{
    ElfData, ElfFile, ElfImageDef, ElfWriter, RelocatedPointers, SectionDef, SectionFlags,
    SectionHeader, SectionType, SegmentFlags, SegmentType, SymbolBinding, SymbolType,
};
use crate::{
    error::{PewterError, Result},
    image::{c_str_bytes, Export, ExportLocation, LoadedImage, ProxyConfig},
    pe::coff::ImageFileMachine,
    string::String,
    vec::Vec,
};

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

    /// Append a section to the image, returning its virtual address (`0` for a
    /// non-`ALLOC` section). [`write_file`](Self::write_file) appends the section
    /// data and a rebuilt section table *after* the original content, so the
    /// loaded image (the `PT_LOAD` segments) is preserved byte-for-byte.
    ///
    /// Only non-`ALLOC` sections are supported for now (metadata, notes, embedded
    /// data). A loadable (`ALLOC`) section additionally needs a new `PT_LOAD`,
    /// which isn't built yet — construct a fresh image with [`ElfImageDef`] for
    /// that.
    pub fn add_section(
        &mut self,
        name: &str,
        section_type: SectionType,
        flags: SectionFlags,
        data: Vec<u8>,
    ) -> Result<u64> {
        if flags.contains(SectionFlags::ALLOC) {
            return Err(PewterError::invalid_image_format(
                "adding a loadable (ALLOC) section to an existing ELF isn't supported yet",
            ));
        }
        self.new_sections.push(SectionDef {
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
        Ok(0)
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

    /// Append `new_sections` to `buf` (the patched source): the section data goes
    /// after the original content, `.shstrtab` is rebuilt to hold every name, and
    /// the section-header table is relocated to the end. The original program
    /// headers and loaded segments are untouched, so the file still loads.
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

        // Append each new section's bytes after the existing content.
        let mut new_headers: Vec<SectionHeader> = Vec::with_capacity(self.new_sections.len());
        for section in &self.new_sections {
            let align = section.addr_align.max(1);
            let offset = align_up(buf.len() as u64, align);
            buf.resize(offset as usize, 0);
            buf.extend_from_slice(&section.data);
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

        // Write the section-header table at the word-aligned end of the file.
        let shoff = align_up(buf.len() as u64, word);
        buf.resize(shoff as usize, 0);
        let mut table = ElfWriter::new(little_endian, is_64);
        for h in &headers {
            h.write(&mut table);
        }
        buf.extend_from_slice(&table.data);

        // Rewrite the ELF header with the relocated table's offset and new count;
        // everything else (e_phoff, entry, flags, ...) is preserved.
        let mut new_header = *header;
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
