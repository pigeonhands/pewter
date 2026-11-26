//! A loaded ELF image view ([`ElfImage`]) — the ELF side of [`crate::image`].

use super::{
    ElfFile, ElfImageDef, RelocatedPointers, SegmentFlags, SegmentType, SymbolBinding, SymbolType,
};
use crate::{
    error::Result,
    image::{c_str_bytes, Export, ExportLocation, LoadedImage, ProxyConfig},
    pe::coff::ImageFileMachine,
    string::String,
    vec::Vec,
};

/// A loaded ELF image (e.g. a `.so`). Pointers are resolved through the
/// relocation table, since ELF stores relative relocations rather than absolute
/// addresses.
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
pub struct ElfImage<'a> {
    elf: ElfFile<'a>,
    pointers: RelocatedPointers,
}

impl<'a> ElfImage<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let elf = ElfFile::parse(data)?;
        let pointers = elf.relocated_pointers()?;
        Ok(Self { elf, pointers })
    }

    /// The underlying parsed ELF.
    pub fn elf(&self) -> &ElfFile<'a> {
        &self.elf
    }

    /// Serialize back to bytes. Editing an existing ELF in place isn't supported
    /// yet, so this returns the source bytes unchanged; build fresh ELF output
    /// with [`ElfImageDef`] or [`ElfImage::forwarding_proxy`] instead.
    pub fn write_file(&self) -> Result<Vec<u8>> {
        Ok(self.elf.file_bytes().to_vec())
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
