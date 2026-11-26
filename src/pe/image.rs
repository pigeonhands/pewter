//! A loaded PE image view ([`PeImage`]) — the PE side of [`crate::image`].

use super::{
    coff::ImageFileMachine,
    file::definition::PEImageDef,
    sections::{edata, SectionFlags},
};
use crate::{
    error::{PewterError, Result},
    image::{c_str_bytes, Export, ExportLocation, LoadedImage, ProxyConfig, SectionPermissions},
    string::String,
    vec::Vec,
};

/// A loaded PE image (e.g. a `.dll`). Pointers stored in a PE hold absolute
/// virtual addresses at the preferred image base, so no relocation step is
/// needed: the on-disk values and the addresses computed here share that base.
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
pub struct PeImage {
    pe: PEImageDef,
    image_base: u64,
}

impl PeImage {
    pub fn parse(data: &[u8]) -> Result<Self> {
        let pe = PEImageDef::parse(data)?;
        let image_base = pe.optional_header.windows_specific_fields.image_base();
        Ok(Self { pe, image_base })
    }

    /// The parsed image.
    pub fn file(&self) -> &PEImageDef {
        &self.pe
    }

    /// The parsed image, mutably — add sections, patch bytes, rewrite the export
    /// or import tables, then [`write_file`](Self::write_file). All of
    /// [`PEImageDef`]'s editing surface is reachable through this.
    pub fn file_mut(&mut self) -> &mut PEImageDef {
        &mut self.pe
    }

    /// The preferred image base.
    pub fn image_base(&self) -> u64 {
        self.image_base
    }

    /// Append a new section with the given data and access, returning its virtual
    /// address — the format-neutral form matching
    /// [`ElfImage::add_section`](crate::elf::ElfImage::add_section) and
    /// [`AnyImage::add_section`](crate::image::AnyImage::add_section). For full
    /// control over the section characteristics, use [`file_mut`](Self::file_mut)
    /// and [`PEImageDef::new_section`].
    pub fn add_section(
        &mut self,
        name: &str,
        data: &[u8],
        perms: SectionPermissions,
    ) -> Result<u64> {
        let flags = match perms {
            SectionPermissions::ReadOnly => {
                SectionFlags::CNT_INITIALIZED_DATA | SectionFlags::MEM_READ
            }
            SectionPermissions::ReadWrite => {
                SectionFlags::CNT_INITIALIZED_DATA
                    | SectionFlags::MEM_READ
                    | SectionFlags::MEM_WRITE
            }
            SectionPermissions::ReadExecute => {
                SectionFlags::CNT_CODE | SectionFlags::MEM_EXECUTE | SectionFlags::MEM_READ
            }
        };
        let rva = self.pe.new_section(name, flags).add_data(data);
        Ok(self.image_base + rva as u64)
    }

    /// Overwrite the bytes at virtual address `vaddr`, reflected by
    /// [`write_file`](Self::write_file). Translates `vaddr` to an RVA against the
    /// image base and writes through [`PEImageDef::write_at_rva`].
    pub fn write_at_vaddr(&mut self, vaddr: u64, data: &[u8]) -> Result<()> {
        let rva = vaddr
            .checked_sub(self.image_base)
            .and_then(|rva| u32::try_from(rva).ok())
            .ok_or_else(|| PewterError::invalid_image_format("vaddr is outside this image"))?;
        self.pe.write_at_rva(rva, data)
    }

    /// Serialize the image back to bytes, reflecting any edits: recomputes the
    /// header sizes, section offsets and checksum (see [`PEImageDef::write_file`]).
    pub fn write_file(&mut self) -> Result<Vec<u8>> {
        self.pe.write_file()
    }

    /// Build a forwarding proxy DLL for this image (see [`ProxyConfig`]): forward
    /// every export to `forward_to` and import `payload` so the loader loads it.
    pub fn forwarding_proxy(&self, config: &ProxyConfig) -> Result<Vec<u8>> {
        let machine = self
            .machine()
            .ok_or_else(|| PewterError::invalid_image_format("image has no PE machine type"))?;
        let exports = self.exports()?;
        let (ordinal_base, forwarded) = edata::forward_all_exports(&exports, config.forward_to);

        let mut dll = PEImageDef::new_dll(machine);
        dll.add_export_table(config.module_name, ordinal_base, &forwarded)?;
        let imports: [(&str, &[&str]); 1] = [(config.payload, &[config.payload_symbol])];
        dll.add_import_table(&imports)?;
        dll.write_file()
    }
}

impl LoadedImage for PeImage {
    fn is_64(&self) -> bool {
        self.pe
            .optional_header
            .windows_specific_fields
            .is_pe32_plus()
    }

    fn bytes(&self, vaddr: u64, len: usize) -> Option<&[u8]> {
        let rva = vaddr.checked_sub(self.image_base)?;
        self.pe.read_at_rva(u32::try_from(rva).ok()?, len)
    }

    fn c_str(&self, vaddr: u64) -> Option<String> {
        let rva = u32::try_from(vaddr.checked_sub(self.image_base)?).ok()?;
        let data = self.pe.data_at_rva(rva)?;
        Some(String::from_utf8_lossy(c_str_bytes(data)).into())
    }

    fn pointer(&self, vaddr: u64) -> Option<u64> {
        let size = self.pointer_size() as usize;
        let bytes = self.bytes(vaddr, size)?;
        let mut buf = [0u8; 8];
        buf[..size].copy_from_slice(bytes);
        Some(u64::from_le_bytes(buf))
    }

    fn data_segments(&self) -> Vec<(u64, u64)> {
        self.pe
            .sections
            .iter()
            .filter(|s| {
                !s.characteristics.contains(SectionFlags::MEM_EXECUTE)
                    && !s.characteristics.contains(SectionFlags::CNT_CODE)
            })
            .map(|s| {
                let start = self.image_base + s.virtual_address as u64;
                (start, start + s.virtual_size() as u64)
            })
            .collect()
    }

    fn exports(&self) -> Result<Vec<Export>> {
        let Some(table) = self.pe.read_export_table()? else {
            return Ok(Vec::new());
        };
        let dir = self.pe.optional_header.data_directories.export_table;
        let base = table.export_directory_table.ordinal_base;

        let mut exports = Vec::new();
        for (i, address) in table.export_address_table.iter().enumerate() {
            if address.0 == 0 {
                continue;
            }
            let location = if address.is_forwarder(&dir) {
                let data = self.pe.data_at_rva(address.0).unwrap_or_default();
                ExportLocation::Forwarder(String::from_utf8_lossy(c_str_bytes(data)).into())
            } else {
                ExportLocation::Address(self.image_base + address.0 as u64)
            };
            let ordinal = Some(base + i as u32);
            let mut names = table
                .export_ordinal_table
                .iter()
                .zip(table.export_name_table.iter())
                .filter(|(o, _)| o.0 as usize == i)
                .map(|(_, name)| Some(name.clone()))
                .peekable();
            if names.peek().is_none() {
                exports.push(Export {
                    name: None,
                    ordinal,
                    location,
                });
                continue;
            }
            for name in names {
                exports.push(Export {
                    name,
                    ordinal,
                    location: location.clone(),
                });
            }
        }
        Ok(exports)
    }

    fn machine(&self) -> Option<ImageFileMachine> {
        Some(self.pe.coff_header.machine)
    }
}
