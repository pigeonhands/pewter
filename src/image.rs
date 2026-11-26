//! A read-only view of a loaded executable by virtual address, over PE or ELF.
//!
//! Reads bytes and pointer-sized values at the virtual addresses they will have
//! once loaded (after relocation), and enumerates the non-executable data
//! segments. Useful for scanning a mapped image for data structures, such as an
//! Il2Cpp game's registration tables.
//!
//! [`AnyImage::load`] detects the format. The format-specific views live with
//! their formats ([`crate::pe::image`], [`crate::elf::image`]) and are
//! re-exported here as [`PeImage`] and [`ElfImage`].

use crate::{
    boxed::Box, elf::ElfFile, error::Result, format, pe::coff::ImageFileMachine, string::String,
    vec::Vec,
};

pub use crate::{elf::image::ElfImage, pe::image::PeImage};

/// A symbol exported by an image.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
pub struct Export {
    /// `None` for a PE export by ordinal only.
    pub name: Option<String>,
    /// The PE ordinal. ELF symbols have none.
    pub ordinal: Option<u32>,
    pub location: ExportLocation,
}

impl Export {
    /// A PE forwarder string for the same symbol in `module`: `module.Name`, or
    /// `module.#N` for an export by ordinal only.
    pub fn forwarder_in(&self, module: &str) -> Option<String> {
        match (&self.name, self.ordinal) {
            (Some(name), _) => Some(format!("{module}.{name}")),
            (None, Some(ordinal)) => Some(format!("{module}.#{ordinal}")),
            (None, None) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "reflect", repr(C))]
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
pub enum ExportLocation {
    /// A virtual address in this image.
    Address(u64),
    /// A PE forwarder to a symbol in another DLL, such as `"NTDLL.RtlAllocateHeap"`.
    Forwarder(String),
}

/// How to build a forwarding proxy with [`AnyImage::forwarding_proxy`].
///
/// The proxy forwards the real library's exports to `forward_to` (a renamed copy
/// of the real library) and makes the loader auto-load `payload` (e.g. an
/// injector stub) so its init runs when the game loads the proxy.
#[derive(Debug, Clone)]
pub struct ProxyConfig<'a> {
    /// The proxy's own module name (used for the PE export directory name).
    pub module_name: &'a str,
    /// Module the forwarders point at — a renamed copy of the real library
    /// (e.g. `dxgi_orig`), so the proxy does not forward to itself.
    pub forward_to: &'a str,
    /// Module the loader auto-loads alongside the proxy (the payload/stub).
    pub payload: &'a str,
    /// A symbol to import from `payload` so a PE loader binds it (ELF uses
    /// `payload` as a `DT_NEEDED` and ignores this).
    pub payload_symbol: &'a str,
    /// ELF only: re-export the real symbols (vs a minimal `DT_NEEDED` proxy).
    pub reexport: bool,
}

/// Format-neutral access for a section added with [`AnyImage::add_section`]. Maps
/// to PE section characteristics and ELF section flags; the section is always
/// readable and loaded (mapped). For finer control (ELF non-`ALLOC` sections,
/// custom types) use [`ElfImage::add_raw_section`](crate::elf::ElfImage::add_raw_section)
/// or [`PeImage::file_mut`](crate::pe::image::PeImage::file_mut).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionPermissions {
    /// Read-only data.
    ReadOnly,
    /// Readable, writable data.
    ReadWrite,
    /// Readable, executable code.
    ReadExecute,
}

/// Reads a loaded binary by virtual address, as it will be after relocation.
pub trait LoadedImage {
    /// Whether pointers are 64-bit.
    fn is_64(&self) -> bool;
    /// `len` bytes at virtual address `vaddr`, or `None` if unmapped.
    fn bytes(&self, vaddr: u64, len: usize) -> Option<&[u8]>;
    /// A pointer-sized value at `vaddr`, after relocation.
    fn pointer(&self, vaddr: u64) -> Option<u64>;
    /// Virtual-address ranges of the loaded, non-executable segments (where
    /// data such as tables of pointers lives).
    fn data_segments(&self) -> Vec<(u64, u64)>;
    /// The exported symbols: a PE's export table, or an ELF's defined dynamic
    /// functions and objects.
    fn exports(&self) -> Result<Vec<Export>>;
    /// The machine as a PE machine type, or `None` if PE has no equivalent.
    fn machine(&self) -> Option<ImageFileMachine>;

    fn pointer_size(&self) -> u64 {
        if self.is_64() {
            8
        } else {
            4
        }
    }

    fn u32(&self, vaddr: u64) -> Option<u32> {
        self.bytes(vaddr, 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    }

    fn u8(&self, vaddr: u64) -> Option<u8> {
        self.bytes(vaddr, 1).map(|b| b[0])
    }

    /// The `index`th pointer of an array at `base`, i.e. the pointer at
    /// `base + index * pointer_size()`. Saves spelling out the stride when
    /// walking a table of pointers.
    fn pointer_at(&self, base: u64, index: u64) -> Option<u64> {
        self.pointer(base + index * self.pointer_size())
    }

    /// `count` consecutive pointers starting at `vaddr`, or `None` if any is
    /// unmapped.
    fn pointers(&self, vaddr: u64, count: u64) -> Option<Vec<u64>> {
        (0..count).map(|i| self.pointer_at(vaddr, i)).collect()
    }

    /// The NUL-terminated string at `vaddr`, decoded as lossy UTF-8, or `None`
    /// if `vaddr` is unmapped. Reads to a NUL byte or the end of the mapping.
    fn c_str(&self, vaddr: u64) -> Option<String> {
        let mut bytes = Vec::new();
        let mut addr = vaddr;
        loop {
            match self.u8(addr)? {
                0 => break,
                byte => bytes.push(byte),
            }
            addr += 1;
        }
        Some(String::from_utf8_lossy(&bytes).into())
    }

    /// The pointer-sized slots of `segment` (a [`data_segments`](Self::data_segments)
    /// range), as the virtual addresses `start`, `start + pointer_size()`, ... that
    /// each still hold a full pointer. Useful for scanning a segment for a structure.
    fn pointer_slots(&self, segment: (u64, u64)) -> impl Iterator<Item = u64> {
        let (start, end) = segment;
        let stride = self.pointer_size();
        let count = end.saturating_sub(start) / stride;
        (0..count).map(move |i| start + i * stride)
    }

    /// Whether `vaddr` is a non-null, mapped address.
    fn is_mapped(&self, vaddr: u64) -> bool {
        vaddr != 0 && self.bytes(vaddr, 1).is_some()
    }
}

/// The bytes of the NUL-terminated string at the start of `data`, excluding the
/// NUL (all of `data` if there is none).
pub fn c_str_bytes(data: &[u8]) -> &[u8] {
    let end = data.iter().position(|b| *b == 0).unwrap_or(data.len());
    &data[..end]
}

/// A PE or ELF image, as detected by [`AnyImage::load`].
#[cfg_attr(feature = "reflect", repr(C))]
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
pub enum AnyImage<'a> {
    Elf(ElfImage<'a>),
    Pe(Box<PeImage>),
}

impl<'a> AnyImage<'a> {
    /// Parses a PE or ELF image, detecting which it is.
    pub fn load(data: &'a [u8]) -> Result<Self> {
        Ok(if ElfFile::is_elf(data) {
            Self::Elf(ElfImage::parse(data)?)
        } else {
            Self::Pe(Box::new(PeImage::parse(data)?))
        })
    }

    /// The ELF image, if this is one.
    pub fn as_elf(&self) -> Option<&ElfImage<'a>> {
        match self {
            Self::Elf(image) => Some(image),
            Self::Pe(_) => None,
        }
    }

    /// The PE image, if this is one.
    pub fn as_pe(&self) -> Option<&PeImage> {
        match self {
            Self::Pe(image) => Some(image),
            Self::Elf(_) => None,
        }
    }

    /// The ELF image, mutably, if this is one.
    pub fn as_elf_mut(&mut self) -> Option<&mut ElfImage<'a>> {
        match self {
            Self::Elf(image) => Some(image),
            Self::Pe(_) => None,
        }
    }

    /// The PE image, mutably, if this is one — edit it (via
    /// [`PeImage::file_mut`]) before [`write_file`](Self::write_file).
    pub fn as_pe_mut(&mut self) -> Option<&mut PeImage> {
        match self {
            Self::Pe(image) => Some(image),
            Self::Elf(_) => None,
        }
    }

    /// Build a forwarding proxy (PE `.dll` or ELF `.so`, matching this image) and
    /// return its bytes. Forwards to the format-specific implementation. See
    /// [`ProxyConfig`].
    pub fn forwarding_proxy(&self, config: &ProxyConfig) -> Result<Vec<u8>> {
        match self {
            Self::Pe(image) => image.forwarding_proxy(config),
            Self::Elf(image) => image.forwarding_proxy(config),
        }
    }

    /// Append a new section with the given data and access, returning its virtual
    /// address — for either format. Maps to PE section characteristics or ELF
    /// `ALLOC` flags; the section is readable and loaded. For finer control use
    /// the typed [`as_pe_mut`](Self::as_pe_mut) / [`as_elf_mut`](Self::as_elf_mut).
    pub fn add_section(
        &mut self,
        name: &str,
        data: &[u8],
        perms: SectionPermissions,
    ) -> Result<u64> {
        match self {
            Self::Pe(image) => image.add_section(name, data, perms),
            Self::Elf(image) => image.add_section(name, data, perms),
        }
    }

    /// Overwrite the bytes at virtual address `vaddr`, for either format — the
    /// format-agnostic way to patch a loaded image before [`write_file`](Self::write_file).
    /// Patches in place; adding a section is [`add_section`](Self::add_section).
    /// Fails if `vaddr` is unmapped or the write would overflow the file.
    pub fn write_at_vaddr(&mut self, vaddr: u64, data: &[u8]) -> Result<()> {
        match self {
            Self::Pe(image) => image.write_at_vaddr(vaddr, data),
            Self::Elf(image) => image.write_at_vaddr(vaddr, data),
        }
    }

    /// Serialize the image back to bytes, reflecting any edits made through
    /// [`write_at_vaddr`](Self::write_at_vaddr) or [`as_pe_mut`](Self::as_pe_mut).
    /// PE re-serializes (recomputing the header sizes, section offsets and
    /// checksum); ELF applies the recorded patches to its source bytes (adding or
    /// resizing ELF sections isn't supported — use
    /// [`ElfImageDef`](crate::elf::ElfImageDef) or [`forwarding_proxy`](Self::forwarding_proxy)
    /// for fresh ELF output).
    pub fn write_file(&mut self) -> Result<Vec<u8>> {
        match self {
            Self::Pe(image) => image.write_file(),
            Self::Elf(image) => image.write_file(),
        }
    }
}

impl LoadedImage for AnyImage<'_> {
    fn is_64(&self) -> bool {
        match self {
            Self::Elf(image) => image.is_64(),
            Self::Pe(image) => image.is_64(),
        }
    }

    fn bytes(&self, vaddr: u64, len: usize) -> Option<&[u8]> {
        match self {
            Self::Elf(image) => image.bytes(vaddr, len),
            Self::Pe(image) => image.bytes(vaddr, len),
        }
    }

    fn pointer(&self, vaddr: u64) -> Option<u64> {
        match self {
            Self::Elf(image) => image.pointer(vaddr),
            Self::Pe(image) => image.pointer(vaddr),
        }
    }

    fn c_str(&self, vaddr: u64) -> Option<String> {
        match self {
            Self::Elf(image) => image.c_str(vaddr),
            Self::Pe(image) => image.c_str(vaddr),
        }
    }

    fn data_segments(&self) -> Vec<(u64, u64)> {
        match self {
            Self::Elf(image) => image.data_segments(),
            Self::Pe(image) => image.data_segments(),
        }
    }

    fn exports(&self) -> Result<Vec<Export>> {
        match self {
            Self::Elf(image) => image.exports(),
            Self::Pe(image) => image.exports(),
        }
    }

    fn machine(&self) -> Option<ImageFileMachine> {
        match self {
            Self::Elf(image) => image.machine(),
            Self::Pe(image) => image.machine(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A flat little-endian 64-bit address space starting at `base`.
    struct Flat {
        base: u64,
        data: Vec<u8>,
    }

    impl LoadedImage for Flat {
        fn is_64(&self) -> bool {
            true
        }
        fn bytes(&self, vaddr: u64, len: usize) -> Option<&[u8]> {
            let start = vaddr.checked_sub(self.base)? as usize;
            self.data.get(start..start + len)
        }
        fn pointer(&self, vaddr: u64) -> Option<u64> {
            self.bytes(vaddr, 8)
                .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        }
        fn data_segments(&self) -> Vec<(u64, u64)> {
            Vec::from([(self.base, self.base + self.data.len() as u64)])
        }
        fn exports(&self) -> Result<Vec<Export>> {
            Ok(Vec::new())
        }
        fn machine(&self) -> Option<ImageFileMachine> {
            None
        }
    }

    #[test]
    fn pointer_helpers_walk_an_array() {
        let mut data = Vec::new();
        for value in [10u64, 20, 30] {
            data.extend_from_slice(&value.to_le_bytes());
        }
        let image = Flat { base: 0x1000, data };

        assert_eq!(image.pointer_at(0x1000, 0), Some(10));
        assert_eq!(image.pointer_at(0x1000, 2), Some(30));
        assert_eq!(image.pointers(0x1000, 3), Some(Vec::from([10, 20, 30])));
        // One element past the end makes the whole read fail.
        assert_eq!(image.pointers(0x1000, 4), None);
    }

    #[test]
    fn pointer_slots_cover_whole_pointers_only() {
        let image = Flat {
            base: 0x1000,
            data: Vec::from([0u8; 20]),
        };
        // 20 bytes at 8 bytes each: slots at 0x1000 and 0x1008; the trailing 4
        // bytes cannot hold a pointer.
        let slots: Vec<u64> = image.pointer_slots((0x1000, 0x1014)).collect();
        assert_eq!(slots, [0x1000, 0x1008]);
    }

    #[test]
    fn c_str_reads_to_nul_via_default() {
        let mut data = Vec::from(*b"hello\0 rest");
        data.push(0);
        let image = Flat { base: 0x1000, data };
        assert_eq!(image.c_str(0x1000).as_deref(), Some("hello"));
        // Unmapped start reads nothing.
        assert_eq!(image.c_str(0x2000), None);
    }

    /// A PE forwarding proxy re-exports the real library's symbols (forwarded)
    /// and imports the payload so the loader auto-loads it.
    #[test]
    fn pe_forwarding_proxy() {
        use crate::pe::{
            coff::ImageFileMachine,
            file::definition::PEImageDef,
            sections::{edata::ExportDef, SectionFlags},
        };

        let mut real = PEImageDef::new_dll(ImageFileMachine::Amd64);
        let code = real
            .new_section(
                ".text",
                SectionFlags::CNT_CODE | SectionFlags::MEM_EXECUTE | SectionFlags::MEM_READ,
            )
            .add_data(&[0xC3, 0xC3]) as u32;
        real.add_export_table(
            "real.dll",
            1,
            &[ExportDef::rva("Foo", code), ExportDef::rva("Bar", code + 1)],
        )
        .unwrap();
        let real_bytes = real.write_file().unwrap();

        let proxy = AnyImage::load(&real_bytes)
            .unwrap()
            .forwarding_proxy(&ProxyConfig {
                module_name: "proxy.dll",
                forward_to: "real_orig",
                payload: "stub.dll",
                payload_symbol: "stub_run",
                reexport: true,
            })
            .unwrap();

        let pe = crate::PEFile::parse(&proxy).unwrap();
        let imports = pe.read_import_table().unwrap().expect("import table");
        assert!(imports.entries.0.iter().any(|e| e.dll_name == "stub.dll"));

        let names: Vec<_> = AnyImage::load(&proxy)
            .unwrap()
            .exports()
            .unwrap()
            .into_iter()
            .filter_map(|e| e.name)
            .collect();
        assert!(names.iter().any(|n| n == "Foo") && names.iter().any(|n| n == "Bar"));
    }

    /// The load → edit → write flow on a PE: edit through `as_pe_mut().file_mut()`,
    /// then `write_file` serializes the change back.
    #[test]
    fn edit_pe_through_any_image() {
        use crate::pe::{file::definition::PEImageDef, sections::SectionFlags};

        let base = PEImageDef::new_dll(ImageFileMachine::Amd64)
            .write_file()
            .unwrap();

        let mut image = AnyImage::load(&base).unwrap();
        image
            .as_pe_mut()
            .expect("pe")
            .file_mut()
            .new_section(
                ".note",
                SectionFlags::CNT_INITIALIZED_DATA | SectionFlags::MEM_READ,
            )
            .add_data(b"hi");
        let bytes = image.write_file().unwrap();

        // The added section survives the round-trip.
        let reparsed = PEImageDef::parse(&bytes).unwrap();
        assert!(reparsed.sections.by_name(".note").is_some());
    }

    /// ELF `write_file` round-trips the source bytes (editing an existing ELF is
    /// not supported), and `as_elf_mut` is available.
    #[test]
    fn elf_write_file_round_trips_source() {
        use crate::elf::{ElfClass, ElfImageDef, ElfMachine};

        let bytes = ElfImageDef::dynamic_proxy(
            ElfClass::Elf64,
            ElfMachine::X86_64,
            "libx.so",
            &["libc.so.6"],
        )
        .unwrap();
        let mut image = AnyImage::load(&bytes).unwrap();
        assert!(image.as_elf_mut().is_some());
        assert_eq!(image.write_file().unwrap(), bytes);
    }

    /// Patch bytes at a vaddr on a PE through `AnyImage`, then read them back
    /// from the re-serialized image.
    #[test]
    fn patch_pe_at_vaddr() {
        use crate::pe::{file::definition::PEImageDef, sections::SectionFlags};

        let mut def = PEImageDef::new_dll(ImageFileMachine::Amd64);
        let rva = def
            .new_section(
                ".data",
                SectionFlags::CNT_INITIALIZED_DATA
                    | SectionFlags::MEM_READ
                    | SectionFlags::MEM_WRITE,
            )
            .add_data(&[0u8; 8]) as u64;
        let base = def.write_file().unwrap();

        let mut image = AnyImage::load(&base).unwrap();
        let vaddr = image.as_pe().unwrap().image_base() + rva;
        image.write_at_vaddr(vaddr, b"ABCD").unwrap();
        let out = image.write_file().unwrap();

        let reloaded = AnyImage::load(&out).unwrap();
        assert_eq!(reloaded.bytes(vaddr, 4), Some(&b"ABCD"[..]));
    }

    /// Patch bytes at a vaddr on an ELF through `AnyImage`: the change lands at
    /// the mapped file offset, the file keeps its size, and an unmapped vaddr is
    /// rejected.
    #[test]
    fn patch_elf_at_vaddr() {
        use crate::elf::{ElfClass, ElfImageDef, ElfMachine};

        let bytes = ElfImageDef::dynamic_proxy(
            ElfClass::Elf64,
            ElfMachine::X86_64,
            "libx.so",
            &["libc.so.6"],
        )
        .unwrap();
        let mut image = AnyImage::load(&bytes).unwrap();

        let section = image
            .as_elf()
            .unwrap()
            .elf()
            .section_by_name(".dynstr")
            .unwrap()
            .header;
        image.write_at_vaddr(section.addr, &[0x41]).unwrap();
        let out = image.write_file().unwrap();

        assert_eq!(out.len(), bytes.len());
        assert_eq!(out[section.offset as usize], 0x41);
        // An unmapped vaddr is an error, not a silent no-op.
        assert!(image.write_at_vaddr(u64::MAX, &[0]).is_err());
    }

    /// Add a non-ALLOC section to an existing ELF through `AnyImage`: the section
    /// appears on re-parse, the original sections survive, and — crucially —
    /// every `PT_LOAD` maps byte-identical content, so the file still loads.
    #[test]
    fn add_section_to_existing_elf() {
        use crate::elf::{
            ElfClass, ElfFile, ElfImageDef, ElfMachine, SectionFlags, SectionType, SegmentType,
        };

        let orig = ElfImageDef::dynamic_proxy(
            ElfClass::Elf64,
            ElfMachine::X86_64,
            "libedit.so",
            &["libc.so.6"],
        )
        .unwrap();

        let mut image = AnyImage::load(&orig).unwrap();
        image
            .as_elf_mut()
            .unwrap()
            .add_raw_section(
                ".note.extra",
                SectionType::Note,
                SectionFlags::empty(),
                Vec::from(*b"embedded data"),
            )
            .unwrap();
        let out = image.write_file().unwrap();

        let edited = ElfFile::parse(&out).unwrap();
        assert_eq!(
            edited
                .section_by_name(".note.extra")
                .expect(".note.extra")
                .data,
            b"embedded data"
        );
        // Original sections survive the rebuild of the section table and .shstrtab.
        assert!(edited.section_by_name(".dynstr").is_some());
        assert!(edited.section_by_name(".dynamic").is_some());

        // Every original PT_LOAD maps identical bytes (so the loaded image is
        // intact) — except e_shoff/e_shnum in the ELF header, which point at the
        // relocated section table and are irrelevant to loading.
        let original = ElfFile::parse(&orig).unwrap();
        for ph in original
            .program_headers
            .iter()
            .filter(|p| p.segment_type == SegmentType::Load)
        {
            let (start, len) = (ph.offset as usize, ph.file_size as usize);
            let mut a = orig[start..start + len].to_vec();
            let mut b = out[start..start + len].to_vec();
            if start == 0 {
                for range in [40..48usize, 60..62] {
                    a[range.clone()].fill(0);
                    b[range].fill(0);
                }
            }
            assert_eq!(a, b, "PT_LOAD bytes at {start:#x} changed");
        }
    }

    /// Add a loadable (ALLOC) section to an existing ELF: it gets a fresh vaddr
    /// and a new PT_LOAD covering it, and the program-header table grows.
    #[test]
    fn add_alloc_section_to_existing_elf() {
        use crate::elf::{ElfClass, ElfFile, ElfImageDef, ElfMachine, SegmentFlags, SegmentType};

        let orig = ElfImageDef::dynamic_proxy(
            ElfClass::Elf64,
            ElfMachine::X86_64,
            "libcode.so",
            &["libc.so.6"],
        )
        .unwrap();
        let original_phnum = ElfFile::parse(&orig).unwrap().program_headers.len();

        // The format-neutral AnyImage::add_section, exercising the ELF ALLOC path.
        let mut image = AnyImage::load(&orig).unwrap();
        let vaddr = image
            .add_section(
                ".text.extra",
                &[0x90, 0xC3],
                SectionPermissions::ReadExecute,
            )
            .unwrap();
        assert_ne!(vaddr, 0, "an ALLOC section gets a real vaddr");
        let out = image.write_file().unwrap();

        let edited = ElfFile::parse(&out).unwrap();
        let section = edited.section_by_name(".text.extra").expect(".text.extra");
        assert_eq!(section.header.addr, vaddr);
        assert_eq!(section.data, &[0x90, 0xC3]);

        // The program-header table grew, and a PT_LOAD maps the section's bytes.
        assert!(edited.program_headers.len() > original_phnum);
        assert!(edited
            .program_headers
            .iter()
            .any(|p| p.segment_type == SegmentType::Load
                && p.vaddr == vaddr
                && p.file_size == 2
                && p.flags.contains(SegmentFlags::EXECUTE)));
        // The section's bytes are reachable by virtual address.
        assert_eq!(
            edited.data_at_vaddr(vaddr).and_then(|d| d.get(..2)),
            Some(&[0x90, 0xC3][..])
        );
    }

    /// The same format-neutral `AnyImage::add_section` on a PE: the section's
    /// bytes are reachable at the returned vaddr after a round-trip.
    #[test]
    fn add_section_to_pe_via_any_image() {
        use crate::pe::file::definition::PEImageDef;

        let base = PEImageDef::new_dll(ImageFileMachine::Amd64)
            .write_file()
            .unwrap();
        let mut image = AnyImage::load(&base).unwrap();
        let vaddr = image
            .add_section(".extra", b"hello", SectionPermissions::ReadWrite)
            .unwrap();
        let out = image.write_file().unwrap();

        let reloaded = AnyImage::load(&out).unwrap();
        assert_eq!(reloaded.bytes(vaddr, 5), Some(&b"hello"[..]));
    }

    /// `add_needed` adds a `DT_NEEDED` to an existing ELF: resolving the needed
    /// names through the (repointed) `DT_STRTAB` yields both the original
    /// dependency and the new one — proving `.dynstr` moved, `DT_STRTAB` was
    /// repointed, and a `DT_NEEDED` was inserted.
    #[test]
    fn add_needed_to_existing_elf() {
        use crate::elf::{ElfClass, ElfFile, ElfImageDef, ElfMachine};

        let orig = ElfImageDef::dynamic_proxy(
            ElfClass::Elf64,
            ElfMachine::X86_64,
            "libx.so",
            &["libc.so.6"],
        )
        .unwrap();
        let mut image = AnyImage::load(&orig).unwrap();
        image
            .as_elf_mut()
            .unwrap()
            .add_needed("libextra.so")
            .unwrap();
        let out = image.write_file().unwrap();

        let edited = ElfFile::parse(&out).unwrap();
        let dynamic = edited.section_by_name(".dynamic").expect(".dynamic").data;
        let word = |at: usize| u64::from_le_bytes(dynamic[at..at + 8].try_into().unwrap());

        let mut strtab = 0;
        let mut needed = Vec::new();
        let mut i = 0;
        while i + 16 <= dynamic.len() {
            match (word(i), word(i + 8)) {
                (5, value) => strtab = value,     // DT_STRTAB
                (1, value) => needed.push(value), // DT_NEEDED
                (0, _) => break,                  // DT_NULL terminator
                _ => {}
            }
            i += 16;
        }

        let name_at = |offset: u64| {
            let data = edited.data_at_vaddr(strtab + offset).unwrap();
            let end = data.iter().position(|b| *b == 0).unwrap_or(data.len());
            String::from_utf8_lossy(&data[..end]).into_owned()
        };
        let names: Vec<String> = needed.iter().map(|&o| name_at(o)).collect();
        assert!(
            names.iter().any(|n| n == "libc.so.6"),
            "kept original: {names:?}"
        );
        assert!(
            names.iter().any(|n| n == "libextra.so"),
            "added new: {names:?}"
        );
    }
}
