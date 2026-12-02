mod address;
pub mod definition;

use crate::{
    error::{PewterError, Result},
    io::{ReadData, Reader},
};

#[allow(deprecated)]
use crate::pe::options::Options;
use crate::pe::{coff, dos, optional_header, sections::SectionTable};

use super::{
    optional_header::data_directories::{DataDirectories, ImageDataDirectory},
    sections::{
        base_relocation, certificate, cor20, edata, idata, pdata, rsrc, tls, ParseSectionData,
        Sections,
    },
};

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
pub struct PEFile<'a> {
    pub dos_header: dos::ImageDosHeader,
    pub coff_header: coff::CoffFileHeader,
    pub optional_header: Option<optional_header::OptionalHeader>,
    pub sections: Sections<'a>,
    file_bytes: FileBytes<'a>,
}

#[derive(Clone, PartialEq)]
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
struct FileBytes<'a>(&'a [u8]);

impl<'a> core::fmt::Debug for FileBytes<'a> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "<{} bytes>", self.0.len())
    }
}

impl<'a> PEFile<'a> {
    pub const SIGNATURE: [u8; 4] = [b'P', b'E', 0, 0];

    /// Deprecated: identical to [`parse`](Self::parse).
    #[deprecated(
        since = "0.0.12",
        note = "identical to `parse`; data directories are read on demand with the `read_*` methods"
    )]
    #[inline(always)]
    pub fn parse_minimal(data: &'a [u8]) -> Result<Self> {
        Self::parse(data)
    }

    /// Deprecated: the options have no effect; identical to [`parse`](Self::parse).
    #[deprecated(since = "0.0.12", note = "`Options` has no effect; use `parse`")]
    #[allow(deprecated)]
    #[inline(always)]
    pub fn parse_with_options(data: &'a [u8], _parse_options: Options) -> Result<Self> {
        Self::parse(data)
    }

    /// Parse the DOS, COFF and optional headers and the section table.
    ///
    /// Data directories (exports, imports, TLS, ...) are not parsed up front;
    /// read them on demand with the `read_*` methods.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let dos_header = dos::ImageDosHeader::read(&mut data.as_ref())?;
        let pe_offset = dos_header.e_lfanew as usize;

        if data.len() < pe_offset {
            return Err(PewterError::not_enough_data(pe_offset));
        }

        let read_ptr = &mut data[pe_offset..].as_ref();
        let signature: [u8; 4] = read_ptr.read()?;

        if signature != Self::SIGNATURE {
            return Err(PewterError::invalid_image_format("Bad PE signature."));
        }

        let coff_header: coff::CoffFileHeader = read_ptr.read()?;

        let optional_header: Option<optional_header::OptionalHeader> =
            (coff_header.size_of_optional_header > 0)
                // should probaby limit this read to size_of_optional_header
                .then(|| read_ptr.read())
                .transpose()?;

        let sections = {
            let section_table =
                SectionTable::new_linear(read_ptr, coff_header.number_of_sections as usize)?;
            Sections::parse(data, section_table)?
        };

        Ok(Self {
            dos_header,
            coff_header,
            optional_header,
            sections,
            file_bytes: FileBytes(data),
        })
    }

    /// The bytes the file was parsed from.
    pub fn file_bytes(&self) -> &'a [u8] {
        self.file_bytes.0
    }

    fn read_section_data<T: ParseSectionData>(
        &self,
        data_dir_fn: impl FnOnce(&DataDirectories) -> &ImageDataDirectory,
    ) -> Result<Option<T>> {
        self.optional_header
            .as_ref()
            .map(|optional_header| {
                let data_dir = data_dir_fn(&optional_header.data_directories);
                self.sections
                    .find_data_directory_data_map(data_dir, |data| {
                        T::parse(data, &self.sections, optional_header, &self.coff_header)
                    })
            })
            .transpose()
            .map(|x| x.flatten())
    }

    #[inline(always)]
    pub fn read_export_table(&self) -> Result<Option<edata::ExportTableDataDirectory>> {
        self.read_section_data(|dirs| &dirs.export_table)
    }

    #[inline(always)]
    pub fn read_import_table(&self) -> Result<Option<idata::ImportTableDataDirectory>> {
        self.read_section_data(|dirs| &dirs.import_table)
    }

    #[inline(always)]
    pub fn read_resource_directory(&self) -> Result<Option<rsrc::ResourceDataDirectory>> {
        self.read_section_data(|dirs: &DataDirectories| &dirs.resource_table)
    }

    #[inline(always)]
    pub fn read_exeption_table(&self) -> Result<Option<pdata::ExceptionHandlerDataDirectory>> {
        self.read_section_data(|dirs| &dirs.exception_table)
    }

    #[inline(always)]
    pub fn read_certificate_table(&self) -> Result<Option<certificate::CertificateDataDirectory>> {
        self.read_section_data(|dirs| &dirs.certificate_table)
    }

    #[inline(always)]
    pub fn read_base_relocation_table(
        &self,
    ) -> Result<Option<base_relocation::BaseRelocationDataDitectory>> {
        self.read_section_data(|dirs| &dirs.base_relocation_table)
    }

    #[inline(always)]
    pub fn read_clr_runtime_header(&self) -> Result<Option<cor20::ImageCor20Header>> {
        self.read_section_data(|dirs| &dirs.clr_runtime_header)
    }

    #[inline(always)]
    pub fn read_tls_directory(&self) -> Result<Option<tls::TlsDirectory>> {
        self.read_section_data(|dirs| &dirs.tls_table)
    }
}
