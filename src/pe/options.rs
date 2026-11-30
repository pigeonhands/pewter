//! Deprecated PE parsing options. `PEFile` reads data directories on demand with
//! its `read_*` methods, so these options have no effect.
#![allow(deprecated)]

use bitflags::bitflags;

bitflags! {
    #[deprecated(since = "0.0.12", note = "has no effect; data directories are read on demand with the `PEFile::read_*` methods")]
    #[derive(Default, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[cfg_attr(feature = "reflect", derive(facet::Facet), facet(opaque))]
    pub struct ParseSectionFlags : u16 {
        const NONE = 0;
        const EXPORT_TABLE = 1<<0;
        const IMPORT_TABLE = 1<<1;
        const RESOURCE_TABLE = 1<<2;
        const EXCEPTION_TABLE = 1<<3;
        const CERTIFICATE_TABLE = 1<<4;
        const BASE_RELOCATION_TABLE = 1<<5;
        const DEBUG = 1<<6;
        const ARCHITECTURE = 1<<7;
        const GLOBAL_PTR = 1<<8;
        const TLS_TABLE = 1<<9;
        const LOAD_CONFIG_TABLE = 1<<10;
        const BOUND_TABLE = 1<<11;
        const ITA = 1<<12;
        const DELAY_IMPORT_DESCRIPTOR = 1<<13;
        const CLR_RUNTIME_HEADER = 1<<14;
        const RESERVED = 1<<15;

        const ALL = Self::EXPORT_TABLE.bits() |
            Self::IMPORT_TABLE.bits() |
            Self::RESOURCE_TABLE.bits() |
            Self::EXCEPTION_TABLE.bits() |
            Self::CERTIFICATE_TABLE.bits() |
            Self::BASE_RELOCATION_TABLE.bits() |
            Self::DEBUG.bits() |
            Self::ARCHITECTURE.bits() |
            Self::GLOBAL_PTR.bits() |
            Self::TLS_TABLE.bits() |
            Self::LOAD_CONFIG_TABLE.bits() |
            Self::BOUND_TABLE.bits() |
            Self::ITA.bits() |
            Self::DELAY_IMPORT_DESCRIPTOR.bits() |
            Self::CLR_RUNTIME_HEADER.bits() |
            Self::RESERVED.bits();
    }
}

/// Parsing options. Deprecated: they have no effect.
#[deprecated(
    since = "0.0.12",
    note = "has no effect; use `PEFile::parse` and the `read_*` methods"
)]
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
pub struct Options {
    /// Specifies what special sections to parse.
    /// default: [`ParseSectionFlags::ALL`]
    pub parse_special_sections: ParseSectionFlags,
}

impl Options {
    /// Does the least ammount of parsing.
    pub fn minimal() -> Self {
        Self {
            parse_special_sections: ParseSectionFlags::NONE,
        }
    }
}

impl Default for Options {
    fn default() -> Self {
        Self {
            parse_special_sections: ParseSectionFlags::ALL,
        }
    }
}
