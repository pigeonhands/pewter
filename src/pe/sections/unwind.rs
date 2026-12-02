//! x64 unwind information (`UNWIND_INFO`, usually in `.xdata`)
//!
//! Each `.pdata` `RUNTIME_FUNCTION` points at one. A function split into
//! fragments (hot/cold parts, shrink-wrapped prologs) has `UNW_FLAG_CHAININFO`
//! fragments whose unwind info ends with the `RUNTIME_FUNCTION` they belong
//! to, so following the chain finds a fragment's function.

use crate::{
    error::Result,
    io::Reader,
    pe::sections::pdata::{ExceptionHandlerDataDirectory, X64ExceptionHandlerTable},
    vec::Vec,
    PEFile,
};

/// One `UNWIND_INFO` structure.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
pub struct UnwindInfo {
    pub version: u8,
    /// `UNW_FLAG_*` bits.
    pub flags: u8,
    pub prolog_size: u8,
    /// 0 when the function has no frame register.
    pub frame_register: u8,
    /// The scaled offset of the frame register from RSP, in units of 16.
    pub frame_offset: u8,
    /// The raw `UNWIND_CODE` slots, `CountOfCodes` of them.
    pub codes: Vec<u16>,
    /// The RVA of the language handler with `UNW_FLAG_EHANDLER`/`UHANDLER`.
    pub exception_handler: Option<u32>,
    /// The parent function of a `UNW_FLAG_CHAININFO` fragment.
    pub chained: Option<X64ExceptionHandlerTable>,
}

impl UnwindInfo {
    pub const FLAG_EHANDLER: u8 = 1;
    pub const FLAG_UHANDLER: u8 = 2;
    pub const FLAG_CHAININFO: u8 = 4;

    pub fn parse(mut data: &[u8]) -> Result<Self> {
        let version_flags: u8 = data.read()?;
        let prolog_size: u8 = data.read()?;
        let count: u8 = data.read()?;
        let frame: u8 = data.read()?;
        // the codes array is padded to an even number of slots
        let slots = (count as usize + 1) & !1;
        let mut codes = Vec::with_capacity(slots);
        for _ in 0..slots {
            codes.push(data.read::<u16>()?);
        }
        codes.truncate(count as usize);
        let flags = version_flags >> 3;
        let mut info = Self {
            version: version_flags & 7,
            flags,
            prolog_size,
            frame_register: frame & 0xF,
            frame_offset: frame >> 4,
            codes,
            exception_handler: None,
            chained: None,
        };
        if flags & Self::FLAG_CHAININFO != 0 {
            info.chained = Some(data.read()?);
        } else if flags & (Self::FLAG_EHANDLER | Self::FLAG_UHANDLER) != 0 {
            info.exception_handler = Some(data.read()?);
        }
        Ok(info)
    }
}

impl<'a> PEFile<'a> {
    /// The `UNWIND_INFO` at `rva`, or `None` when it has no file data.
    pub fn read_unwind_info(&self, rva: u32) -> Result<Option<UnwindInfo>> {
        let Some(start) = self.rva_to_offset(rva) else {
            return Ok(None);
        };
        UnwindInfo::parse(&self.file_bytes()[start..]).map(Some)
    }

    /// The function a `.pdata` entry belongs to: the entry itself, or the
    /// root of its `UNW_FLAG_CHAININFO` chain.
    pub fn unwind_root(&self, entry: &X64ExceptionHandlerTable) -> X64ExceptionHandlerTable {
        let mut current = entry.clone();
        // chains are short; the limit only stops a cycle in a corrupt file
        for _ in 0..32 {
            match self.read_unwind_info(current.unwind_infomation & !1) {
                Ok(Some(UnwindInfo {
                    chained: Some(parent),
                    ..
                })) if parent != current => current = parent,
                _ => break,
            }
        }
        current
    }

    /// The x64 `.pdata` entries with chained fragments resolved: each is
    /// `(function, fragment)`, where `function` is the chain's root.
    pub fn read_x64_functions(
        &self,
    ) -> Result<Vec<(X64ExceptionHandlerTable, X64ExceptionHandlerTable)>> {
        let Some(ExceptionHandlerDataDirectory::X64(table)) = self.read_exeption_table()? else {
            return Ok(Vec::new());
        };
        Ok(table
            .iter()
            .map(|entry| (self.unwind_root(entry), entry.clone()))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_codes_handlers_and_chains() {
        // version 1, EHANDLER, prolog 4, 1 code (padded to 2), rbp frame
        let data = [0x09, 4, 1, 0x05, 0x04, 0x72, 0, 0, 0x00, 0x20, 0, 0, 0xFF];
        let info = UnwindInfo::parse(&data).unwrap();
        assert_eq!(info.version, 1);
        assert_eq!(info.flags, UnwindInfo::FLAG_EHANDLER);
        assert_eq!(info.prolog_size, 4);
        assert_eq!(info.frame_register, 5);
        assert_eq!(info.codes, [0x7204]);
        assert_eq!(info.exception_handler, Some(0x2000));
        assert_eq!(info.chained, None);

        // version 1, CHAININFO, no codes, then the parent RUNTIME_FUNCTION
        let mut data = [0x21, 0, 0, 0].to_vec();
        for v in [0x1000u32, 0x1080, 0x3000] {
            data.extend_from_slice(&v.to_le_bytes());
        }
        let info = UnwindInfo::parse(&data).unwrap();
        assert_eq!(info.flags, UnwindInfo::FLAG_CHAININFO);
        let parent = info.chained.unwrap();
        assert_eq!(parent.begin_address, 0x1000);
        assert_eq!(parent.end_address, 0x1080);
        assert_eq!(parent.unwind_infomation, 0x3000);
    }
}
