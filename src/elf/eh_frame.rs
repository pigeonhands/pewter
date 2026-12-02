//! `.eh_frame` and `.eh_frame_hdr`: the call frame information that unwinds
//! the stack for exceptions.
//!
//! Every FDE covers one function's code, `pc_begin..pc_end`, so the FDEs are
//! function bounds even in a stripped binary. mingw PE32 images carry the
//! same format in their `.eh_fram` section, so the parser takes the section's
//! address and byte order rather than an [`ElfFile`].

use super::{ElfData, ElfFile, SegmentType};
use crate::vec::Vec;

/// The code range one FDE covers.
#[derive(Default, Copy, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
pub struct FdeRange {
    pub pc_begin: u64,
    pub pc_end: u64,
    /// The FDE's offset in the section.
    pub offset: usize,
}

/// `DW_EH_PE_*` pointer encodings.
pub mod pointer_encoding {
    pub const OMIT: u8 = 0xFF;
    pub const ABSPTR: u8 = 0x00;
    pub const ULEB128: u8 = 0x01;
    pub const UDATA2: u8 = 0x02;
    pub const UDATA4: u8 = 0x03;
    pub const UDATA8: u8 = 0x04;
    pub const SLEB128: u8 = 0x09;
    pub const SDATA2: u8 = 0x0A;
    pub const SDATA4: u8 = 0x0B;
    pub const SDATA8: u8 = 0x0C;
    pub const PCREL: u8 = 0x10;
    pub const DATAREL: u8 = 0x30;
}
use pointer_encoding as pe;

/// A cursor over call frame data at a known address.
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
    /// The address of `data[0]`.
    base: u64,
    little_endian: bool,
    is_64: bool,
}

impl Cursor<'_> {
    fn bytes<const N: usize>(&mut self) -> Option<[u8; N]> {
        let b: [u8; N] = self.data.get(self.pos..self.pos + N)?.try_into().ok()?;
        self.pos += N;
        Some(b)
    }
    fn u8(&mut self) -> Option<u8> {
        self.bytes::<1>().map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.bytes()?;
        Some(if self.little_endian {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        })
    }
    fn u32(&mut self) -> Option<u32> {
        let b = self.bytes()?;
        Some(if self.little_endian {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    }
    fn u64(&mut self) -> Option<u64> {
        let b = self.bytes()?;
        Some(if self.little_endian {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        })
    }
    fn uleb(&mut self) -> Option<u64> {
        let mut value = 0u64;
        let mut shift = 0;
        loop {
            let byte = self.u8()?;
            if shift < 64 {
                value |= ((byte & 0x7F) as u64) << shift;
            }
            shift += 7;
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
    }
    fn sleb(&mut self) -> Option<i64> {
        let mut value = 0i64;
        let mut shift = 0;
        loop {
            let byte = self.u8()?;
            if shift < 64 {
                value |= ((byte & 0x7F) as i64) << shift;
            }
            shift += 7;
            if byte & 0x80 == 0 {
                if shift < 64 && byte & 0x40 != 0 {
                    value |= -1i64 << shift;
                }
                return Some(value);
            }
        }
    }
    fn cstr(&mut self) -> Option<&[u8]> {
        let rest = self.data.get(self.pos..)?;
        let end = rest.iter().position(|b| *b == 0)?;
        self.pos += end + 1;
        Some(&rest[..end])
    }

    /// Reads a value in `encoding`'s format, without applying its base.
    fn raw(&mut self, encoding: u8) -> Option<u64> {
        Some(match encoding & 0x0F {
            pe::ABSPTR if self.is_64 => self.u64()?,
            pe::ABSPTR => self.u32()? as u64,
            pe::ULEB128 => self.uleb()?,
            pe::UDATA2 => self.u16()? as u64,
            pe::UDATA4 => self.u32()? as u64,
            pe::UDATA8 => self.u64()?,
            pe::SLEB128 => self.sleb()? as u64,
            pe::SDATA2 => self.u16()? as i16 as i64 as u64,
            pe::SDATA4 => self.u32()? as i32 as i64 as u64,
            pe::SDATA8 => self.u64()?,
            _ => return None,
        })
    }

    /// Reads an encoded pointer; `datarel` is the base for `DW_EH_PE_datarel`.
    fn pointer(&mut self, encoding: u8, datarel: u64) -> Option<u64> {
        if encoding == pe::OMIT {
            return Some(0);
        }
        let here = self.base.wrapping_add(self.pos as u64);
        let value = self.raw(encoding)?;
        let value = match encoding & 0x70 {
            0 => value,
            pe::PCREL => here.wrapping_add(value),
            pe::DATAREL => datarel.wrapping_add(value),
            _ => return None,
        };
        Some(if self.is_64 {
            value
        } else {
            value & 0xFFFF_FFFF
        })
    }
}

/// The FDE pointer encoding of the CIE at `offset`.
fn cie_fde_encoding(cursor: &Cursor, offset: usize) -> Option<u8> {
    let mut c = Cursor {
        pos: offset,
        ..*cursor
    };
    let length = c.u32()?;
    if length == 0xFFFF_FFFF {
        c.u64()?;
        c.u64()?;
    } else if c.u32()? != 0 {
        return None; // not a CIE
    }
    let version = c.u8()?;
    let augmentation = c.cstr()?.to_vec();
    if augmentation.windows(2).any(|w| w == b"eh") {
        c.raw(pe::ABSPTR)?;
    }
    c.uleb()?; // code alignment
    c.sleb()?; // data alignment
    if version == 1 {
        c.u8()?;
    } else {
        c.uleb()?;
    }
    let mut encoding = pe::ABSPTR;
    if augmentation.first() == Some(&b'z') {
        c.uleb()?;
        for a in &augmentation[1..] {
            match a {
                b'R' => encoding = c.u8()?,
                b'L' => {
                    c.u8()?;
                }
                b'P' => {
                    let e = c.u8()?;
                    c.pointer(e, 0)?;
                }
                b'S' | b'B' => {}
                _ => break,
            }
        }
    }
    Some(encoding)
}

/// The FDE ranges in `.eh_frame` data at `address`. Stops at a zero
/// terminator or the first malformed entry; empty FDEs are skipped.
pub fn parse_eh_frame(
    data: &[u8],
    address: u64,
    little_endian: bool,
    is_64: bool,
) -> Vec<FdeRange> {
    let mut cursor = Cursor {
        data,
        pos: 0,
        base: address,
        little_endian,
        is_64,
    };
    let mut out = Vec::new();
    while cursor.pos + 4 <= data.len() {
        let start = cursor.pos;
        let Some(length) = cursor.u32() else { break };
        if length == 0 {
            break;
        }
        let (length, id_pos) = if length == 0xFFFF_FFFF {
            let Some(l) = cursor.u64() else { break };
            (l as usize, cursor.pos)
        } else {
            (length as usize, cursor.pos)
        };
        let Some(next) = id_pos.checked_add(length).filter(|n| *n <= data.len()) else {
            break;
        };
        let Some(id) = cursor.u32() else { break };
        if id != 0 {
            // an FDE: `id` is the distance back to its CIE
            let fde = id_pos
                .checked_sub(id as usize)
                .and_then(|cie| cie_fde_encoding(&cursor, cie))
                .and_then(|enc| {
                    let begin = cursor.pointer(enc, 0)?;
                    let range = cursor.raw(enc & 0x0F)?;
                    Some((begin, range))
                });
            if let Some((pc_begin, range)) = fde {
                if range != 0 {
                    out.push(FdeRange {
                        pc_begin,
                        pc_end: pc_begin.wrapping_add(range),
                        offset: start,
                    });
                }
            }
        }
        cursor.pos = next;
    }
    out
}

impl<'a> ElfFile<'a> {
    fn little_endian(&self) -> bool {
        self.header.byte_order == ElfData::Little
    }

    /// The `.eh_frame` data and address: the section, or, without section
    /// headers, the frame data `.eh_frame_hdr` points at (to its segment end).
    fn eh_frame_data(&self) -> Option<(&'a [u8], u64)> {
        if let Some(section) = self.section_by_name(".eh_frame") {
            return Some((section.data, section.header.addr));
        }
        let hdr = self
            .program_headers
            .iter()
            .find(|p| p.segment_type == SegmentType::GnuEhFrame)?;
        let data = self.data_at_vaddr(hdr.vaddr)?;
        let mut c = Cursor {
            data,
            pos: 0,
            base: hdr.vaddr,
            little_endian: self.little_endian(),
            is_64: self.is_64(),
        };
        let _version = c.u8()?;
        let ptr_enc = c.u8()?;
        c.u8()?;
        c.u8()?;
        let eh_frame = c.pointer(ptr_enc, hdr.vaddr)?;
        Some((self.data_at_vaddr(eh_frame)?, eh_frame))
    }

    /// The code range of every FDE in `.eh_frame`, sorted by start.
    pub fn read_fde_ranges(&self) -> Vec<FdeRange> {
        let Some((data, address)) = self.eh_frame_data() else {
            return Vec::new();
        };
        let mut ranges = parse_eh_frame(data, address, self.little_endian(), self.is_64());
        ranges.sort_by_key(|r| r.pc_begin);
        ranges
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A CIE with augmentation `zR` and pcrel|sdata4 FDE pointers, then two FDEs.
    fn sample() -> Vec<u8> {
        let mut d = Vec::new();
        // CIE: length, id 0, version 1, "zR", code align 1, data align -8, ra 16,
        // aug length 1, R = 0x1B
        let cie = [
            0u32.to_le_bytes().as_slice(),
            &[1],
            b"zR\0",
            &[1, 0x78, 16, 1, 0x1B],
        ]
        .concat();
        d.extend_from_slice(&(cie.len() as u32).to_le_bytes());
        d.extend_from_slice(&cie);
        for (begin, len) in [(0x1000i64, 0x40u32), (0x1040, 0x20)] {
            let start = d.len();
            let id_pos = start + 4;
            let mut fde = (id_pos as u32).to_le_bytes().to_vec(); // back to the CIE at 0
            let field = 0x400 + id_pos as i64 + 4; // address of pc_begin
            fde.extend_from_slice(&((begin - field) as i32).to_le_bytes());
            fde.extend_from_slice(&len.to_le_bytes());
            fde.push(0); // augmentation data length
            d.extend_from_slice(&(fde.len() as u32).to_le_bytes());
            d.extend_from_slice(&fde);
        }
        d.extend_from_slice(&0u32.to_le_bytes());
        d
    }

    #[test]
    fn reads_fde_ranges_with_pcrel_pointers() {
        let ranges = parse_eh_frame(&sample(), 0x400, true, true);
        assert_eq!(ranges.len(), 2);
        assert_eq!((ranges[0].pc_begin, ranges[0].pc_end), (0x1000, 0x1040));
        assert_eq!((ranges[1].pc_begin, ranges[1].pc_end), (0x1040, 0x1060));
    }

    #[test]
    fn stops_at_truncated_data() {
        let data = sample();
        let ranges = parse_eh_frame(&data[..data.len() - 10], 0x400, true, true);
        assert_eq!(ranges.len(), 1);
    }
}
