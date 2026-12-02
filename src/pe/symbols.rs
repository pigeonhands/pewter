//! The COFF symbol table and string table.
//!
//! Images normally have neither, but mingw binaries linked without `-s` keep
//! both: the symbols name functions and data, and the string table holds long
//! symbol names and long section names (`/4` for `.debug_info`, ...).

use crate::{
    error::Result,
    io::Reader,
    pe::sections::SectionTableRow,
    string::{String, ToString},
    vec::Vec,
    PEFile,
};

/// The size of one symbol table record (a symbol or an aux record).
pub const COFF_SYMBOL_SIZE: usize = 18;

/// `IMAGE_SYM_CLASS_*` storage classes the readers care about.
pub mod storage_class {
    pub const EXTERNAL: u8 = 2;
    pub const STATIC: u8 = 3;
    pub const LABEL: u8 = 6;
    pub const FUNCTION: u8 = 101;
    pub const FILE: u8 = 103;
}

/// One symbol, without its aux records.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
pub struct CoffSymbol {
    pub name: String,
    /// For a symbol in a section, its offset in that section.
    pub value: u32,
    /// 1-based section index; 0 undefined, -1 absolute, -2 debug.
    pub section_number: i16,
    /// The type; `0x20` in the high nibble of the low byte is a function.
    pub symbol_type: u16,
    pub storage_class: u8,
    /// How many aux records followed this symbol.
    pub aux_count: u8,
}

impl CoffSymbol {
    /// The symbol's type says it is a function (`IMAGE_SYM_DTYPE_FUNCTION`).
    pub fn is_function(&self) -> bool {
        (self.symbol_type >> 4) & 0x3 == 2
    }
}

/// The string table after the symbol table; offsets count from its start,
/// where its own 4-byte size sits.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
pub struct CoffStringTable<'a>(pub &'a [u8]);

impl<'a> CoffStringTable<'a> {
    /// The string at `offset`; `None` past the end or before the strings.
    pub fn get(&self, offset: u32) -> Option<&'a str> {
        let offset = offset as usize;
        if offset < 4 {
            return None;
        }
        let data = self.0.get(offset..)?;
        let end = data.iter().position(|b| *b == 0).unwrap_or(data.len());
        core::str::from_utf8(&data[..end]).ok()
    }
}

/// The COFF symbols of an image and its string table.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
pub struct CoffSymbolTable<'a> {
    pub symbols: Vec<CoffSymbol>,
    pub strings: CoffStringTable<'a>,
}

/// Reads `count` symbol records from `table`; `strings` resolves long names.
pub fn read_coff_symbols(
    mut table: &[u8],
    count: usize,
    strings: &CoffStringTable,
) -> Result<Vec<CoffSymbol>> {
    let mut symbols = Vec::new();
    let mut index = 0;
    while index < count && table.len() >= COFF_SYMBOL_SIZE {
        let short: [u8; 8] = table.read()?;
        let name = if short[..4] == [0; 4] {
            let offset = u32::from_le_bytes([short[4], short[5], short[6], short[7]]);
            strings.get(offset).unwrap_or("").to_string()
        } else {
            let end = short.iter().position(|b| *b == 0).unwrap_or(8);
            String::from_utf8_lossy(&short[..end]).into()
        };
        let symbol = CoffSymbol {
            name,
            value: table.read()?,
            section_number: table.read::<u16>()? as i16,
            symbol_type: table.read()?,
            storage_class: table.read()?,
            aux_count: table.read()?,
        };
        let aux = symbol.aux_count as usize;
        let skip = (aux * COFF_SYMBOL_SIZE).min(table.len());
        table = &table[skip..];
        index += 1 + aux;
        symbols.push(symbol);
    }
    Ok(symbols)
}

impl<'a> PEFile<'a> {
    /// The string table after the COFF symbol table; empty without one.
    pub fn read_coff_string_table(&self) -> CoffStringTable<'a> {
        let file = self.file_bytes();
        let header = &self.coff_header;
        if header.pointer_to_symbol_table == 0 {
            return CoffStringTable::default();
        }
        let start = (header.pointer_to_symbol_table as usize)
            .saturating_add(header.number_of_symbols as usize * COFF_SYMBOL_SIZE);
        let Some(mut rest) = file.get(start..) else {
            return CoffStringTable::default();
        };
        let size = rest.read::<u32>().unwrap_or(0) as usize;
        CoffStringTable(&file[start..start.saturating_add(size).min(file.len())])
    }

    /// The COFF symbols (aux records skipped); empty when the image has none.
    pub fn read_coff_symbols(&self) -> Result<CoffSymbolTable<'a>> {
        let strings = self.read_coff_string_table();
        let header = &self.coff_header;
        let file = self.file_bytes();
        let symbols = match file.get(header.pointer_to_symbol_table as usize..) {
            Some(table) if header.pointer_to_symbol_table != 0 => {
                read_coff_symbols(table, header.number_of_symbols as usize, &strings)?
            }
            _ => Vec::new(),
        };
        Ok(CoffSymbolTable { symbols, strings })
    }

    /// The RVA of a symbol defined in a section.
    pub fn coff_symbol_rva(&self, symbol: &CoffSymbol) -> Option<u32> {
        let index = usize::try_from(symbol.section_number)
            .ok()?
            .checked_sub(1)?;
        let section = self.sections.0.get(index)?;
        section.row.virtual_address.checked_add(symbol.value)
    }

    /// A section's full name: `/N` names are looked up in the string table.
    pub fn section_name(&self, row: &SectionTableRow) -> String {
        let name = row.name_str();
        if let Some(offset) = name.strip_prefix('/').and_then(|n| n.parse::<u32>().ok()) {
            if let Some(long) = self.read_coff_string_table().get(offset) {
                return long.to_string();
            }
        }
        name.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(name: [u8; 8], value: u32, section: i16, ty: u16, class: u8, aux: u8) -> Vec<u8> {
        let mut out = name.to_vec();
        out.extend_from_slice(&value.to_le_bytes());
        out.extend_from_slice(&section.to_le_bytes());
        out.extend_from_slice(&ty.to_le_bytes());
        out.extend_from_slice(&[class, aux]);
        out
    }

    #[test]
    fn reads_symbols_long_names_and_skips_aux_records() {
        let mut strings = 0u32.to_le_bytes().to_vec();
        let long_at = strings.len() as u32;
        strings.extend_from_slice(b"a_rather_long_function_name\0");
        let size = strings.len() as u32;
        strings[..4].copy_from_slice(&size.to_le_bytes());
        let strings = CoffStringTable(&strings);

        let mut table = record(*b".file\0\0\0", 0, -2, 0, storage_class::FILE, 1);
        table.extend([0u8; COFF_SYMBOL_SIZE]); // aux: the file name
        let mut long = [0u8; 8];
        long[4..].copy_from_slice(&long_at.to_le_bytes());
        table.extend(record(long, 0x40, 1, 0x20, storage_class::EXTERNAL, 0));
        table.extend(record(*b"counter\0", 8, 2, 0, storage_class::STATIC, 0));

        let symbols = read_coff_symbols(&table, 4, &strings).unwrap();
        assert_eq!(symbols.len(), 3);
        assert_eq!(symbols[0].name, ".file");
        assert_eq!(symbols[1].name, "a_rather_long_function_name");
        assert_eq!(symbols[1].value, 0x40);
        assert!(symbols[1].is_function());
        assert_eq!(symbols[2].name, "counter");
        assert!(!symbols[2].is_function());
        assert_eq!(strings.get(2), None);
    }
}
