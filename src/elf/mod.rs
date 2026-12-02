//! Reading ELF files (32 and 64 bit, either byte order).

pub mod definition;
mod dynamic;
mod eh_frame;
mod file;
mod header;
pub mod image;
mod reader;
mod relocations;
mod sections;
mod segments;
mod symbols;
mod writer;

pub use definition::{ElfImageDef, SectionDef};
pub use dynamic::*;
pub use eh_frame::*;
pub(crate) use file::c_str;
pub use file::ElfFile;
pub use header::*;
pub use image::ElfImage;
pub(crate) use reader::ElfReader;
pub use relocations::*;
pub use sections::*;
pub use segments::*;
pub use symbols::*;
pub(crate) use writer::ElfWriter;
